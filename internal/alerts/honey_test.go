package alerts

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/honey"
)

const honeyToken = "fedcba9876543210fedcba9876543210"

func honeyHit(ip string) honey.Hit {
	return honey.Hit{
		Time: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC), Host: "shop.example.com", Path: "/.env",
		Method: "GET", SourceIP: ip, UserAgent: "artex-enrich/1.0", Matched: true,
		Endpoint: "shop-web", Namespace: "shop", Ingress: "static-content",
	}
}

func postHit(t *testing.T, h *HoneyReceiver, path string, hit honey.Hit) int {
	t.Helper()
	b, _ := json.Marshal(hit)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(b))))
	h.Receiver.Processor.Sync(context.Background())
	return w.Code
}

func TestHoneyHitRecorded(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	f.r.Processor.Now = func() time.Time { return now }
	h := &HoneyReceiver{Token: honeyToken, Receiver: f.r}

	if code := postHit(t, h, HoneyPathPrefix+token, honeyHit("203.0.113.7")); code != http.StatusNotFound {
		t.Fatalf("the Falco token must not work here: %d", code)
	}
	if code := postHit(t, h, HoneyPathPrefix+honeyToken, honeyHit("203.0.113.7")); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	inc := f.honeyIncidents(t)
	if len(inc) != 1 || inc[0].Rule != RuleHoneyPath || inc[0].SourceIP != "203.0.113.7" || inc[0].Attribution != "outside-cluster" ||
		!strings.Contains(inc[0].Detail, "GET shop.example.com/.env ua=artex-enrich/1.0") {
		t.Fatalf("incident %+v", inc)
	}
	if ev := <-f.recorder.Events; !strings.Contains(ev, "DecoyHoneyPathHit") || !strings.Contains(ev, "203.0.113.7") {
		t.Fatalf("event %q", ev)
	}

	// A scanner's next requests are merged into the same incident...
	postHit(t, h, HoneyPathPrefix+honeyToken, honeyHit("203.0.113.7"))
	if inc := f.honeyIncidents(t); len(inc) != 1 || inc[0].Count != 2 {
		t.Fatalf("repeat: %+v", inc)
	}
	// ...until the window passes.
	now = now.Add(6 * time.Minute)
	postHit(t, h, HoneyPathPrefix+honeyToken, honeyHit("203.0.113.7"))
	if n := len(f.honeyIncidents(t)); n != 2 {
		t.Fatalf("after window: %d", n)
	}
}

func TestHoneyHitFromPodNamesItButNeverQuarantines(t *testing.T) {
	f := newFixture(t)
	enableQuarantine(t, f, decoyv1.QuarantineSpec{Enabled: true, IncludeInferred: true})
	h := &HoneyReceiver{Token: honeyToken, Receiver: f.r}

	// SSRF from a pod inside the cluster.
	postHit(t, h, HoneyPathPrefix+honeyToken, honeyHit("10.244.1.9"))
	inc := f.honeyIncidents(t)[0]
	if inc.Pod != "shop/web-6f8-x2k" || inc.Attribution != "pod-ip" || inc.Response != "" {
		t.Fatalf("incident %+v", inc)
	}
	// From a node IP (the router): no inference from decoy mounts.
	postHit(t, h, HoneyPathPrefix+honeyToken, honeyHit("10.0.0.5"))
	if inc := f.honeyIncidents(t)[0]; inc.Attribution != "host-network" || inc.Pod != "node/worker-1" {
		t.Fatalf("incident %+v", inc)
	}
	var p = f.getPod(t, "shop", "web-6f8-x2k")
	if p.Labels[QuarantineLabel] != "" {
		t.Fatal("honey hits must never quarantine")
	}
}

func (f *fixture) honeyIncidents(t *testing.T) []decoyv1.Incident {
	t.Helper()
	var he decoyv1.HoneyEndpoint
	if err := f.c.Get(context.Background(), client.ObjectKey{Name: "shop-web"}, &he); err != nil {
		t.Fatal(err)
	}
	return he.Status.Incidents
}
