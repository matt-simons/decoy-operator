package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

func notifier(t *testing.T, data map[string]string) *Notifier {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "decoy-system", Name: SecretName}, StringData: nil, Data: map[string][]byte{}}
	for k, v := range data {
		sec.Data[k] = []byte(v)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(sec).Build()
	return &Notifier{Reader: c, Namespace: "decoy-system", Cluster: "prod-1", Log: logr.Discard(), Backoff: 10 * time.Millisecond}
}

var inc = decoyv1.Incident{
	Rule: "Decoy Kubernetes Credential Used", Namespace: "shop", Pod: "shop/web-7d9", Attribution: "pod-ip",
	Image: "shop/web:1.2", SourceIP: "10.244.1.7", User: "system:serviceaccount:shop:argocd-deployer",
	Detail: "list /api/v1/namespaces/shop/secrets", Response: "quarantined: AdminNetworkPolicy, detached from ReplicaSet web-7d9",
}

func TestWebhookAndSlack(t *testing.T) {
	var generic Message
	var slack map[string]string
	gs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &generic)
	}))
	defer gs.Close()
	ss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &slack)
	}))
	defer ss.Close()
	n := notifier(t, map[string]string{"webhook-url": gs.URL, "slack-webhook-url": ss.URL})
	n.Notify(inc, []string{"ClusterBait/argocd-deployer"})
	n.Drain(context.Background())
	if generic.Type != "decoy.incident" || generic.Cluster != "prod-1" || generic.Incident.Pod != "shop/web-7d9" || generic.Targets[0] != "ClusterBait/argocd-deployer" {
		t.Fatalf("generic %+v", generic)
	}
	for _, want := range []string{"Decoy Kubernetes Credential Used", "prod-1", "`shop/web-7d9`", "quarantined"} {
		if !strings.Contains(slack["text"], want) {
			t.Errorf("slack text missing %q:\n%s", want, slack["text"])
		}
	}
}

func TestRetriesUntilDelivered(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	n := notifier(t, map[string]string{"webhook-url": srv.URL})
	n.Notify(inc, []string{"p"})
	n.Drain(context.Background())
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 2 failures then success", calls.Load())
	}
}

func TestGivesUpAfterAttempts(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	n := notifier(t, map[string]string{"webhook-url": srv.URL})
	n.Attempts = 3
	n.Notify(inc, []string{"p"})
	n.Drain(context.Background())
	if calls.Load() != 3 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestNoDestinationsIsQuiet(t *testing.T) {
	n := notifier(t, nil)
	n.Notify(inc, []string{"p"})
	n.Drain(context.Background()) // must not panic or block
}

func TestQueueBounded(t *testing.T) {
	n := notifier(t, nil)
	n.QueueSize = 2
	for range 5 {
		n.Notify(inc, []string{"p"}) // never blocks
	}
	if len(n.queue) != 2 {
		t.Fatalf("queue %d", len(n.queue))
	}
}
