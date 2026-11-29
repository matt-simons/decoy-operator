package alerts

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/honey"
)

// HoneyPathPrefix is where the honey server reports hits; the token
// follows it. It has its own token: the honey server faces the internet,
// so its token must not also let anyone post Falco alerts.
const HoneyPathPrefix = "/honey/"

// RuleHoneyPath names honey path incidents.
const RuleHoneyPath = "Decoy Honey Path Hit"

// honeyRepeatWindow: hits from one source on one endpoint within it are
// merged into one incident, so a scanner cannot flush the incident list.
const honeyRepeatWindow = 5 * time.Minute

// HoneyReceiver accepts hits reported by the honey server. Honey hits never
// trigger quarantine: the reporter is internet-facing, so its reports must
// be assumed forgeable.
type HoneyReceiver struct {
	Token    string
	Receiver *Receiver
}

func (h *HoneyReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	got := strings.TrimPrefix(req.URL.Path, HoneyPathPrefix)
	if h.Token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(h.Token)) != 1 {
		http.NotFound(w, req)
		return
	}
	if req.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 64<<10))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	var hit honey.Hit
	if err := json.Unmarshal(body, &hit); err != nil {
		http.Error(w, "bad hit", http.StatusBadRequest)
		return
	}
	h.Receiver.Log.Info("decoy triggered", "rule", RuleHoneyPath, "decoyNamespace", hit.Namespace,
		"sourceIP", hit.SourceIP, "detail", hit.Method+" "+hit.Host+hit.Path, "userAgent", hit.UserAgent, "honeyEndpoint", hit.Endpoint)
	if hit.Endpoint == "" {
		w.WriteHeader(http.StatusAccepted) // logged; nothing to record it on
		return
	}
	key := RuleHoneyPath + "|" + hit.Endpoint + "|" + hit.SourceIP
	if !h.Receiver.Processor.Submit(Item{Key: key, Window: honeyRepeatWindow, Time: hit.Time, Hit: &hit}) {
		http.Error(w, "queue full", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// traceHit attributes a honey hit and emits an Event on the Ingress.
func (r *Receiver) traceHit(ctx context.Context, hit honey.Hit) (decoyv1.Incident, []string, error) {
	detail := fmt.Sprintf("%s %s%s", hit.Method, hit.Host, hit.Path)
	if !hit.Matched {
		detail += " (under a decoy path)"
	}
	if hit.UserAgent != "" {
		detail += " ua=" + hit.UserAgent
	}
	inc := decoyv1.Incident{
		Time: metav1.NewTime(hit.Time), Rule: RuleHoneyPath,
		Namespace: hit.Namespace, SourceIP: hit.SourceIP, Detail: detail,
	}
	if hit.Time.IsZero() {
		inc.Time = metav1.Now()
	}
	names := []string{Target("HoneyEndpoint", hit.Endpoint)}
	cat, err := catalog.Load(ctx, r.baitReader())
	if err != nil {
		return inc, names, err
	}
	// Internal sources (SSRF from a pod, say) still name the pod. No
	// inference from node IPs: here they are usually the router.
	if err := r.attributeIP(ctx, &inc, cat.Baits, false); err != nil {
		inc.Attribution = "unknown"
		return inc, names, err
	}
	if r.Recorder != nil && hit.Ingress != "" {
		ing := &networkingv1.Ingress{
			TypeMeta:   metav1.TypeMeta{Kind: "Ingress", APIVersion: "networking.k8s.io/v1"},
			ObjectMeta: metav1.ObjectMeta{Namespace: hit.Namespace, Name: hit.Ingress},
		}
		msg := fmt.Sprintf("Decoy path requested: %s from %s", detail, orDash(hit.SourceIP))
		if inc.Pod != "" && !strings.HasPrefix(inc.Pod, "node/") {
			msg += " (pod " + inc.Pod + ")"
		}
		r.Recorder.Eventf(ing, nil, corev1.EventTypeWarning, "DecoyHoneyPathHit", "Detected", "%s", msg)
	}
	return inc, names, nil
}
