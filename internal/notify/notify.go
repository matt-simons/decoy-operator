// Package notify delivers incidents to where people will see them. The
// policy status keeps only the newest incidents and Kubernetes Events
// expire after an hour, so incidents are also sent to webhooks, with
// retries.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// SecretName holds the destinations, in the operator's namespace:
//
//	webhook-url        generic JSON (see Message)
//	slack-webhook-url  Slack incoming webhook
//
// Webhook URLs are credentials (anyone with one can post), hence a Secret.
const SecretName = "decoy-notifications"

var (
	sent = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "decoy_notifications_total",
		Help: "Incident notifications by destination and result (sent, failed, dropped).",
	}, []string{"sink", "result"})
)

func init() { metrics.Registry.MustRegister(sent) }

// Message is the generic JSON payload: an incident ("decoy.incident") or
// the result of an evidence capture ("decoy.evidence").
type Message struct {
	Type    string `json:"type"`
	Cluster string `json:"cluster,omitempty"`
	// Targets are where the incident is recorded: "ClusterBait/<name>" or
	// "HoneyEndpoint/<name>".
	Targets  []string         `json:"targets,omitempty"`
	Incident decoyv1.Incident `json:"incident,omitzero"`
	Evidence *Evidence        `json:"evidence,omitempty"`
}

// Evidence is the result of an evidence capture.
type Evidence struct {
	Capture   string              `json:"capture"`
	Pod       decoyv1.CapturedPod `json:"pod"`
	Node      string              `json:"node"`
	Source    string              `json:"source"`
	Incident  string              `json:"incident,omitempty"`
	Phase     string              `json:"phase"`
	Location  string              `json:"location,omitempty"`
	SHA256    string              `json:"sha256,omitempty"`
	Size      int64               `json:"size,omitempty"`
	Truncated bool                `json:"truncated,omitempty"`
	Message   string              `json:"message,omitempty"`
}

// EvidenceOf summarises a finished capture.
func EvidenceOf(ec *decoyv1.EvidenceCapture) *Evidence {
	return &Evidence{
		Capture: ec.Name, Pod: ec.Spec.Pod, Node: ec.Spec.NodeName, Source: ec.Spec.Source,
		Incident: ec.Spec.Incident, Phase: ec.Status.Phase, Location: ec.Status.Location,
		SHA256: ec.Status.SHA256, Size: ec.Status.Size, Truncated: ec.Status.Truncated, Message: ec.Status.Message,
	}
}

type sink struct {
	name string
	url  string
	body func(Message) ([]byte, error)
}

// Notifier sends incidents to the configured destinations.
type Notifier struct {
	Reader    client.Reader
	Namespace string
	Cluster   string
	Log       logr.Logger
	HTTP      *http.Client
	// Attempts per notification, with exponential backoff from Backoff.
	Attempts  int
	Backoff   time.Duration
	QueueSize int

	once   sync.Once
	queue  chan Message
	mu     sync.Mutex
	sinks  []sink
	loaded time.Time
}

func (n *Notifier) init() {
	n.once.Do(func() {
		if n.HTTP == nil {
			n.HTTP = &http.Client{Timeout: 10 * time.Second}
		}
		if n.Attempts <= 0 {
			n.Attempts = 5
		}
		if n.Backoff <= 0 {
			n.Backoff = time.Second
		}
		if n.QueueSize <= 0 {
			n.QueueSize = 1000
		}
		n.queue = make(chan Message, n.QueueSize)
	})
}

// Notify queues an incident. It never blocks.
func (n *Notifier) Notify(inc decoyv1.Incident, targets []string) {
	n.enqueue(Message{Type: "decoy.incident", Cluster: n.Cluster, Targets: targets, Incident: inc})
}

// NotifyEvidence queues the result of an evidence capture. It never blocks.
func (n *Notifier) NotifyEvidence(ev *Evidence) {
	n.enqueue(Message{Type: "decoy.evidence", Cluster: n.Cluster, Evidence: ev})
}

func (n *Notifier) enqueue(m Message) {
	n.init()
	select {
	case n.queue <- m:
	default:
		sent.WithLabelValues("all", "dropped").Inc()
		n.Log.Info("notification queue full, dropping", "type", m.Type)
	}
}

// destinations reads the Secret, at most once a minute.
func (n *Notifier) destinations(ctx context.Context) []sink {
	n.mu.Lock()
	defer n.mu.Unlock()
	if time.Since(n.loaded) < time.Minute && !n.loaded.IsZero() {
		return n.sinks
	}
	var sec corev1.Secret
	n.sinks = nil
	if err := n.Reader.Get(ctx, client.ObjectKey{Namespace: n.Namespace, Name: SecretName}, &sec); err == nil {
		if u := strings.TrimSpace(string(sec.Data["webhook-url"])); u != "" {
			n.sinks = append(n.sinks, sink{name: "webhook", url: u, body: func(m Message) ([]byte, error) { return json.Marshal(m) }})
		}
		if u := strings.TrimSpace(string(sec.Data["slack-webhook-url"])); u != "" {
			n.sinks = append(n.sinks, sink{name: "slack", url: u, body: slackBody})
		}
	}
	n.loaded = time.Now()
	return n.sinks
}

// Text is a one-paragraph human summary of an incident or capture.
func Text(m Message) string {
	if m.Evidence != nil {
		return evidenceText(m)
	}
	inc := m.Incident
	var b strings.Builder
	fmt.Fprintf(&b, ":rotating_light: *%s*", inc.Rule)
	if m.Cluster != "" {
		fmt.Fprintf(&b, " on %s", m.Cluster)
	}
	if inc.Pod != "" {
		fmt.Fprintf(&b, "\nTraced to `%s` (%s)", inc.Pod, inc.Attribution)
	}
	if inc.Image != "" {
		fmt.Fprintf(&b, ", image `%s`", inc.Image)
	}
	if inc.Process != "" {
		fmt.Fprintf(&b, ", process `%s`", inc.Process)
	}
	if inc.SourceIP != "" {
		fmt.Fprintf(&b, "\nSource IP %s", inc.SourceIP)
	}
	if inc.User != "" {
		fmt.Fprintf(&b, ", user `%s`", inc.User)
	}
	if inc.Detail != "" {
		fmt.Fprintf(&b, "\n%s", inc.Detail)
	}
	if inc.Response != "" {
		fmt.Fprintf(&b, "\nResponse: %s", inc.Response)
	}
	fmt.Fprintf(&b, "\nDecoy namespace %s, recorded on %s. Repeats in the next minute are merged into this incident.", inc.Namespace, strings.Join(m.Targets, ", "))
	return b.String()
}

func evidenceText(m Message) string {
	ev := m.Evidence
	var b strings.Builder
	where := ""
	if m.Cluster != "" {
		where = " on " + m.Cluster
	}
	if ev.Phase == decoyv1.CaptureSucceeded {
		fmt.Fprintf(&b, ":file_cabinet: *Evidence captured*%s from `%s/%s`", where, ev.Pod.Namespace, ev.Pod.Name)
		fmt.Fprintf(&b, "\n%s (%d bytes)\nSHA-256 %s", ev.Location, ev.Size, ev.SHA256)
		if ev.Truncated {
			b.WriteString("\nTruncated by size limits: see manifest.json in the archive.")
		}
	} else {
		fmt.Fprintf(&b, ":warning: *Evidence capture failed*%s for `%s/%s`", where, ev.Pod.Namespace, ev.Pod.Name)
	}
	if ev.Message != "" {
		fmt.Fprintf(&b, "\n%s", ev.Message)
	}
	fmt.Fprintf(&b, "\nCapture %s on node %s, for %s.", ev.Capture, ev.Node, ev.Source)
	return b.String()
}

func slackBody(m Message) ([]byte, error) {
	return json.Marshal(map[string]string{"text": Text(m)})
}

func (n *Notifier) deliver(ctx context.Context, m Message) {
	for _, s := range n.destinations(ctx) {
		body, err := s.body(m)
		if err != nil {
			continue
		}
		var lastErr error
		wait := n.Backoff
		ok := false
		for attempt := 1; attempt <= n.Attempts; attempt++ {
			if lastErr = n.post(ctx, s.url, body); lastErr == nil {
				ok = true
				break
			}
			if attempt == n.Attempts {
				break
			}
			select {
			case <-ctx.Done():
				attempt = n.Attempts
			case <-time.After(wait):
			}
			wait *= 2
		}
		if ok {
			sent.WithLabelValues(s.name, "sent").Inc()
		} else {
			sent.WithLabelValues(s.name, "failed").Inc()
			n.Log.Error(lastErr, "notification failed after retries", "sink", s.name, "type", m.Type)
		}
	}
}

func (n *Notifier) post(ctx context.Context, url string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// Start delivers until ctx is done, then delivers what is still queued
// (bounded by 15s). It runs on every replica.
func (n *Notifier) Start(ctx context.Context) error {
	n.init()
	for {
		select {
		case m := <-n.queue:
			n.deliver(ctx, m)
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			for {
				select {
				case m := <-n.queue:
					n.deliver(final, m)
				default:
					return nil
				}
			}
		}
	}
}

// NeedLeaderElection is false: each replica sends what it traced.
func (n *Notifier) NeedLeaderElection() bool { return false }

// Drain delivers everything queued, in the caller's goroutine (tests).
func (n *Notifier) Drain(ctx context.Context) {
	n.init()
	for {
		select {
		case m := <-n.queue:
			n.deliver(ctx, m)
		default:
			return
		}
	}
}
