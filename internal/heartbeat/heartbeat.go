// Package heartbeat proves, end to end, that decoy alerts still work.
//
// A detection system fails silently: if the audit feed, Falco, a plugin,
// rule ordering or the alert receiver breaks, decoys keep sitting there and
// nothing ever fires. So the operator periodically uses a dedicated
// heartbeat decoy credential itself, with a unique nonce in the request
// path, and waits for its own alert to come back through the whole chain.
// The result is the DetectionVerified condition on every ClusterBait and the
// decoy_detection_heartbeat_* metrics.
//
// Every API server instance writes its own audit log, and a cluster can
// have several kinds (on OpenShift: kube-apiserver, openshift-apiserver,
// oauth-apiserver, each with several replicas). A heartbeat through a load
// balancer would pass while one instance's log goes unwatched, so each
// instance gets its own heartbeat, sent to it directly.
package heartbeat

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

const (
	// ServiceAccountName is the heartbeat identity, in the operator's
	// namespace. It must be in decoy-allowed-identities.
	ServiceAccountName = "decoy-heartbeat"
	tokenSecretName    = "decoy-heartbeat-token"
	// ConfigMapName records the latest nonce seen by any replica.
	ConfigMapName = "decoy-heartbeat"
	// Condition is set on every ClusterBait.
	Condition = "DetectionVerified"
)

var nonceRE = regexp.MustCompile(`decoy-heartbeat-([0-9a-f]{16})`)

var (
	success = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "decoy_detection_heartbeat_success",
		Help: "1 if the last heartbeat alert came back through the detection pipeline, 0 if not.",
	})
	latency = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "decoy_detection_heartbeat_latency_seconds",
		Help: "Time from the heartbeat request to its alert reaching the operator.",
	})
	failures = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "decoy_detection_heartbeat_failures_total",
		Help: "Heartbeats whose alert did not come back in time through at least one API server.",
	})
	targetSuccess = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "decoy_detection_heartbeat_target_success",
		Help: "1 if the last heartbeat through this API server instance was detected, 0 if not.",
	}, []string{"target"})
)

// The metrics are registered at the first heartbeat, which runs on the
// leader only: replicas that send no heartbeats export no series, rather
// than a 0 that would read as "detection broken".
var registerOnce sync.Once

func register() {
	registerOnce.Do(func() { metrics.Registry.MustRegister(success, latency, failures, targetSuccess) })
}

// Username is the heartbeat identity as it appears in audit logs.
func Username(namespace string) string {
	return "system:serviceaccount:" + namespace + ":" + ServiceAccountName
}

// NonceFromURI extracts the heartbeat nonce from an audited request URI.
func NonceFromURI(uri string) (string, bool) {
	m := nonceRE.FindStringSubmatch(uri)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// Recorder records heartbeats seen by the alert receiver. Any replica may
// receive the alert, so the nonce is shared through a ConfigMap.
type Recorder struct {
	Client    client.Client
	Namespace string
	Log       logr.Logger
}

// Seen records a nonce. It is called in the background by the receiver.
// The ConfigMap holds the nonces seen in the last 15 minutes, as
// nonce: time.
func (r *Recorder) Seen(ctx context.Context, nonce string) {
	now := time.Now().UTC()
	// Alerts from several API servers arrive together: a lost race to
	// create or update the ConfigMap is retried, never dropped.
	retriable := func(err error) bool { return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err) }
	backoff := wait.Backoff{Steps: 12, Duration: 20 * time.Millisecond, Factor: 1.5, Jitter: 0.5}
	err := retry.OnError(backoff, retriable, func() error {
		var cm corev1.ConfigMap
		err := r.Client.Get(ctx, client.ObjectKey{Namespace: r.Namespace, Name: ConfigMapName}, &cm)
		if apierrors.IsNotFound(err) {
			return r.Client.Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: ConfigMapName},
				Data:       map[string]string{nonce: now.Format(time.RFC3339Nano)},
			})
		}
		if err != nil {
			return err
		}
		data := map[string]string{nonce: now.Format(time.RFC3339Nano)}
		for k, v := range cm.Data {
			if t, err := time.Parse(time.RFC3339Nano, v); err == nil && now.Sub(t) < 15*time.Minute {
				data[k] = v
			}
		}
		cm.Data = data
		return r.Client.Update(ctx, &cm)
	})
	if err != nil {
		r.Log.Error(err, "recording heartbeat")
	}
}

// Runner sends heartbeats. It runs on the leader only.
type Runner struct {
	Client    client.Client
	Reader    client.Reader
	Namespace string
	// RestConfig locates the API server; the heartbeat token replaces its
	// credentials.
	RestConfig *rest.Config
	Interval   time.Duration
	Timeout    time.Duration
	Log        logr.Logger
	// ServiceCAFile verifies OpenShift's aggregated API servers, which
	// serve service-ca certificates. OpenShift mounts it into every pod.
	ServiceCAFile string
	// Send makes the request as the heartbeat identity, directly to one
	// API server instance. Defaults to a GET with the heartbeat token;
	// replaced in tests.
	Send func(ctx context.Context, target Target, token, path string) error
}

// Target is one API server instance a heartbeat is sent through.
type Target struct {
	// Name, e.g. "kube-apiserver 10.0.0.3:6443".
	Name string
	// Host is the base URL; empty means the configured API server address.
	Host string
	// ServerName is the name its certificate is checked against.
	ServerName string
	// CAFile verifies it; empty means the cluster CA.
	CAFile string
	// pathFormat takes the namespace and the nonce.
	pathFormat string
}

// apiServices are the API servers whose instances each write an audit log.
// Missing ones (not OpenShift) are skipped.
var apiServices = []struct {
	name, namespace, service, serverName, pathFormat string
	serviceCA                                        bool
}{
	{"kube-apiserver", "default", "kubernetes", "kubernetes.default.svc",
		"/api/v1/namespaces/%s/configmaps/decoy-heartbeat-%s", false},
	{"openshift-apiserver", "openshift-apiserver", "api", "api.openshift-apiserver.svc",
		"/apis/project.openshift.io/v1/projects/decoy-heartbeat-%[2]s", true},
	{"oauth-apiserver", "openshift-oauth-apiserver", "api", "api.openshift-oauth-apiserver.svc",
		"/apis/oauth.openshift.io/v1/oauthclients/decoy-heartbeat-%[2]s", true},
}

// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=list

// Targets finds every ready instance of every API server. If the
// kube-apiserver's own endpoints can't be read, the heartbeat goes through
// the configured address instead, as before.
func (h *Runner) Targets(ctx context.Context) []Target {
	var out []Target
	for _, svc := range apiServices {
		var slices discoveryv1.EndpointSliceList
		err := h.Reader.List(ctx, &slices, client.InNamespace(svc.namespace),
			client.MatchingLabels{discoveryv1.LabelServiceName: svc.service})
		if err != nil {
			if svc.name == "kube-apiserver" {
				h.Log.Info("can't list the API server's endpoints; heartbeat goes through the load balancer only", "error", err.Error())
			}
			continue
		}
		seen := map[string]bool{}
		for _, sl := range slices.Items {
			port := int32(443)
			for _, p := range sl.Ports {
				if p.Port != nil {
					port = *p.Port
					break
				}
			}
			for _, ep := range sl.Endpoints {
				if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
					continue
				}
				for _, addr := range ep.Addresses {
					hostport := net.JoinHostPort(addr, strconv.Itoa(int(port)))
					if seen[hostport] {
						continue
					}
					seen[hostport] = true
					t := Target{Name: svc.name + " " + hostport, Host: "https://" + hostport,
						ServerName: svc.serverName, pathFormat: svc.pathFormat}
					if svc.serviceCA {
						t.CAFile = h.ServiceCAFile
					}
					out = append(out, t)
				}
			}
		}
	}
	if !slicesHave(out, "kube-apiserver ") {
		out = append(out, Target{Name: "kube-apiserver (configured address)", pathFormat: apiServices[0].pathFormat})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func slicesHave(ts []Target, prefix string) bool {
	for _, t := range ts {
		if strings.HasPrefix(t.Name, prefix) {
			return true
		}
	}
	return false
}

// NeedLeaderElection: one heartbeat at a time.
func (h *Runner) NeedLeaderElection() bool { return true }

// Start runs heartbeats until ctx is done.
func (h *Runner) Start(ctx context.Context) error {
	if h.Send == nil {
		h.Send = h.send
	}
	t := time.NewTicker(h.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			h.Once(ctx)
		}
	}
}

// Once sends one heartbeat through every API server instance and records
// the result on every ClusterBait.
func (h *Runner) Once(ctx context.Context) {
	register()
	cond := metav1.Condition{Type: Condition}
	took, missed, total, err := h.beat(ctx)
	switch {
	case err != nil:
		success.Set(0)
		failures.Inc()
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "HeartbeatNotDetected", err.Error()
		h.Log.Error(err, "detection heartbeat failed: decoy alerts may not be working")
	case len(missed) > 0:
		success.Set(0)
		failures.Inc()
		cond.Status, cond.Reason = metav1.ConditionFalse, "HeartbeatNotDetected"
		cond.Message = fmt.Sprintf("a test use of a decoy credential was not detected within %s through %d of %d API servers: %s. "+
			"Decoy use there would go unnoticed: check that Falco and the audit forwarder run on that node and read its audit log",
			h.Timeout, len(missed), total, strings.Join(missed, ", "))
		h.Log.Error(nil, "detection heartbeat failed through some API servers: decoy use there would go unnoticed", "missed", missed)
	default:
		success.Set(1)
		latency.Set(took.Seconds())
		cond.Status, cond.Reason = metav1.ConditionTrue, "HeartbeatDetected"
		cond.Message = fmt.Sprintf("a test use of a decoy credential was detected end to end through all %d API servers, the slowest in %s", total, took.Round(10*time.Millisecond))
	}
	if err := h.setCondition(ctx, cond); err != nil {
		h.Log.Error(err, "recording heartbeat result")
	}
}

// beat sends one heartbeat per target and waits for them all. It returns
// the slowest detection, the targets whose alert never came, and how many
// targets there were.
func (h *Runner) beat(ctx context.Context) (time.Duration, []string, int, error) {
	token, err := h.ensureIdentity(ctx)
	if err != nil {
		return 0, nil, 0, fmt.Errorf("heartbeat identity: %w", err)
	}
	targets := h.Targets(ctx)
	targetSuccess.Reset()
	start := time.Now()
	waiting := map[string]string{} // nonce -> target
	var missed []string
	for _, t := range targets {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		nonce := hex.EncodeToString(b)
		if err := h.Send(ctx, t, token, fmt.Sprintf(t.pathFormat, h.Namespace, nonce)); err != nil {
			missed = append(missed, t.Name+" (request failed: "+err.Error()+")")
			targetSuccess.WithLabelValues(t.Name).Set(0)
			continue
		}
		waiting[nonce] = t.Name
	}
	var slowest time.Duration
	deadline := time.After(h.Timeout)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for len(waiting) > 0 {
		select {
		case <-ctx.Done():
			return 0, nil, len(targets), ctx.Err()
		case <-deadline:
			for _, name := range waiting {
				missed = append(missed, name)
				targetSuccess.WithLabelValues(name).Set(0)
			}
			waiting = nil
		case <-tick.C:
			var cm corev1.ConfigMap
			if err := h.Reader.Get(ctx, client.ObjectKey{Namespace: h.Namespace, Name: ConfigMapName}, &cm); err != nil {
				continue
			}
			for nonce, name := range waiting {
				if _, ok := cm.Data[nonce]; ok {
					slowest = max(slowest, time.Since(start))
					targetSuccess.WithLabelValues(name).Set(1)
					delete(waiting, nonce)
				}
			}
		}
	}
	sort.Strings(missed)
	if len(missed) == len(targets) && len(targets) > 0 {
		return 0, nil, len(targets), fmt.Errorf("no alert within %s for a test use of a decoy credential through any API server: check the audit feed, Falco, its plugins and rules, and the alert receiver", h.Timeout)
	}
	return slowest, missed, len(targets), nil
}

// ensureIdentity creates the heartbeat service account and token, and
// returns the token once Kubernetes has filled it in.
func (h *Runner) ensureIdentity(ctx context.Context) (string, error) {
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: h.Namespace, Name: ServiceAccountName}}
	f := false
	sa.AutomountServiceAccountToken = &f
	if err := h.Client.Create(ctx, sa); err != nil && !apierrors.IsAlreadyExists(err) {
		return "", err
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: h.Namespace, Name: tokenSecretName,
			Annotations: map[string]string{corev1.ServiceAccountNameKey: ServiceAccountName}},
		Type: corev1.SecretTypeServiceAccountToken,
	}
	if err := h.Client.Create(ctx, sec); err != nil && !apierrors.IsAlreadyExists(err) {
		return "", err
	}
	for range 20 {
		var cur corev1.Secret
		if err := h.Reader.Get(ctx, client.ObjectKeyFromObject(sec), &cur); err != nil {
			return "", err
		}
		if t := cur.Data[corev1.ServiceAccountTokenKey]; len(t) > 0 {
			return string(t), nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return "", fmt.Errorf("token Secret %s/%s was not filled in", h.Namespace, tokenSecretName)
}

func (h *Runner) send(ctx context.Context, t Target, token, path string) error {
	cfg := rest.AnonymousClientConfig(h.RestConfig)
	cfg.BearerToken = token
	if t.Host != "" {
		cfg.Host = t.Host
		cfg.TLSClientConfig.ServerName = t.ServerName
	}
	if t.CAFile != "" {
		cfg.TLSClientConfig.CAData, cfg.TLSClientConfig.CAFile = nil, t.CAFile
	}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.Host, "/")+path, nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	// 403 is expected: the identity has no permissions.
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("heartbeat token rejected (401)")
	}
	return nil
}

func (h *Runner) setCondition(ctx context.Context, cond metav1.Condition) error {
	var list decoyv1.ClusterBaitList
	if err := h.Reader.List(ctx, &list); err != nil {
		return err
	}
	for _, p := range list.Items {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var cur decoyv1.ClusterBait
			if err := h.Reader.Get(ctx, client.ObjectKey{Name: p.Name}, &cur); err != nil {
				return err
			}
			c := cond
			c.ObservedGeneration = cur.Generation
			if !meta.SetStatusCondition(&cur.Status.Conditions, c) {
				return nil
			}
			return h.Client.Status().Update(ctx, &cur)
		})
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	return nil
}
