// Package alerts receives Falco alerts about decoys, traces each one to the
// workload responsible, and records it where responders will look: an Event
// on the Pod, the ClusterBait's status, and a structured log line.
package alerts

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/falco"
	"github.com/matt-simons/decoy-operator/internal/heartbeat"
)

// PathPrefix is where the receiver is served; the secret token follows it.
const PathPrefix = "/falco/"

// MaxIncidents kept in each bait's status.
const MaxIncidents = 20

// Alert is the JSON Falco sends with json_output and http_output enabled.
type Alert struct {
	Rule         string         `json:"rule"`
	Priority     string         `json:"priority"`
	Time         time.Time      `json:"time"`
	Output       string         `json:"output"`
	OutputFields map[string]any `json:"output_fields"`
	Hostname     string         `json:"hostname"`
}

func (a *Alert) field(names ...string) string {
	for _, n := range names {
		if v, ok := a.OutputFields[n]; ok && v != nil {
			s := fmt.Sprint(v)
			if s != "" && s != "<NA>" {
				return s
			}
		}
	}
	return ""
}

// Receiver handles alerts posted by Falco.
type Receiver struct {
	// Token must follow PathPrefix in the request path.
	Token string
	// Reader reads Pods and Nodes from the API server.
	Reader client.Reader
	// Baits reads ClusterBaits and Plants, normally from the informer
	// cache. Defaults to Reader.
	Baits client.Reader
	// Client updates bait status.
	Client client.Client
	// Recorder emits events.k8s.io Events.
	Recorder events.EventRecorder
	Log      logr.Logger
	// Quarantine, if set, applies baits' automatic response.
	Quarantine *Quarantiner
	// Evidence, if set, requests evidence captures.
	Evidence *EvidenceRequester
	// OperatorNamespace holds the record of per-pod decoy tokens.
	OperatorNamespace string
	// Processor queues alerts and records incidents.
	Processor *Processor
	// MergeWindow: repeats of the same activity within it are merged into
	// one incident. Default 60s.
	MergeWindow time.Duration
	// HeartbeatUser is the operator's own test identity: its alerts prove
	// the pipeline works and are recorded by Heartbeat, not as incidents.
	HeartbeatUser string
	Heartbeat     *heartbeat.Recorder

	cacheMu   sync.Mutex
	ipCache   map[string]ipLookup
	nodeCache nodeLookup
}

type ipLookup struct {
	pods    []corev1.Pod
	expires time.Time
}

type nodeLookup struct {
	nodes   []corev1.Node
	expires time.Time
}

const (
	ipCacheTTL   = 30 * time.Second
	nodeCacheTTL = 60 * time.Second
	ipCacheMax   = 4096
)

func (r *Receiver) mergeWindow() time.Duration {
	if r.MergeWindow > 0 {
		return r.MergeWindow
	}
	return 60 * time.Second
}

func (r *Receiver) baitReader() client.Reader {
	if r.Baits != nil {
		return r.Baits
	}
	return r.Reader
}

// alertKey identifies "the same activity" for merging.
func alertKey(a *Alert) string {
	ip := a.field(falco.SourceIPJSONField, falco.SourceIPK8sAuditField, "ka.sourceips")
	switch a.Rule {
	case falco.RuleCredentialUsed:
		return a.Rule + "|" + a.field("ka.user.name") + "|" + ip
	case falco.RuleSecretRead:
		return a.Rule + "|" + a.field("ka.user.name") + "|" + a.field("ka.target.namespace") + "/" + a.field("ka.target.name") + "|" + ip
	case falco.RuleSecretsListed:
		return a.Rule + "|" + a.field("ka.user.name") + "|" + a.field("ka.target.namespace") + "|" + ip
	default: // file read: one incident per pod
		return a.Rule + "|" + a.field("k8s.ns.name") + "/" + a.field("k8s.pod.name")
	}
}

func (r *Receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	got := strings.TrimPrefix(req.URL.Path, PathPrefix)
	if r.Token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(r.Token)) != 1 {
		http.NotFound(w, req)
		return
	}
	if req.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	var a Alert
	if err := json.Unmarshal(body, &a); err != nil {
		http.Error(w, "expected Falco JSON output (json_output: true)", http.StatusBadRequest)
		return
	}
	// Queue and answer at once: Falco's outputs share one queue and one
	// worker, so a slow answer here would delay all of Falco's output.
	code := r.accept(req.Context(), &a)
	if code == http.StatusServiceUnavailable {
		http.Error(w, "queue full", code)
		return
	}
	w.WriteHeader(code)
}

// accept handles one alert from any source and returns the HTTP status to
// answer with: 204 (not a decoy rule), 202 (queued or heartbeat), 503
// (queue full).
func (r *Receiver) accept(ctx context.Context, a *Alert) int {
	switch a.Rule {
	case falco.RuleCredentialUsed, falco.RuleSecretRead, falco.RuleFileRead, falco.RuleSecretsListed:
	default:
		return http.StatusNoContent // not ours
	}
	if r.HeartbeatUser != "" && a.field("ka.user.name") == r.HeartbeatUser {
		if nonce, ok := heartbeat.NonceFromURI(a.field("ka.uri")); ok && r.Heartbeat != nil {
			go r.Heartbeat.Seen(context.WithoutCancel(ctx), nonce)
		}
		return http.StatusAccepted
	}
	if !r.Processor.Submit(Item{Key: alertKey(a), Window: r.mergeWindow(), Time: a.Time, Alert: a}) {
		return http.StatusServiceUnavailable
	}
	return http.StatusAccepted
}

// Trace handles a queued item; it is the Processor's TraceFunc.
func (r *Receiver) Trace(ctx context.Context, it Item) (decoyv1.Incident, []string, error) {
	if it.Hit != nil {
		return r.traceHit(ctx, *it.Hit)
	}
	id := ""
	if it.e != nil {
		id = it.e.id
	}
	return r.traceAlert(ctx, it.Alert, id)
}

// traceAlert attributes a Falco alert, applies the response, and emits
// Events. It runs once per incident.
func (r *Receiver) traceAlert(ctx context.Context, a *Alert, id string) (decoyv1.Incident, []string, error) {
	inc := decoyv1.Incident{ID: id, Rule: a.Rule, Time: metav1.NewTime(a.Time)}
	if a.Time.IsZero() {
		inc.Time = metav1.Now()
	}

	cat, err := catalog.Load(ctx, r.baitReader())
	if err != nil {
		return inc, nil, err
	}
	var traceErr error

	switch a.Rule {
	case falco.RuleFileRead:
		// The syscall alert already names the workload.
		inc.Namespace = a.field("k8s.ns.name")
		if name := a.field("k8s.pod.name"); name != "" {
			inc.Pod = inc.Namespace + "/" + name
		}
		inc.Container = a.field("container.name")
		inc.Image = a.field("container.image.repository")
		if tag := a.field("container.image.tag"); tag != "" && inc.Image != "" {
			inc.Image += ":" + tag
		}
		inc.Process = strings.TrimSpace(a.field("proc.name") + " " + strings.TrimPrefix(a.field("proc.cmdline"), a.field("proc.name")+" "))
		inc.User = a.field("user.name")
		inc.Detail = a.field("fd.name")
		inc.Attribution = "falco"
		inc.DecoyMounted = true
	case falco.RuleCredentialUsed, falco.RuleSecretRead, falco.RuleSecretsListed:
		inc.User = a.field("ka.user.name")
		inc.SourceIP = a.field(falco.SourceIPJSONField, falco.SourceIPK8sAuditField, "ka.sourceips")
		if a.Rule == falco.RuleCredentialUsed {
			// system:serviceaccount:<namespace>:<name>
			if parts := strings.Split(inc.User, ":"); len(parts) == 4 {
				inc.Namespace = parts[2]
			}
			inc.Detail = strings.TrimSpace(a.field("ka.verb") + " " + a.field("ka.uri"))
		} else if a.Rule == falco.RuleSecretsListed {
			inc.Namespace = a.field("ka.target.namespace")
			inc.Detail = a.field("ka.verb") + " secrets"
			if inc.Namespace != "" {
				inc.Detail += " in " + inc.Namespace
			} else {
				inc.Detail += " in all namespaces"
			}
		} else {
			inc.Namespace = a.field("ka.target.namespace")
			inc.Detail = "secret " + inc.Namespace + "/" + a.field("ka.target.name")
		}
		// "The only pod on that node with the decoy mounted" is only a
		// sound inference when the request used a decoy token. A Secret
		// read or list is made with the caller's own identity: inferring a
		// decoy-mounted pod could blame, and quarantine, the wrong one.
		if err := r.attributeIP(ctx, &inc, cat.Baits, a.Rule == falco.RuleCredentialUsed); err != nil {
			// Record the incident anyway, unattributed.
			inc.Attribution = "unknown"
			traceErr = err
		}
		if a.Rule == falco.RuleCredentialUsed {
			if id := a.field(falco.CredentialIDJSONField); id != "" && id != "<NA>" {
				inc.LeakedFrom = r.leakedFrom(ctx, cat, inc.User, id)
			}
		}
	}
	target := responseTarget(inc)
	baits := baitsFor(cat, a, inc)

	if r.Quarantine != nil && traceErr == nil {
		resp, err := r.Quarantine.MaybeQuarantine(ctx, baits, target)
		if err != nil {
			r.Log.Error(err, "quarantine failed", "pod", inc.Pod)
			resp = "quarantine failed: " + err.Error()
		}
		inc.Response = resp
	}
	// After quarantine: the pod is isolated before anything reads it.
	if r.Evidence != nil && traceErr == nil {
		resp, err := r.Evidence.MaybeCapture(ctx, baits, target)
		if err != nil {
			r.Log.Error(err, "evidence capture request failed", "pod", inc.Pod)
			resp = "evidence capture failed: " + err.Error()
		}
		if resp != "" {
			inc.Response = strings.TrimPrefix(inc.Response+"; "+resp, "; ")
		}
	}

	r.Log.Info("decoy triggered",
		"rule", inc.Rule, "decoyNamespace", inc.Namespace, "pod", inc.Pod,
		"attribution", inc.Attribution, "decoyMounted", inc.DecoyMounted,
		"sourceIP", inc.SourceIP, "user", inc.User, "container", inc.Container,
		"image", inc.Image, "process", inc.Process, "detail", inc.Detail, "response", inc.Response)

	r.emitEvent(inc, target.Pod)
	var names []string
	for _, b := range baits {
		names = append(names, Target("ClusterBait", b.Name))
	}
	r.emitBaitEvents(baits, inc)
	return inc, names, traceErr
}

// baitsFor returns the baits an alert is about: the one whose identity was
// used, whose copy was read, or that is mounted where a file was read. A
// Secret list concerns every bait planted in the namespace (or, across all
// namespaces, those that asked). The incident is recorded on these, and
// their response settings apply.
func baitsFor(cat *catalog.Catalog, a *Alert, inc decoyv1.Incident) []*catalog.Bait {
	var out []*catalog.Bait
	add := func(match func(*catalog.Bait) bool) {
		for i := range cat.Baits {
			if b := &cat.Baits[i]; match(b) {
				out = append(out, b)
			}
		}
	}
	switch a.Rule {
	case falco.RuleCredentialUsed:
		add(func(b *catalog.Bait) bool { return inc.User != "" && b.Username(inc.Namespace) == inc.User })
	case falco.RuleSecretRead:
		name := a.field("ka.target.name")
		add(func(b *catalog.Bait) bool {
			return slices.ContainsFunc(b.Objects(inc.Namespace), func(o decoyv1.ObjectRef) bool { return o.Kind == "Secret" && o.Name == name })
		})
	case falco.RuleFileRead:
		file := path.Clean(inc.Detail)
		add(func(b *catalog.Bait) bool {
			return slices.ContainsFunc(b.PodPlants(inc.Namespace), func(p *decoyv1.Plant) bool {
				dir := path.Clean(p.Spec.Pod.MountPath)
				return file == dir || strings.HasPrefix(file, dir+"/")
			})
		})
	case falco.RuleSecretsListed:
		if inc.Namespace == "" {
			add(func(b *catalog.Bait) bool {
				return b.Spec.ListAlertEnabled() && b.Spec.SecretListAlert != nil && b.Spec.SecretListAlert.ClusterWide
			})
			return out
		}
		add(func(b *catalog.Bait) bool { return b.Spec.ListAlertEnabled() && b.In(inc.Namespace) })
	}
	if len(out) == 0 && inc.Namespace != "" {
		// Not traced to one bait (a per-pod copy read by name, say): every
		// bait planted in the namespace.
		add(func(b *catalog.Bait) bool { return b.In(inc.Namespace) })
	}
	return out
}

// clockSkew tolerates differences between the API server's and Falco's
// clocks when comparing creation and alert times.
const clockSkew = 2 * time.Second

// createdBy reports whether pod existed at time t.
func createdBy(p *corev1.Pod, t time.Time) bool {
	return t.IsZero() || !p.CreationTimestamp.Time.After(t.Add(clockSkew))
}

// podsByIP looks up pods by IP, cached briefly: a burst usually comes from
// one source.
func (r *Receiver) podsByIP(ctx context.Context, ip string) ([]corev1.Pod, error) {
	now := time.Now()
	r.cacheMu.Lock()
	if c, ok := r.ipCache[ip]; ok && now.Before(c.expires) {
		r.cacheMu.Unlock()
		return c.pods, nil
	}
	r.cacheMu.Unlock()
	var pods corev1.PodList
	// Pod IPs are unique among running pods except host-network pods, which
	// share their node's IP.
	if err := r.Reader.List(ctx, &pods, client.MatchingFields{"status.podIP": ip}); err != nil {
		return nil, fmt.Errorf("find pod with IP %s: %w", ip, err)
	}
	r.cacheMu.Lock()
	if r.ipCache == nil || len(r.ipCache) >= ipCacheMax {
		r.ipCache = map[string]ipLookup{}
	}
	r.ipCache[ip] = ipLookup{pods: pods.Items, expires: now.Add(ipCacheTTL)}
	r.cacheMu.Unlock()
	return pods.Items, nil
}

func (r *Receiver) nodes(ctx context.Context) ([]corev1.Node, error) {
	now := time.Now()
	r.cacheMu.Lock()
	if now.Before(r.nodeCache.expires) {
		n := r.nodeCache.nodes
		r.cacheMu.Unlock()
		return n, nil
	}
	r.cacheMu.Unlock()
	var nodes corev1.NodeList
	if err := r.Reader.List(ctx, &nodes); err != nil {
		return nil, err
	}
	r.cacheMu.Lock()
	r.nodeCache = nodeLookup{nodes: nodes.Items, expires: now.Add(nodeCacheTTL)}
	r.cacheMu.Unlock()
	return nodes.Items, nil
}

// attributeIP finds the workload behind an API request's source IP.
func (r *Receiver) attributeIP(ctx context.Context, inc *decoyv1.Incident, baits []catalog.Bait, inferFromNode bool) error {
	if inc.SourceIP == "" {
		inc.Attribution = "unknown"
		return nil
	}
	pods, err := r.podsByIP(ctx, inc.SourceIP)
	if err != nil {
		return err
	}
	var candidates []corev1.Pod
	for _, p := range pods {
		// A pod created after the alert cannot have caused it: its IP was
		// reused (or the cached lookup predates it).
		if !createdBy(&p, inc.Time.Time) {
			continue
		}
		if !p.Spec.HostNetwork && p.Status.Phase == corev1.PodRunning {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 1 {
		p := candidates[0]
		inc.Pod = p.Namespace + "/" + p.Name
		inc.Attribution = "pod-ip"
		inc.DecoyMounted = mountsDecoy(&p, inc.Namespace, baitRefs(baits))
		if len(p.Spec.Containers) == 1 {
			inc.Container = p.Spec.Containers[0].Name
			inc.Image = p.Spec.Containers[0].Image
		}
		return nil
	}

	nodes, err := r.nodes(ctx)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		for _, addr := range n.Status.Addresses {
			if addr.Address == inc.SourceIP {
				if !inferFromNode {
					inc.Attribution, inc.Pod = "host-network", "node/"+n.Name
					return nil
				}
				return r.attributeNode(ctx, inc, n.Name, baitRefs(baits))
			}
		}
	}
	if len(pods) > 0 {
		inc.Attribution = "host-network"
		return nil
	}
	inc.Attribution = "outside-cluster"
	return nil
}

// attributeNode handles a request that came from a node's IP. That is a
// host-network pod or the node itself, or, on networks that translate pod
// traffic to the API server (SNAT), any pod on the node. If exactly one pod
// on the node has this namespace's decoy mounted, it is reported as the
// likely source.
func (r *Receiver) attributeNode(ctx context.Context, inc *decoyv1.Incident, node string, baits []*catalog.Bait) error {
	inc.Attribution = "host-network"
	inc.Pod = "node/" + node
	if inc.Namespace == "" {
		return nil
	}
	var pods corev1.PodList
	if err := r.Reader.List(ctx, &pods, client.InNamespace(inc.Namespace), client.MatchingFields{"spec.nodeName": node}); err != nil {
		return fmt.Errorf("list pods on node %s: %w", node, err)
	}
	var mounting []corev1.Pod
	for _, p := range pods.Items {
		if p.Status.Phase == corev1.PodRunning && mountsDecoy(&p, inc.Namespace, baits) {
			mounting = append(mounting, p)
		}
	}
	if len(mounting) == 1 {
		p := mounting[0]
		inc.Pod = p.Namespace + "/" + p.Name
		inc.Attribution = "node-decoy-mount"
		inc.DecoyMounted = true
		if len(p.Spec.Containers) == 1 {
			inc.Container = p.Spec.Containers[0].Name
			inc.Image = p.Spec.Containers[0].Image
		}
	} else if len(mounting) > 1 {
		inc.Detail += fmt.Sprintf(" (from node %s; %d pods there have the decoy mounted)", node, len(mounting))
	}
	return nil
}

// mountsDecoy reports whether pod mounts a copy of any of the baits placed
// in decoyNS. Only pods in that namespace can.
func mountsDecoy(pod *corev1.Pod, decoyNS string, baits []*catalog.Bait) bool {
	if pod.Namespace != decoyNS {
		return false
	}
	return slices.ContainsFunc(baits, func(b *catalog.Bait) bool { return b.Mounts(pod) })
}

func baitRefs(baits []catalog.Bait) []*catalog.Bait {
	out := make([]*catalog.Bait, len(baits))
	for i := range baits {
		out[i] = &baits[i]
	}
	return out
}

var reasons = map[string]string{
	falco.RuleCredentialUsed: "DecoyCredentialUsed",
	falco.RuleSecretRead:     "DecoySecretRead",
	falco.RuleFileRead:       "DecoyFileRead",
	falco.RuleSecretsListed:  "DecoySecretsListed",
}

// podRef refers to a pod given as namespace/name, for Events.
func podRef(nsName string) *corev1.Pod {
	ns, name, ok := strings.Cut(nsName, "/")
	if !ok || nsName == "" || strings.HasPrefix(nsName, "node/") {
		return nil
	}
	return &corev1.Pod{
		TypeMeta:   metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
	}
}

// emitEvent puts Warning Events on the pod the activity came from, on the
// pod a per-pod token was taken from, and on the pod the response acted
// on, so they show in `oc describe pod` and in event-based alerting.
func (r *Receiver) emitEvent(inc decoyv1.Incident, respondedTo string) {
	if r.Recorder == nil {
		return
	}
	if leaked := podRef(inc.LeakedFrom); leaked != nil && inc.LeakedFrom != inc.Pod && !strings.HasSuffix(inc.LeakedFrom, " (deleted)") {
		where := "outside the cluster"
		if inc.Pod != "" {
			where = "by " + inc.Pod
		}
		if inc.SourceIP != "" {
			where += " (" + inc.SourceIP + ")"
		}
		r.Recorder.Eventf(leaked, nil, corev1.EventTypeWarning, "DecoyCredentialLeaked", "Detected", "%s",
			"The decoy credential mounted into this pod was used "+where+": "+inc.Detail+". This pod is likely compromised.")
	}
	if target := podRef(respondedTo); target != nil && strings.HasPrefix(inc.Response, "quarantined") {
		r.Recorder.Eventf(target, nil, corev1.EventTypeWarning, "DecoyQuarantined", "Quarantined", "%s",
			strings.SplitN(strings.TrimPrefix(inc.Response, "quarantined: "), ";", 2)[0]+
				". Network isolated and left running for forensics. Release by removing label "+QuarantineLabel+".")
	}
	pod := podRef(inc.Pod)
	if pod == nil {
		return
	}
	msg := fmt.Sprintf("%s: %s", inc.Rule, inc.Detail)
	if inc.SourceIP != "" {
		msg += " from " + inc.SourceIP
	}
	if inc.Process != "" {
		msg += " by process " + inc.Process
	}
	msg += ". This pod is likely compromised."
	r.Recorder.Eventf(pod, nil, corev1.EventTypeWarning, reasons[inc.Rule], "Detected", "%s", msg)
}

// emitBaitEvents puts an Event on each bait the incident is recorded on.
func (r *Receiver) emitBaitEvents(baits []*catalog.Bait, inc decoyv1.Incident) {
	if r.Recorder == nil {
		return
	}
	for _, b := range baits {
		r.Recorder.Eventf(b.ClusterBait, nil, corev1.EventTypeWarning, reasons[inc.Rule], "Detected", "%s in %s, traced to %s (%s)", inc.Rule, inc.Namespace, orDash(inc.Pod), inc.Attribution)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
