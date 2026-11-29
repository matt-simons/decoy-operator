// Package controller reconciles ClusterBaits, Plants, ClusterPlants and
// HoneyEndpoints.
package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/falco"
	"github.com/matt-simons/decoy-operator/internal/sysdig"
)

const (
	finalizer = "decoy.mattsimons.dev/cleanup"

	// RulesKey is the key of the Falco rules in the rules ConfigMap.
	RulesKey = "decoy_rules.yaml"

	kindServiceAccount = "ServiceAccount"
	kindSecret         = "Secret"
	kindConfigMap      = "ConfigMap"

	driftCheckInterval  = 10 * time.Minute
	tokenWaitInterval   = 3 * time.Second
	alertsRetryInterval = 30 * time.Second
)

// errConflict means an object with the decoy's name exists but the
// operator did not create it. The operator never modifies or deletes such objects.
var errConflict = errors.New("exists and was not created by decoy-operator; leaving it alone")

// Core is what the decoy controllers share: creating and removing decoy
// objects, and writing the rules.
//
// Decoy objects carry no owner references or operator labels, because those
// would tell an intruder the object is a trap. The status of the bait or
// Plant that created them is the record, and every update or delete is
// checked against the recorded UID.
type Core struct {
	// Client writes objects and reads cached ClusterBaits, Plants,
	// ClusterPlants and Namespaces.
	Client client.Client
	// Reader reads Secrets, ConfigMaps and ServiceAccounts straight from the
	// API server, so the operator needs only "get" on them, never list/watch.
	Reader client.Reader

	OperatorNamespace  string
	OperatorUsername   string
	RulesConfigMapName string
	KubeconfigServer   string
	CAData             []byte

	// FalcoAuditNamespace and FalcoSyscallNamespace, when set, are the
	// namespaces of falco-operator Falco instances (k8saudit plugin and
	// syscall respectively) to write Rulesfiles into.
	FalcoAuditNamespace    string
	FalcoSyscallNamespace  string
	FalcoRulesfilePriority int32

	// HoneyNamespace runs the honey server; empty disables honey endpoints.
	HoneyNamespace string
	// Sysdig, if set, keeps the rules in Sysdig Secure as well.
	Sysdig *sysdig.Syncer
	// sysdigErr is the result of the last Sysdig sync (under rulesMu).
	sysdigErr   error
	sysdigTried bool

	// HeartbeatUser, if set, is added to the decoy users in the rules so
	// the heartbeat self-test exercises the same rule as real decoys.
	HeartbeatUser string
	// TokenReviewer checks that a decoy token still authenticates, and as
	// whom. Reviewing a token is not a use of it: no alert is raised.
	TokenReviewer func(ctx context.Context, token string) (user string, ok bool, err error)
	// AlertReceiverURL, when set, is written into a falco-operator Config
	// in each Falco namespace so Falco posts alerts to the operator.
	AlertReceiverURL string
	// AlertReceiverCAFile is a CA bundle path inside the Falco pods for
	// verifying the receiver; empty means TLS verification is skipped.
	AlertReceiverCAFile string
	// FalcoOutputsQueueCapacity bounds Falco's output queue (0 = unbounded).
	FalcoOutputsQueueCapacity int
	// WatchRulesfiles re-checks baits when falco-operator updates a
	// Rulesfile's status. Only set it if the Rulesfile CRD is installed.
	WatchRulesfiles bool

	// created remembers UIDs this process created, covering the gap between
	// creating an object and recording it in status.
	mu      sync.Mutex
	created map[types.UID]time.Time
	// rulesMu serialises writing the shared rules (ConfigMap, Rulesfiles,
	// honey config), and guards rules.
	rulesMu sync.Mutex
	rules   rulesResult

	rulesOnce sync.Once
	rulesKick chan struct{}
	// BaitEvents re-checks baits after the rules are written.
	BaitEvents chan event.GenericEvent
}

// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=clusterbaits;plants;clusterplants,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=clusterbaits/status;plants/status;clusterplants/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=clusterbaits/finalizers;plants/finalizers,verbs=update
// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=plants,verbs=create;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;create;update;delete
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;create;update;delete
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;create;update;delete
// +kubebuilder:rbac:groups=artifact.falcosecurity.dev,resources=rulesfiles,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups=artifact.falcosecurity.dev,resources=configs,verbs=get;list;watch;create;update
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list
// +kubebuilder:rbac:groups="",resources=nodes,verbs=list
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create
// +kubebuilder:rbac:groups=authorization.k8s.io,resources=subjectaccessreviews,verbs=create

// checkToken confirms a decoy token still authenticates as its decoy
// identity. If the service account was recreated or the token revoked, the
// planted credentials are dead and would never raise an alert.
func (r *Core) checkToken(ctx context.Context, token, want string) error {
	if r.TokenReviewer == nil {
		return nil
	}
	user, ok, err := r.TokenReviewer(ctx, token)
	if err != nil {
		return fmt.Errorf("checking decoy token: %w", err)
	}
	if !ok || user != want {
		return fmt.Errorf("decoy token no longer authenticates as %s: planted credentials would not raise alerts", want)
	}
	return nil
}

// ensure creates obj if absent, or applies desired state to the existing
// object if the operator created it. apply mutates its argument and reports
// whether anything changed.
func (r *Core) ensure(ctx context.Context, kind string, obj client.Object, tracked map[string]string, apply func(client.Object) bool) (decoyv1.ObjectRef, error) {
	ref := decoyv1.ObjectRef{Kind: kind, Name: obj.GetName()}
	existing := obj.DeepCopyObject().(client.Object)
	err := r.Reader.Get(ctx, client.ObjectKeyFromObject(obj), existing)
	switch {
	case apierrors.IsNotFound(err):
		apply(obj)
		if err := r.Client.Create(ctx, obj); err != nil {
			return ref, err
		}
		r.remember(obj.GetUID())
		ref.UID = string(obj.GetUID())
		return ref, nil
	case err != nil:
		return ref, err
	}

	if !r.owns(existing.GetUID(), tracked[kind+"/"+obj.GetName()]) {
		return ref, errConflict
	}
	ref.UID = string(existing.GetUID())
	if apply(existing) {
		if err := r.Client.Update(ctx, existing); err != nil {
			return ref, err
		}
	}
	return ref, nil
}

func (r *Core) owns(uid types.UID, trackedUID string) bool {
	if uid == "" {
		return false
	}
	if trackedUID != "" && string(uid) == trackedUID {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.created[uid]
	return ok
}

func (r *Core) remember(uid types.UID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.created == nil {
		r.created = map[types.UID]time.Time{}
	}
	// Only needed until the UID is in status or the inventory: forget
	// entries after an hour so the map cannot grow without bound.
	now := time.Now()
	for k, t := range r.created {
		if now.Sub(t) > time.Hour {
			delete(r.created, k)
		}
	}
	r.created[uid] = now
}

// applyMeta merges labels and annotations, leaving others in place.
func applyMeta(obj client.Object, m decoyv1.ObjectMetaTemplate) bool {
	changed := false
	merge := func(cur map[string]string, want map[string]string) (map[string]string, bool) {
		ch := false
		for k, v := range want {
			if cur == nil {
				cur = map[string]string{}
			}
			if cur[k] != v {
				cur[k] = v
				ch = true
			}
		}
		return cur, ch
	}
	l, c1 := merge(obj.GetLabels(), m.Labels)
	a, c2 := merge(obj.GetAnnotations(), m.Annotations)
	if c1 {
		obj.SetLabels(l)
		changed = true
	}
	if c2 {
		obj.SetAnnotations(a)
		changed = true
	}
	return changed
}

func (r *Core) ensureServiceAccount(ctx context.Context, ns string, d *decoyv1.DecoyServiceAccount, tracked map[string]string) (decoyv1.ObjectRef, error) {
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: d.Name, Namespace: ns}}
	return r.ensure(ctx, kindServiceAccount, sa, tracked, func(o client.Object) bool {
		s := o.(*corev1.ServiceAccount)
		changed := applyMeta(s, d.Metadata)
		// Never let a pod in the namespace pick this identity up by accident.
		if s.AutomountServiceAccountToken == nil || *s.AutomountServiceAccountToken {
			f := false
			s.AutomountServiceAccountToken = &f
			changed = true
		}
		return changed
	})
}

// ensureTokenSecret creates a long-lived token Secret for the decoy service
// account and returns the token once Kubernetes has filled it in.
func (r *Core) ensureTokenSecret(ctx context.Context, ns, name, saName string, tracked map[string]string) (decoyv1.ObjectRef, string, error) {
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Type:       corev1.SecretTypeServiceAccountToken,
	}
	ref, err := r.ensure(ctx, kindSecret, sec, tracked, func(o client.Object) bool {
		s := o.(*corev1.Secret)
		if s.Annotations[corev1.ServiceAccountNameKey] == saName {
			return false
		}
		if s.Annotations == nil {
			s.Annotations = map[string]string{}
		}
		s.Annotations[corev1.ServiceAccountNameKey] = saName
		return true
	})
	if err != nil {
		return ref, "", err
	}
	var cur corev1.Secret
	if err := r.Reader.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &cur); err != nil {
		if apierrors.IsNotFound(err) {
			return ref, "", nil
		}
		return ref, "", err
	}
	return ref, string(cur.Data[corev1.ServiceAccountTokenKey]), nil
}

// removeObjects deletes objects the operator created, but only if their UID
// still matches: a real object that reused the name is never touched.
func (r *Core) removeObjects(ctx context.Context, ns string, refs []decoyv1.ObjectRef) error {
	var errs []error
	// Baits and Secrets first, the service account last.
	ordered := slices.Clone(refs)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Kind != kindServiceAccount && ordered[j].Kind == kindServiceAccount
	})
	for _, ref := range ordered {
		var obj client.Object
		meta := metav1.ObjectMeta{Name: ref.Name, Namespace: ns}
		switch ref.Kind {
		case kindServiceAccount:
			obj = &corev1.ServiceAccount{ObjectMeta: meta}
		case kindSecret:
			obj = &corev1.Secret{ObjectMeta: meta}
		case kindConfigMap:
			obj = &corev1.ConfigMap{ObjectMeta: meta}
		case kindService:
			obj = &corev1.Service{ObjectMeta: meta}
		case kindEndpointSlice:
			obj = &discoveryv1.EndpointSlice{ObjectMeta: meta}
		case kindIngress:
			obj = &networkingv1.Ingress{ObjectMeta: meta}
		default:
			continue
		}
		uid := types.UID(ref.UID)
		err := r.Client.Delete(ctx, obj, client.Preconditions{UID: &uid})
		if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			errs = append(errs, fmt.Errorf("delete %s %s: %w", ref.Kind, ref.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (r *Core) syncRulesConfigMap(ctx context.Context, inv falco.Inventory) error {
	rules, err := falco.Render(inv)
	if err != nil {
		return err
	}

	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: r.RulesConfigMapName, Namespace: r.OperatorNamespace}}
	var cur corev1.ConfigMap
	err = r.Reader.Get(ctx, client.ObjectKeyFromObject(cm), &cur)
	switch {
	case apierrors.IsNotFound(err):
		cm.Data = map[string]string{RulesKey: string(rules)}
		return r.Client.Create(ctx, cm)
	case err != nil:
		return err
	}
	if cur.Data[RulesKey] == string(rules) {
		return nil
	}
	if cur.Data == nil {
		cur.Data = map[string]string{}
	}
	cur.Data[RulesKey] = string(rules)
	return r.Client.Update(ctx, &cur)
}

// syncSysdig writes the rules to Sysdig Secure. The API token is read on
// every sync, so it can be rotated without a restart.
func (r *Core) syncSysdig(ctx context.Context, inv falco.Inventory) error {
	var sec corev1.Secret
	if err := r.Reader.Get(ctx, client.ObjectKey{Namespace: r.OperatorNamespace, Name: sysdig.SecretName}, &sec); err != nil {
		return fmt.Errorf("sysdig API token Secret %s/%s: %w", r.OperatorNamespace, sysdig.SecretName, err)
	}
	r.Sysdig.Client.Token = strings.TrimSpace(string(sec.Data["api-token"]))
	if r.Sysdig.Client.Token == "" {
		return fmt.Errorf("secret %s/%s has no api-token", r.OperatorNamespace, sysdig.SecretName)
	}
	objs, err := sysdig.ObjectsFrom(falco.SysdigItems(inv))
	if err != nil {
		return err
	}
	return r.Sysdig.Sync(ctx, objs)
}

func (r *Core) sysdigCondition(generation int64) *metav1.Condition {
	if r.Sysdig == nil {
		return nil
	}
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	c := &metav1.Condition{Type: "SysdigRulesSynced", Status: metav1.ConditionTrue, Reason: "Synced",
		Message: "decoy rules are in Sysdig Secure (they fire once added to a runtime policy)", ObservedGeneration: generation}
	switch {
	case !r.sysdigTried:
		c.Status, c.Reason, c.Message = metav1.ConditionUnknown, "Pending", "not synced yet"
	case r.sysdigErr != nil:
		c.Status, c.Reason, c.Message = metav1.ConditionFalse, "SyncFailed", truncate(r.sysdigErr.Error(), 1024)
	}
	return c
}

// conditionGauge is 1 if a condition is True, else 0.
var conditionGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "decoy_condition",
	Help: "1 if the resource's condition is True, 0 otherwise: ClusterBait Ready, AlertsProgrammed and DetectionVerified; HoneyEndpoint Ready.",
}, []string{"kind", "name", "type"})

var quarantinedPodsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "decoy_quarantined_pods",
	Help: "Pods quarantined by the operator that still exist, by bait.",
}, []string{"bait"})

func init() { ctrlmetrics.Registry.MustRegister(conditionGauge, quarantinedPodsGauge) }

func setConditionGauge(kind, name string, c metav1.Condition) {
	v := 0.0
	if c.Status == metav1.ConditionTrue {
		v = 1
	}
	conditionGauge.WithLabelValues(kind, name, c.Type).Set(v)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
