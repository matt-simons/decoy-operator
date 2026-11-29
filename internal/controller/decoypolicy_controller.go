// Package controller reconciles DecoyPolicy objects.
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/alerts"
	"github.com/matt-simons/decoy-operator/internal/decoy"
	"github.com/matt-simons/decoy-operator/internal/falco"
	"github.com/matt-simons/decoy-operator/internal/platform"
	"github.com/matt-simons/decoy-operator/internal/sysdig"
	"github.com/matt-simons/decoy-operator/internal/webhook"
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

// errConflict means an object with the decoy's name exists but this policy
// did not create it. The operator never modifies or deletes such objects.
var errConflict = errors.New("exists and was not created by this policy; leaving it alone")

// DecoyPolicyReconciler places and removes decoys.
//
// Decoy objects carry no owner references or operator labels, because those
// would tell an intruder the object is a trap. The policy's status is the
// record of what was created, and every update or delete is checked against
// the recorded UID.
type DecoyPolicyReconciler struct {
	// Client writes objects and reads cached DecoyPolicies and Namespaces.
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
	// WatchRulesfiles re-runs policies when falco-operator updates a
	// Rulesfile's status. Only set it if the Rulesfile CRD is installed.
	WatchRulesfiles bool

	// created remembers UIDs this process created, covering the gap between
	// creating an object and recording it in status.
	mu      sync.Mutex
	created map[types.UID]time.Time
	// rulesMu serialises writing the shared rules (ConfigMap, Rulesfiles,
	// honey config) when policies reconcile concurrently.
	rulesMu sync.Mutex
}

// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=decoypolicies,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=decoypolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=decoypolicies/finalizers,verbs=update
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

// Reconcile implements reconcile.Reconciler.
func (r *DecoyPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	var policy decoyv1.DecoyPolicy
	if err := r.Client.Get(ctx, req.NamespacedName, &policy); err != nil {
		if apierrors.IsNotFound(err) {
			_, err := r.syncRules(ctx, nil)
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, err
	}

	if err := r.recoverStatus(ctx, &policy); err != nil {
		return ctrl.Result{}, fmt.Errorf("read inventory: %w", err)
	}
	if !policy.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.finalize(ctx, &policy)
	}

	if controllerutil.AddFinalizer(&policy, finalizer) {
		if err := r.Client.Update(ctx, &policy); err != nil {
			return ctrl.Result{}, err
		}
	}

	targets, err := r.targetNamespaces(ctx, &policy)
	if err != nil {
		return ctrl.Result{}, err
	}

	old := map[string]decoyv1.Placement{}
	for _, p := range policy.Status.Placements {
		old[p.Namespace] = p
	}

	var (
		placements []decoyv1.Placement
		problems   []string
		waiting    bool
	)
	targets, tooMany, err := r.withinBudgets(ctx, &policy, targets, old)
	if err != nil {
		return ctrl.Result{}, err
	}
	if tooMany != "" {
		problems = append(problems, tooMany)
	}
	if inj := policy.Spec.PodInjection; inj != nil {
		for _, m := range inj.Mounts {
			if _, ok := webhook.ResolveMount(&policy, m.Name); !ok {
				problems = append(problems, fmt.Sprintf("podInjection: %q is not a bait or secret in this policy", m.Name))
			}
		}
	}
	for _, ns := range targets {
		prev := old[ns]
		p, wait, err := r.place(ctx, &policy, ns, prev)
		waiting = waiting || wait
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", ns, err))
		}
		placements = append(placements, p)
		delete(old, ns)
	}
	// Namespaces that are no longer targeted.
	for _, prev := range old {
		if err := r.removeObjects(ctx, prev.Namespace, prev.Objects); err != nil {
			problems = append(problems, fmt.Sprintf("%s: cleanup: %v", prev.Namespace, err))
			placements = append(placements, prev) // keep tracking until gone
		}
	}
	sort.Slice(placements, func(i, j int) bool { return placements[i].Namespace < placements[j].Namespace })

	// Write the rules before recording status, so the AlertsProgrammed
	// condition describes the rules for these placements.
	next := policy.DeepCopy()
	next.Status.Placements = placements

	falcoErr, rulesErr := r.syncRules(ctx, next)
	if rulesErr != nil {
		problems = append(problems, fmt.Sprintf("rules ConfigMap: %v", rulesErr))
	}
	alerts := r.alertsCondition(ctx, policy.Generation, falcoErr)
	sysdigCond := r.sysdigCondition(policy.Generation)

	cond := metav1.Condition{
		Type:               "Ready",
		Status:             metav1.ConditionTrue,
		Reason:             "DecoysPlaced",
		Message:            fmt.Sprintf("decoys placed in %d namespace(s)", len(placements)),
		ObservedGeneration: policy.Generation,
	}
	switch {
	case tooMany != "":
		cond.Status, cond.Reason = metav1.ConditionFalse, "TooManyNamespaces"
		cond.Message = truncate(strings.Join(problems, "; "), 1024)
	case len(problems) > 0:
		cond.Status, cond.Reason = metav1.ConditionFalse, "PlacementFailed"
		cond.Message = truncate(strings.Join(problems, "; "), 1024)
	case waiting:
		cond.Status, cond.Reason = metav1.ConditionFalse, "WaitingForToken"
		cond.Message = "waiting for Kubernetes to populate service account token Secrets"
	}

	conds := []metav1.Condition{cond}
	if alerts != nil {
		conds = append(conds, *alerts)
	}
	if sysdigCond != nil {
		conds = append(conds, *sysdigCond)
	}
	quarantined, total, err := r.quarantinedPods(ctx, placements)
	if err == nil {
		// All of them, not just the 100 the status lists.
		quarantinedPods.WithLabelValues(policy.Name).Set(float64(total))
	}
	if err != nil {
		problems = append(problems, fmt.Sprintf("listing quarantined pods: %v", err))
	}

	// Inventory first: if the status write then fails, the record of what
	// was just created is not lost.
	if err := r.saveInventory(ctx, kindDecoyPolicy, policy.Name, policy.UID, placements); err != nil {
		return ctrl.Result{}, fmt.Errorf("write inventory: %w", err)
	}
	if err := r.updateStatus(ctx, &policy, placements, conds, quarantined); err != nil {
		return ctrl.Result{}, err
	}
	if rulesErr != nil {
		return ctrl.Result{}, rulesErr
	}

	if len(problems) > 0 {
		logger.Info("some decoys could not be placed", "problems", problems)
	}
	if waiting {
		return ctrl.Result{RequeueAfter: tokenWaitInterval}, nil
	}
	if alerts != nil && alerts.Status != metav1.ConditionTrue {
		return ctrl.Result{RequeueAfter: alertsRetryInterval}, nil
	}
	return ctrl.Result{RequeueAfter: driftCheckInterval}, nil
}

func (r *DecoyPolicyReconciler) finalize(ctx context.Context, policy *decoyv1.DecoyPolicy) error {
	if !controllerutil.ContainsFinalizer(policy, finalizer) {
		return nil
	}
	var errs []error
	for _, p := range policy.Status.Placements {
		if err := r.removeObjects(ctx, p.Namespace, p.Objects); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Namespace, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	policyCondition.DeletePartialMatch(prometheus.Labels{"policy": policy.Name})
	quarantinedPods.DeleteLabelValues(policy.Name)
	controllerutil.RemoveFinalizer(policy, finalizer)
	if err := r.Client.Update(ctx, policy); err != nil {
		return err
	}
	// Drop this policy from the rules.
	gone := policy.DeepCopy()
	gone.Status.Placements = nil
	_, err := r.syncRules(ctx, gone)
	return err
}

// placementBudget bounds a policy's record of what it placed. The record
// is kept in the policy's status, which also holds incidents and
// quarantined pods within the 1.5 MB an object can be, and in its
// inventory ConfigMap, which can hold 1 MiB. At 500 to 600 bytes a
// namespace, that is about 1,500 namespaces per policy.
const placementBudget = 896 << 10

// withinPlacementBudget returns the namespaces to place decoys in. If
// the record of them all would be over placementBudget, decoys stay in
// the namespaces that already have them, no new namespace gets any, and
// the message says so: a record that can't be written would leave
// decoys the operator can't track or clean up.
func withinPlacementBudget(policy *decoyv1.DecoyPolicy, targets []string, old map[string]decoyv1.Placement) ([]string, string) {
	perNamespace := estimatePlacementBytes(policy, old)
	total := 0
	for _, ns := range targets {
		if p, ok := old[ns]; ok {
			b, _ := json.Marshal(p)
			total += len(b) + 1
		} else {
			total += perNamespace + 2*len(ns)
		}
	}
	if total <= placementBudget {
		return targets, ""
	}
	var keep []string
	for _, ns := range targets {
		if _, ok := old[ns]; ok {
			keep = append(keep, ns)
		}
	}
	fit := placementBudget / max(perNamespace+2*32, 1)
	return keep, fmt.Sprintf("this policy selects %d namespaces, more than one policy can track (about %d): "+
		"new namespaces get no decoys; split the namespaces across several policies", len(targets), fit)
}

// estimatePlacementBytes is the size of one namespace's placement,
// without its name: the largest so far, or an estimate from the spec.
func estimatePlacementBytes(policy *decoyv1.DecoyPolicy, old map[string]decoyv1.Placement) int {
	largest := 0
	for ns, p := range old {
		b, _ := json.Marshal(p)
		largest = max(largest, len(b)-2*len(ns))
	}
	if largest > 0 {
		return largest
	}
	b, _ := json.Marshal(expectedPlacement(policy, ""))
	return len(b)
}

// expectedPlacement is what placing the policy's decoys in a namespace
// would record, with placeholder UIDs.
func expectedPlacement(policy *decoyv1.DecoyPolicy, ns string) decoyv1.Placement {
	uid := strings.Repeat("0", 36)
	p := decoyv1.Placement{Namespace: ns}
	for _, d := range policy.Spec.Secrets {
		p.Objects = append(p.Objects, decoyv1.ObjectRef{Kind: kindSecret, Name: d.Name, UID: uid})
	}
	if sa := policy.Spec.ServiceAccount; sa != nil {
		p.Username = decoy.Username(ns, sa.Name)
		p.Objects = append(p.Objects,
			decoyv1.ObjectRef{Kind: kindServiceAccount, Name: sa.Name, UID: uid},
			decoyv1.ObjectRef{Kind: kindSecret, Name: decoy.TokenSecretName(sa.Name, string(policy.UID), ns), UID: uid})
		for _, b := range sa.Baits {
			kind := kindSecret
			if b.Kind == decoyv1.BaitKindConfigMap {
				kind = kindConfigMap
			}
			p.Objects = append(p.Objects, decoyv1.ObjectRef{Kind: kind, Name: b.Name, UID: uid})
		}
	}
	return p
}

// rulesBudget bounds the rendered Falco rules, which cover every
// policy's namespaces and are written to a ConfigMap (1 MiB at most) and
// Rulesfiles. At 120 to 140 bytes a namespace, that is about 7,000
// namespaces across all policies. Policies reconciled at the same time
// can overshoot it a little, within the margin to the ConfigMap's limit.
const rulesBudget = 896 << 10

// withinBudgets returns the namespaces to place decoys in: all of them
// if both this policy's record and the rules for every policy stay
// within their budgets. Otherwise no new namespace gets decoys, so none
// is left unwatched, and the message says why.
func (r *DecoyPolicyReconciler) withinBudgets(ctx context.Context, policy *decoyv1.DecoyPolicy, targets []string, old map[string]decoyv1.Placement) ([]string, string, error) {
	if kept, msg := withinPlacementBudget(policy, targets, old); msg != "" {
		return kept, msg, nil
	}
	var adding bool
	next := policy.DeepCopy()
	next.Status.Placements = nil
	for _, ns := range targets {
		p, ok := old[ns]
		if !ok {
			p, adding = expectedPlacement(policy, ns), true
		}
		next.Status.Placements = append(next.Status.Placements, p)
	}
	if !adding {
		return targets, "", nil // nothing new to watch
	}
	var list decoyv1.DecoyPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil, "", err
	}
	policies := []decoyv1.DecoyPolicy{*next}
	for _, p := range list.Items {
		if p.Name != policy.Name {
			policies = append(policies, p)
		}
	}
	rules, err := falco.Render(r.inventory(policies))
	if err != nil {
		return nil, "", err
	}
	if len(rules) <= rulesBudget {
		return targets, "", nil
	}
	var kept []string
	for _, ns := range targets {
		if _, ok := old[ns]; ok {
			kept = append(kept, ns)
		}
	}
	return kept, fmt.Sprintf("the decoy rules for every policy's namespaces would be %d KiB, over the %d KiB limit "+
		"(about 7,000 namespaces with decoys across all policies): new namespaces get no decoys", len(rules)>>10, rulesBudget>>10), nil
}

// targetNamespaces returns the active namespaces the policy selects,
// excluding the operator's own namespace.
func (r *DecoyPolicyReconciler) targetNamespaces(ctx context.Context, policy *decoyv1.DecoyPolicy) ([]string, error) {
	var nsList corev1.NamespaceList
	if err := r.Client.List(ctx, &nsList); err != nil {
		return nil, err
	}
	var sel labels.Selector
	if policy.Spec.NamespaceSelector != nil {
		s, err := metav1.LabelSelectorAsSelector(policy.Spec.NamespaceSelector)
		if err != nil {
			return nil, fmt.Errorf("namespaceSelector: %w", err)
		}
		sel = s
	}
	named := map[string]bool{}
	for _, n := range policy.Spec.Namespaces {
		named[n] = true
	}
	var out []string
	for _, ns := range nsList.Items {
		// Never platform namespaces: the admission policies forbid the
		// operator to write there anyway.
		if ns.Name == r.OperatorNamespace || platform.Protected(ns.Name) || ns.Status.Phase == corev1.NamespaceTerminating {
			continue
		}
		if named[ns.Name] || (sel != nil && sel.Matches(labels.Set(ns.Labels))) {
			out = append(out, ns.Name)
		}
	}
	sort.Strings(out)
	return out, nil
}

// place ensures every decoy exists in one namespace. It returns what is
// placed even on error, so nothing created is forgotten.
func (r *DecoyPolicyReconciler) place(ctx context.Context, policy *decoyv1.DecoyPolicy, ns string, prev decoyv1.Placement) (decoyv1.Placement, bool, error) {
	tracked := map[string]string{}
	for _, o := range prev.Objects {
		tracked[o.Kind+"/"+o.Name] = o.UID
	}
	placement := decoyv1.Placement{Namespace: ns}
	desired := map[string]bool{}
	var errs []error
	waiting := false

	record := func(ref decoyv1.ObjectRef, err error) bool {
		desired[ref.Kind+"/"+ref.Name] = true
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", ref.Kind, ref.Name, err))
			// Keep tracking an object this policy previously owned.
			if uid, ok := tracked[ref.Kind+"/"+ref.Name]; ok {
				placement.Objects = append(placement.Objects, decoyv1.ObjectRef{Kind: ref.Kind, Name: ref.Name, UID: uid})
			}
			return false
		}
		placement.Objects = append(placement.Objects, ref)
		return true
	}

	if sa := policy.Spec.ServiceAccount; sa != nil {
		placement.Username = decoy.Username(ns, sa.Name)
		tokenName := decoy.TokenSecretName(sa.Name, string(policy.UID), ns)
		tokenDone, baitsDone := false, false
		if record(r.ensureServiceAccount(ctx, ns, sa, tracked)) {
			ref, token, err := r.ensureTokenSecret(ctx, ns, tokenName, sa.Name, tracked)
			tokenDone = true
			if record(ref, err) {
				if token == "" {
					waiting = true
				} else {
					baitsDone = true
					for _, b := range sa.Baits {
						record(r.ensureBait(ctx, ns, sa.Name, token, b, tracked))
					}
					if err := r.checkToken(ctx, token, placement.Username); err != nil {
						errs = append(errs, err)
					}
				}
			}
		}
		// A step that did not run this time must not cause its objects to be
		// treated as stale and deleted.
		keep := func(kind, name string) {
			desired[kind+"/"+name] = true
			if uid, ok := tracked[kind+"/"+name]; ok && !containsRef(placement.Objects, kind, name) {
				placement.Objects = append(placement.Objects, decoyv1.ObjectRef{Kind: kind, Name: name, UID: uid})
			}
		}
		if !tokenDone {
			keep(kindSecret, tokenName)
		}
		if !baitsDone {
			for _, b := range sa.Baits {
				keep(baitKind(b), b.Name)
			}
		}
	}

	for _, s := range policy.Spec.Secrets {
		record(r.ensureStaticSecret(ctx, ns, s, tracked))
	}

	// Remove objects this policy created earlier but no longer wants.
	var stale []decoyv1.ObjectRef
	for _, o := range prev.Objects {
		if !desired[o.Kind+"/"+o.Name] {
			stale = append(stale, o)
		}
	}
	if err := r.removeObjects(ctx, ns, stale); err != nil {
		errs = append(errs, err)
	}

	return placement, waiting, errors.Join(errs...)
}

// checkToken confirms a decoy token still authenticates as its decoy
// identity. If the service account was recreated or the token revoked, the
// planted credentials are dead and would never raise an alert.
func (r *DecoyPolicyReconciler) checkToken(ctx context.Context, token, want string) error {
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

func containsRef(refs []decoyv1.ObjectRef, kind, name string) bool {
	return slices.ContainsFunc(refs, func(o decoyv1.ObjectRef) bool { return o.Kind == kind && o.Name == name })
}

func baitKind(b decoyv1.Bait) string {
	if b.Kind == decoyv1.BaitKindConfigMap {
		return kindConfigMap
	}
	return kindSecret
}

// ensure creates obj if absent, or applies desired state to the existing
// object if this policy created it. apply mutates its argument and reports
// whether anything changed.
func (r *DecoyPolicyReconciler) ensure(ctx context.Context, kind string, obj client.Object, tracked map[string]string, apply func(client.Object) bool) (decoyv1.ObjectRef, error) {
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

func (r *DecoyPolicyReconciler) owns(uid types.UID, trackedUID string) bool {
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

func (r *DecoyPolicyReconciler) remember(uid types.UID) {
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

func (r *DecoyPolicyReconciler) ensureServiceAccount(ctx context.Context, ns string, d *decoyv1.ServiceAccountDecoy, tracked map[string]string) (decoyv1.ObjectRef, error) {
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
func (r *DecoyPolicyReconciler) ensureTokenSecret(ctx context.Context, ns, name, saName string, tracked map[string]string) (decoyv1.ObjectRef, string, error) {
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

func (r *DecoyPolicyReconciler) ensureBait(ctx context.Context, ns, saName, token string, b decoyv1.Bait, tracked map[string]string) (decoyv1.ObjectRef, error) {
	key, content, err := decoy.BaitContent(b, r.KubeconfigServer, r.CAData, ns, saName, token)
	if err != nil {
		return decoyv1.ObjectRef{Kind: baitKind(b), Name: b.Name}, err
	}

	if b.Kind == decoyv1.BaitKindConfigMap {
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: b.Name, Namespace: ns}}
		return r.ensure(ctx, kindConfigMap, cm, tracked, func(o client.Object) bool {
			c := o.(*corev1.ConfigMap)
			changed := applyMeta(c, b.Metadata)
			if c.Data[key] != content {
				if c.Data == nil {
					c.Data = map[string]string{}
				}
				c.Data[key] = content
				changed = true
			}
			return changed
		})
	}

	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: b.Name, Namespace: ns}, Type: corev1.SecretTypeOpaque}
	return r.ensure(ctx, kindSecret, sec, tracked, func(o client.Object) bool {
		s := o.(*corev1.Secret)
		changed := applyMeta(s, b.Metadata)
		if string(s.Data[key]) != content {
			if s.Data == nil {
				s.Data = map[string][]byte{}
			}
			s.Data[key] = []byte(content)
			changed = true
		}
		return changed
	})
}

func (r *DecoyPolicyReconciler) ensureStaticSecret(ctx context.Context, ns string, d decoyv1.SecretDecoy, tracked map[string]string) (decoyv1.ObjectRef, error) {
	ref := decoyv1.ObjectRef{Kind: kindSecret, Name: d.Name}
	var src corev1.Secret
	if err := r.Reader.Get(ctx, client.ObjectKey{Namespace: r.OperatorNamespace, Name: d.SourceSecretName}, &src); err != nil {
		return ref, fmt.Errorf("source Secret %s/%s: %w", r.OperatorNamespace, d.SourceSecretName, err)
	}
	typ := d.Type
	if typ == "" {
		typ = corev1.SecretTypeOpaque
	}
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: d.Name, Namespace: ns}, Type: typ}
	return r.ensure(ctx, kindSecret, sec, tracked, func(o client.Object) bool {
		s := o.(*corev1.Secret)
		changed := applyMeta(s, d.Metadata)
		if !maps.EqualFunc(s.Data, src.Data, func(a, b []byte) bool { return string(a) == string(b) }) {
			s.Data = maps.Clone(src.Data)
			changed = true
		}
		return changed
	})
}

// removeObjects deletes objects this policy created, but only if their UID
// still matches: a real object that reused the name is never touched.
func (r *DecoyPolicyReconciler) removeObjects(ctx context.Context, ns string, refs []decoyv1.ObjectRef) error {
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

func (r *DecoyPolicyReconciler) updateStatus(ctx context.Context, policy *decoyv1.DecoyPolicy, placements []decoyv1.Placement, conds []metav1.Condition, quarantined []decoyv1.QuarantinedPod) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur decoyv1.DecoyPolicy
		if err := r.Client.Get(ctx, client.ObjectKeyFromObject(policy), &cur); err != nil {
			return err
		}
		cur.Status.Placements = placements
		cur.Status.QuarantinedPods = quarantined
		cur.Status.ObservedGeneration = policy.Generation
		for _, c := range conds {
			meta.SetStatusCondition(&cur.Status.Conditions, c)
		}
		if len(r.rulesfileTargets()) == 0 {
			meta.RemoveStatusCondition(&cur.Status.Conditions, AlertsCondition)
		}
		if err := r.Client.Status().Update(ctx, &cur); err != nil {
			return err
		}
		policy.Status = cur.Status
		for _, c := range cur.Status.Conditions {
			v := 0.0
			if c.Status == metav1.ConditionTrue {
				v = 1
			}
			policyCondition.WithLabelValues(policy.Name, c.Type).Set(v)
		}
		return nil
	})
}

// syncRules regenerates the Falco rules from every policy's status: the
// rules ConfigMap (for Sysdig) and, if configured, falco-operator
// Rulesfiles. override, if set, replaces the cached copy of that policy.
// Rulesfile errors are returned separately so they never block the
// ConfigMap.
func (r *DecoyPolicyReconciler) syncRules(ctx context.Context, override *decoyv1.DecoyPolicy) (falcoErr, err error) {
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	var list decoyv1.DecoyPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil, err
	}
	policies := list.Items
	if override != nil {
		replaced := false
		for i := range policies {
			if policies[i].Name == override.Name {
				policies[i] = *override
				replaced = true
			}
		}
		if !replaced {
			policies = append(policies, *override)
		}
	}

	inv := r.inventory(policies)
	falcoErr = r.syncRulesfiles(ctx, inv)
	if r.Sysdig != nil {
		r.sysdigErr, r.sysdigTried = r.syncSysdig(ctx, inv), true
	}
	return falcoErr, r.syncRulesConfigMap(ctx, inv)
}

// inventory is what the rules watch: every policy's decoys.
func (r *DecoyPolicyReconciler) inventory(policies []decoyv1.DecoyPolicy) falco.Inventory {
	inv := falco.Inventory{}
	if r.HeartbeatUser != "" {
		inv.Users = append(inv.Users, r.HeartbeatUser)
	}
	if r.OperatorUsername != "" {
		inv.ExcludedUsers = append(inv.ExcludedUsers, r.OperatorUsername)
	}
	for _, p := range policies {
		for _, pl := range p.Status.Placements {
			if inj := p.Spec.PodInjection; inj != nil && len(inj.Mounts) > 0 {
				inv.MountNamespaces = append(inv.MountNamespaces, pl.Namespace)
				for _, m := range inj.Mounts {
					inv.MountPaths = append(inv.MountPaths, m.MountPath)
				}
			}
			if pl.Username != "" {
				inv.Users = append(inv.Users, pl.Username)
			}
			for _, o := range pl.Objects {
				if o.Kind == kindSecret {
					inv.SecretNames = append(inv.SecretNames, o.Name)
					inv.SecretNamespaces = append(inv.SecretNamespaces, pl.Namespace)
				}
			}
			if p.Spec.ListAlertEnabled() {
				inv.ListNamespaces = append(inv.ListNamespaces, pl.Namespace)
			}
		}
		if la := p.Spec.SecretListAlert; p.Spec.ListAlertEnabled() && la != nil {
			inv.ListClusterWide = inv.ListClusterWide || la.ClusterWide
			inv.ListExcludedUsers = append(inv.ListExcludedUsers, la.ExcludedUsers...)
			inv.ListExcludedPrefixes = append(inv.ListExcludedPrefixes, la.ExcludedUserPrefixes...)
		}
	}
	return inv
}

func (r *DecoyPolicyReconciler) syncRulesConfigMap(ctx context.Context, inv falco.Inventory) error {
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
func (r *DecoyPolicyReconciler) syncSysdig(ctx context.Context, inv falco.Inventory) error {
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

func (r *DecoyPolicyReconciler) sysdigCondition(generation int64) *metav1.Condition {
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

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// SetupWithManager registers the controller. Namespace changes re-run every
// policy, so new namespaces that match a selector get decoys promptly.
func (r *DecoyPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).
		// Status-only changes (every recorded incident is one) must not
		// trigger a full reconcile. Spec changes bump the generation;
		// deletion is let through explicitly.
		For(&decoyv1.DecoyPolicy{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{},
			predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
				return !e.ObjectNew.GetDeletionTimestamp().IsZero()
			}},
		))).
		// Only creation, deletion and label changes can change which
		// namespaces a policy selects.
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.allPolicies), builder.WithPredicates(predicate.LabelChangedPredicate{}))
	if r.WatchRulesfiles {
		ours := predicate.NewPredicateFuncs(func(o client.Object) bool {
			return o.GetLabels()[managedByLabel] == managedByValue
		})
		b = b.Watches(newRulesfile("", ""), handler.EnqueueRequestsFromMapFunc(r.allPolicies), builder.WithPredicates(ours))
		if r.AlertReceiverURL != "" {
			b = b.Watches(newArtifact(ConfigGVK, "", ""), handler.EnqueueRequestsFromMapFunc(r.allPolicies), builder.WithPredicates(ours))
		}
	}
	return b.Named("decoypolicy").
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Complete(r)
}

func (r *DecoyPolicyReconciler) allPolicies(ctx context.Context, _ client.Object) []reconcile.Request {
	var list decoyv1.DecoyPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for _, p := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: p.Name}})
	}
	return reqs
}

var quarantinedPods = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "decoy_quarantined_pods",
	Help: "Pods quarantined by the operator that still exist, by policy.",
}, []string{"policy"})

// quarantinedPods lists the pods the operator quarantined in the
// policy's namespaces, so they are reported until someone deals with them.
func (r *DecoyPolicyReconciler) quarantinedPods(ctx context.Context, placements []decoyv1.Placement) ([]decoyv1.QuarantinedPod, int, error) {
	var pods metav1.PartialObjectMetadataList
	pods.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("PodList"))
	if err := r.Reader.List(ctx, &pods, client.MatchingLabels{alerts.QuarantineLabel: "true"}); err != nil {
		return nil, 0, err
	}
	in := map[string]bool{}
	for _, p := range placements {
		in[p.Namespace] = true
	}
	var out []decoyv1.QuarantinedPod
	for _, p := range pods.Items {
		if !in[p.Namespace] {
			continue
		}
		q := decoyv1.QuarantinedPod{Pod: p.Namespace + "/" + p.Name}
		var why struct {
			Time time.Time `json:"time"`
			Rule string    `json:"rule"`
		}
		if json.Unmarshal([]byte(p.Annotations[alerts.QuarantineReasonAnnotation]), &why) == nil {
			if !why.Time.IsZero() {
				t := metav1.NewTime(why.Time)
				q.Since = &t
			}
			q.Rule = why.Rule
		}
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pod < out[j].Pod })
	total := len(out)
	if len(out) > 100 {
		out = out[:100]
	}
	return out, total, nil
}

var policyCondition = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "decoy_policy_condition",
	Help: "1 if the policy's condition is True, 0 otherwise (Ready, AlertsProgrammed).",
}, []string{"policy", "type"})

func init() { ctrlmetrics.Registry.MustRegister(policyCondition, quarantinedPods) }
