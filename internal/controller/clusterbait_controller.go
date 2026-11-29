package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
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
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/alerts"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/decoy"
	"github.com/matt-simons/decoy-operator/internal/platform"
)

const (

	// maxIdentities bounds a bait's record of identities (about 150 bytes
	// a namespace, in its status and inventory ConfigMap).
	maxIdentities = 5500
)

// ClusterBaitReconciler looks after ClusterBaits: their acceptance, their
// decoy identities, and their status.
type ClusterBaitReconciler struct {
	*Core
}

// Reconcile implements reconcile.Reconciler.
func (r *ClusterBaitReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var bait decoyv1.ClusterBait
	if err := r.Client.Get(ctx, req.NamespacedName, &bait); err != nil {
		if apierrors.IsNotFound(err) {
			r.TriggerRules()
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if err := r.recoverIdentities(ctx, &bait); err != nil {
		return ctrl.Result{}, fmt.Errorf("read inventory: %w", err)
	}
	plants, err := r.plantsOf(ctx, bait.Name)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !bait.DeletionTimestamp.IsZero() {
		return r.finalize(ctx, &bait, len(plants))
	}
	if controllerutil.AddFinalizer(&bait, finalizer) {
		if err := r.Client.Update(ctx, &bait); err != nil {
			return ctrl.Result{}, err
		}
	}

	accepted, err := r.acceptBait(ctx, &bait)
	if err != nil {
		return ctrl.Result{}, err
	}
	ready := metav1.Condition{Type: catalog.ConditionReady, Status: metav1.ConditionTrue, Reason: "Ready",
		Message: fmt.Sprintf("planted by %d Plant(s)", len(plants))}
	identities := bait.Status.Identities
	waiting := false
	switch {
	case accepted.Status != metav1.ConditionTrue:
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, "NotAccepted", accepted.Message
	case bait.Spec.KubernetesToken != nil:
		var problems []string
		identities, waiting, problems = r.placeIdentities(ctx, &bait, plants)
		switch {
		case len(problems) > 0:
			ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, "IdentityFailed", truncate(strings.Join(problems, "; "), 1024)
		case waiting:
			ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, "WaitingForToken", "waiting for Kubernetes to populate service account token Secrets"
		}
	case bait.Spec.Supplied != nil:
		var src corev1.Secret
		if err := r.Reader.Get(ctx, client.ObjectKey{Namespace: r.OperatorNamespace, Name: bait.Spec.Supplied.SecretName}, &src); err != nil {
			ready.Status, ready.Reason = metav1.ConditionFalse, "SourceMissing"
			ready.Message = fmt.Sprintf("source Secret %s/%s: %v", r.OperatorNamespace, bait.Spec.Supplied.SecretName, err)
		}
	}

	conds := []metav1.Condition{accepted, ready}
	rules := r.lastRules()
	if rules.synced {
		if c := r.alertsCondition(ctx, bait.Generation, rules.falcoErr); c != nil {
			conds = append(conds, *c)
		}
	}
	if c := r.sysdigCondition(bait.Generation); c != nil {
		conds = append(conds, *c)
	}
	quarantined, total, err := r.quarantinedPods(ctx, bait.Name)
	if err != nil {
		return ctrl.Result{}, err
	}
	quarantinedPodsGauge.WithLabelValues(bait.Name).Set(float64(total))

	// Inventory first: if the status write then fails, the record of what
	// was just created is not lost.
	if err := r.saveInventory(ctx, kindClusterBait, bait.Name, bait.UID, inventory{Identities: identities}); err != nil {
		return ctrl.Result{}, fmt.Errorf("write inventory: %w", err)
	}
	changed := !slices.Equal(identities, bait.Status.Identities)
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur decoyv1.ClusterBait
		if err := r.Client.Get(ctx, req.NamespacedName, &cur); err != nil {
			return err
		}
		before := cur.Status.DeepCopy()
		cur.Status.Identities = identities
		cur.Status.Plants = int32(len(plants))
		cur.Status.QuarantinedPods = quarantined
		cur.Status.ObservedGeneration = bait.Generation
		for _, c := range conds {
			c.ObservedGeneration = bait.Generation
			meta.SetStatusCondition(&cur.Status.Conditions, c)
		}
		if len(r.rulesfileTargets()) == 0 {
			meta.RemoveStatusCondition(&cur.Status.Conditions, AlertsCondition)
		}
		// DetectionVerified, set by the heartbeat, included.
		for _, c := range cur.Status.Conditions {
			setConditionGauge(kindClusterBait, bait.Name, c)
		}
		if equality.Semantic.DeepEqual(before, &cur.Status) {
			return nil // nothing changed: don't compete with incident writes
		}
		return r.Client.Status().Update(ctx, &cur)
	})
	if err != nil {
		return ctrl.Result{}, err
	}
	if changed {
		r.TriggerRules()
	}
	switch {
	case waiting:
		return ctrl.Result{RequeueAfter: tokenWaitInterval}, nil
	case !rules.synced || rules.falcoErr != nil:
		return ctrl.Result{RequeueAfter: alertsRetryInterval}, nil
	}
	return ctrl.Result{RequeueAfter: driftCheckInterval}, nil
}

// acceptBait checks the bait can work: a decoy identity belongs to one
// bait only, the oldest.
func (r *ClusterBaitReconciler) acceptBait(ctx context.Context, bait *decoyv1.ClusterBait) (metav1.Condition, error) {
	c := metav1.Condition{Type: catalog.ConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", Message: "the bait is valid"}
	sa := bait.Spec.ServiceAccountName()
	if sa == "" {
		return c, nil
	}
	var list decoyv1.ClusterBaitList
	if err := r.Client.List(ctx, &list); err != nil {
		return c, err
	}
	for _, o := range list.Items {
		if o.Name == bait.Name || o.Spec.ServiceAccountName() != sa {
			continue
		}
		if o.CreationTimestamp.Before(&bait.CreationTimestamp) || (o.CreationTimestamp.Equal(&bait.CreationTimestamp) && o.Name < bait.Name) {
			c.Status, c.Reason = metav1.ConditionFalse, "IdentityInUse"
			c.Message = fmt.Sprintf("ClusterBait %s already uses service account %s", o.Name, sa)
		}
	}
	return c, nil
}

// placeIdentities creates the bait's decoy identity in every namespace an
// accepted Plant needs it in, and keeps those it already has while their
// namespace exists: a copy stolen earlier must still raise the alarm.
func (r *ClusterBaitReconciler) placeIdentities(ctx context.Context, bait *decoyv1.ClusterBait, plants []decoyv1.Plant) ([]decoyv1.Identity, bool, []string) {
	sa := &bait.Spec.KubernetesToken.ServiceAccount
	want := map[string]bool{}
	for _, id := range bait.Status.Identities {
		want[id.Namespace] = true
	}
	for i := range plants {
		p := &plants[i]
		if p.DeletionTimestamp.IsZero() && meta.IsStatusConditionTrue(p.Status.Conditions, catalog.ConditionAccepted) {
			want[p.Namespace] = true
		}
	}
	namespaces := make([]string, 0, len(want))
	for ns := range want {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)

	var (
		out      []decoyv1.Identity
		problems []string
		waiting  bool
	)
	for _, ns := range namespaces {
		prev := (&catalog.Bait{ClusterBait: bait}).Identity(ns)
		var n corev1.Namespace
		err := r.Client.Get(ctx, client.ObjectKey{Name: ns}, &n)
		if apierrors.IsNotFound(err) || (err == nil && n.Status.Phase == corev1.NamespaceTerminating) {
			continue // the namespace is gone, and the identity with it
		}
		if prev == nil && len(out) >= maxIdentities {
			problems = append(problems, fmt.Sprintf("%s: the bait has %d identities, the most it can record; plant it in fewer namespaces", ns, maxIdentities))
			continue
		}
		tracked := map[string]string{}
		if prev != nil {
			tracked[kindServiceAccount+"/"+sa.Name] = prev.ServiceAccountUID
			tracked[kindSecret+"/"+prev.TokenSecret] = prev.TokenSecretUID
		}
		id := decoyv1.Identity{Namespace: ns, TokenSecret: decoy.TokenSecretName(sa.Name, string(bait.UID), ns)}
		saRef, err := r.ensureServiceAccount(ctx, ns, sa, tracked)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: ServiceAccount %s: %v", ns, sa.Name, err))
			if prev != nil {
				out = append(out, *prev) // keep tracking what was created
			}
			continue
		}
		id.ServiceAccountUID = saRef.UID
		tokRef, token, err := r.ensureTokenSecret(ctx, ns, id.TokenSecret, sa.Name, tracked)
		id.TokenSecretUID = tokRef.UID
		if id.TokenSecretUID == "" && prev != nil {
			id.TokenSecretUID = prev.TokenSecretUID
		}
		out = append(out, id)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: token Secret: %v", ns, err))
		case token == "":
			waiting = true
		default:
			if err := r.checkToken(ctx, token, decoy.Username(ns, sa.Name)); err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", ns, err))
			}
		}
	}
	return out, waiting, problems
}

func (r *ClusterBaitReconciler) finalize(ctx context.Context, bait *decoyv1.ClusterBait, plants int) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(bait, finalizer) {
		return ctrl.Result{}, nil
	}
	if plants > 0 {
		c := metav1.Condition{Type: catalog.ConditionReady, Status: metav1.ConditionFalse, Reason: "StillPlanted",
			Message:            fmt.Sprintf("%d Plant(s) still refer to this bait: delete them first; until then its decoys stay", plants),
			ObservedGeneration: bait.Generation}
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var cur decoyv1.ClusterBait
			if err := r.Client.Get(ctx, client.ObjectKeyFromObject(bait), &cur); err != nil {
				return err
			}
			if !meta.SetStatusCondition(&cur.Status.Conditions, c) {
				return nil
			}
			return r.Client.Status().Update(ctx, &cur)
		})
		return ctrl.Result{RequeueAfter: alertsRetryInterval}, err
	}
	var errs []error
	sa := bait.Spec.ServiceAccountName()
	for _, id := range bait.Status.Identities {
		refs := []decoyv1.ObjectRef{
			{Kind: kindSecret, Name: id.TokenSecret, UID: id.TokenSecretUID},
			{Kind: kindServiceAccount, Name: sa, UID: id.ServiceAccountUID},
		}
		if err := r.removeObjects(ctx, id.Namespace, refs); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id.Namespace, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return ctrl.Result{}, err
	}
	conditionGauge.DeletePartialMatch(prometheus.Labels{"kind": kindClusterBait, "name": bait.Name})
	quarantinedPodsGauge.DeleteLabelValues(bait.Name)
	controllerutil.RemoveFinalizer(bait, finalizer)
	if err := r.Client.Update(ctx, bait); err != nil {
		return ctrl.Result{}, err
	}
	r.TriggerRules()
	return ctrl.Result{}, nil
}

// quarantinedPods lists the pods the operator quarantined over this bait,
// so they are reported until someone deals with them.
func (r *Core) quarantinedPods(ctx context.Context, bait string) ([]decoyv1.QuarantinedPod, int, error) {
	var pods metav1.PartialObjectMetadataList
	pods.SetGroupVersionKind(corev1.SchemeGroupVersion.WithKind("PodList"))
	if err := r.Reader.List(ctx, &pods, client.MatchingLabels{alerts.QuarantineLabel: "true"}); err != nil {
		return nil, 0, err
	}
	var out []decoyv1.QuarantinedPod
	for _, p := range pods.Items {
		var why alerts.QuarantineReason
		if json.Unmarshal([]byte(p.Annotations[alerts.QuarantineReasonAnnotation]), &why) != nil || why.Bait != bait {
			continue
		}
		q := decoyv1.QuarantinedPod{Pod: p.Namespace + "/" + p.Name, Rule: why.Rule}
		if !why.Time.IsZero() {
			t := metav1.NewTime(why.Time)
			q.Since = &t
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

// allowedNamespace reports whether a bait may be planted in a namespace.
func (r *Core) allowedNamespace(bait *decoyv1.ClusterBait, ns *corev1.Namespace) (bool, string) {
	switch {
	case ns.Name == r.OperatorNamespace || platform.Protected(ns.Name):
		return false, ns.Name + " is a platform namespace: decoys are never placed there"
	case ns.Status.Phase == corev1.NamespaceTerminating:
		return false, ns.Name + " is being deleted"
	case len(bait.Spec.Conditions) == 0:
		return true, ""
	}
	for _, c := range bait.Spec.Conditions {
		if slices.Contains(c.Namespaces, ns.Name) {
			return true, ""
		}
		if c.NamespaceSelector != nil {
			sel, err := metav1.LabelSelectorAsSelector(c.NamespaceSelector)
			if err == nil && sel.Matches(labels.Set(ns.Labels)) {
				return true, ""
			}
		}
	}
	return false, fmt.Sprintf("ClusterBait %s's conditions don't allow namespace %s", bait.Name, ns.Name)
}

// SetupWithManager registers the controller.
func (r *ClusterBaitReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.kick()
	b := ctrl.NewControllerManagedBy(mgr).
		// Status-only changes (every recorded incident is one) must not
		// trigger a full reconcile. Spec changes bump the generation;
		// deletion is let through explicitly.
		For(&decoyv1.ClusterBait{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{},
			predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
				return !e.ObjectNew.GetDeletionTimestamp().IsZero()
			}},
		))).
		// A Plant appearing, going, or being accepted changes where the
		// bait needs identities.
		Watches(&decoyv1.Plant{}, handler.EnqueueRequestsFromMapFunc(func(_ context.Context, o client.Object) []reconcile.Request {
			return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: o.(*decoyv1.Plant).Spec.BaitRef.Name}}}
		})).
		// After each rules write, so AlertsProgrammed follows.
		WatchesRawSource(source.Channel(r.BaitEvents, &handler.EnqueueRequestForObject{}))
	if r.WatchRulesfiles {
		ours := predicate.NewPredicateFuncs(func(o client.Object) bool {
			return o.GetLabels()[managedByLabel] == managedByValue
		})
		b = b.Watches(newRulesfile("", ""), handler.EnqueueRequestsFromMapFunc(r.allBaits), builder.WithPredicates(ours))
		if r.AlertReceiverURL != "" {
			b = b.Watches(newArtifact(ConfigGVK, "", ""), handler.EnqueueRequestsFromMapFunc(r.allBaits), builder.WithPredicates(ours))
		}
	}
	return b.Named("clusterbait").
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Complete(r)
}

func (r *Core) allBaits(ctx context.Context, _ client.Object) []reconcile.Request {
	var list decoyv1.ClusterBaitList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for _, b := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: b.Name}})
	}
	return reqs
}

// plantsOf lists the Plants that refer to a bait.
func (r *Core) plantsOf(ctx context.Context, bait string) ([]decoyv1.Plant, error) {
	var list decoyv1.PlantList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil, err
	}
	out := list.Items[:0]
	for _, p := range list.Items {
		if p.Spec.BaitRef.Name == bait {
			out = append(out, p)
		}
	}
	return out, nil
}
