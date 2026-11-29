package controller

import (
	"context"
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/platform"
)

// ClusterPlantLabel marks the Plants a ClusterPlant created, with its name.
const ClusterPlantLabel = "decoy.mattsimons.dev/cluster-plant"

// ClusterPlantReconciler creates a Plant in every namespace a ClusterPlant
// selects, and removes them from namespaces it no longer does.
type ClusterPlantReconciler struct {
	*Core
}

// Reconcile implements reconcile.Reconciler.
func (r *ClusterPlantReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var cp decoyv1.ClusterPlant
	if err := r.Client.Get(ctx, req.NamespacedName, &cp); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !cp.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil // its Plants are garbage-collected with it
	}
	name := cp.Spec.PlantName
	if name == "" {
		name = cp.Name
	}
	targets, err := r.clusterPlantNamespaces(ctx, &cp)
	if err != nil {
		return ctrl.Result{}, err
	}
	var owned decoyv1.PlantList
	if err := r.Client.List(ctx, &owned, client.MatchingLabels{ClusterPlantLabel: cp.Name}); err != nil {
		return ctrl.Result{}, err
	}

	var failed []decoyv1.FailedNamespace
	provisioned := 0
	fail := func(ns, reason, msg string) {
		failed = append(failed, decoyv1.FailedNamespace{Namespace: ns, Reason: reason, Message: truncate(msg, 256)})
	}
	want := map[string]bool{}
	for _, ns := range targets {
		want[ns] = true
		plant, err := r.stampPlant(ctx, &cp, ns, name)
		switch {
		case apierrors.IsAlreadyExists(err) || err == errConflict:
			fail(ns, "Conflict", fmt.Sprintf("a Plant named %s exists that this ClusterPlant didn't create", name))
		case err != nil:
			fail(ns, "Error", err.Error())
		case meta.IsStatusConditionTrue(plant.Status.Conditions, catalog.ConditionReady):
			provisioned++
		default:
			reason, msg := "Pending", "not placed yet"
			if c := meta.FindStatusCondition(plant.Status.Conditions, catalog.ConditionAccepted); c != nil && c.Status == metav1.ConditionFalse {
				reason, msg = c.Reason, c.Message
			} else if c := meta.FindStatusCondition(plant.Status.Conditions, catalog.ConditionReady); c != nil {
				reason, msg = c.Reason, c.Message
			}
			fail(ns, reason, msg)
		}
	}
	for i := range owned.Items {
		p := &owned.Items[i]
		if !want[p.Namespace] && metav1.IsControlledBy(p, &cp) {
			if err := r.Client.Delete(ctx, p); client.IgnoreNotFound(err) != nil {
				return ctrl.Result{}, err
			}
		}
	}

	sort.Slice(failed, func(i, j int) bool { return failed[i].Namespace < failed[j].Namespace })
	total := len(failed)
	if len(failed) > decoyv1.MaxFailedNamespaces {
		failed = failed[:decoyv1.MaxFailedNamespaces]
	}
	ready := metav1.Condition{Type: catalog.ConditionReady, Status: metav1.ConditionTrue, Reason: "Provisioned",
		Message: fmt.Sprintf("planted in %d namespace(s)", provisioned), ObservedGeneration: cp.Generation}
	if total > 0 {
		ready.Status, ready.Reason = metav1.ConditionFalse, "SomeNamespacesFailed"
		ready.Message = fmt.Sprintf("planted in %d namespace(s); %d failed", provisioned, total)
	}
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur decoyv1.ClusterPlant
		if err := r.Client.Get(ctx, req.NamespacedName, &cur); err != nil {
			return err
		}
		cur.Status.Provisioned, cur.Status.Failed = int32(provisioned), int32(total)
		cur.Status.FailedNamespaces = failed
		cur.Status.ObservedGeneration = cp.Generation
		meta.SetStatusCondition(&cur.Status.Conditions, ready)
		return r.Client.Status().Update(ctx, &cur)
	})
	if err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: driftCheckInterval}, nil
}

// stampPlant creates or corrects the ClusterPlant's Plant in a namespace.
// A Plant of that name it doesn't control is left alone.
func (r *ClusterPlantReconciler) stampPlant(ctx context.Context, cp *decoyv1.ClusterPlant, ns, name string) (*decoyv1.Plant, error) {
	var cur decoyv1.Plant
	err := r.Client.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, &cur)
	if apierrors.IsNotFound(err) {
		p := &decoyv1.Plant{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name,
			Labels: map[string]string{ClusterPlantLabel: cp.Name}}, Spec: *cp.Spec.PlantSpec.DeepCopy()}
		if err := controllerutil.SetControllerReference(cp, p, r.Client.Scheme()); err != nil {
			return nil, err
		}
		return p, r.Client.Create(ctx, p)
	}
	if err != nil {
		return nil, err
	}
	if !metav1.IsControlledBy(&cur, cp) {
		return nil, errConflict
	}
	want := cp.Spec.PlantSpec
	if want.BaitRef.Kind == "" {
		want.BaitRef.Kind = cur.Spec.BaitRef.Kind // the API server's default
	}
	if !equality.Semantic.DeepEqual(cur.Spec, want) || cur.Labels[ClusterPlantLabel] != cp.Name {
		cur.Spec = *want.DeepCopy()
		if cur.Labels == nil {
			cur.Labels = map[string]string{}
		}
		cur.Labels[ClusterPlantLabel] = cp.Name
		if err := r.Client.Update(ctx, &cur); err != nil {
			return nil, err
		}
	}
	return &cur, nil
}

// clusterPlantNamespaces are the namespaces a ClusterPlant selects, less
// the platform's own.
func (r *ClusterPlantReconciler) clusterPlantNamespaces(ctx context.Context, cp *decoyv1.ClusterPlant) ([]string, error) {
	var nsList corev1.NamespaceList
	if err := r.Client.List(ctx, &nsList); err != nil {
		return nil, err
	}
	var sel labels.Selector
	if cp.Spec.NamespaceSelector != nil {
		s, err := metav1.LabelSelectorAsSelector(cp.Spec.NamespaceSelector)
		if err != nil {
			return nil, fmt.Errorf("namespaceSelector: %w", err)
		}
		sel = s
	}
	named := map[string]bool{}
	for _, n := range cp.Spec.Namespaces {
		named[n] = true
	}
	var out []string
	for _, ns := range nsList.Items {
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

// SetupWithManager registers the controller.
func (r *ClusterPlantReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&decoyv1.ClusterPlant{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// Its Plants' status is its status.
		Owns(&decoyv1.Plant{}).
		// Namespaces appearing, going or relabelled change what it selects.
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.allClusterPlants), builder.WithPredicates(predicate.LabelChangedPredicate{})).
		Named("clusterplant").
		Complete(r)
}

func (r *Core) allClusterPlants(ctx context.Context, _ client.Object) []ctrl.Request {
	var list decoyv1.ClusterPlantList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil
	}
	reqs := make([]ctrl.Request, 0, len(list.Items))
	for _, cp := range list.Items {
		reqs = append(reqs, ctrl.Request{NamespacedName: client.ObjectKey{Name: cp.Name}})
	}
	return reqs
}
