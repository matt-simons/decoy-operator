package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

const (
	// plantObjectsAnnotation keeps a Plant's record of what it created on
	// the Plant itself, so it survives a backup restore that drops status.
	plantObjectsAnnotation = "decoy.mattsimons.dev/objects"

	conditionResolvedRefs = "ResolvedRefs"
)

// PlantReconciler places a copy of a bait where a Plant says.
type PlantReconciler struct {
	*Core
}

// plantState is a Plant's conditions as they are worked out.
type plantState struct {
	resolved, accepted, ready metav1.Condition
}

func newPlantState() *plantState {
	return &plantState{
		resolved: metav1.Condition{Type: conditionResolvedRefs, Status: metav1.ConditionTrue, Reason: "ResolvedRefs", Message: "the bait exists"},
		accepted: metav1.Condition{Type: catalog.ConditionAccepted, Status: metav1.ConditionTrue, Reason: "Accepted", Message: "the bait may be planted here"},
		ready:    metav1.Condition{Type: catalog.ConditionReady, Status: metav1.ConditionTrue, Reason: "Placed", Message: "the copy is in place"},
	}
}

func (s *plantState) refuse(reason, msg string) {
	s.accepted.Status, s.accepted.Reason, s.accepted.Message = metav1.ConditionFalse, reason, msg
	s.ready.Status, s.ready.Reason, s.ready.Message = metav1.ConditionFalse, "NotAccepted", msg
}

// Reconcile implements reconcile.Reconciler.
func (r *PlantReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var plant decoyv1.Plant
	if err := r.Client.Get(ctx, req.NamespacedName, &plant); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if len(plant.Status.Objects) == 0 {
		// Status lost (a backup restore): the annotation has the record.
		_ = json.Unmarshal([]byte(plant.Annotations[plantObjectsAnnotation]), &plant.Status.Objects)
	}
	if !plant.DeletionTimestamp.IsZero() {
		if !controllerutil.ContainsFinalizer(&plant, finalizer) {
			return ctrl.Result{}, nil
		}
		if err := r.removeObjects(ctx, plant.Namespace, plant.Status.Objects); err != nil {
			return ctrl.Result{}, err
		}
		controllerutil.RemoveFinalizer(&plant, finalizer)
		if err := r.Client.Update(ctx, &plant); err != nil {
			return ctrl.Result{}, err
		}
		r.TriggerRules()
		return ctrl.Result{}, nil
	}
	if controllerutil.AddFinalizer(&plant, finalizer) {
		if err := r.Client.Update(ctx, &plant); err != nil {
			return ctrl.Result{}, err
		}
	}

	st := newPlantState()
	bait, err := r.checkPlant(ctx, &plant, st)
	if err != nil {
		return ctrl.Result{}, err
	}
	objects := plant.Status.Objects
	var result ctrl.Result
	if st.accepted.Status == metav1.ConditionTrue {
		data, waitReason, waitMsg, err := r.copyData(ctx, &plant, bait)
		switch {
		case err != nil:
			st.ready.Status, st.ready.Reason, st.ready.Message = metav1.ConditionFalse, "PlacementFailed", truncate(err.Error(), 1024)
		case waitReason != "":
			st.ready.Status, st.ready.Reason, st.ready.Message = metav1.ConditionFalse, waitReason, waitMsg
			result.RequeueAfter = tokenWaitInterval
		default:
			var perr error
			objects, perr = r.placeCopy(ctx, &plant, data)
			if perr != nil {
				st.ready.Status, st.ready.Reason, st.ready.Message = metav1.ConditionFalse, "PlacementFailed", truncate(perr.Error(), 1024)
			}
		}
	} else if len(objects) > 0 {
		if err := r.removeObjects(ctx, plant.Namespace, objects); err != nil {
			return ctrl.Result{}, err
		}
		objects = nil
	}

	if err := r.recordPlant(ctx, &plant, objects, st); err != nil {
		return ctrl.Result{}, err
	}
	if !slices.Equal(objects, plant.Status.Objects) {
		r.TriggerRules()
	}
	if result.RequeueAfter == 0 {
		result.RequeueAfter = driftCheckInterval
	}
	return result, nil
}

// checkPlant resolves the bait and decides whether the Plant is accepted.
func (r *PlantReconciler) checkPlant(ctx context.Context, plant *decoyv1.Plant, st *plantState) (*decoyv1.ClusterBait, error) {
	var bait decoyv1.ClusterBait
	if err := r.Client.Get(ctx, client.ObjectKey{Name: plant.Spec.BaitRef.Name}, &bait); err != nil {
		if !apierrors.IsNotFound(err) {
			return nil, err
		}
		msg := fmt.Sprintf("ClusterBait %s not found", plant.Spec.BaitRef.Name)
		st.resolved.Status, st.resolved.Reason, st.resolved.Message = metav1.ConditionFalse, "BaitNotFound", msg
		st.refuse("BaitNotFound", msg)
		return nil, nil
	}
	var ns corev1.Namespace
	if err := r.Client.Get(ctx, client.ObjectKey{Name: plant.Namespace}, &ns); err != nil {
		return nil, err
	}
	if c := meta.FindStatusCondition(bait.Status.Conditions, catalog.ConditionAccepted); c != nil && c.Status == metav1.ConditionFalse {
		st.refuse("BaitNotAccepted", fmt.Sprintf("ClusterBait %s is not accepted: %s", bait.Name, c.Message))
		return &bait, nil
	}
	if ok, why := r.allowedNamespace(&bait, &ns); !ok {
		st.refuse("NotAllowedByBait", why)
		return &bait, nil
	}
	if bait.Spec.Supplied != nil && plant.Spec.ConfigMap != nil {
		st.refuse("LocationNotSupported", "a supplied bait can't be planted as a ConfigMap: its data may not be text; plant it as a Secret")
		return &bait, nil
	}
	if !bait.DeletionTimestamp.IsZero() && len(plant.Status.Objects) == 0 {
		st.refuse("BaitDeleting", fmt.Sprintf("ClusterBait %s is being deleted", bait.Name))
		return &bait, nil
	}
	if len(plant.Status.Objects) == 0 {
		fit, size, err := r.rulesFit(ctx, plant, &bait)
		if err != nil {
			return nil, err
		}
		if !fit {
			st.refuse("RulesFull", fmt.Sprintf("the rules for every bait and Plant would be %d KiB, over the %d KiB limit "+
				"(about 7,000 namespaces with decoys): plant in fewer namespaces", size>>10, rulesBudget>>10))
		}
	}
	return &bait, nil
}

// copyData is what the copy holds, or why it can't be made yet.
func (r *PlantReconciler) copyData(ctx context.Context, plant *decoyv1.Plant, bait *decoyv1.ClusterBait) (map[string][]byte, string, string, error) {
	switch {
	case bait.Spec.KubernetesToken != nil:
		var id *decoyv1.Identity
		for i := range bait.Status.Identities {
			if bait.Status.Identities[i].Namespace == plant.Namespace {
				id = &bait.Status.Identities[i]
			}
		}
		if id == nil || id.TokenSecretUID == "" {
			return nil, "WaitingForIdentity", fmt.Sprintf("waiting for ClusterBait %s's decoy identity in %s", bait.Name, plant.Namespace), nil
		}
		var tok corev1.Secret
		if err := r.Reader.Get(ctx, client.ObjectKey{Namespace: plant.Namespace, Name: id.TokenSecret}, &tok); err != nil {
			return nil, "", "", fmt.Errorf("token Secret %s: %w", id.TokenSecret, err)
		}
		if string(tok.UID) != id.TokenSecretUID {
			return nil, "", "", fmt.Errorf("token Secret %s is not the one ClusterBait %s created", id.TokenSecret, bait.Name)
		}
		token := string(tok.Data[corev1.ServiceAccountTokenKey])
		if token == "" {
			return nil, "WaitingForToken", "waiting for Kubernetes to populate the service account token Secret", nil
		}
		data, err := decoy.KubeconfigCopy(r.KubeconfigServer, r.CAData, plant.Namespace, bait.Spec.KubernetesToken.ServiceAccount.Name, token)
		return data, "", "", err
	default:
		var src corev1.Secret
		name := bait.Spec.Supplied.SecretName
		if err := r.Reader.Get(ctx, client.ObjectKey{Namespace: r.OperatorNamespace, Name: name}, &src); err != nil {
			return nil, "", "", fmt.Errorf("source Secret %s/%s: %w", r.OperatorNamespace, name, err)
		}
		return src.Data, "", "", nil
	}
}

// placeCopy creates or updates the copy and removes any the Plant made
// earlier elsewhere (its location changed).
func (r *PlantReconciler) placeCopy(ctx context.Context, plant *decoyv1.Plant, data map[string][]byte) ([]decoyv1.ObjectRef, error) {
	tracked := map[string]string{}
	for _, o := range plant.Status.Objects {
		tracked[o.Kind+"/"+o.Name] = o.UID
	}
	var (
		ref decoyv1.ObjectRef
		err error
	)
	switch {
	case plant.Spec.ConfigMap != nil:
		loc := plant.Spec.ConfigMap
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: loc.Name, Namespace: plant.Namespace}}
		want := map[string]string{}
		for k, v := range data {
			want[k] = string(v)
		}
		ref, err = r.ensure(ctx, kindConfigMap, cm, tracked, func(o client.Object) bool {
			c := o.(*corev1.ConfigMap)
			changed := applyMeta(c, loc.Metadata)
			if !maps.Equal(c.Data, want) {
				c.Data = want
				changed = true
			}
			return changed
		})
	default:
		name, md := plant.PodSecretName(), decoyv1.ObjectMetaTemplate{}
		if plant.Spec.Secret != nil {
			name, md = plant.Spec.Secret.Name, plant.Spec.Secret.Metadata
		} else if plant.Spec.Pod != nil {
			md = plant.Spec.Pod.Metadata
		}
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: plant.Namespace}, Type: corev1.SecretTypeOpaque}
		ref, err = r.ensure(ctx, kindSecret, sec, tracked, func(o client.Object) bool {
			s := o.(*corev1.Secret)
			changed := applyMeta(s, md)
			if !maps.EqualFunc(s.Data, data, func(a, b []byte) bool { return string(a) == string(b) }) {
				s.Data = maps.Clone(data)
				changed = true
			}
			return changed
		})
	}
	var objects []decoyv1.ObjectRef
	if err != nil {
		// Keep tracking an object this Plant created earlier.
		if uid, ok := tracked[ref.Kind+"/"+ref.Name]; ok {
			objects = append(objects, decoyv1.ObjectRef{Kind: ref.Kind, Name: ref.Name, UID: uid})
		}
	} else {
		objects = append(objects, ref)
	}
	var stale []decoyv1.ObjectRef
	for _, o := range plant.Status.Objects {
		if o.Kind != ref.Kind || o.Name != ref.Name {
			stale = append(stale, o)
		}
	}
	if rerr := r.removeObjects(ctx, plant.Namespace, stale); rerr != nil {
		objects = append(objects, stale...) // still there: keep tracking them
		if err == nil {
			err = rerr
		}
	}
	if err != nil {
		return objects, fmt.Errorf("%s %s: %w", ref.Kind, ref.Name, err)
	}
	return objects, nil
}

// recordPlant writes the record of objects (annotation first, then status)
// and the conditions.
func (r *PlantReconciler) recordPlant(ctx context.Context, plant *decoyv1.Plant, objects []decoyv1.ObjectRef, st *plantState) error {
	raw := ""
	if len(objects) > 0 {
		b, _ := json.Marshal(objects)
		raw = string(b)
	}
	if plant.Annotations[plantObjectsAnnotation] != raw {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			var cur decoyv1.Plant
			if err := r.Client.Get(ctx, client.ObjectKeyFromObject(plant), &cur); err != nil {
				return err
			}
			if raw == "" {
				delete(cur.Annotations, plantObjectsAnnotation)
			} else {
				if cur.Annotations == nil {
					cur.Annotations = map[string]string{}
				}
				cur.Annotations[plantObjectsAnnotation] = raw
			}
			return r.Client.Update(ctx, &cur)
		})
		if err != nil {
			return err
		}
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur decoyv1.Plant
		if err := r.Client.Get(ctx, client.ObjectKeyFromObject(plant), &cur); err != nil {
			return err
		}
		cur.Status.Objects = objects
		cur.Status.ObservedGeneration = plant.Generation
		for _, c := range []metav1.Condition{st.resolved, st.accepted, st.ready} {
			c.ObservedGeneration = plant.Generation
			meta.SetStatusCondition(&cur.Status.Conditions, c)
		}
		return r.Client.Status().Update(ctx, &cur)
	})
}

// SetupWithManager registers the controller.
func (r *PlantReconciler) SetupWithManager(mgr ctrl.Manager) error {
	r.kick()
	return ctrl.NewControllerManagedBy(mgr).
		For(&decoyv1.Plant{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{},
			predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
				return !e.ObjectNew.GetDeletionTimestamp().IsZero()
			}},
		))).
		// A bait's spec, acceptance or identities decide its Plants'.
		// Its incidents don't.
		Watches(&decoyv1.ClusterBait{}, handler.EnqueueRequestsFromMapFunc(r.plantsOfBait), builder.WithPredicates(baitChanged)).
		// A namespace's labels decide whether a bait may be planted there.
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(r.plantsInNamespace), builder.WithPredicates(predicate.LabelChangedPredicate{})).
		Named("plant").
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Complete(r)
}

// baitChanged passes the bait changes its Plants depend on.
var baitChanged = predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
	o, n := e.ObjectOld.(*decoyv1.ClusterBait), e.ObjectNew.(*decoyv1.ClusterBait)
	return o.Generation != n.Generation || !n.DeletionTimestamp.IsZero() ||
		!slices.Equal(o.Status.Identities, n.Status.Identities) ||
		meta.IsStatusConditionTrue(o.Status.Conditions, catalog.ConditionAccepted) != meta.IsStatusConditionTrue(n.Status.Conditions, catalog.ConditionAccepted)
}}

func (r *Core) plantsOfBait(ctx context.Context, o client.Object) []reconcile.Request {
	plants, err := r.plantsOf(ctx, o.GetName())
	if err != nil {
		return nil
	}
	return plantRequests(plants)
}

func (r *Core) plantsInNamespace(ctx context.Context, o client.Object) []reconcile.Request {
	var list decoyv1.PlantList
	if err := r.Client.List(ctx, &list, client.InNamespace(o.GetName())); err != nil {
		return nil
	}
	return plantRequests(list.Items)
}

func plantRequests(plants []decoyv1.Plant) []reconcile.Request {
	reqs := make([]reconcile.Request, 0, len(plants))
	for _, p := range plants {
		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: p.Namespace, Name: p.Name}})
	}
	return reqs
}
