package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/honey"
	"github.com/matt-simons/decoy-operator/internal/platform"
)

const (
	kindService       = "Service"
	kindEndpointSlice = "EndpointSlice"
	kindIngress       = "Ingress"

	// HoneyConfigMapName holds the honey server's configuration.
	HoneyConfigMapName = "honey-config"
	// HoneyConfigKey is the key of the configuration in that ConfigMap.
	HoneyConfigKey = "config.json"
	// HoneyPodLabel selects the honey server pods.
	HoneyPodLabel = "app.kubernetes.io/name"
	// HoneyPodLabelValue is the value of HoneyPodLabel on honey pods.
	HoneyPodLabelValue = "decoy-honey"

	honeyPort = 8080
)

// +kubebuilder:rbac:groups="",resources=services,verbs=get;create;update;delete
// +kubebuilder:rbac:groups=discovery.k8s.io,resources=endpointslices,verbs=get;create;update;delete
// +kubebuilder:rbac:groups=networking.k8s.io,resources=ingresses,verbs=get;create;update;delete
// +kubebuilder:rbac:groups="",resources=pods,verbs=watch

func honeyName(e decoyv1.HoneyEndpointSpec) string {
	if e.Name == "" {
		return "static-content"
	}
	return e.Name
}

// honeyPodEndpoints lists the honey server pods' addresses by family. An
// EndpointSlice holds one address family, so dual-stack and IPv6 clusters
// need one slice per family.
func (r *DecoyPolicyReconciler) honeyPodEndpoints(ctx context.Context) (map[discoveryv1.AddressType][]discoveryv1.Endpoint, error) {
	var pods corev1.PodList
	if err := r.Client.List(ctx, &pods, client.InNamespace(r.HoneyNamespace),
		client.MatchingLabels{HoneyPodLabel: HoneyPodLabelValue}); err != nil {
		return nil, err
	}
	eps := map[discoveryv1.AddressType][]discoveryv1.Endpoint{}
	for _, p := range pods.Items {
		if p.DeletionTimestamp != nil {
			continue
		}
		ready := false
		for _, c := range p.Status.Conditions {
			if c.Type == corev1.PodReady && c.Status == corev1.ConditionTrue {
				ready = true
			}
		}
		ips := []string{p.Status.PodIP}
		if len(p.Status.PodIPs) > 0 {
			ips = ips[:0]
			for _, ip := range p.Status.PodIPs {
				ips = append(ips, ip.IP)
			}
		}
		for _, ip := range ips {
			parsed := net.ParseIP(ip)
			if parsed == nil {
				continue
			}
			family := discoveryv1.AddressTypeIPv6
			if parsed.To4() != nil {
				family = discoveryv1.AddressTypeIPv4
			}
			r := ready
			eps[family] = append(eps[family], discoveryv1.Endpoint{
				Addresses:  []string{ip},
				Conditions: discoveryv1.EndpointConditions{Ready: &r},
			})
		}
	}
	for _, list := range eps {
		sort.Slice(list, func(i, j int) bool { return list[i].Addresses[0] < list[j].Addresses[0] })
	}
	return eps, nil
}

// honeySliceName is the EndpointSlice for one address family.
func honeySliceName(name string, family discoveryv1.AddressType) string {
	if family == discoveryv1.AddressTypeIPv6 {
		return name + "-ipv6"
	}
	return name
}

// placeHoney ensures the Service, EndpointSlices and Ingress for one honey
// endpoint, and removes what is no longer wanted (including everything in
// a namespace the endpoint no longer uses).
func (r *DecoyPolicyReconciler) placeHoney(ctx context.Context, he *decoyv1.HoneyEndpoint) (*decoyv1.Placement, []string) {
	var problems []string
	eps, err := r.honeyPodEndpoints(ctx)
	if err != nil {
		problems = append(problems, fmt.Sprintf("honey pods: %v", err))
	}
	spec := he.Spec
	ns, name := spec.Namespace, honeyName(spec)
	var prev decoyv1.Placement
	if he.Status.Placement != nil {
		prev = *he.Status.Placement
	}
	if prev.Namespace != "" && prev.Namespace != ns {
		if err := r.removeObjects(ctx, prev.Namespace, prev.Objects); err != nil {
			problems = append(problems, fmt.Sprintf("%s: cleanup: %v", prev.Namespace, err))
		}
		prev = decoyv1.Placement{}
	}
	tracked := map[string]string{}
	for _, o := range prev.Objects {
		tracked[o.Kind+"/"+o.Name] = o.UID
	}
	pl := &decoyv1.Placement{Namespace: ns}
	desired := map[string]bool{}
	r.honeyStep(pl, desired, tracked, &problems, ns, kindService, name, func() (decoyv1.ObjectRef, error) {
		return r.ensureHoneyService(ctx, ns, name, tracked)
	})
	r.honeyStep(pl, desired, tracked, &problems, ns, kindIngress, name, func() (decoyv1.ObjectRef, error) {
		return r.ensureHoneyIngress(ctx, ns, name, spec, tracked)
	})
	// IPv4 always (even if empty, so the Service has a slice); IPv6 only
	// when honey pods have IPv6 addresses.
	families := []discoveryv1.AddressType{discoveryv1.AddressTypeIPv4}
	if len(eps[discoveryv1.AddressTypeIPv6]) > 0 {
		families = append(families, discoveryv1.AddressTypeIPv6)
	}
	for _, fam := range families {
		sliceName := honeySliceName(name, fam)
		r.honeyStep(pl, desired, tracked, &problems, ns, kindEndpointSlice, sliceName, func() (decoyv1.ObjectRef, error) {
			return r.ensureHoneyEndpointSlice(ctx, ns, name, sliceName, fam, eps[fam], tracked)
		})
	}
	var stale []decoyv1.ObjectRef
	for _, o := range prev.Objects {
		if !desired[o.Kind+"/"+o.Name] {
			stale = append(stale, o)
		}
	}
	if err := r.removeObjects(ctx, ns, stale); err != nil {
		problems = append(problems, fmt.Sprintf("%s: %v", ns, err))
	}
	return pl, problems
}

// honeyStep ensures one honey object and records it.
func (r *DecoyPolicyReconciler) honeyStep(pl *decoyv1.Placement, desired map[string]bool, tracked map[string]string, problems *[]string, ns, kind, name string, fn func() (decoyv1.ObjectRef, error)) {
	desired[kind+"/"+name] = true
	ref, err := fn()
	if err != nil {
		*problems = append(*problems, fmt.Sprintf("%s: %s %s: %v", ns, kind, name, err))
		if uid, ok := tracked[kind+"/"+name]; ok {
			pl.Objects = append(pl.Objects, decoyv1.ObjectRef{Kind: kind, Name: name, UID: uid})
		}
		return
	}
	pl.Objects = append(pl.Objects, ref)
}

func (r *DecoyPolicyReconciler) ensureHoneyService(ctx context.Context, ns, name string, tracked map[string]string) (decoyv1.ObjectRef, error) {
	want := []corev1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromInt32(honeyPort), Protocol: corev1.ProtocolTCP}}
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
	return r.ensure(ctx, kindService, svc, tracked, func(o client.Object) bool {
		s := o.(*corev1.Service)
		changed := false
		// No selector: the EndpointSlice below points at the honey pods in
		// their own namespace.
		if s.Spec.Selector != nil {
			s.Spec.Selector = nil
			changed = true
		}
		if len(s.Spec.Ports) != 1 || s.Spec.Ports[0].Port != 80 || s.Spec.Ports[0].TargetPort != want[0].TargetPort || s.Spec.Ports[0].Name != "http" {
			s.Spec.Ports = want
			changed = true
		}
		return changed
	})
}

func (r *DecoyPolicyReconciler) ensureHoneyEndpointSlice(ctx context.Context, ns, service, name string, family discoveryv1.AddressType, eps []discoveryv1.Endpoint, tracked map[string]string) (decoyv1.ObjectRef, error) {
	port, proto, portName := int32(honeyPort), corev1.ProtocolTCP, "http"
	es := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: name, Namespace: ns},
		AddressType: family,
	}
	return r.ensure(ctx, kindEndpointSlice, es, tracked, func(o client.Object) bool {
		e := o.(*discoveryv1.EndpointSlice)
		changed := false
		labels := map[string]string{
			discoveryv1.LabelServiceName: service,
			discoveryv1.LabelManagedBy:   "decoy-operator",
		}
		for k, v := range labels {
			if e.Labels[k] != v {
				if e.Labels == nil {
					e.Labels = map[string]string{}
				}
				e.Labels[k] = v
				changed = true
			}
		}
		wantPorts := []discoveryv1.EndpointPort{{Name: &portName, Port: &port, Protocol: &proto}}
		if !equality.Semantic.DeepEqual(e.Ports, wantPorts) {
			e.Ports = wantPorts
			changed = true
		}
		if !equality.Semantic.DeepEqual(e.Endpoints, eps) && !(len(e.Endpoints) == 0 && len(eps) == 0) {
			e.Endpoints = eps
			changed = true
		}
		return changed
	})
}

func (r *DecoyPolicyReconciler) ensureHoneyIngress(ctx context.Context, ns, name string, e decoyv1.HoneyEndpointSpec, tracked map[string]string) (decoyv1.ObjectRef, error) {
	exact := networkingv1.PathTypeExact
	var paths []networkingv1.HTTPIngressPath
	for _, p := range e.Paths {
		paths = append(paths, networkingv1.HTTPIngressPath{
			Path: p.Path, PathType: &exact,
			Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{
				Name: name, Port: networkingv1.ServiceBackendPort{Number: 80},
			}},
		})
	}
	want := networkingv1.IngressSpec{
		IngressClassName: e.IngressClassName,
		Rules: []networkingv1.IngressRule{{Host: e.Host, IngressRuleValue: networkingv1.IngressRuleValue{
			HTTP: &networkingv1.HTTPIngressRuleValue{Paths: paths},
		}}},
	}
	if e.TLSSecretName != "" {
		want.TLS = []networkingv1.IngressTLS{{Hosts: []string{e.Host}, SecretName: e.TLSSecretName}}
	}
	ing := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
	return r.ensure(ctx, kindIngress, ing, tracked, func(o client.Object) bool {
		i := o.(*networkingv1.Ingress)
		changed := applyMeta(i, decoyv1.ObjectMetaTemplate{Annotations: e.Annotations})
		if !equality.Semantic.DeepEqual(i.Spec, want) {
			i.Spec = want
			changed = true
		}
		return changed
	})
}

// syncHoneyConfig writes the honey server's configuration from every
// HoneyEndpoint. override replaces the cached copy of one (dropped if it is
// being deleted).
func (r *DecoyPolicyReconciler) syncHoneyConfig(ctx context.Context, override *decoyv1.HoneyEndpoint) error {
	if r.HoneyNamespace == "" {
		return nil
	}
	r.rulesMu.Lock()
	defer r.rulesMu.Unlock()
	var list decoyv1.HoneyEndpointList
	if err := r.Client.List(ctx, &list); err != nil {
		return err
	}
	endpoints := list.Items
	if override != nil {
		endpoints = slices.DeleteFunc(endpoints, func(e decoyv1.HoneyEndpoint) bool { return e.Name == override.Name })
		if override.DeletionTimestamp.IsZero() {
			endpoints = append(endpoints, *override)
		}
	}
	sort.Slice(endpoints, func(i, j int) bool { return endpoints[i].Name < endpoints[j].Name })

	cfg := honey.Config{Hosts: map[string]map[string]honey.Response{}}
	var errs []error
	for _, he := range endpoints {
		e := he.Spec
		vals := honey.Values{Seed: string(he.UID) + "/" + e.Host}
		if e.CredentialsSecretName != "" {
			var sec corev1.Secret
			if err := r.Reader.Get(ctx, client.ObjectKey{Namespace: r.OperatorNamespace, Name: e.CredentialsSecretName}, &sec); err != nil {
				errs = append(errs, fmt.Errorf("credentials Secret %s/%s: %w", r.OperatorNamespace, e.CredentialsSecretName, err))
			} else {
				vals.Secret = sec.Data
			}
		}
		hops := e.TrustedProxyHops
		if hops == 0 {
			hops = 1
		}
		host := strings.ToLower(e.Host)
		if cfg.Hosts[host] == nil {
			cfg.Hosts[host] = map[string]honey.Response{}
		}
		for _, path := range e.Paths {
			resp, err := honey.Render(path, vals)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s %s: %w", he.Name, e.Host, err))
				continue
			}
			resp.Endpoint, resp.Namespace, resp.Ingress, resp.TrustedProxyHops = he.Name, e.Namespace, honeyName(e), hops
			cfg.Hosts[host][path.Path] = resp
		}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}

	var cur corev1.ConfigMap
	err = r.Reader.Get(ctx, client.ObjectKey{Namespace: r.HoneyNamespace, Name: HoneyConfigMapName}, &cur)
	switch {
	case apierrors.IsNotFound(err):
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: r.HoneyNamespace, Name: HoneyConfigMapName},
			Data:       map[string]string{HoneyConfigKey: string(raw)},
		}
		errs = append(errs, r.Client.Create(ctx, cm))
	case err != nil:
		errs = append(errs, err)
	case cur.Data[HoneyConfigKey] != string(raw):
		cur.Data = maps.Clone(cur.Data)
		if cur.Data == nil {
			cur.Data = map[string]string{}
		}
		cur.Data[HoneyConfigKey] = string(raw)
		errs = append(errs, r.Client.Update(ctx, &cur))
	}
	return errors.Join(errs...)
}

// HoneyEndpointReconciler places honey endpoints. It shares the decoy
// object handling (UID-checked ownership, inventory) with the DecoyPolicy
// reconciler.
type HoneyEndpointReconciler struct {
	*DecoyPolicyReconciler
}

// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=honeyendpoints,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=honeyendpoints/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=honeyendpoints/finalizers,verbs=update

// Reconcile implements reconcile.Reconciler.
func (r *HoneyEndpointReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var he decoyv1.HoneyEndpoint
	if err := r.Client.Get(ctx, req.NamespacedName, &he); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, r.syncHoneyConfig(ctx, nil)
		}
		return ctrl.Result{}, err
	}
	if he.Status.Placement == nil {
		inv, err := r.loadInventory(ctx, kindHoneyEndpoint, he.Name, he.UID)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("read inventory: %w", err)
		}
		if inv != nil && len(inv.Placements) > 0 {
			he.Status.Placement = &inv.Placements[0]
			log.FromContext(ctx).Info("status had no record of created objects; recovered it from the inventory")
		}
	}

	if !he.DeletionTimestamp.IsZero() {
		if !controllerutil.ContainsFinalizer(&he, finalizer) {
			return ctrl.Result{}, nil
		}
		if pl := he.Status.Placement; pl != nil {
			if err := r.removeObjects(ctx, pl.Namespace, pl.Objects); err != nil {
				return ctrl.Result{}, err
			}
		}
		if err := r.syncHoneyConfig(ctx, &he); err != nil {
			return ctrl.Result{}, err
		}
		controllerutil.RemoveFinalizer(&he, finalizer)
		return ctrl.Result{}, r.Client.Update(ctx, &he)
	}
	if controllerutil.AddFinalizer(&he, finalizer) {
		if err := r.Client.Update(ctx, &he); err != nil {
			return ctrl.Result{}, err
		}
	}

	cond := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Placed",
		Message: "decoy paths are served on " + he.Spec.Host, ObservedGeneration: he.Generation}
	var placement *decoyv1.Placement
	var problems []string
	switch {
	case r.HoneyNamespace == "":
		problems = []string{"the honey server is not enabled (--honey-namespace)"}
		placement = he.Status.Placement
	case platform.Protected(he.Spec.Namespace):
		problems = []string{he.Spec.Namespace + " is a platform namespace"}
		placement = he.Status.Placement
	default:
		placement, problems = r.placeHoney(ctx, &he)
		next := he.DeepCopy()
		next.Status.Placement = placement
		if err := r.syncHoneyConfig(ctx, next); err != nil {
			problems = append(problems, fmt.Sprintf("honey config: %v", err))
		}
	}
	if len(problems) > 0 {
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, "PlacementFailed", truncate(strings.Join(problems, "; "), 1024)
	}

	var placements []decoyv1.Placement
	if placement != nil {
		placements = []decoyv1.Placement{*placement}
	}
	if err := r.saveInventory(ctx, kindHoneyEndpoint, he.Name, he.UID, placements); err != nil {
		return ctrl.Result{}, fmt.Errorf("write inventory: %w", err)
	}
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur decoyv1.HoneyEndpoint
		if err := r.Client.Get(ctx, req.NamespacedName, &cur); err != nil {
			return err
		}
		cur.Status.Placement = placement
		cur.Status.ObservedGeneration = he.Generation
		meta.SetStatusCondition(&cur.Status.Conditions, cond)
		return r.Client.Status().Update(ctx, &cur)
	})
	if err != nil {
		return ctrl.Result{}, err
	}
	policyCondition.WithLabelValues("honeyendpoint/"+he.Name, "Ready").Set(map[bool]float64{true: 1, false: 0}[cond.Status == metav1.ConditionTrue])
	return ctrl.Result{RequeueAfter: driftCheckInterval}, nil
}

// SetupWithManager registers the controller. Honey pod changes re-run
// every endpoint, so EndpointSlices follow the honey pods.
func (r *HoneyEndpointReconciler) SetupWithManager(mgr ctrl.Manager) error {
	b := ctrl.NewControllerManagedBy(mgr).
		For(&decoyv1.HoneyEndpoint{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{},
			predicate.Funcs{UpdateFunc: func(e event.UpdateEvent) bool {
				return !e.ObjectNew.GetDeletionTimestamp().IsZero()
			}},
		)))
	if r.HoneyNamespace != "" {
		honeyPods := predicate.NewPredicateFuncs(func(o client.Object) bool {
			return o.GetNamespace() == r.HoneyNamespace && o.GetLabels()[HoneyPodLabel] == HoneyPodLabelValue
		})
		b = b.Watches(&corev1.Pod{}, handler.EnqueueRequestsFromMapFunc(r.allEndpoints), builder.WithPredicates(honeyPods))
	}
	return b.Named("honeyendpoint").Complete(r)
}

func (r *HoneyEndpointReconciler) allEndpoints(ctx context.Context, _ client.Object) []reconcile.Request {
	var list decoyv1.HoneyEndpointList
	if err := r.Client.List(ctx, &list); err != nil {
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for _, e := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: e.Name}})
	}
	return reqs
}
