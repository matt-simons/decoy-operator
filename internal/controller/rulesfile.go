package controller

import (
	"context"

	"encoding/json"
	"errors"
	"fmt"
	corev1 "k8s.io/api/core/v1"
	"strings"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matt-simons/decoy-operator/internal/falco"
)

// RulesfileGVK is falco-operator's Rulesfile. It is used through
// unstructured objects so this operator does not depend on falco-operator's
// Go module and still runs where falco-operator is not installed.
var RulesfileGVK = schema.GroupVersionKind{Group: "artifact.falcosecurity.dev", Version: "v1alpha1", Kind: "Rulesfile"}

// ConfigGVK is falco-operator's Config: a Falco configuration fragment.
var ConfigGVK = schema.GroupVersionKind{Group: "artifact.falcosecurity.dev", Version: "v1alpha1", Kind: "Config"}

const (
	// AuditRulesfileName and SyscallRulesfileName are the Rulesfiles this
	// operator manages in the Falco namespaces.
	AuditRulesfileName   = "decoy-operator-audit"
	SyscallRulesfileName = "decoy-operator-syscall"
	// AlertsConfigName is the Config that points Falco's http_output at
	// the operator's alert receiver.
	AlertsConfigName = "decoy-operator-alerts"

	managedByLabel = "app.kubernetes.io/managed-by"
	managedByValue = "decoy-operator"

	// AlertsCondition reports whether Falco has loaded the decoy rules.
	AlertsCondition = "AlertsProgrammed"
)

// errNotOurs means a Rulesfile with our name exists but was not created by
// this operator.
var errNotOurs = errors.New("exists but is not managed by decoy-operator; leaving it alone")

type rulesfileTarget struct {
	namespace, name string
	content         func(falco.Inventory) []map[string]any
}

func (r *DecoyPolicyReconciler) rulesfileTargets() []rulesfileTarget {
	var t []rulesfileTarget
	if r.FalcoAuditNamespace != "" {
		t = append(t, rulesfileTarget{r.FalcoAuditNamespace, AuditRulesfileName, falco.AuditRulesfile})
	}
	if r.FalcoSyscallNamespace != "" {
		t = append(t, rulesfileTarget{r.FalcoSyscallNamespace, SyscallRulesfileName, falco.SyscallRulesfile})
	}
	return t
}

func newRulesfile(ns, name string) *unstructured.Unstructured {
	return newArtifact(RulesfileGVK, ns, name)
}

func newArtifact(gvk schema.GroupVersionKind, ns, name string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gvk)
	u.SetNamespace(ns)
	u.SetName(name)
	return u
}

// CA bundle the operator provides in each Falco namespace for verifying the
// alert receiver. On OpenShift, service-ca fills it in (inject-cabundle);
// elsewhere, put the CA that signed the webhook certificate under
// CABundleKey. The Falco CR must mount it at CABundleMountPath.
const (
	CABundleConfigMap = "decoy-ca"
	CABundleKey       = "service-ca.crt"
	CABundleMountPath = "/etc/decoy-ca"
)

// ensureCABundle creates the CA bundle ConfigMap if missing. It never
// overwrites the data: service-ca or an administrator owns that.
func (r *DecoyPolicyReconciler) ensureCABundle(ctx context.Context, ns string) error {
	var cm corev1.ConfigMap
	err := r.Reader.Get(ctx, client.ObjectKey{Namespace: ns, Name: CABundleConfigMap}, &cm)
	if !apierrors.IsNotFound(err) {
		return err
	}
	err = r.Client.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Namespace: ns, Name: CABundleConfigMap,
		Labels:      map[string]string{managedByLabel: managedByValue},
		Annotations: map[string]string{"service.beta.openshift.io/inject-cabundle": "true"},
	}})
	if apierrors.IsAlreadyExists(err) {
		return nil
	}
	return err
}

// alertsConfig is the Falco configuration that sends every alert, as JSON,
// to the operator's receiver.
func (r *DecoyPolicyReconciler) alertsConfig() map[string]any {
	// keep_alive: one connection per Falco instance instead of a new one
	// per alert. New connections at a high rate collide on reused source
	// ports in connection tracking and some SYNs are lost; measured on kind,
	// keep-alive cut failed deliveries about 100-fold.
	httpOut := map[string]any{"enabled": true, "url": r.AlertReceiverURL, "keep_alive": true}
	if r.AlertReceiverCAFile != "" {
		httpOut["ca_cert"] = r.AlertReceiverCAFile
	} else {
		httpOut["insecure"] = true
	}
	return map[string]any{
		// Bounded: if the receiver cannot keep up, Falco drops and counts
		// alerts ("Outputs queue out of memory. Drop event and continue
		// on") instead of growing its memory without limit. The queue is
		// shared by all of the instance's outputs.
		"outputs_queue":                       map[string]any{"capacity": r.FalcoOutputsQueueCapacity},
		"json_output":                         true,
		"json_include_output_property":        true,
		"json_include_output_fields_property": true,
		"http_output":                         httpOut,
	}
}

// jsonValue converts rules into the plain JSON types an unstructured object
// holds, so desired and stored content compare equal.
func jsonValue(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	return out, json.Unmarshal(b, &out)
}

// syncRulesfiles writes the decoy rules into falco-operator Rulesfiles.
func (r *DecoyPolicyReconciler) syncRulesfiles(ctx context.Context, inv falco.Inventory) error {
	var errs []error
	for _, t := range r.rulesfileTargets() {
		if err := r.syncRulesfile(ctx, t, inv); err != nil {
			errs = append(errs, fmt.Errorf("rulesfile %s/%s: %w", t.namespace, t.name, err))
		}
		if r.AlertReceiverURL == "" {
			continue
		}
		if r.AlertReceiverCAFile != "" {
			if err := r.ensureCABundle(ctx, t.namespace); err != nil {
				errs = append(errs, fmt.Errorf("CA bundle in %s: %w", t.namespace, err))
			}
		}
		cfg, err := jsonValue(r.alertsConfig())
		if err != nil {
			return err
		}
		if err := r.ensureArtifact(ctx, ConfigGVK, t.namespace, AlertsConfigName, map[string]any{
			"config": cfg, "priority": int64(r.FalcoRulesfilePriority),
		}); err != nil {
			errs = append(errs, fmt.Errorf("config %s/%s: %w", t.namespace, AlertsConfigName, err))
		}
	}
	return errors.Join(errs...)
}

// ensureArtifact creates or updates a falco-operator artifact this operator
// manages, setting the given spec fields.
func (r *DecoyPolicyReconciler) ensureArtifact(ctx context.Context, gvk schema.GroupVersionKind, ns, name string, want map[string]any) error {
	cur := newArtifact(gvk, ns, name)
	err := r.Reader.Get(ctx, client.ObjectKeyFromObject(cur), cur)
	switch {
	case apierrors.IsNotFound(err):
		obj := newArtifact(gvk, ns, name)
		obj.SetLabels(map[string]string{managedByLabel: managedByValue})
		obj.Object["spec"] = want
		return r.Client.Create(ctx, obj)
	case err != nil:
		return err
	}
	if cur.GetLabels()[managedByLabel] != managedByValue {
		return errNotOurs
	}
	spec, _, _ := unstructured.NestedMap(cur.Object, "spec")
	if spec == nil {
		spec = map[string]any{}
	}
	changed := false
	for k, v := range want {
		if !equality.Semantic.DeepEqual(spec[k], v) {
			spec[k] = v
			changed = true
		}
	}
	if !changed {
		return nil
	}
	cur.Object["spec"] = spec
	return r.Client.Update(ctx, cur)
}

func (r *DecoyPolicyReconciler) syncRulesfile(ctx context.Context, t rulesfileTarget, inv falco.Inventory) error {
	rules, err := jsonValue(t.content(inv))
	if err != nil {
		return err
	}
	return r.ensureArtifact(ctx, RulesfileGVK, t.namespace, t.name, map[string]any{
		"inlineRules": rules, "priority": int64(r.FalcoRulesfilePriority),
	})
}

// alertsCondition summarises the Rulesfiles' status as reported by
// falco-operator. It returns nil when no Falco namespaces are configured.
func (r *DecoyPolicyReconciler) alertsCondition(ctx context.Context, generation int64, syncErr error) *metav1.Condition {
	targets := r.rulesfileTargets()
	if len(targets) == 0 {
		return nil
	}
	c := &metav1.Condition{
		Type:               AlertsCondition,
		Status:             metav1.ConditionTrue,
		Reason:             "Programmed",
		Message:            "Falco has loaded the decoy rules",
		ObservedGeneration: generation,
	}
	set := func(status metav1.ConditionStatus, reason, msg string) {
		// Keep the most severe state: False over Unknown over True.
		if c.Status == metav1.ConditionFalse || (c.Status == metav1.ConditionUnknown && status == metav1.ConditionTrue) {
			c.Message += "; " + msg
			return
		}
		c.Status, c.Reason, c.Message = status, reason, msg
	}

	if syncErr != nil {
		if meta.IsNoMatchError(syncErr) || strings.Contains(syncErr.Error(), "no matches for kind") {
			set(metav1.ConditionFalse, "FalcoOperatorNotInstalled", "the Rulesfile CRD (artifact.falcosecurity.dev) is not installed")
		} else {
			set(metav1.ConditionFalse, "SyncFailed", truncate(syncErr.Error(), 512))
		}
		return c
	}

	type artifact struct {
		gvk             schema.GroupVersionKind
		namespace, name string
	}
	var arts []artifact
	for _, t := range targets {
		arts = append(arts, artifact{RulesfileGVK, t.namespace, t.name})
		if r.AlertReceiverURL != "" {
			arts = append(arts, artifact{ConfigGVK, t.namespace, AlertsConfigName})
		}
	}
	for _, t := range arts {
		u := newArtifact(t.gvk, t.namespace, t.name)
		if err := r.Reader.Get(ctx, client.ObjectKeyFromObject(u), u); err != nil {
			set(metav1.ConditionUnknown, "RulesfilePending", fmt.Sprintf("%s/%s: %v", t.namespace, t.name, err))
			continue
		}
		conds := rulesfileConditions(u)
		where := t.gvk.Kind + " " + t.namespace + "/" + t.name
		if d, ok := conds["DependenciesSatisfied"]; ok && d.Status == metav1.ConditionFalse {
			set(metav1.ConditionFalse, "DependenciesNotSatisfied", where+": "+d.Message)
			continue
		}
		p, ok := conds["Programmed"]
		switch {
		case !ok:
			set(metav1.ConditionUnknown, "RulesfilePending", where+": falco-operator has not reported status yet")
		case p.Status == metav1.ConditionTrue:
			// fine
		default:
			set(metav1.ConditionFalse, "NotProgrammed", where+": "+p.Reason+": "+p.Message)
		}
	}
	return c
}

func rulesfileConditions(u *unstructured.Unstructured) map[string]metav1.Condition {
	out := map[string]metav1.Condition{}
	raw, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		t, _ := m["type"].(string)
		s, _ := m["status"].(string)
		reason, _ := m["reason"].(string)
		msg, _ := m["message"].(string)
		out[t] = metav1.Condition{Type: t, Status: metav1.ConditionStatus(s), Reason: reason, Message: msg}
	}
	return out
}
