package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/platform"
)

const (
	// QuarantineLabel marks a quarantined pod. Remove it to release the pod.
	QuarantineLabel = "decoy.mattsimons.dev/quarantined"
	// QuarantineReasonAnnotation records why, and which labels were removed.
	QuarantineReasonAnnotation = "decoy.mattsimons.dev/quarantine"
	// IsolationPolicyName names the AdminNetworkPolicy, or the NetworkPolicy
	// in each namespace, that isolates quarantined pods.
	IsolationPolicyName = "decoy-quarantine"
)

// AdminNetworkPolicyGVK is the cluster-scoped policy API (OpenShift 4.14+
// with OVN-Kubernetes). Unlike NetworkPolicy, its Deny overrides every
// namespace NetworkPolicy that would otherwise allow traffic to the pod.
var AdminNetworkPolicyGVK = schema.GroupVersionKind{Group: "policy.networking.k8s.io", Version: "v1alpha1", Kind: "AdminNetworkPolicy"}

// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list;patch
// +kubebuilder:rbac:groups=apps,resources=replicasets,verbs=get
// +kubebuilder:rbac:groups=networking.k8s.io,resources=networkpolicies,verbs=get;create
// +kubebuilder:rbac:groups=policy.networking.k8s.io,resources=adminnetworkpolicies,verbs=get;create

// Quarantiner isolates compromised pods.
type Quarantiner struct {
	Client client.Client
	Reader client.Reader
	// UseAdminNetworkPolicy isolates with one cluster-wide
	// AdminNetworkPolicy instead of a NetworkPolicy per namespace.
	UseAdminNetworkPolicy bool
	// ANPPriority is the AdminNetworkPolicy priority (lower wins).
	ANPPriority int64
	// OperatorNamespace is never touched.
	OperatorNamespace string
}

// protectedNamespace reports namespaces whose pods automatic responses
// never act on: a mistake there could take down the platform.
func protectedNamespace(operatorNS, ns string) bool {
	return ns == operatorNS || platform.Protected(ns)
}

// eligiblePod returns the live pod an incident was traced to, if an
// automatic response (quarantine, evidence capture) may act on it.
// Otherwise it returns nil and why not, prefixed with refusal; or "" when
// the incident names no pod at all.
func eligiblePod(ctx context.Context, reader client.Reader, operatorNS string, baits []*catalog.Bait,
	inc decoyv1.Incident, includeInferred bool, refusal string) (*corev1.Pod, string, error) {
	switch inc.Attribution {
	case "falco", "pod-ip", "credential":
	case "node-decoy-mount":
		if !includeInferred {
			return nil, refusal + ": attribution is inferred (set includeInferred)", nil
		}
	default:
		return nil, "", nil
	}
	ns, name, ok := strings.Cut(inc.Pod, "/")
	if !ok || strings.HasPrefix(inc.Pod, "node/") {
		return nil, "", nil
	}
	if protectedNamespace(operatorNS, ns) {
		return nil, refusal + ": protected namespace " + ns, nil
	}

	var pod corev1.Pod
	if err := reader.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &pod); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, refusal + ": pod no longer exists", nil
		}
		return nil, "", err
	}
	if pod.Spec.HostNetwork {
		return nil, refusal + ": host-network pod", nil
	}
	// Re-check against the live pod: attribution may have used a cached
	// lookup, and pod IPs are reused.
	if !createdBy(&pod, inc.Time.Time) {
		return nil, refusal + ": pod was created after the alert", nil
	}
	if inc.Attribution == "pod-ip" && pod.Status.PodIP != inc.SourceIP {
		return nil, refusal + ": pod no longer has the source IP", nil
	}
	// Check for ourselves rather than trusting the alert: a forged alert
	// must not be able to make us act on an arbitrary workload.
	if !mountsDecoy(&pod, inc.Namespace, baits) {
		return nil, refusal + ": pod has no decoy mounted", nil
	}
	return &pod, "", nil
}

// quarantineFor returns the quarantine settings that apply to an incident,
// and the bait they come from: the first of the incident's baits with
// quarantine on.
func quarantineFor(baits []*catalog.Bait) (*decoyv1.QuarantineSpec, string) {
	for _, b := range baits {
		if r := b.Spec.Response; r != nil && r.Quarantine != nil && r.Quarantine.Enabled {
			return r.Quarantine, b.Name
		}
	}
	return nil, ""
}

// QuarantineReason is the QuarantineReasonAnnotation on a quarantined pod.
type QuarantineReason struct {
	Time           time.Time         `json:"time"`
	Rule           string            `json:"rule"`
	Bait           string            `json:"bait,omitempty"`
	Attribution    string            `json:"attribution,omitempty"`
	OriginalLabels map[string]string `json:"originalLabels,omitempty"`
}

// MaybeQuarantine applies the configured response to the incident's pod.
// It returns a description of what was done, or "" if nothing applied.
func (q *Quarantiner) MaybeQuarantine(ctx context.Context, baits []*catalog.Bait, inc decoyv1.Incident) (string, error) {
	spec, bait := quarantineFor(baits)
	if spec == nil {
		return "", nil
	}
	pod, refused, err := eligiblePod(ctx, q.Reader, q.OperatorNamespace, baits, inc, spec.IncludeInferred, "not quarantined")
	if pod == nil || err != nil {
		return refused, err
	}
	if pod.Labels[QuarantineLabel] == "true" {
		return "already quarantined", nil
	}

	// Isolate first, so the pod is cut off the moment the label lands.
	how := "NetworkPolicy"
	if q.UseAdminNetworkPolicy {
		how = "AdminNetworkPolicy"
		if err := q.ensureANP(ctx); err != nil {
			return "", fmt.Errorf("AdminNetworkPolicy: %w", err)
		}
	} else if err := q.ensureNetworkPolicy(ctx, pod.Namespace); err != nil {
		return "", fmt.Errorf("NetworkPolicy: %w", err)
	}

	detach := spec.Detach == nil || *spec.Detach
	labels := map[string]any{QuarantineLabel: "true"}
	detached := ""
	if detach {
		removed, rs, err := q.replicaSetSelectorKeys(ctx, pod)
		if err != nil {
			return "", err
		}
		for _, k := range removed {
			if k != QuarantineLabel {
				labels[k] = nil
			}
		}
		if rs != "" {
			detached = ", detached from ReplicaSet " + rs
		}
	}
	reason, _ := json.Marshal(QuarantineReason{
		Time: time.Now().UTC().Truncate(time.Second), Rule: inc.Rule, Bait: bait,
		Attribution: inc.Attribution, OriginalLabels: pod.Labels,
	})
	patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{
		"labels":      labels,
		"annotations": map[string]any{QuarantineReasonAnnotation: string(reason)},
	}})
	if err := q.Client.Patch(ctx, pod, client.RawPatch(types.MergePatchType, patch)); err != nil {
		return "", fmt.Errorf("label pod: %w", err)
	}
	return "quarantined: " + how + detached, nil
}

// replicaSetSelectorKeys returns the label keys the pod's ReplicaSet
// selects on. Removing them makes the ReplicaSet release the pod and start
// a replacement. Other owners (StatefulSet, DaemonSet, Job) are not
// detached: releasing their pods breaks identity or scheduling guarantees.
func (q *Quarantiner) replicaSetSelectorKeys(ctx context.Context, pod *corev1.Pod) ([]string, string, error) {
	ref := metav1.GetControllerOf(pod)
	if ref == nil || ref.Kind != "ReplicaSet" {
		return nil, "", nil
	}
	var rs appsv1.ReplicaSet
	if err := q.Reader.Get(ctx, types.NamespacedName{Namespace: pod.Namespace, Name: ref.Name}, &rs); err != nil {
		return nil, "", fmt.Errorf("get ReplicaSet %s: %w", ref.Name, err)
	}
	if rs.Spec.Selector == nil {
		return nil, rs.Name, nil
	}
	var keys []string
	for k := range rs.Spec.Selector.MatchLabels {
		keys = append(keys, k)
	}
	for _, e := range rs.Spec.Selector.MatchExpressions {
		keys = append(keys, e.Key)
	}
	return keys, rs.Name, nil
}

// ensureNetworkPolicy denies all traffic to and from quarantined pods in
// one namespace. NetworkPolicies only add permissions: another policy that
// allows traffic to the pod still applies. Detaching removes the pod's
// labels, which takes it out of most such policies, but a policy selecting
// all pods ({}) still lets traffic through. Use AdminNetworkPolicy where
// available.
func (q *Quarantiner) ensureNetworkPolicy(ctx context.Context, ns string) error {
	np := &networkingv1.NetworkPolicy{}
	err := q.Reader.Get(ctx, types.NamespacedName{Namespace: ns, Name: IsolationPolicyName}, np)
	if err == nil || !apierrors.IsNotFound(err) {
		return err
	}
	np = &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: IsolationPolicyName,
			Labels: map[string]string{"app.kubernetes.io/managed-by": "decoy-operator"}},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{QuarantineLabel: "true"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
		},
	}
	if err := q.Client.Create(ctx, np); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	return nil
}

// ensureANP creates the one cluster-wide AdminNetworkPolicy that denies all
// traffic to and from quarantined pods, overriding namespace policies.
func (q *Quarantiner) ensureANP(ctx context.Context) error {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(AdminNetworkPolicyGVK)
	err := q.Reader.Get(ctx, types.NamespacedName{Name: IsolationPolicyName}, u)
	if err == nil || !apierrors.IsNotFound(err) {
		return err
	}
	u = &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{
			"priority": q.ANPPriority,
			"subject": map[string]any{"pods": map[string]any{
				"namespaceSelector": map[string]any{},
				"podSelector":       map[string]any{"matchLabels": map[string]any{QuarantineLabel: "true"}},
			}},
			"ingress": []any{map[string]any{
				"name": "deny-all-ingress", "action": "Deny",
				"from": []any{map[string]any{"namespaces": map[string]any{}}},
			}},
			"egress": []any{map[string]any{
				"name": "deny-all-egress", "action": "Deny",
				"to": []any{
					map[string]any{"namespaces": map[string]any{}},
					map[string]any{"networks": []any{"0.0.0.0/0", "::/0"}},
				},
			}},
		},
	}}
	u.SetGroupVersionKind(AdminNetworkPolicyGVK)
	u.SetName(IsolationPolicyName)
	u.SetLabels(map[string]string{"app.kubernetes.io/managed-by": "decoy-operator"})
	if err := q.Client.Create(ctx, u); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	return nil
}
