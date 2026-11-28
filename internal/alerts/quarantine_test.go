package alerts

import (
	"context"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// enableQuarantine turns on the response in the fixture's policy and adds a
// Deployment-style pod owned by a ReplicaSet.
func enableQuarantine(t *testing.T, f *fixture, q decoyv1.QuarantineSpec) *corev1.Pod {
	t.Helper()
	ctx := context.Background()
	var pol decoyv1.DecoyPolicy
	if err := f.c.Get(ctx, client.ObjectKey{Name: "argocd-deployer"}, &pol); err != nil {
		t.Fatal(err)
	}
	pol.Spec.Response = &decoyv1.ResponseSpec{Quarantine: &q}
	if err := f.c.Update(ctx, &pol); err != nil {
		t.Fatal(err)
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web-6f8"},
		Spec: appsv1.ReplicaSetSpec{Selector: &metav1.LabelSelector{
			MatchLabels: map[string]string{"app": "web", "pod-template-hash": "6f8"},
		}},
	}
	p := pod("shop", "web-6f8-x2k", "10.244.1.9", false, decoyVolume())
	p.Labels = map[string]string{"app": "web", "pod-template-hash": "6f8", "tier": "frontend"}
	p.CreationTimestamp = metav1.NewTime(time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC))
	ctrl := true
	p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-6f8", UID: "rs-uid", Controller: &ctrl}}
	for _, o := range []client.Object{rs, p} {
		if err := f.c.Create(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	f.r.Quarantine = &Quarantiner{Client: f.c, Reader: f.c, OperatorNamespace: "decoy-system", ANPPriority: 1}
	return p
}

func (f *fixture) getPod(t *testing.T, ns, name string) *corev1.Pod {
	t.Helper()
	var p corev1.Pod
	if err := f.c.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestQuarantineIsolatesAndDetaches(t *testing.T) {
	f := newFixture(t)
	p := enableQuarantine(t, f, decoyv1.QuarantineSpec{Enabled: true})
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.9"))

	inc := f.incidents(t)[0]
	if inc.Response != "quarantined: NetworkPolicy, detached from ReplicaSet web-6f8" {
		t.Fatalf("response %q", inc.Response)
	}
	got := f.getPod(t, "shop", p.Name)
	if got.Labels[QuarantineLabel] != "true" || got.Labels["app"] != "" || got.Labels["pod-template-hash"] != "" || got.Labels["tier"] != "frontend" {
		t.Fatalf("labels %v", got.Labels)
	}
	if !strings.Contains(got.Annotations[QuarantineReasonAnnotation], `"app":"web"`) {
		t.Fatalf("original labels not recorded: %v", got.Annotations)
	}
	var np networkingv1.NetworkPolicy
	if err := f.c.Get(context.Background(), client.ObjectKey{Namespace: "shop", Name: IsolationPolicyName}, &np); err != nil {
		t.Fatal(err)
	}
	if np.Spec.PodSelector.MatchLabels[QuarantineLabel] != "true" || len(np.Spec.PolicyTypes) != 2 || len(np.Spec.Ingress)+len(np.Spec.Egress) != 0 {
		t.Fatalf("not a deny-all policy: %+v", np.Spec)
	}
	var sawQuarantineEvent bool
	for len(f.recorder.Events) > 0 {
		if strings.Contains(<-f.recorder.Events, "DecoyQuarantined") {
			sawQuarantineEvent = true
		}
	}
	if !sawQuarantineEvent {
		t.Fatal("no DecoyQuarantined event")
	}

	// A repeat is merged into the incident; nothing is done twice.
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.9"))
	if inc := f.incidents(t); len(inc) != 1 || inc[0].Count != 2 || !strings.HasPrefix(inc[0].Response, "quarantined") {
		t.Fatalf("after repeat: %+v", inc)
	}
}

func TestQuarantineWithAdminNetworkPolicy(t *testing.T) {
	f := newFixture(t)
	enableQuarantine(t, f, decoyv1.QuarantineSpec{Enabled: true})
	f.r.Quarantine.UseAdminNetworkPolicy = true
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.9"))
	if r := f.incidents(t)[0].Response; !strings.HasPrefix(r, "quarantined: AdminNetworkPolicy") {
		t.Fatalf("response %q", r)
	}
	anp := &unstructured.Unstructured{}
	anp.SetGroupVersionKind(AdminNetworkPolicyGVK)
	if err := f.c.Get(context.Background(), client.ObjectKey{Name: IsolationPolicyName}, anp); err != nil {
		t.Fatal(err)
	}
	action, _, _ := unstructured.NestedSlice(anp.Object, "spec", "egress")
	if len(action) != 1 || action[0].(map[string]any)["action"] != "Deny" {
		t.Fatalf("egress: %v", action)
	}
	var np networkingv1.NetworkPolicy
	if err := f.c.Get(context.Background(), client.ObjectKey{Namespace: "shop", Name: IsolationPolicyName}, &np); !apierrors.IsNotFound(err) {
		t.Fatal("NetworkPolicy should not be used with AdminNetworkPolicy")
	}
}

func TestQuarantineDoesNothingWhen(t *testing.T) {
	cases := map[string]struct {
		spec     decoyv1.QuarantineSpec
		ip       string
		mutate   func(*testing.T, *fixture, *corev1.Pod)
		response string
	}{
		"disabled":              {spec: decoyv1.QuarantineSpec{}, ip: "10.244.1.9", response: ""},
		"pod has no decoy":      {spec: decoyv1.QuarantineSpec{Enabled: true}, ip: "10.244.1.8", response: "not quarantined: pod has no decoy mounted"},
		"inferred, not allowed": {spec: decoyv1.QuarantineSpec{Enabled: true}, ip: "10.0.0.5", response: "not quarantined: attribution is inferred (set includeInferred)"},
		"outside cluster":       {spec: decoyv1.QuarantineSpec{Enabled: true}, ip: "203.0.113.9", response: ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			p := enableQuarantine(t, f, c.spec)
			if name == "inferred, not allowed" {
				// Make the ReplicaSet pod the only decoy pod on the node.
				f.c.Delete(context.Background(), pod("shop", "web-7d9", "", false))
			}
			f.post(t, PathPrefix+token, credentialUsed(c.ip))
			if got := f.incidents(t)[0].Response; got != c.response {
				t.Fatalf("response %q, want %q", got, c.response)
			}
			if f.getPod(t, "shop", p.Name).Labels[QuarantineLabel] != "" {
				t.Fatal("pod was quarantined")
			}
		})
	}
}

func TestQuarantineInferredWhenAllowedAndNoDetach(t *testing.T) {
	f := newFixture(t)
	no := false
	p := enableQuarantine(t, f, decoyv1.QuarantineSpec{Enabled: true, IncludeInferred: true, Detach: &no})
	f.c.Delete(context.Background(), pod("shop", "web-7d9", "", false))
	f.post(t, PathPrefix+token, credentialUsed("10.0.0.5")) // node IP
	inc := f.incidents(t)[0]
	if inc.Attribution != "node-decoy-mount" || inc.Response != "quarantined: NetworkPolicy" {
		t.Fatalf("got %+v", inc)
	}
	if got := f.getPod(t, "shop", p.Name); got.Labels["app"] != "web" || got.Labels[QuarantineLabel] != "true" {
		t.Fatalf("labels %v", got.Labels)
	}
}

func TestQuarantineSkipsPodThatReusedTheIP(t *testing.T) {
	f := newFixture(t)
	p := enableQuarantine(t, f, decoyv1.QuarantineSpec{Enabled: true})
	// The alert is from before this pod existed: its IP was reused.
	if cur := f.getPod(t, "shop", p.Name); cur.CreationTimestamp.Hour() != 11 {
		t.Fatalf("fixture pod creation time not set: %v", cur.CreationTimestamp)
	}
	a := credentialUsed("10.244.1.9")
	a.Time = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	f.post(t, PathPrefix+token, a)
	inc := f.incidents(t)[0]
	if inc.Pod == "shop/web-6f8-x2k" || strings.HasPrefix(inc.Response, "quarantined") {
		t.Fatalf("blamed a pod created after the alert: %+v", inc)
	}
	if f.getPod(t, "shop", p.Name).Labels[QuarantineLabel] != "" {
		t.Fatal("pod was quarantined")
	}
}

func TestQuarantineNeverTouchesPlatformOrHostNetwork(t *testing.T) {
	for _, ns := range []string{"openshift-ingress", "kube-system", "default", "decoy-system"} {
		if !protectedNamespace("decoy-system", ns) {
			t.Errorf("%s should be protected", ns)
		}
	}
	if protectedNamespace("decoy-system", "shop") {
		t.Error("shop should not be protected")
	}
}
