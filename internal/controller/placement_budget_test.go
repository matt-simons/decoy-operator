package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

func budgetPolicy() *decoyv1.DecoyPolicy {
	return &decoyv1.DecoyPolicy{ObjectMeta: metav1.ObjectMeta{Name: "estate"}, Spec: decoyv1.DecoyPolicySpec{
		ServiceAccount: &decoyv1.ServiceAccountDecoy{Name: "argocd-deployer", Baits: []decoyv1.Bait{
			{Name: "argocd-deployer-kubeconfig"}, {Name: "argocd-deployer-token"}}},
		Secrets: []decoyv1.SecretDecoy{{Name: "prod-db-credentials"}},
	}}
}

func budgetNamespace(i int) string { return fmt.Sprintf("team-payments-service-%04d", i) }

// A realistic placement, as place() records it.
func realPlacement(ns string) decoyv1.Placement {
	uid := func(n int) string { return fmt.Sprintf("8f3a2c1e-5b1e-4c0d-8f3a-%012d", n) }
	return decoyv1.Placement{Namespace: ns, Username: "system:serviceaccount:" + ns + ":argocd-deployer",
		Objects: []decoyv1.ObjectRef{
			{Kind: "ServiceAccount", Name: "argocd-deployer", UID: uid(1)},
			{Kind: "Secret", Name: "argocd-deployer-token-7kq2m", UID: uid(2)},
			{Kind: "Secret", Name: "argocd-deployer-kubeconfig", UID: uid(3)},
			{Kind: "Secret", Name: "argocd-deployer-token", UID: uid(4)},
			{Kind: "Secret", Name: "prod-db-credentials", UID: uid(5)},
		}}
}

func TestPlacementBudget(t *testing.T) {
	pol := budgetPolicy()
	targets := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = budgetNamespace(i)
		}
		return out
	}

	// The estimate before anything is placed covers what is then recorded.
	if est, real := estimatePlacementBytes(pol, nil), func() int {
		b, _ := json.Marshal(realPlacement("x"))
		return len(b) - 2
	}(); est < real {
		t.Fatalf("estimate %d bytes a namespace, real placement %d", est, real)
	}

	t.Run("within the budget", func(t *testing.T) {
		got, msg := withinPlacementBudget(pol, targets(1000), nil)
		if msg != "" || len(got) != 1000 {
			t.Fatalf("placed %d, message %q", len(got), msg)
		}
	})

	t.Run("over the budget, nothing placed yet", func(t *testing.T) {
		got, msg := withinPlacementBudget(pol, targets(3000), nil)
		if len(got) != 0 || !strings.Contains(msg, "selects 3000 namespaces") || !strings.Contains(msg, "split") {
			t.Fatalf("placed %d, message %q", len(got), msg)
		}
	})

	t.Run("over the budget, keeps what is placed", func(t *testing.T) {
		old := map[string]decoyv1.Placement{}
		for i := 0; i < 900; i++ {
			old[budgetNamespace(i)] = realPlacement(budgetNamespace(i))
		}
		got, msg := withinPlacementBudget(pol, targets(3000), old)
		if len(got) != 900 || msg == "" {
			t.Fatalf("placed %d, message %q", len(got), msg)
		}
	})

	// The most a policy is allowed to record still fits in the inventory
	// ConfigMap and leaves the status room for incidents.
	t.Run("the largest allowed record fits", func(t *testing.T) {
		n := 0
		for {
			if _, msg := withinPlacementBudget(pol, targets(n+1), nil); msg != "" {
				break
			}
			n++
		}
		var placements []decoyv1.Placement
		for i := 0; i < n; i++ {
			placements = append(placements, realPlacement(budgetNamespace(i)))
		}
		b, _ := json.Marshal(inventory{Placements: placements})
		if len(b) > 1<<20-(64<<10) {
			t.Fatalf("%d namespaces make a %d-byte inventory", n, len(b))
		}
		t.Logf("%d namespaces: %d KiB", n, len(b)>>10)
	})
}

// The rules cover every policy's namespaces: a policy can't add
// namespaces once the rules for all of them would be over the limit,
// even if its own record is small.
func TestRulesBudget(t *testing.T) {
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)

	// Other policies, already watching many namespaces between them.
	var others []client.Object
	for p := 0; p < 5; p++ {
		o := budgetPolicy()
		o.Name = fmt.Sprintf("estate-%d", p)
		for i := 0; i < 1200; i++ {
			o.Status.Placements = append(o.Status.Placements, realPlacement(budgetNamespace(p*10000+i)))
		}
		others = append(others, o)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(others...).Build()
	r := &DecoyPolicyReconciler{Client: c, Reader: c}

	pol := budgetPolicy()
	newNamespaces := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("new-team-%04d", i)
		}
		return out
	}
	got, msg, err := r.withinBudgets(context.Background(), pol, newNamespaces(100), nil)
	if err != nil || msg != "" || len(got) != 100 {
		t.Fatalf("100 more namespaces: placed %d, message %q, %v", len(got), msg, err)
	}
	got, msg, err = r.withinBudgets(context.Background(), pol, newNamespaces(1400), nil)
	if err != nil || len(got) != 0 || !strings.Contains(msg, "decoy rules") {
		t.Fatalf("1400 more namespaces: placed %d, message %q, %v", len(got), msg, err)
	}
	// Namespaces it already watches stay; only new ones are refused.
	old := map[string]decoyv1.Placement{}
	for _, ns := range newNamespaces(100) {
		old[ns] = realPlacement(ns)
	}
	got, msg, _ = r.withinBudgets(context.Background(), pol, newNamespaces(1400), old)
	if len(got) != 100 || msg == "" {
		t.Fatalf("kept %d, message %q", len(got), msg)
	}
}
