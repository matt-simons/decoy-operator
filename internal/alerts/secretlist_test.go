package alerts

import (
	"context"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/falco"
)

func secretsListed(ns, ip string) Alert {
	return Alert{
		Rule: falco.RuleSecretsListed, Priority: "Warning", Time: time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC),
		OutputFields: map[string]any{
			"ka.user.name":          "system:serviceaccount:shop:web",
			"ka.verb":               "list",
			"ka.target.namespace":   ns,
			"ka.target.resource":    "secrets",
			falco.SourceIPJSONField: ip,
		},
	}
}

func TestSecretListTracedAndRecorded(t *testing.T) {
	f := newFixture(t)
	if w := f.post(t, PathPrefix+token, secretsListed("shop", "10.244.1.8")); w.Code != 202 {
		t.Fatalf("HTTP %d: the receiver didn't accept the rule", w.Code)
	}
	inc := f.incidents(t)
	if len(inc) != 1 || inc[0].Rule != falco.RuleSecretsListed || inc[0].Pod != "shop/worker-55b" ||
		inc[0].Attribution != "pod-ip" || inc[0].Detail != "list secrets in shop" {
		t.Fatalf("incidents %+v", inc)
	}
}

func TestClusterWideSecretListOnlyWhenAsked(t *testing.T) {
	f := newFixture(t)
	f.post(t, PathPrefix+token, secretsListed("", "10.244.1.8"))
	if n := len(f.incidents(t)); n != 0 {
		t.Fatalf("%d incidents for a cluster-wide list nobody asked for", n)
	}

	var pol decoyv1.DecoyPolicy
	if err := f.c.Get(context.Background(), client.ObjectKey{Name: "argocd-deployer"}, &pol); err != nil {
		t.Fatal(err)
	}
	pol.Spec.SecretListAlert = &decoyv1.SecretListAlert{ClusterWide: true}
	if err := f.c.Update(context.Background(), &pol); err != nil {
		t.Fatal(err)
	}
	a := secretsListed("", "10.244.1.8")
	a.OutputFields["ka.user.name"] = "system:serviceaccount:shop:other" // not merged with the first
	if w := f.post(t, PathPrefix+token, a); w.Code != 202 {
		t.Fatalf("HTTP %d", w.Code)
	}
	inc := f.incidents(t)
	if len(inc) != 1 || inc[0].Detail != "list secrets in all namespaces" {
		t.Fatalf("incidents %+v", inc)
	}
}

// Behind node SNAT a list from the node's IP must not be pinned on the pod
// that happens to have the decoy mounted there: the lister used its own
// identity, not the decoy.
func TestSecretListFromNodeIPIsNotInferred(t *testing.T) {
	f := newFixture(t)
	var pol decoyv1.DecoyPolicy
	if err := f.c.Get(context.Background(), client.ObjectKey{Name: "argocd-deployer"}, &pol); err != nil {
		t.Fatal(err)
	}
	pol.Spec.Response = &decoyv1.ResponseSpec{Quarantine: &decoyv1.QuarantineSpec{Enabled: true, IncludeInferred: true}}
	if err := f.c.Update(context.Background(), &pol); err != nil {
		t.Fatal(err)
	}
	f.r.Quarantine = &Quarantiner{Client: f.c, Reader: f.c, OperatorNamespace: "decoy-system"}
	f.post(t, PathPrefix+token, secretsListed("shop", "10.0.0.5")) // worker-1's IP
	inc := f.incidents(t)[0]
	if inc.Attribution == "node-decoy-mount" || inc.Pod == "shop/web-7d9" || inc.Response != "" {
		t.Fatalf("list pinned on the decoy-mounted pod: %+v", inc)
	}
}
