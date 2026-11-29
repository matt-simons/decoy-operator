package alerts

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/decoy"
	"github.com/matt-simons/decoy-operator/internal/falco"
)

const jti = "5b1c3f0e-0000-4000-8000-000000000001"

// perPodFixture: the policy's decoy service account, a pod that mounts its
// own copy of the bait, and quarantine on (exact attribution only).
func perPodFixture(t *testing.T) (*fixture, *corev1.Pod) {
	t.Helper()
	f := newFixture(t)
	ctx := context.Background()
	var pol decoyv1.DecoyPolicy
	if err := f.c.Get(ctx, client.ObjectKey{Name: "argocd-deployer"}, &pol); err != nil {
		t.Fatal(err)
	}
	pol.Spec.ServiceAccount = &decoyv1.ServiceAccountDecoy{Name: "argocd-deployer",
		Baits: []decoyv1.Bait{{Name: "argocd-deployer-kubeconfig"}}}
	pol.Spec.PodInjection = &decoyv1.PodInjection{Mounts: []decoyv1.DecoyMount{{Name: "argocd-deployer-kubeconfig", MountPath: "/etc/argocd"}}}
	pol.Spec.Response = &decoyv1.ResponseSpec{Quarantine: &decoyv1.QuarantineSpec{Enabled: true}}
	if err := f.c.Update(ctx, &pol); err != nil {
		t.Fatal(err)
	}
	p := pod("shop", "api-5f6", "10.244.1.20", false, corev1.Volume{Name: "argocd-config",
		VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: decoy.PerPodSecretName("argocd-deployer-kubeconfig", jti)}}})
	p.UID = "api-uid"
	p.CreationTimestamp = metav1.NewTime(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	if err := f.c.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	f.r.Quarantine = &Quarantiner{Client: f.c, Reader: f.c, OperatorNamespace: "decoy-system"}
	f.r.OperatorNamespace = "decoy-system"
	return f, p
}

func TestStolenPerPodTokenNamesItsPod(t *testing.T) {
	f, p := perPodFixture(t)
	// Used from the attacker's own machine.
	a := credentialUsed("203.0.113.9")
	a.OutputFields[falco.CredentialIDJSONField] = "JTI=" + jti
	f.post(t, PathPrefix+token, a)

	inc := f.incidents(t)[0]
	if inc.Attribution != "outside-cluster" || inc.LeakedFrom != "shop/api-5f6" {
		t.Fatalf("incident %+v", inc)
	}
	if !strings.HasPrefix(inc.Response, "quarantined") {
		t.Fatalf("the pod the token was taken from wasn't quarantined: %q", inc.Response)
	}
	if f.getPod(t, "shop", p.Name).Labels[QuarantineLabel] != "true" {
		t.Fatal("not labelled")
	}
	var leaked bool
	for len(f.recorder.Events) > 0 {
		if e := <-f.recorder.Events; strings.Contains(e, "DecoyCredentialLeaked") && strings.Contains(e, "outside the cluster") {
			leaked = true
		}
	}
	if !leaked {
		t.Fatal("no DecoyCredentialLeaked event on the pod")
	}
}

// The record of issued tokens survives the pod: in the token's own
// shard, or in shard 0, where v0.1.0 kept every token.
func TestStolenTokenFromDeletedPod(t *testing.T) {
	for name, shard := range map[string]int{"own shard": decoy.IssuedShard(jti), "v0.1.0 record": 0} {
		t.Run(name, func(t *testing.T) {
			f, p := perPodFixture(t)
			ctx := context.Background()
			if err := f.c.Delete(ctx, p); err != nil {
				t.Fatal(err)
			}
			e, _ := json.Marshal(decoy.Issued{Namespace: "shop", Pod: "api-5f6", PodUID: "api-uid", Expires: time.Now().Add(time.Hour)})
			if err := f.c.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "decoy-system",
				Name: decoy.IssuedShardName("argocd-deployer", shard)}, Data: map[string]string{jti: string(e)}}); err != nil {
				t.Fatal(err)
			}
			a := credentialUsed("203.0.113.9")
			a.OutputFields[falco.CredentialIDJSONField] = "JTI=" + jti
			f.post(t, PathPrefix+token, a)
			inc := f.incidents(t)[0]
			if inc.LeakedFrom != "shop/api-5f6 (deleted)" || strings.HasPrefix(inc.Response, "quarantined") {
				t.Fatalf("incident %+v", inc)
			}
		})
	}
}

func TestSharedTokenHasNoLeakedFrom(t *testing.T) {
	f, _ := perPodFixture(t)
	a := credentialUsed("203.0.113.9")
	a.OutputFields[falco.CredentialIDJSONField] = "<NA>" // legacy Secret-based token
	f.post(t, PathPrefix+token, a)
	if inc := f.incidents(t)[0]; inc.LeakedFrom != "" || inc.Response != "" {
		t.Fatalf("incident %+v", inc)
	}
}
