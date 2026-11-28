package webhook

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

// fakeJWT is a token whose claims the operator reads (signature unchecked).
func fakeJWT(jti string) string {
	claims, _ := json.Marshal(map[string]any{"jti": jti, "exp": time.Now().Add(time.Hour).Unix()})
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
}

func minterFixture(t *testing.T, fail bool) (*Minter, client.Client, *int) {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	n := 0
	c := fake.NewClientBuilder().WithScheme(s).WithInterceptorFuncs(interceptor.Funcs{
		SubResourceCreate: func(ctx context.Context, c client.Client, sub string, obj client.Object, req client.Object, _ ...client.SubResourceCreateOption) error {
			if sub != "token" || obj.GetName() != "argocd-deployer" {
				t.Errorf("unexpected %s for %s", sub, obj.GetName())
			}
			if fail {
				return errors.New("forbidden by decoy-operator-token-guard")
			}
			n++
			req.(*authenticationv1.TokenRequest).Status.Token = fakeJWT("jti-" + string(rune('a'+n)))
			return nil
		},
	}).Build()
	return &Minter{Client: c, KubeconfigServer: "https://api.example:6443", Lifetime: 24 * time.Hour, Timeout: time.Second}, c, &n
}

func TestPerPodTokens(t *testing.T) {
	m, c, issued := minterFixture(t, false)
	ctx := context.Background()
	p := pod()
	ctrl := true
	p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-7d9", UID: "rs", Controller: &ctrl}}
	pol := policy()
	issue := func(pol *decoyv1.DecoyPolicy, b decoyv1.Bait) string {
		name, err := m.Issue(ctx, p, "team-a", pol, b)
		if err != nil {
			t.Fatal(err)
		}
		return name
	}
	if !Inject(p, "team-a", []decoyv1.DecoyPolicy{pol}, issue) {
		t.Fatal("not injected")
	}
	if *issued != 1 {
		t.Fatalf("%d tokens issued, want 1 (the ConfigMap bait stays shared)", *issued)
	}
	want := decoy.PerPodSecretName("argocd-deployer-kubeconfig", "jti-b")
	var vol corev1.Volume
	for _, v := range p.Spec.Volumes {
		if v.Name == "argocd-config" {
			vol = v
		}
	}
	if vol.Secret == nil || vol.Secret.SecretName != want {
		t.Fatalf("volume %+v, want Secret %s", vol, want)
	}
	var sec corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: want}, &sec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sec.Data["kubeconfig"]), fakeJWT("jti-b")) {
		t.Fatalf("Secret doesn't hold the pod's token: %s", sec.Data["kubeconfig"])
	}
	if len(sec.OwnerReferences) != 1 || sec.OwnerReferences[0].Name != "web-7d9" || *sec.OwnerReferences[0].BlockOwnerDeletion {
		t.Fatalf("owner %+v", sec.OwnerReferences)
	}

	// A second pod gets a different token and Secret.
	p2 := pod()
	Inject(p2, "team-a", []decoyv1.DecoyPolicy{pol}, issue)
	for _, v := range p2.Spec.Volumes {
		if v.Name == "argocd-config" && v.Secret.SecretName == want {
			t.Fatal("two pods share a token")
		}
	}

	// perPodTokens: false keeps the shared bait.
	f := false
	pol.Spec.PodInjection.PerPodTokens = &f
	p3 := pod()
	Inject(p3, "team-a", []decoyv1.DecoyPolicy{pol}, issue)
	if *issued != 2 {
		t.Fatalf("issued a token with perPodTokens: false")
	}
}

func TestPerPodFallsBackToSharedBait(t *testing.T) {
	m, _, _ := minterFixture(t, true)
	p := pod()
	issue := func(pol *decoyv1.DecoyPolicy, b decoyv1.Bait) string {
		name, _ := m.Issue(context.Background(), p, "team-a", pol, b)
		return name
	}
	if !Inject(p, "team-a", []decoyv1.DecoyPolicy{policy()}, issue) {
		t.Fatal("not injected")
	}
	for _, v := range p.Spec.Volumes {
		if v.Name == "argocd-config" && v.Secret.SecretName != "argocd-deployer-kubeconfig" {
			t.Fatalf("mounted %s, want the shared bait", v.Secret.SecretName)
		}
	}
}

func TestNoTokenIssuedWhenMountClashes(t *testing.T) {
	_, _, _ = minterFixture(t, false)
	p := pod()
	// The pod already uses the mount path in every container: no mount.
	for i := range p.Spec.Containers {
		p.Spec.Containers[i].VolumeMounts = []corev1.VolumeMount{{Name: "own", MountPath: "/etc/argocd"}}
	}
	called := 0
	Inject(p, "team-a", []decoyv1.DecoyPolicy{policy()}, func(*decoyv1.DecoyPolicy, decoyv1.Bait) string { called++; return "x" })
	if called != 0 {
		t.Fatalf("issued %d tokens for a pod that gets no mount", called)
	}
}

func TestParseTokenAndNames(t *testing.T) {
	c, err := decoy.ParseToken(fakeJWT("abc"))
	if err != nil || c.JTI != "abc" || c.CredentialID() != "JTI=abc" {
		t.Fatalf("%+v %v", c, err)
	}
	if jti, ok := decoy.JTIFromCredentialID("JTI=abc"); !ok || jti != "abc" {
		t.Fatal(jti, ok)
	}
	if n := decoy.PerPodSecretName("kc", "abc"); n != decoy.PerPodSecretName("kc", "abc") || n == decoy.PerPodSecretName("kc", "abd") || len(n) != len("kc")+9 {
		t.Fatalf("name %q", n)
	}
}
