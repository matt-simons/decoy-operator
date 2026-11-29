package webhook

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
)

// fixture is two baits planted in team-a's frontend pods: a decoy token
// (per-pod copies) and a supplied credential (one shared copy).
type fixture struct {
	baits  []decoyv1.ClusterBait
	plants []decoyv1.Plant
}

func newFixture() *fixture {
	placed := func(name, bait string, loc *decoyv1.PodLocation) decoyv1.Plant {
		return decoyv1.Plant{
			ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: name},
			Spec:       decoyv1.PlantSpec{BaitRef: decoyv1.BaitRef{Name: bait}, Pod: loc},
			Status: decoyv1.PlantStatus{
				Conditions: []metav1.Condition{{Type: catalog.ConditionAccepted, Status: metav1.ConditionTrue}},
				Objects:    []decoyv1.ObjectRef{{Kind: "Secret", Name: loc.SecretName, UID: name}},
			},
		}
	}
	frontend := metav1.LabelSelector{MatchLabels: map[string]string{"tier": "frontend"}}
	return &fixture{
		baits: []decoyv1.ClusterBait{
			{ObjectMeta: metav1.ObjectMeta{Name: "argocd-deployer"}, Spec: decoyv1.ClusterBaitSpec{
				KubernetesToken: &decoyv1.KubernetesTokenGenerator{ServiceAccount: decoyv1.DecoyServiceAccount{Name: "argocd-deployer"}}}},
			{ObjectMeta: metav1.ObjectMeta{Name: "backup-keys"}, Spec: decoyv1.ClusterBaitSpec{
				Supplied: &decoyv1.SuppliedGenerator{SecretName: "canary-aws"}}},
		},
		plants: []decoyv1.Plant{
			placed("web-argocd", "argocd-deployer", &decoyv1.PodLocation{Selector: frontend, MountPath: "/etc/argocd/",
				SecretName: "argocd-deployer-kubeconfig", VolumeName: "argocd-config"}),
			placed("web-keys", "backup-keys", &decoyv1.PodLocation{Selector: frontend, MountPath: "/etc/deploy", SecretName: "deploy-settings"}),
		},
	}
}

func (f *fixture) catalog() *catalog.Catalog {
	return catalog.New(slices.Clone(f.baits), slices.Clone(f.plants))
}

func pod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web", Labels: map[string]string{"tier": "frontend"}},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{{Name: "init", Image: "busybox"}},
			Containers: []corev1.Container{
				{Name: "app", Image: "nginx"},
				{Name: "sidecar", Image: "envoy"},
			},
		},
	}
}

func TestInjectMountsIntoMatchingPod(t *testing.T) {
	p := pod()
	if !Inject(p, "team-a", newFixture().catalog(), nil) {
		t.Fatal("expected injection")
	}
	if len(p.Spec.Volumes) != 2 {
		t.Fatalf("want 2 volumes, got %+v", p.Spec.Volumes)
	}
	sec := p.Spec.Volumes[0]
	if sec.Name != "argocd-config" || sec.Secret == nil || sec.Secret.SecretName != "argocd-deployer-kubeconfig" || !*sec.Secret.Optional {
		t.Fatalf("bad secret volume: %+v", sec)
	}
	keys := p.Spec.Volumes[1]
	if keys.Name != "deploy-settings" || keys.Secret == nil || keys.Secret.SecretName != "deploy-settings" || !*keys.Secret.Optional {
		t.Fatalf("bad supplied-bait volume: %+v", keys)
	}
	for _, c := range p.Spec.Containers {
		if len(c.VolumeMounts) != 2 || c.VolumeMounts[0].MountPath != "/etc/argocd" || !c.VolumeMounts[0].ReadOnly {
			t.Fatalf("container %s mounts: %+v", c.Name, c.VolumeMounts)
		}
	}
	if len(p.Spec.InitContainers[0].VolumeMounts) != 0 {
		t.Fatal("init containers must not get decoys")
	}
	// Running it again changes nothing.
	if Inject(p, "team-a", newFixture().catalog(), nil) {
		t.Fatal("second injection should be a no-op")
	}
}

func TestInjectSkips(t *testing.T) {
	cases := map[string]func(*corev1.Pod, *fixture) string{
		"labels do not match": func(p *corev1.Pod, _ *fixture) string {
			p.Labels = map[string]string{"tier": "backend"}
			return "team-a"
		},
		"namespace not planted": func(*corev1.Pod, *fixture) string { return "team-b" },
		"copy not created by operator (name conflict)": func(_ *corev1.Pod, f *fixture) string {
			for i := range f.plants {
				f.plants[i].Status.Objects = []decoyv1.ObjectRef{{Kind: "Secret", Name: "something-else", UID: "x"}}
			}
			return "team-a"
		},
		"bait being deleted": func(_ *corev1.Pod, f *fixture) string {
			now := metav1.Now()
			for i := range f.baits {
				f.baits[i].DeletionTimestamp = &now
			}
			return "team-a"
		},
		"plant not accepted": func(_ *corev1.Pod, f *fixture) string {
			for i := range f.plants {
				f.plants[i].Status.Conditions[0].Status = metav1.ConditionFalse
			}
			return "team-a"
		},
		"plants place Secrets, not pod mounts": func(_ *corev1.Pod, f *fixture) string {
			for i := range f.plants {
				f.plants[i].Spec.Secret = &decoyv1.ObjectLocation{Name: f.plants[i].Spec.Pod.SecretName}
				f.plants[i].Spec.Pod = nil
			}
			return "team-a"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p, f := pod(), newFixture()
			ns := mutate(p, f)
			if Inject(p, ns, f.catalog(), nil) || len(p.Spec.Volumes) != 0 {
				t.Fatalf("pod should be unchanged: %+v", p.Spec)
			}
		})
	}
}

func TestInjectAvoidsClashes(t *testing.T) {
	p := pod()
	p.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "own", MountPath: "/etc/argocd"}}
	p.Spec.Volumes = []corev1.Volume{{Name: "own"}, {Name: "deploy-settings"}}
	if !Inject(p, "team-a", newFixture().catalog(), nil) {
		t.Fatal("sidecar should still get the kubeconfig")
	}
	if len(p.Spec.Containers[0].VolumeMounts) != 1 {
		t.Fatalf("app container's own mount path must be left alone: %+v", p.Spec.Containers[0].VolumeMounts)
	}
	if got := p.Spec.Containers[1].VolumeMounts; len(got) != 1 || got[0].Name != "argocd-config" {
		t.Fatalf("sidecar mounts: %+v", got)
	}
	// The pod's own "deploy-settings" volume blocks that decoy entirely.
	if len(p.Spec.Volumes) != 3 {
		t.Fatalf("volumes: %+v", p.Spec.Volumes)
	}
}

func TestInjectNamedContainersOnly(t *testing.T) {
	p, f := pod(), newFixture()
	f.plants = f.plants[:1]
	f.plants[0].Spec.Pod.Containers = []string{"sidecar"}
	Inject(p, "team-a", f.catalog(), nil)
	if len(p.Spec.Containers[0].VolumeMounts) != 0 || len(p.Spec.Containers[1].VolumeMounts) != 1 {
		t.Fatalf("mounts: %+v", p.Spec.Containers)
	}
}

func handler(t *testing.T) *PodInjector {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)
	f := newFixture()
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(&f.baits[0], &f.baits[1], &f.plants[0], &f.plants[1]).Build()
	return &PodInjector{Client: c, Decoder: admission.NewDecoder(s), OperatorNamespace: "decoy-system"}
}

func request(t *testing.T, p *corev1.Pod, ns string, op admissionv1.Operation) admission.Request {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Operation: op, Namespace: ns,
		Object: runtime.RawExtension{Raw: raw},
	}}
}

func TestHandle(t *testing.T) {
	h := handler(t)
	ctx := context.Background()

	res := h.Handle(ctx, request(t, pod(), "team-a", admissionv1.Create))
	if !res.Allowed || len(res.Patches) == 0 {
		t.Fatalf("want an allowed patch, got %+v", res)
	}

	for name, req := range map[string]admission.Request{
		"update":        request(t, pod(), "team-a", admissionv1.Update),
		"operator ns":   request(t, pod(), "decoy-system", admissionv1.Create),
		"skip":          request(t, func() *corev1.Pod { p := pod(); p.Annotations = map[string]string{SkipAnnotation: "true"}; return p }(), "team-a", admissionv1.Create),
		"garbage input": {AdmissionRequest: admissionv1.AdmissionRequest{Operation: admissionv1.Create, Namespace: "team-a", Object: runtime.RawExtension{Raw: []byte("{not json")}}},
	} {
		res := h.Handle(ctx, req)
		if !res.Allowed || len(res.Patches) != 0 {
			t.Errorf("%s: want allowed without patches, got %+v", name, res)
		}
	}
}
