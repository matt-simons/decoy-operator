package webhook

import (
	"context"
	"encoding/json"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

func policy() decoyv1.DecoyPolicy {
	return decoyv1.DecoyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "p"},
		Spec: decoyv1.DecoyPolicySpec{
			Namespaces: []string{"team-a"},
			ServiceAccount: &decoyv1.ServiceAccountDecoy{
				Name: "argocd-deployer",
				Baits: []decoyv1.Bait{
					{Name: "argocd-deployer-kubeconfig", Kind: decoyv1.BaitKindSecret},
					{Name: "deploy-settings", Kind: decoyv1.BaitKindConfigMap},
				},
			},
			PodInjection: &decoyv1.PodInjection{
				PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tier": "frontend"}},
				Mounts: []decoyv1.DecoyMount{
					{Name: "argocd-deployer-kubeconfig", MountPath: "/etc/argocd/", VolumeName: "argocd-config"},
					{Name: "deploy-settings", MountPath: "/etc/deploy"},
				},
			},
		},
		Status: decoyv1.DecoyPolicyStatus{Placements: []decoyv1.Placement{{
			Namespace: "team-a",
			Objects: []decoyv1.ObjectRef{
				{Kind: "Secret", Name: "argocd-deployer-kubeconfig", UID: "1"},
				{Kind: "ConfigMap", Name: "deploy-settings", UID: "2"},
			},
		}}},
	}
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
	if !Inject(p, "team-a", []decoyv1.DecoyPolicy{policy()}, nil) {
		t.Fatal("expected injection")
	}
	if len(p.Spec.Volumes) != 2 {
		t.Fatalf("want 2 volumes, got %+v", p.Spec.Volumes)
	}
	sec := p.Spec.Volumes[0]
	if sec.Name != "argocd-config" || sec.Secret == nil || sec.Secret.SecretName != "argocd-deployer-kubeconfig" || !*sec.Secret.Optional {
		t.Fatalf("bad secret volume: %+v", sec)
	}
	cm := p.Spec.Volumes[1]
	if cm.Name != "deploy-settings" || cm.ConfigMap == nil || cm.ConfigMap.Name != "deploy-settings" || !*cm.ConfigMap.Optional {
		t.Fatalf("bad configmap volume: %+v", cm)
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
	if Inject(p, "team-a", []decoyv1.DecoyPolicy{policy()}, nil) {
		t.Fatal("second injection should be a no-op")
	}
}

func TestInjectSkips(t *testing.T) {
	cases := map[string]func(*corev1.Pod, *decoyv1.DecoyPolicy) string{
		"labels do not match": func(p *corev1.Pod, _ *decoyv1.DecoyPolicy) string {
			p.Labels = map[string]string{"tier": "backend"}
			return "team-a"
		},
		"namespace not placed": func(*corev1.Pod, *decoyv1.DecoyPolicy) string { return "team-b" },
		"bait not created by operator (name conflict)": func(_ *corev1.Pod, pol *decoyv1.DecoyPolicy) string {
			pol.Status.Placements[0].Objects = nil
			return "team-a"
		},
		"policy being deleted": func(_ *corev1.Pod, pol *decoyv1.DecoyPolicy) string {
			now := metav1.Now()
			pol.DeletionTimestamp = &now
			return "team-a"
		},
		"no podInjection": func(_ *corev1.Pod, pol *decoyv1.DecoyPolicy) string {
			pol.Spec.PodInjection = nil
			return "team-a"
		},
		"unknown mount name": func(_ *corev1.Pod, pol *decoyv1.DecoyPolicy) string {
			pol.Spec.PodInjection.Mounts = []decoyv1.DecoyMount{{Name: "nope", MountPath: "/x"}}
			return "team-a"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p, pol := pod(), policy()
			ns := mutate(p, &pol)
			if Inject(p, ns, []decoyv1.DecoyPolicy{pol}, nil) || len(p.Spec.Volumes) != 0 {
				t.Fatalf("pod should be unchanged: %+v", p.Spec)
			}
		})
	}
}

func TestInjectAvoidsClashes(t *testing.T) {
	p := pod()
	p.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{{Name: "own", MountPath: "/etc/argocd"}}
	p.Spec.Volumes = []corev1.Volume{{Name: "own"}, {Name: "deploy-settings"}}
	pol := policy()
	if !Inject(p, "team-a", []decoyv1.DecoyPolicy{pol}, nil) {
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
	p, pol := pod(), policy()
	pol.Spec.PodInjection.Mounts = pol.Spec.PodInjection.Mounts[:1]
	pol.Spec.PodInjection.Mounts[0].Containers = []string{"sidecar"}
	Inject(p, "team-a", []decoyv1.DecoyPolicy{pol}, nil)
	if len(p.Spec.Containers[0].VolumeMounts) != 0 || len(p.Spec.Containers[1].VolumeMounts) != 1 {
		t.Fatalf("mounts: %+v", p.Spec.Containers)
	}
}

func handler(t *testing.T) *PodInjector {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)
	pol := policy()
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(&pol).WithStatusSubresource(&pol).Build()
	// WithObjects drops status for status-subresource types; set it again.
	if err := c.Status().Update(context.Background(), &pol); err != nil {
		t.Fatal(err)
	}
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
