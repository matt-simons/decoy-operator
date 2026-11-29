package alerts

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

const testCID = "cri-o://0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// enableCapture turns on capture (and optionally quarantine) and adds a
// running pod with an emptyDir at /tmp and a read-only one at /cache.
func enableCapture(t *testing.T, f *fixture, quarantine bool) *corev1.Pod {
	t.Helper()
	ctx := context.Background()
	var pol decoyv1.ClusterBait
	if err := f.c.Get(ctx, client.ObjectKey{Name: "argocd-deployer"}, &pol); err != nil {
		t.Fatal(err)
	}
	pol.Spec.Response = &decoyv1.ResponseSpec{Capture: &decoyv1.CaptureSpec{Enabled: true}}
	if quarantine {
		pol.Spec.Response.Quarantine = &decoyv1.QuarantineSpec{Enabled: true}
	}
	if err := f.c.Update(ctx, &pol); err != nil {
		t.Fatal(err)
	}
	p := pod("shop", "web-1", "10.244.1.9", false, decoyVolume(),
		corev1.Volume{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		corev1.Volume{Name: "cache", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
	p.UID = "6f1c2d3e-aaaa-bbbb-cccc-1234567890ab"
	p.CreationTimestamp = metav1.NewTime(time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC))
	p.Spec.Containers[0].VolumeMounts = []corev1.VolumeMount{
		{Name: "tmp", MountPath: "/tmp"}, {Name: "cache", MountPath: "/cache", ReadOnly: true},
		{Name: "argocd-config", MountPath: "/etc/argocd"},
	}
	p.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name: "app", ContainerID: testCID, Image: "shop/web:1.2", ImageID: "shop/web@sha256:abc",
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
	}}
	if err := f.c.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	f.r.Evidence = &EvidenceRequester{Client: f.c, Reader: f.c, Namespace: "decoy-system"}
	if quarantine {
		f.r.Quarantine = &Quarantiner{Client: f.c, Reader: f.c, OperatorNamespace: "decoy-system"}
	}
	return p
}

func (f *fixture) captures(t *testing.T) []decoyv1.EvidenceCapture {
	t.Helper()
	var l decoyv1.EvidenceCaptureList
	if err := f.c.List(context.Background(), &l, client.InNamespace("decoy-system")); err != nil {
		t.Fatal(err)
	}
	return l.Items
}

func TestCaptureRequested(t *testing.T) {
	f := newFixture(t)
	p := enableCapture(t, f, true)
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.9"))

	inc := f.incidents(t)[0]
	want := "quarantined: NetworkPolicy; evidence capture requested: web-1-6f1c2d3e"
	if inc.Response != want {
		t.Fatalf("response %q, want %q", inc.Response, want)
	}
	ecs := f.captures(t)
	if len(ecs) != 1 {
		t.Fatalf("%d captures", len(ecs))
	}
	ec := ecs[0]
	if ec.Labels[decoyv1.NodeLabel] != "worker-1" || ec.Spec.NodeName != "worker-1" ||
		ec.Spec.Pod != (decoyv1.CapturedPod{Namespace: "shop", Name: "web-1", UID: string(p.UID)}) ||
		ec.Spec.Source != "ClusterBait/argocd-deployer" || ec.Spec.Incident != inc.ID || inc.ID == "" {
		t.Fatalf("capture %+v (incident %s)", ec, inc.ID)
	}
	c := ec.Spec.Containers
	if len(c) != 1 || c[0].ContainerID != testCID || c[0].ImageID != "shop/web@sha256:abc" ||
		strings.Join(c[0].WritableVolumes, ",") != "/tmp" {
		t.Fatalf("containers %+v: want only the writable emptyDir /tmp", c)
	}
}

func TestCaptureOnePerPod(t *testing.T) {
	f := newFixture(t)
	enableCapture(t, f, false)
	f.r.MergeWindow = time.Nanosecond // every alert is a new incident
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.9"))
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.9"))
	if n := len(f.incidents(t)); n != 2 {
		t.Fatalf("%d incidents, want 2", n)
	}
	if n := len(f.captures(t)); n != 1 {
		t.Fatalf("%d captures for one pod", n)
	}
}

func TestCaptureRefusedWithoutDecoyMounted(t *testing.T) {
	f := newFixture(t)
	p := enableCapture(t, f, false)
	// Same pod, but without the decoy: a forged alert must not make the
	// operator capture an arbitrary workload's files.
	if err := f.c.Delete(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	p.ResourceVersion = ""
	p.Spec.Volumes = p.Spec.Volumes[1:]
	p.Spec.Containers[0].VolumeMounts = p.Spec.Containers[0].VolumeMounts[:2]
	if err := f.c.Create(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	f.post(t, PathPrefix+token, credentialUsed("10.244.1.9"))
	if r := f.incidents(t)[0].Response; r != "no evidence captured: pod has no decoy mounted" {
		t.Fatalf("response %q", r)
	}
	if n := len(f.captures(t)); n != 0 {
		t.Fatalf("%d captures", n)
	}
}
