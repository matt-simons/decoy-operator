package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/notify"
)

func evidenceFixture(t *testing.T, ec *decoyv1.EvidenceCapture) (*EvidenceReporter, client.Client, *events.FakeRecorder, *[]*notify.Evidence) {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(ec).WithStatusSubresource(ec).Build()
	rec := events.NewFakeRecorder(10)
	var sent []*notify.Evidence
	r := &EvidenceReporter{Client: c, Recorder: rec, PickupTimeout: 5 * time.Minute,
		Notify: func(e *notify.Evidence) { sent = append(sent, e) }}
	return r, c, rec, &sent
}

func capture(created time.Time) *decoyv1.EvidenceCapture {
	return &decoyv1.EvidenceCapture{
		ObjectMeta: metav1.ObjectMeta{Namespace: "decoy-system", Name: "web-1-6f1c2d3e", CreationTimestamp: metav1.NewTime(created)},
		Spec: decoyv1.EvidenceCaptureSpec{NodeName: "worker-1", Source: "ClusterBait/p",
			Pod: decoyv1.CapturedPod{Namespace: "shop", Name: "web-1", UID: "6f1c2d3e-x"}},
	}
}

func reconcileEC(t *testing.T, r *EvidenceReporter, c client.Client) (ctrl.Result, *decoyv1.EvidenceCapture) {
	t.Helper()
	key := client.ObjectKey{Namespace: "decoy-system", Name: "web-1-6f1c2d3e"}
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: key})
	if err != nil {
		t.Fatal(err)
	}
	var ec decoyv1.EvidenceCapture
	if err := c.Get(context.Background(), key, &ec); err != nil {
		t.Fatal(err)
	}
	return res, &ec
}

func TestEvidenceReporterPickupTimeout(t *testing.T) {
	created := time.Date(2026, 11, 28, 11, 0, 0, 0, time.UTC)
	r, c, rec, sent := evidenceFixture(t, capture(created))

	r.Now = func() time.Time { return created.Add(time.Minute) }
	res, ec := reconcileEC(t, r, c)
	if ec.Status.Phase != "" || res.RequeueAfter < 4*time.Minute {
		t.Fatalf("failed too early: %+v, %+v", ec.Status, res)
	}

	r.Now = func() time.Time { return created.Add(6 * time.Minute) }
	_, ec = reconcileEC(t, r, c)
	if ec.Status.Phase != decoyv1.CaptureFailed || !strings.Contains(ec.Status.Message, "node worker-1") {
		t.Fatalf("status %+v", ec.Status)
	}
	// The failure is then reported.
	_, ec = reconcileEC(t, r, c)
	if !ec.Status.Reported || len(*sent) != 1 || (*sent)[0].Phase != decoyv1.CaptureFailed {
		t.Fatalf("reported %v, sent %+v", ec.Status.Reported, *sent)
	}
	if e := <-rec.Events; !strings.Contains(e, "EvidenceCaptureFailed") {
		t.Fatalf("event %q", e)
	}
}

func TestEvidenceReporterReportsOnce(t *testing.T) {
	ec := capture(time.Now())
	ec.Status = decoyv1.EvidenceCaptureStatus{Phase: decoyv1.CaptureSucceeded,
		Location: "s3://evidence/c/shop/web-1/x.tar.gz", SHA256: "ab12", Size: 42}
	r, c, rec, sent := evidenceFixture(t, ec)
	reconcileEC(t, r, c)
	reconcileEC(t, r, c)
	if len(*sent) != 1 || (*sent)[0].Location != ec.Status.Location || (*sent)[0].SHA256 != "ab12" {
		t.Fatalf("sent %+v", *sent)
	}
	if e := <-rec.Events; !strings.Contains(e, "EvidenceCaptured") || !strings.Contains(e, "sha256 ab12") {
		t.Fatalf("event %q", e)
	}
	if len(rec.Events) != 0 {
		t.Fatal("reported twice")
	}
}
