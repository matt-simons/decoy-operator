package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

type memStore struct {
	objects  map[string][]byte
	failures int // fail this many puts first
}

func (m *memStore) Key(cluster, ns, pod, name string, t time.Time) string {
	return strings.Join([]string{cluster, ns, pod, name}, "/") + ".tar.gz"
}

func (m *memStore) Put(_ context.Context, key string, r io.Reader, size int64, sum string, _ map[string]string) (string, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	if m.failures > 0 {
		m.failures--
		return "", errors.New("503 slow down")
	}
	if int64(len(b)) != size {
		return "", errors.New("size mismatch")
	}
	if m.objects == nil {
		m.objects = map[string][]byte{}
	}
	m.objects[key] = b
	return "s3://evidence/" + key, nil
}

func collectorFixture(t *testing.T, ec *decoyv1.EvidenceCapture) (*Collector, client.Client, *memStore) {
	t.Helper()
	h, _ := fakeNode(t)
	s := runtime.NewScheme()
	_ = decoyv1.AddToScheme(s)
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(ec).WithStatusSubresource(ec).Build()
	store := &memStore{}
	return &Collector{Client: c, Node: "node-a", Host: h, Store: store, Cluster: "prod-1",
		Limits: Limits{MaxBytes: 1 << 20, MaxFileBytes: 1 << 20}, TempDir: t.TempDir(),
		Timeout: time.Minute, Version: "test", Log: logr.Discard()}, c, store
}

func newCapture() *decoyv1.EvidenceCapture {
	return &decoyv1.EvidenceCapture{ObjectMeta: metav1.ObjectMeta{Namespace: "decoy-system", Name: "web-1-6f1c2d3e"}, Spec: spec()}
}

func reconcile(t *testing.T, col *Collector, c client.Client) *decoyv1.EvidenceCapture {
	t.Helper()
	key := client.ObjectKey{Namespace: "decoy-system", Name: "web-1-6f1c2d3e"}
	if _, err := col.Reconcile(context.Background(), ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	var ec decoyv1.EvidenceCapture
	if err := c.Get(context.Background(), key, &ec); err != nil {
		t.Fatal(err)
	}
	return &ec
}

func TestCollectorCapturesAndUploads(t *testing.T) {
	col, c, store := collectorFixture(t, newCapture())
	store.failures = 1 // one transient upload failure is retried
	ec := reconcile(t, col, c)
	st := ec.Status
	if st.Phase != decoyv1.CaptureSucceeded || st.Attempts != 1 || st.StartTime == nil || st.CompletionTime == nil {
		t.Fatalf("status %+v", st)
	}
	key := "prod-1/shop/web-1/web-1-6f1c2d3e.tar.gz"
	b, ok := store.objects[key]
	if !ok || st.Location != "s3://evidence/"+key {
		t.Fatalf("stored %v at %s", ok, st.Location)
	}
	sum := sha256.Sum256(b)
	if st.SHA256 != hex.EncodeToString(sum[:]) || st.Size != int64(len(b)) {
		t.Fatalf("status hash %s size %d, stored object hash %x size %d", st.SHA256, st.Size, sum, len(b))
	}
	if _, ok := readArchive(t, b)["web/rootfs/usr/local/bin/implant"]; !ok {
		t.Fatal("archive lacks the implant")
	}
	if !strings.Contains(st.Message, "data") {
		t.Errorf("warnings not reported: %q", st.Message)
	}

	// Finished captures are left alone.
	if again := reconcile(t, col, c); again.Status.Attempts != 1 {
		t.Fatal("captured twice")
	}
}

func TestCollectorIgnoresOtherNodes(t *testing.T) {
	ec := newCapture()
	ec.Spec.NodeName = "node-b"
	col, c, _ := collectorFixture(t, ec)
	if got := reconcile(t, col, c); got.Status.Phase != "" {
		t.Fatalf("acted on another node's capture: %+v", got.Status)
	}
}

func TestCollectorGivesUpAfterRestarts(t *testing.T) {
	ec := newCapture()
	ec.Status = decoyv1.EvidenceCaptureStatus{Phase: decoyv1.CaptureRunning, Attempts: MaxAttempts}
	col, c, store := collectorFixture(t, ec)
	got := reconcile(t, col, c)
	if got.Status.Phase != decoyv1.CaptureFailed || len(store.objects) != 0 {
		t.Fatalf("status %+v", got.Status)
	}
}

func TestCollectorFailsWhenContainerGone(t *testing.T) {
	ec := newCapture()
	ec.Spec.Pod.UID = "11111111-2222-3333-4444-555555555555"
	col, c, _ := collectorFixture(t, ec)
	got := reconcile(t, col, c)
	if got.Status.Phase != decoyv1.CaptureFailed || !strings.Contains(got.Status.Message, "no processes") {
		t.Fatalf("status %+v", got.Status)
	}
}
