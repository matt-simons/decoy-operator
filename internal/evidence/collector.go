package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// MaxAttempts bounds retries of a capture the collector was restarted in
// the middle of, so a capture that crashes the collector can't loop.
const MaxAttempts = 3

// Store keeps archives.
type Store interface {
	Key(cluster, namespace, pod, name string, t time.Time) string
	Put(ctx context.Context, key string, r io.Reader, size int64, sha256 string, meta map[string]string) (string, error)
}

// Collector runs on every node and carries out the EvidenceCaptures for
// pods on its node. It needs no access to pods or Secrets: everything it
// needs is in the EvidenceCapture, and what it captures it reads from the
// node.
type Collector struct {
	Client  client.Client
	Node    string
	Host    Host
	Store   Store
	Limits  Limits
	TempDir string
	Cluster string
	Version string
	// Timeout bounds one capture, upload included.
	Timeout time.Duration
	Log     logr.Logger
}

// Reconcile captures, uploads and reports.
func (c *Collector) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var ec decoyv1.EvidenceCapture
	if err := c.Client.Get(ctx, req.NamespacedName, &ec); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if ec.Spec.NodeName != c.Node {
		return ctrl.Result{}, nil
	}
	switch ec.Status.Phase {
	case decoyv1.CaptureSucceeded, decoyv1.CaptureFailed:
		return ctrl.Result{}, nil
	case decoyv1.CaptureRunning:
		if ec.Status.Attempts >= MaxAttempts {
			return ctrl.Result{}, c.finish(ctx, &ec, func(s *decoyv1.EvidenceCaptureStatus) {
				s.Phase = decoyv1.CaptureFailed
				s.Message = fmt.Sprintf("the collector stopped during the capture %d times; giving up", ec.Status.Attempts)
			})
		}
	}

	// Claim it. A conflict means someone else changed it: look again.
	now := metav1.Now()
	ec.Status.Phase = decoyv1.CaptureRunning
	ec.Status.Attempts++
	if ec.Status.StartTime == nil {
		ec.Status.StartTime = &now
	}
	if err := c.Client.Status().Update(ctx, &ec); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		return ctrl.Result{}, err
	}
	log := c.Log.WithValues("capture", ec.Name, "pod", ec.Spec.Pod.Namespace+"/"+ec.Spec.Pod.Name)
	log.Info("capturing evidence", "attempt", ec.Status.Attempts)

	res, err := c.run(ctx, &ec)
	if err != nil {
		log.Error(err, "capture failed")
		return ctrl.Result{}, c.finish(ctx, &ec, func(s *decoyv1.EvidenceCaptureStatus) {
			s.Phase, s.Message = decoyv1.CaptureFailed, err.Error()
		})
	}
	log.Info("evidence captured", "location", res.Location, "sha256", res.SHA256, "size", res.Size,
		"files", res.Files, "truncated", res.Truncated)
	return ctrl.Result{}, c.finish(ctx, &ec, func(s *decoyv1.EvidenceCaptureStatus) {
		s.Phase = decoyv1.CaptureSucceeded
		s.Location, s.SHA256, s.Size, s.Files, s.Truncated = res.Location, res.SHA256, res.Size, res.Files, res.Truncated
		s.Message = res.Message
	})
}

type result struct {
	Location, SHA256, Message string
	Size                      int64
	Files                     int32
	Truncated                 bool
}

func (c *Collector) run(ctx context.Context, ec *decoyv1.EvidenceCapture) (*result, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	f, err := os.CreateTemp(c.TempDir, "capture-*.tar.gz")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()

	h := sha256.New()
	m, err := c.Host.Capture(ctx, ec.Name, ec.Spec, c.Limits, c.Version, io.MultiWriter(f, h))
	if err != nil {
		return nil, err
	}
	size, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, err
	}
	sum := hex.EncodeToString(h.Sum(nil))

	key := c.Store.Key(c.Cluster, ec.Spec.Pod.Namespace, ec.Spec.Pod.Name, ec.Name, m.Started)
	meta := map[string]string{"capture": ec.Name, "pod-uid": ec.Spec.Pod.UID, "node": c.Node}
	var loc string
	err = retry.OnError(retry.DefaultBackoff, func(error) bool { return ctx.Err() == nil }, func() error {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		loc, err = c.Store.Put(ctx, key, f, size, sum, meta)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("upload: %w", err)
	}

	msg := strings.Join(m.Warnings, "; ")
	if len(msg) > 2000 {
		msg = msg[:2000] + "... (see manifest.json)"
	}
	return &result{Location: loc, SHA256: sum, Size: size, Files: int32(m.Files), Truncated: m.Truncated, Message: msg}, nil
}

// finish records the outcome, retrying on conflicts against a fresh copy.
func (c *Collector) finish(ctx context.Context, ec *decoyv1.EvidenceCapture, set func(*decoyv1.EvidenceCaptureStatus)) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cur decoyv1.EvidenceCapture
		if err := c.Client.Get(ctx, client.ObjectKeyFromObject(ec), &cur); err != nil {
			return err
		}
		if cur.Status.Phase == decoyv1.CaptureSucceeded || cur.Status.Phase == decoyv1.CaptureFailed {
			return nil
		}
		set(&cur.Status)
		now := metav1.Now()
		cur.Status.CompletionTime = &now
		return c.Client.Status().Update(ctx, &cur)
	})
}

// SetupWithManager watches this node's captures, one at a time: a capture
// reads a lot from disk, and the node's workloads come first.
func (c *Collector) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&decoyv1.EvidenceCapture{}).
		Named("evidence-collector").
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Complete(c)
}
