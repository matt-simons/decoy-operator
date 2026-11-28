package controller

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/notify"
)

// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=evidencecaptures/status,verbs=get;update;patch

var evidenceCaptures = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "decoy_evidence_captures_total",
	Help: "Finished evidence captures by phase (Succeeded, Failed).",
}, []string{"phase"})

func init() { metrics.Registry.MustRegister(evidenceCaptures) }

// EvidenceReporter reports finished evidence captures (notification,
// Event, metric), and fails captures that no collector picks up.
type EvidenceReporter struct {
	Client   client.Client
	Recorder events.EventRecorder
	// Notify, if set, sends the result.
	Notify func(*notify.Evidence)
	// PickupTimeout fails a capture no collector has started by then.
	PickupTimeout time.Duration
	Log           logr.Logger
	Now           func() time.Time
}

// Reconcile handles one EvidenceCapture.
func (r *EvidenceReporter) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var ec decoyv1.EvidenceCapture
	if err := r.Client.Get(ctx, req.NamespacedName, &ec); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}

	switch ec.Status.Phase {
	case "", decoyv1.CapturePending:
		waited := now().Sub(ec.CreationTimestamp.Time)
		if waited < r.PickupTimeout {
			return ctrl.Result{RequeueAfter: r.PickupTimeout - waited + time.Second}, nil
		}
		ec.Status.Phase = decoyv1.CaptureFailed
		ec.Status.Message = fmt.Sprintf("no collector started the capture within %s: is the collector installed and running on node %s?",
			r.PickupTimeout, ec.Spec.NodeName)
		t := metav1.NewTime(now())
		ec.Status.CompletionTime = &t
		if err := r.Client.Status().Update(ctx, &ec); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: time.Second}, nil // a collector just picked it up
			}
			return ctrl.Result{}, err
		}
		return ctrl.Result{}, nil // the update triggers the report
	case decoyv1.CaptureSucceeded, decoyv1.CaptureFailed:
		if ec.Status.Reported {
			return ctrl.Result{}, nil
		}
	default:
		return ctrl.Result{}, nil // running
	}

	// Report, then mark it reported: at least once. If marking fails, the
	// next attempt reports again.
	evidenceCaptures.WithLabelValues(ec.Status.Phase).Inc()
	pod := &corev1.ObjectReference{Kind: "Pod", APIVersion: "v1", Namespace: ec.Spec.Pod.Namespace, Name: ec.Spec.Pod.Name, UID: types.UID(ec.Spec.Pod.UID)}
	if ec.Status.Phase == decoyv1.CaptureSucceeded {
		r.Log.Info("evidence captured", "capture", ec.Name, "location", ec.Status.Location, "sha256", ec.Status.SHA256)
		note := fmt.Sprintf("Evidence captured to %s (sha256 %s, %d bytes)", ec.Status.Location, ec.Status.SHA256, ec.Status.Size)
		r.Recorder.Eventf(&ec, pod, corev1.EventTypeNormal, "EvidenceCaptured", "Capture", "%s", note)
	} else {
		r.Log.Info("evidence capture failed", "capture", ec.Name, "message", ec.Status.Message)
		r.Recorder.Eventf(&ec, pod, corev1.EventTypeWarning, "EvidenceCaptureFailed", "Capture", "%s", truncate(ec.Status.Message, 900))
	}
	if r.Notify != nil {
		r.Notify(notify.EvidenceOf(&ec))
	}
	ec.Status.Reported = true
	if err := r.Client.Status().Update(ctx, &ec); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{}, nil
}

// SetupWithManager watches EvidenceCaptures.
func (r *EvidenceReporter) SetupWithManager(mgr ctrl.Manager) error {
	if r.PickupTimeout <= 0 {
		r.PickupTimeout = 5 * time.Minute
	}
	return ctrl.NewControllerManagedBy(mgr).
		For(&decoyv1.EvidenceCapture{}).
		Named("evidence-reporter").
		Complete(r)
}
