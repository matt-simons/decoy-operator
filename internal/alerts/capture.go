package alerts

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// +kubebuilder:rbac:groups=decoy.mattsimons.dev,resources=evidencecaptures,verbs=get;list;watch;create

// EvidenceRequester asks the collector on the pod's node to capture
// evidence, by creating an EvidenceCapture.
type EvidenceRequester struct {
	Client client.Client
	Reader client.Reader
	// Namespace holds the EvidenceCaptures: the operator's namespace.
	Namespace string
}

// captureFor returns the capture settings that apply to an incident, and
// the policy they come from.
func captureFor(policies []decoyv1.DecoyPolicy, inc decoyv1.Incident) (*decoyv1.CaptureSpec, string) {
	for _, p := range policies {
		if p.Spec.Response == nil || p.Spec.Response.Capture == nil || !p.Spec.Response.Capture.Enabled {
			continue
		}
		for _, pl := range p.Status.Placements {
			if pl.Namespace == inc.Namespace {
				return p.Spec.Response.Capture, p.Name
			}
		}
	}
	return nil, ""
}

// CaptureName is the EvidenceCapture for a pod: one per pod, however many
// alerts it raises.
func CaptureName(pod *corev1.Pod) string {
	name := pod.Name
	if len(name) > 200 {
		name = strings.TrimRight(name[:200], "-.")
	}
	uid := string(pod.UID)
	if len(uid) > 8 {
		uid = uid[:8]
	}
	return name + "-" + uid
}

// MaybeCapture requests a capture of the incident's pod, under the same
// checks as quarantine. It returns what was done, or "" if nothing applied.
func (e *EvidenceRequester) MaybeCapture(ctx context.Context, policies []decoyv1.DecoyPolicy, inc decoyv1.Incident) (string, error) {
	spec, policy := captureFor(policies, inc)
	if spec == nil {
		return "", nil
	}
	pod, refused, err := eligiblePod(ctx, e.Reader, e.Namespace, policies, inc, spec.IncludeInferred, "no evidence captured")
	if pod == nil || err != nil {
		return refused, err
	}
	if pod.Spec.NodeName == "" {
		return "no evidence captured: pod is not scheduled", nil
	}
	containers := runningContainers(pod)
	if len(containers) == 0 {
		return "no evidence captured: no running containers", nil
	}

	ec := &decoyv1.EvidenceCapture{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: e.Namespace, Name: CaptureName(pod),
			Labels: map[string]string{decoyv1.NodeLabel: decoyv1.NodeLabelValue(pod.Spec.NodeName)},
		},
		Spec: decoyv1.EvidenceCaptureSpec{
			NodeName:   pod.Spec.NodeName,
			Pod:        decoyv1.CapturedPod{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID)},
			Containers: containers,
			Source:     Target("DecoyPolicy", policy),
			Incident:   inc.ID,
			Rule:       inc.Rule,
		},
	}
	if err := e.Client.Create(ctx, ec); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return "evidence capture " + ec.Name + " already requested", nil
		}
		return "", fmt.Errorf("create EvidenceCapture: %w", err)
	}
	return "evidence capture requested: " + ec.Name, nil
}

// runningContainers lists the pod's running containers, ephemeral
// (debug) containers included, with their writable emptyDir mounts.
func runningContainers(pod *corev1.Pod) []decoyv1.CapturedContainer {
	emptyDirs := map[string]bool{}
	for _, v := range pod.Spec.Volumes {
		if v.EmptyDir != nil {
			emptyDirs[v.Name] = true
		}
	}
	mounts := map[string][]corev1.VolumeMount{}
	for _, c := range pod.Spec.Containers {
		mounts[c.Name] = c.VolumeMounts
	}
	for _, c := range pod.Spec.EphemeralContainers {
		mounts[c.Name] = c.VolumeMounts
	}

	var out []decoyv1.CapturedContainer
	statuses := append(append([]corev1.ContainerStatus{}, pod.Status.ContainerStatuses...), pod.Status.EphemeralContainerStatuses...)
	for _, s := range statuses {
		if s.State.Running == nil || s.ContainerID == "" {
			continue
		}
		c := decoyv1.CapturedContainer{Name: s.Name, ContainerID: s.ContainerID, Image: s.Image, ImageID: s.ImageID}
		for _, m := range mounts[s.Name] {
			if emptyDirs[m.Name] && !m.ReadOnly {
				c.WritableVolumes = append(c.WritableVolumes, m.MountPath)
			}
		}
		out = append(out, c)
	}
	return out
}
