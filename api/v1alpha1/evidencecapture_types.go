package v1alpha1

import (
	"crypto/sha256"
	"encoding/hex"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
)

// NodeLabel on an EvidenceCapture names the node whose collector handles
// it, so each collector watches only its own node's captures. Its value is
// NodeLabelValue(node).
const NodeLabel = "decoy.mattsimons.dev/node"

// NodeLabelValue is the node name, or a hash of it when the name is too
// long for a label value (node names can be 253 characters, label values
// 63).
func NodeLabelValue(node string) string {
	if len(validation.IsValidLabelValue(node)) == 0 {
		return node
	}
	sum := sha256.Sum256([]byte(node))
	return "sha256-" + hex.EncodeToString(sum[:])[:40]
}

// Capture phases.
const (
	CapturePending   = "Pending"
	CaptureRunning   = "Running"
	CaptureSucceeded = "Succeeded"
	CaptureFailed    = "Failed"
)

// EvidenceCaptureSpec says which pod to capture. The operator fills it in
// from the live pod when a decoy alert is traced to it; it is not meant to
// be written by hand.
type EvidenceCaptureSpec struct {
	// NodeName is the node the pod runs on.
	NodeName string `json:"nodeName"`
	// Pod is the pod to capture.
	Pod CapturedPod `json:"pod"`
	// Containers to capture.
	// +kubebuilder:validation:MinItems=1
	Containers []CapturedContainer `json:"containers"`
	// Source is the resource whose incident triggered the capture, as
	// Kind/name.
	Source string `json:"source"`
	// Incident is the ID of the incident in the source's status.
	// +optional
	Incident string `json:"incident,omitempty"`
	// Rule is the rule that fired.
	// +optional
	Rule string `json:"rule,omitempty"`
}

// CapturedPod identifies the pod. The UID is checked against the
// container's cgroup, so a capture never reads a different pod that reused
// the name or the container ID.
type CapturedPod struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

// CapturedContainer is one container of the pod.
type CapturedContainer struct {
	Name string `json:"name"`
	// ContainerID as the pod status reports it, for example
	// "cri-o://<id>" or "containerd://<id>".
	ContainerID string `json:"containerID"`
	// +optional
	Image string `json:"image,omitempty"`
	// +optional
	ImageID string `json:"imageID,omitempty"`
	// WritableVolumes are the mount paths of the container's emptyDir
	// volumes. They are captured with the root filesystem's changes:
	// attackers often write to /tmp, and /tmp is often an emptyDir.
	// +optional
	WritableVolumes []string `json:"writableVolumes,omitempty"`
}

// EvidenceCaptureStatus is written by the collector on the pod's node.
// Once a capture has finished, its result can't be changed, by anyone.
// +kubebuilder:validation:XValidation:rule="!has(oldSelf.phase) || !(oldSelf.phase in ['Succeeded', 'Failed']) || (self.phase == oldSelf.phase && has(self.location) == has(oldSelf.location) && (!has(self.location) || self.location == oldSelf.location) && has(self.sha256) == has(oldSelf.sha256) && (!has(self.sha256) || self.sha256 == oldSelf.sha256) && has(self.size) == has(oldSelf.size) && (!has(self.size) || self.size == oldSelf.size))",message="a finished capture's result can't be changed"
type EvidenceCaptureStatus struct {
	// Phase is Pending, Running, Succeeded or Failed.
	// +kubebuilder:validation:Enum=Pending;Running;Succeeded;Failed
	// +optional
	Phase string `json:"phase,omitempty"`
	// Attempts counts started attempts; a collector that restarts during a
	// capture tries again, up to three times.
	// +optional
	Attempts int32 `json:"attempts,omitempty"`
	// +optional
	StartTime *metav1.Time `json:"startTime,omitempty"`
	// +optional
	CompletionTime *metav1.Time `json:"completionTime,omitempty"`
	// Message explains a failure, or lists what could not be captured.
	// +optional
	Message string `json:"message,omitempty"`
	// Location of the archive, as s3://bucket/key.
	// +optional
	Location string `json:"location,omitempty"`
	// SHA256 of the archive as uploaded. Compare it with the downloaded
	// object to show the evidence is unchanged.
	// +optional
	SHA256 string `json:"sha256,omitempty"`
	// Size of the archive in bytes.
	// +optional
	Size int64 `json:"size,omitempty"`
	// Files is the number of files and directories captured.
	// +optional
	Files int32 `json:"files,omitempty"`
	// Truncated is true when size limits left files out or cut them short;
	// the archive's manifest.json lists which.
	// +optional
	Truncated bool `json:"truncated,omitempty"`
	// Reported is set by the operator once it has sent the result as a
	// notification and Event.
	// +optional
	Reported bool `json:"reported,omitempty"`
}

// EvidenceCapture is a forensic capture of a pod a decoy alert was traced
// to: the files its containers changed or added, their writable volumes,
// and their running processes, uploaded to object storage.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=ec
// +kubebuilder:printcolumn:name="Pod",type=string,JSONPath=`.spec.pod.name`
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.pod.namespace`
// +kubebuilder:printcolumn:name="Node",type=string,JSONPath=`.spec.nodeName`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Location",type=string,JSONPath=`.status.location`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type EvidenceCapture struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable"
	Spec   EvidenceCaptureSpec   `json:"spec,omitempty"`
	Status EvidenceCaptureStatus `json:"status,omitempty"`
}

// EvidenceCaptureList is a list of EvidenceCapture.
// +kubebuilder:object:root=true
type EvidenceCaptureList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []EvidenceCapture `json:"items"`
}
