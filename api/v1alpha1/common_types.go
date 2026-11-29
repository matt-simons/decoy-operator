package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Types shared by the decoy kinds.

// ObjectMetaTemplate is metadata applied to a decoy object so it blends in
// with the real workloads in the namespace. Do not put anything here that
// reveals the object is a decoy.
type ObjectMetaTemplate struct {
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// SecretListAlert configures the alert on Secret lists. Unlike using a
// decoy credential, listing Secrets has legitimate uses (Helm, GitOps and
// backup tools, operators), so exclude the identities that do it.
type SecretListAlert struct {
	// Enabled defaults to true.
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// ClusterWide also alerts on lists across all namespaces (kubectl get
	// secrets -A) by identities that are not excluded. Off by default: many
	// controllers watch Secrets cluster-wide.
	// +optional
	ClusterWide bool `json:"clusterWide,omitempty"`

	// ExcludedUsers may list Secrets without an alert, as audit usernames,
	// e.g. "system:serviceaccount:argocd:argocd-application-controller".
	// +optional
	// +kubebuilder:validation:MaxItems=100
	ExcludedUsers []string `json:"excludedUsers,omitempty"`

	// ExcludedUserPrefixes, in addition to the built-in ones: "system:kube-",
	// "system:apiserver", "system:serviceaccount:kube-system:" and
	// "system:serviceaccount:openshift-".
	// +optional
	// +kubebuilder:validation:MaxItems=50
	// +kubebuilder:validation:items:Pattern=`^[^"\\]+$`
	ExcludedUserPrefixes []string `json:"excludedUserPrefixes,omitempty"`
}

// ResponseSpec configures automatic response.
type ResponseSpec struct {
	// +optional
	Quarantine *QuarantineSpec `json:"quarantine,omitempty"`
	// +optional
	Capture *CaptureSpec `json:"capture,omitempty"`
}

// CaptureSpec collects forensic evidence from the pod a decoy alert was
// traced to: the files its containers changed or added, their emptyDir
// volumes and their running processes, uploaded to object storage by the
// collector on the pod's node (an EvidenceCapture records each). The same
// checks as quarantine decide which pods qualify: only pods with one of
// this bait's copies mounted, never pods in platform namespaces or on the
// host network. Requires the collector to be installed.
type CaptureSpec struct {
	Enabled bool `json:"enabled"`

	// IncludeInferred also captures on "node-decoy-mount" attribution, not
	// only on exact attribution.
	// +optional
	IncludeInferred bool `json:"includeInferred,omitempty"`
}

// QuarantineSpec isolates the pod a decoy alert was traced to. Only pods
// that have one of this bait's copies mounted are quarantined, and never
// pods in platform namespaces or on the host network. The pod is left
// running for forensics; release it by removing the
// decoy.mattsimons.dev/quarantined label.
type QuarantineSpec struct {
	Enabled bool `json:"enabled"`

	// Detach removes the pod from its ReplicaSet by dropping the labels the
	// ReplicaSet selects on. The Deployment starts a clean replacement and
	// Services stop sending traffic to the compromised pod. Pods owned by
	// anything other than a ReplicaSet are isolated but not detached.
	// +kubebuilder:default=true
	// +optional
	Detach *bool `json:"detach,omitempty"`

	// IncludeInferred also quarantines on "node-decoy-mount" attribution
	// (the request came from a node's IP and this was the only pod there
	// with the decoy mounted), not only on exact attribution.
	// +optional
	IncludeInferred bool `json:"includeInferred,omitempty"`
}

// ObjectRef records an object the operator created. The UID guards against
// touching a real object that later reuses the same name.
type ObjectRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid"`
}

// Placement is everything placed in one namespace.
type Placement struct {
	Namespace string `json:"namespace"`
	// Username is the Kubernetes username of the decoy service account, as
	// it appears in audit logs.
	// +optional
	Username string `json:"username,omitempty"`
	// +optional
	Objects []ObjectRef `json:"objects,omitempty"`
}

// QuarantinedPod is a pod isolated by the operator.
type QuarantinedPod struct {
	// Pod as namespace/name.
	Pod string `json:"pod"`
	// Since is when it was quarantined.
	// +optional
	Since *metav1.Time `json:"since,omitempty"`
	// Rule that triggered the quarantine.
	// +optional
	Rule string `json:"rule,omitempty"`
}

// Incident is one alert about a decoy, with the workload it was traced to.
// Repeats of the same activity (same rule, credential or pod, and source)
// within a short window are merged into one incident: Count says how many
// alerts it stands for.
type Incident struct {
	// ID identifies the incident while repeats are merged into it.
	// +optional
	ID string `json:"id,omitempty"`
	// Time of the first alert.
	Time metav1.Time `json:"time"`
	// LastSeen is the time of the latest merged alert.
	// +optional
	LastSeen *metav1.Time `json:"lastSeen,omitempty"`
	// Count of alerts merged into this incident.
	// +optional
	Count int32 `json:"count,omitempty"`
	// Rule is the Falco rule that fired.
	Rule string `json:"rule"`
	// Namespace holds the decoy that was touched.
	Namespace string `json:"namespace"`
	// Pod is the workload the activity was traced to, as namespace/name.
	// +optional
	Pod string `json:"pod,omitempty"`
	// +optional
	Container string `json:"container,omitempty"`
	// +optional
	Image string `json:"image,omitempty"`
	// Process and command line, for file reads.
	// +optional
	Process string `json:"process,omitempty"`
	// SourceIP is where an API request came from.
	// +optional
	SourceIP string `json:"sourceIP,omitempty"`
	// User is who made the API request.
	// +optional
	User string `json:"user,omitempty"`
	// Detail is the request (verb and URI), Secret, or file.
	// +optional
	Detail string `json:"detail,omitempty"`
	// Attribution says how Pod was found: "falco" (the alert named the
	// container), "pod-ip" (the request came from that pod's IP),
	// "node-decoy-mount" (the request came from a node's IP and Pod is the
	// only pod on that node with the decoy mounted: an inference, made when
	// the network translates pod traffic to the node's address),
	// "host-network" (a node or host-network pod), "outside-cluster" (no pod
	// or node has that IP: the credential was taken and used elsewhere), or
	// "unknown" (no source IP).
	Attribution string `json:"attribution"`
	// DecoyMounted reports whether Pod had a decoy from this namespace
	// mounted, which is the expected path for an exploited workload.
	// +optional
	DecoyMounted bool `json:"decoyMounted,omitempty"`
	// LeakedFrom is the pod a per-pod decoy token was issued to, as
	// namespace/name: the pod it was stolen from, wherever it was used.
	// "(deleted)" follows the name if the pod no longer exists.
	// +optional
	LeakedFrom string `json:"leakedFrom,omitempty"`
	// Response is what the operator did, for example
	// "quarantined: AdminNetworkPolicy, detached from ReplicaSet web-7d9".
	// +optional
	Response string `json:"response,omitempty"`
}
