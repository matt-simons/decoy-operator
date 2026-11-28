package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// BaitKind is the kind of object that carries a decoy credential.
// +kubebuilder:validation:Enum=Secret;ConfigMap
type BaitKind string

const (
	BaitKindSecret    BaitKind = "Secret"
	BaitKindConfigMap BaitKind = "ConfigMap"
)

// BaitFormat is how the decoy credential is written into the bait object.
// +kubebuilder:validation:Enum=Kubeconfig;Token
type BaitFormat string

const (
	// BaitFormatKubeconfig writes a complete kubeconfig file.
	BaitFormatKubeconfig BaitFormat = "Kubeconfig"
	// BaitFormatToken writes the bare bearer token.
	BaitFormatToken BaitFormat = "Token"
)

// ObjectMetaTemplate is metadata applied to a decoy object so it blends in
// with the real workloads in the namespace. Do not put anything here that
// reveals the object is a decoy.
type ObjectMetaTemplate struct {
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`
}

// Bait is an object that exposes the decoy service account's token.
type Bait struct {
	// Kind of object to create.
	// +kubebuilder:default=Secret
	// +optional
	Kind BaitKind `json:"kind,omitempty"`

	// Name of the bait object. Pick something an attacker would want,
	// for example "argocd-deployer-kubeconfig".
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// Format of the credential.
	// +kubebuilder:default=Kubeconfig
	// +optional
	Format BaitFormat `json:"format,omitempty"`

	// Key the credential is stored under. Defaults to "kubeconfig" for the
	// Kubeconfig format and "token" for the Token format.
	// +optional
	Key string `json:"key,omitempty"`

	// Server overrides the API server URL written into a kubeconfig.
	// Defaults to the operator's --kubeconfig-server flag.
	// +optional
	Server string `json:"server,omitempty"`

	// +optional
	Metadata ObjectMetaTemplate `json:"metadata,omitempty"`
}

// ServiceAccountDecoy is a service account with no permissions whose
// long-lived token is planted in bait objects. Any API request made with it
// is, by construction, an intruder using a stolen credential.
type ServiceAccountDecoy struct {
	// Name of the decoy service account, for example "ci-deployer".
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// +optional
	Metadata ObjectMetaTemplate `json:"metadata,omitempty"`

	// Baits are the objects the token is planted in.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=20
	Baits []Bait `json:"baits"`
}

// SecretDecoy copies a credential you supply (for example a Canarytokens AWS
// key, or keys for a cloud user with no permissions) into each namespace.
// Use of that credential is detected by whoever issued it, not by this
// operator; reads of the Secret are reported in the generated Falco rules.
type SecretDecoy struct {
	// Name of the Secret created in each target namespace.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// Type of the Secret created.
	// +kubebuilder:default=Opaque
	// +optional
	Type corev1.SecretType `json:"type,omitempty"`

	// SourceSecretName names a Secret in the operator's namespace whose data
	// is copied.
	// +kubebuilder:validation:MinLength=1
	SourceSecretName string `json:"sourceSecretName"`

	// +optional
	Metadata ObjectMetaTemplate `json:"metadata,omitempty"`
}

// DecoyPolicySpec says which decoys to place in which namespaces.
// +kubebuilder:validation:XValidation:rule="has(self.namespaces) || has(self.namespaceSelector)",message="set namespaces or namespaceSelector"
// +kubebuilder:validation:XValidation:rule="has(self.serviceAccount) || (has(self.secrets) && size(self.secrets) > 0)",message="set serviceAccount or secrets"
// +kubebuilder:validation:XValidation:rule="!has(self.podInjection) || self.podInjection.mounts.all(m, (has(self.serviceAccount) && self.serviceAccount.baits.exists(b, b.name == m.name)) || (has(self.secrets) && self.secrets.exists(x, x.name == m.name)))",message="every podInjection mount must name a bait in serviceAccount.baits or a Secret in secrets"
type DecoyPolicySpec struct {
	// Namespaces to place decoys in.
	// +optional
	// +kubebuilder:validation:MaxItems=200
	// +kubebuilder:validation:items:MaxLength=63
	Namespaces []string `json:"namespaces,omitempty"`

	// NamespaceSelector selects more namespaces to place decoys in.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`

	// ServiceAccount is a decoy identity with planted tokens.
	// +optional
	ServiceAccount *ServiceAccountDecoy `json:"serviceAccount,omitempty"`

	// Secrets are decoy Secrets copied from sources you provide.
	// +optional
	// +kubebuilder:validation:MaxItems=20
	Secrets []SecretDecoy `json:"secrets,omitempty"`

	// PodInjection mounts decoys into real workloads as they are created,
	// through the operator's mutating webhook. Pods that already exist are
	// not changed until they are recreated.
	// +optional
	PodInjection *PodInjection `json:"podInjection,omitempty"`

	// Response is what the operator does automatically when a decoy from
	// this policy is triggered. Needs the alert receiver.
	// +optional
	Response *ResponseSpec `json:"response,omitempty"`

	// SecretListAlert alerts when Secrets are listed or watched in this
	// policy's namespaces. Listing returns every Secret's contents, decoys
	// included, without naming them, so it is the usual way credentials
	// are harvested. On by default.
	// +optional
	SecretListAlert *SecretListAlert `json:"secretListAlert,omitempty"`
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

// ListAlertEnabled reports whether the Secret-list alert is on.
func (s *DecoyPolicySpec) ListAlertEnabled() bool {
	return s.SecretListAlert == nil || s.SecretListAlert.Enabled == nil || *s.SecretListAlert.Enabled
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
// this policy's decoys mounted, never pods in platform namespaces or on the
// host network. Requires the collector to be installed.
type CaptureSpec struct {
	Enabled bool `json:"enabled"`

	// IncludeInferred also captures on "node-decoy-mount" attribution, not
	// only on exact attribution.
	// +optional
	IncludeInferred bool `json:"includeInferred,omitempty"`
}

// QuarantineSpec isolates the pod a decoy alert was traced to. Only pods
// that have one of this policy's decoys mounted are quarantined, and never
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

// PodInjection says which pods get which decoys mounted.
type PodInjection struct {
	// PodSelector selects pods in this policy's namespaces. An empty
	// selector ({}) selects every pod.
	PodSelector metav1.LabelSelector `json:"podSelector"`

	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=20
	Mounts []DecoyMount `json:"mounts"`

	// PerPodTokens gives each pod its own decoy token in mounted
	// service-account baits (Secrets), instead of the namespace's shared
	// one. Every token has its own ID in the audit log, so wherever a
	// stolen token is used, even outside the cluster, the incident names
	// the pod it was taken from (leakedFrom). Defaults to true. Needs
	// Kubernetes 1.30 or later (OpenShift 4.17).
	// +optional
	PerPodTokens *bool `json:"perPodTokens,omitempty"`
}

// PerPod reports whether pods get their own decoy tokens.
func (p *PodInjection) PerPod() bool { return p.PerPodTokens == nil || *p.PerPodTokens }

// DecoyMount mounts one decoy object as a read-only directory. Each key of
// the object becomes a file, so a bait with key "kubeconfig" mounted at
// /etc/deploy appears as /etc/deploy/kubeconfig.
// +kubebuilder:validation:XValidation:rule="!self.mountPath.startsWith('/var/run/secrets/kubernetes.io') && !self.mountPath.startsWith('/run/secrets/kubernetes.io')",message="must not mount over the pod's real service account token"
type DecoyMount struct {
	// Name of a bait in serviceAccount.baits, or of a Secret in secrets.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// MountPath is the directory to mount at, for example /etc/deploy.
	// Pick a path the application never reads: any read of it raises an
	// alert.
	// +kubebuilder:validation:Pattern=`^/[^/].*$`
	MountPath string `json:"mountPath"`

	// VolumeName is the name of the volume added to the pod. Defaults to
	// Name. Choose something unremarkable.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	// +optional
	VolumeName string `json:"volumeName,omitempty"`

	// Containers to mount into. Defaults to every (non-init) container.
	// +optional
	// +kubebuilder:validation:MaxItems=20
	Containers []string `json:"containers,omitempty"`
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

// DecoyPolicyStatus is the observed state. Because decoys deliberately carry
// no owner references or tell-tale labels, this list is the operator's only
// record of what it created: do not edit it by hand.
type DecoyPolicyStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	Placements []Placement `json:"placements,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// Incidents are the most recent times a decoy was touched, newest
	// first, as reported by Falco to the operator's alert receiver.
	// +optional
	// +kubebuilder:validation:MaxItems=50
	Incidents []Incident `json:"incidents,omitempty"`

	// QuarantinedPods are pods in this policy's namespaces that the
	// operator has quarantined and that still exist. They are left for
	// forensics; release one by removing its decoy.mattsimons.dev/quarantined
	// label, or delete it.
	// +optional
	// +kubebuilder:validation:MaxItems=100
	QuarantinedPods []QuarantinedPod `json:"quarantinedPods,omitempty"`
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

// DecoyPolicy places decoy credentials in namespaces.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=dp
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type DecoyPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   DecoyPolicySpec   `json:"spec,omitempty"`
	Status DecoyPolicyStatus `json:"status,omitempty"`
}

// DecoyPolicyList is a list of DecoyPolicy.
// +kubebuilder:object:root=true
type DecoyPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []DecoyPolicy `json:"items"`
}
