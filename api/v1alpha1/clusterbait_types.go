package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ClusterBaitSpec is a decoy credential: what it is, which namespaces may
// plant it, and what the operator does when it is touched. Where copies go
// is up to Plants.
// +kubebuilder:validation:XValidation:rule="[has(self.kubernetesToken), has(self.supplied)].exists_one(x, x)",message="set exactly one generator: kubernetesToken or supplied"
type ClusterBaitSpec struct {
	// KubernetesToken is the token of a decoy service account with no
	// permissions. Any API request made with it is an intruder using a
	// stolen credential. Copies are kubeconfig files (key "kubeconfig"),
	// and every pod a Plant mounts it into gets its own token, so a stolen
	// copy names the pod it was taken from.
	// +optional
	KubernetesToken *KubernetesTokenGenerator `json:"kubernetesToken,omitempty"`

	// Supplied is a credential you provide, for example keys for a cloud
	// user with no permissions: copies are the keys of a Secret in the
	// operator's namespace. Reads of the copies are detected; detecting
	// use is up to whoever issued the credential.
	// +optional
	Supplied *SuppliedGenerator `json:"supplied,omitempty"`

	// Conditions limit which namespaces may plant this bait: a namespace
	// may if it matches any condition. Empty: every namespace but the
	// platform's own.
	// +optional
	// +kubebuilder:validation:MaxItems=20
	Conditions []BaitCondition `json:"conditions,omitempty"`

	// Response is what the operator does automatically when a copy of this
	// bait is touched. Needs the alert receiver.
	// +optional
	Response *ResponseSpec `json:"response,omitempty"`

	// SecretListAlert alerts when Secrets are listed or watched in the
	// namespaces this bait is planted in. Listing returns every Secret's
	// contents, decoys included, without naming them, so it is the usual
	// way credentials are harvested. On by default.
	// +optional
	SecretListAlert *SecretListAlert `json:"secretListAlert,omitempty"`
}

// KubernetesTokenGenerator mints tokens for a decoy service account.
type KubernetesTokenGenerator struct {
	ServiceAccount DecoyServiceAccount `json:"serviceAccount"`
}

// DecoyServiceAccount is the decoy identity, created in each namespace
// the bait is planted in. It has no RoleBindings and never mounts its
// token into pods.
type DecoyServiceAccount struct {
	// Name of the service account, for example "argocd-deployer". It must
	// be in the decoy-allowed-identities ConfigMap, and no other bait may
	// use it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`

	// +optional
	Metadata ObjectMetaTemplate `json:"metadata,omitempty"`
}

// SuppliedGenerator copies a credential you provide.
type SuppliedGenerator struct {
	// SecretName names a Secret in the operator's namespace whose data is
	// copied.
	// +kubebuilder:validation:MinLength=1
	SecretName string `json:"secretName"`
}

// BaitCondition matches namespaces: those named, or those whose labels
// match the selector.
// +kubebuilder:validation:XValidation:rule="has(self.namespaces) || has(self.namespaceSelector)",message="set namespaces or namespaceSelector"
type BaitCondition struct {
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
	// +optional
	// +kubebuilder:validation:MaxItems=200
	// +kubebuilder:validation:items:MaxLength=63
	Namespaces []string `json:"namespaces,omitempty"`
}

// ListAlertEnabled reports whether the Secret-list alert is on.
func (s *ClusterBaitSpec) ListAlertEnabled() bool {
	return s.SecretListAlert == nil || s.SecretListAlert.Enabled == nil || *s.SecretListAlert.Enabled
}

// ServiceAccountName is the decoy identity's name, or "" for a bait with
// no identity.
func (s *ClusterBaitSpec) ServiceAccountName() string {
	if s.KubernetesToken == nil {
		return ""
	}
	return s.KubernetesToken.ServiceAccount.Name
}

// PerPod reports whether pods a bait is mounted into get their own copy.
func (s *ClusterBaitSpec) PerPod() bool { return s.KubernetesToken != nil }

// Identity is a bait's decoy identity in one namespace: its service
// account and long-lived token Secret.
type Identity struct {
	Namespace string `json:"namespace"`
	// ServiceAccountUID and TokenSecretUID guard against touching a real
	// object that later reuses the name.
	ServiceAccountUID string `json:"serviceAccountUID"`
	// +optional
	TokenSecretUID string `json:"tokenSecretUID,omitempty"`
	// TokenSecret is the name of the token Secret.
	TokenSecret string `json:"tokenSecret"`
}

// ClusterBaitStatus is the observed state.
type ClusterBaitStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// Plants is how many Plants refer to this bait.
	// +optional
	Plants int32 `json:"plants,omitempty"`

	// Identities are the decoy identities created, one per namespace the
	// bait is or was planted in. They stay while the bait exists, so
	// copies stolen earlier still raise the alarm. Do not edit.
	// +optional
	Identities []Identity `json:"identities,omitempty"`

	// Incidents are the most recent times a copy was touched, newest
	// first.
	// +optional
	// +kubebuilder:validation:MaxItems=50
	Incidents []Incident `json:"incidents,omitempty"`

	// QuarantinedPods are pods the operator quarantined over this bait
	// that still exist. Release one by removing its
	// decoy.mattsimons.dev/quarantined label, or delete it.
	// +optional
	// +kubebuilder:validation:MaxItems=100
	QuarantinedPods []QuarantinedPod `json:"quarantinedPods,omitempty"`
}

// ClusterBait is a decoy credential that Plants put copies of in
// namespaces.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=cb
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Plants",type=integer,JSONPath=`.status.plants`
// +kubebuilder:printcolumn:name="Detection",type=string,JSONPath=`.status.conditions[?(@.type=="DetectionVerified")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type ClusterBait struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ClusterBaitSpec   `json:"spec,omitempty"`
	Status ClusterBaitStatus `json:"status,omitempty"`
}

// IncidentList gives the incident recorder access to the incidents.
func (b *ClusterBait) IncidentList() *[]Incident { return &b.Status.Incidents }

// ClusterBaitList is a list of ClusterBait.
// +kubebuilder:object:root=true
type ClusterBaitList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ClusterBait `json:"items"`
}
