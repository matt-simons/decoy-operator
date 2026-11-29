package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ClusterPlantSpec creates a Plant in every selected namespace.
// +kubebuilder:validation:XValidation:rule="has(self.namespaces) || has(self.namespaceSelector)",message="set namespaces or namespaceSelector"
type ClusterPlantSpec struct {
	// Namespaces to plant in.
	// +optional
	// +kubebuilder:validation:MaxItems=200
	// +kubebuilder:validation:items:MaxLength=63
	Namespaces []string `json:"namespaces,omitempty"`

	// NamespaceSelector selects more namespaces to plant in.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`

	// PlantName is the name of the Plants created. Defaults to the
	// ClusterPlant's name.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	PlantName string `json:"plantName,omitempty"`

	// PlantSpec is the spec of every Plant created.
	PlantSpec PlantSpec `json:"plantSpec"`
}

// FailedNamespace is a namespace a ClusterPlant couldn't plant in.
type FailedNamespace struct {
	Namespace string `json:"namespace"`
	Reason    string `json:"reason"`
	// +optional
	Message string `json:"message,omitempty"`
}

// MaxFailedNamespaces bounds ClusterPlantStatus.FailedNamespaces.
const MaxFailedNamespaces = 20

// ClusterPlantStatus is the observed state.
type ClusterPlantStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Provisioned counts namespaces whose Plant is ready.
	// +optional
	Provisioned int32 `json:"provisioned,omitempty"`
	// FailedNamespaces are the first namespaces whose Plant isn't ready,
	// and why. Each Plant's status has the details.
	// +optional
	// +kubebuilder:validation:MaxItems=20
	FailedNamespaces []FailedNamespace `json:"failedNamespaces,omitempty"`
	// Failed counts all namespaces whose Plant isn't ready.
	// +optional
	Failed int32 `json:"failed,omitempty"`
}

// ClusterPlant puts copies of a bait in many namespaces, by creating a
// Plant in each.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=cplant
// +kubebuilder:printcolumn:name="Bait",type=string,JSONPath=`.spec.plantSpec.baitRef.name`
// +kubebuilder:printcolumn:name="Provisioned",type=integer,JSONPath=`.status.provisioned`
// +kubebuilder:printcolumn:name="Failed",type=integer,JSONPath=`.status.failed`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type ClusterPlant struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ClusterPlantSpec   `json:"spec,omitempty"`
	Status ClusterPlantStatus `json:"status,omitempty"`
}

// ClusterPlantList is a list of ClusterPlant.
// +kubebuilder:object:root=true
type ClusterPlantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ClusterPlant `json:"items"`
}
