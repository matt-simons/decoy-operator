package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PlantSpec puts a copy of a bait in one place in the Plant's namespace.
// +kubebuilder:validation:XValidation:rule="[has(self.pod), has(self.secret), has(self.configMap)].exists_one(x, x)",message="set exactly one location: pod, secret or configMap"
type PlantSpec struct {
	// BaitRef is the bait to plant.
	BaitRef BaitRef `json:"baitRef"`

	// Pod mounts the bait into pods as they are created, through the
	// operator's webhook. Pods that already exist are not changed until
	// they are recreated.
	// +optional
	Pod *PodLocation `json:"pod,omitempty"`

	// Secret places the bait as a Secret.
	// +optional
	Secret *ObjectLocation `json:"secret,omitempty"`

	// ConfigMap places the bait as a ConfigMap. Not for supplied baits,
	// whose data may not be text.
	// +optional
	ConfigMap *ObjectLocation `json:"configMap,omitempty"`
}

// BaitRef names a bait.
type BaitRef struct {
	// Kind of bait.
	// +kubebuilder:validation:Enum=ClusterBait
	// +kubebuilder:default=ClusterBait
	// +optional
	Kind string `json:"kind,omitempty"`
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// ObjectLocation is a Secret or ConfigMap holding a copy.
type ObjectLocation struct {
	// Name of the object. Pick something an attacker would want, such as
	// "argocd-deployer-kubeconfig".
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	Name string `json:"name"`
	// +optional
	Metadata ObjectMetaTemplate `json:"metadata,omitempty"`
}

// PodLocation mounts a copy into pods as a read-only directory: each key
// of the copy is a file, so a kubernetesToken bait at /etc/argocd appears
// as /etc/argocd/kubeconfig. The pod is changed in no other way, and a
// mount that would overlap one of the container's own is skipped.
// +kubebuilder:validation:XValidation:rule="!self.mountPath.startsWith('/var/run/secrets/kubernetes.io') && !self.mountPath.startsWith('/run/secrets/kubernetes.io')",message="must not mount over the pod's real service account token"
type PodLocation struct {
	// Selector selects pods in the namespace. An empty selector ({})
	// selects every pod.
	Selector metav1.LabelSelector `json:"selector"`

	// MountPath is the directory to mount at, for example /etc/argocd.
	// Pick a path the application never reads: any read raises an alert.
	// +kubebuilder:validation:Pattern=`^/[^/].*$`
	MountPath string `json:"mountPath"`

	// SecretName is the Secret that holds the copy pods share; pods that
	// get their own copy mount "<secretName>-<suffix>". Defaults to the
	// Plant's name.
	// +kubebuilder:validation:MaxLength=244
	// +optional
	SecretName string `json:"secretName,omitempty"`

	// VolumeName is the name of the volume added to the pod. Defaults to
	// SecretName. Choose something unremarkable.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	// +optional
	VolumeName string `json:"volumeName,omitempty"`

	// Containers to mount into. Defaults to every (non-init) container.
	// +optional
	// +kubebuilder:validation:MaxItems=20
	Containers []string `json:"containers,omitempty"`

	// +optional
	Metadata ObjectMetaTemplate `json:"metadata,omitempty"`
}

// PlantStatus is the observed state.
type PlantStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Objects are what the Plant created. Do not edit.
	// +optional
	Objects []ObjectRef `json:"objects,omitempty"`
}

// Plant puts a copy of a bait in its namespace: as a Secret, a ConfigMap,
// or mounted into pods.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=plant
// +kubebuilder:printcolumn:name="Bait",type=string,JSONPath=`.spec.baitRef.name`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type Plant struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PlantSpec   `json:"spec,omitempty"`
	Status PlantStatus `json:"status,omitempty"`
}

// PodSecretName is the Secret a pod plant mounts.
func (p *Plant) PodSecretName() string {
	if p.Spec.Pod != nil && p.Spec.Pod.SecretName != "" {
		return p.Spec.Pod.SecretName
	}
	return p.Name
}

// PlantList is a list of Plant.
// +kubebuilder:object:root=true
type PlantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Plant `json:"items"`
}
