// Package v1alpha1 contains the ClusterBait, Plant, ClusterPlant, HoneyEndpoint
// and EvidenceCapture APIs.
// +kubebuilder:object:generate=true
// +groupName=decoy.mattsimons.dev
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the API group and version for this package.
	GroupVersion = schema.GroupVersion{Group: "decoy.mattsimons.dev", Version: "v1alpha1"}

	// SchemeBuilder registers the types in this package with a scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types in this package to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion,
		&ClusterBait{}, &ClusterBaitList{}, &Plant{}, &PlantList{}, &ClusterPlant{}, &ClusterPlantList{},
		&HoneyEndpoint{}, &HoneyEndpointList{}, &EvidenceCapture{}, &EvidenceCaptureList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
