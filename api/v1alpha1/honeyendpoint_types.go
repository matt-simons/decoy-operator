package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// HoneyEndpointSpec is a set of decoy paths on one application host.
type HoneyEndpointSpec struct {
	// Namespace of the application whose host is decorated. On OpenShift,
	// Routes that share a host must be in the same namespace, so the
	// Ingress is created here.
	// +kubebuilder:validation:MinLength=1
	Namespace string `json:"namespace"`

	// Host is the application's public host name.
	// +kubebuilder:validation:MinLength=1
	Host string `json:"host"`

	// Name of the Ingress and of the Service behind it. Choose something
	// unremarkable.
	// +kubebuilder:default=static-content
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`
	// +optional
	Name string `json:"name,omitempty"`

	// +optional
	IngressClassName *string `json:"ingressClassName,omitempty"`

	// TLSSecretName is a TLS Secret in Namespace, normally the
	// application's own certificate, so the decoy paths present the same
	// certificate as the real site.
	// +optional
	TLSSecretName string `json:"tlsSecretName,omitempty"`

	// Annotations for the Ingress, for example
	// route.openshift.io/termination: edge on OpenShift.
	// +optional
	Annotations map[string]string `json:"annotations,omitempty"`

	// CredentialsSecretName names a Secret in the operator's namespace whose
	// keys fill the {{ .Get "KEY" }} placeholders in responses, for example
	// Canarytokens AWS keys, so that using what was found raises a second
	// alert. Missing keys get plausible generated values.
	// +optional
	CredentialsSecretName string `json:"credentialsSecretName,omitempty"`

	// TrustedProxyHops is how many proxies in front of the application
	// append to X-Forwarded-For: 1 for the OpenShift router alone, 2 with
	// an external load balancer or CDN in front of it. The client is the
	// entry that many places from the end.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=5
	// +optional
	TrustedProxyHops int32 `json:"trustedProxyHops,omitempty"`

	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=50
	Paths []HoneyPath `json:"paths"`
}

// HoneyPreset is a built-in decoy response.
// +kubebuilder:validation:Enum=dotenv;git-config;actuator-env;aws-credentials
type HoneyPreset string

// HoneyPath is one decoy path.
// +kubebuilder:validation:XValidation:rule="has(self.preset) != has(self.content)",message="set exactly one of preset or content"
type HoneyPath struct {
	// +kubebuilder:validation:Pattern=`^/[^\s]*$`
	Path string `json:"path"`

	// +optional
	Preset HoneyPreset `json:"preset,omitempty"`

	// Content is a custom response body. It is a Go template: use
	// {{ .Get "KEY" }} for credentials.
	// +optional
	Content string `json:"content,omitempty"`

	// +optional
	ContentType string `json:"contentType,omitempty"`

	// +kubebuilder:default=200
	// +kubebuilder:validation:Minimum=100
	// +kubebuilder:validation:Maximum=599
	// +optional
	StatusCode int32 `json:"statusCode,omitempty"`

	// DelaySeconds slows the response, tarpit-style. Costs the scanner a
	// little time; keep it short, since each delayed request holds a
	// connection open on the honey server.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=30
	// +optional
	DelaySeconds int32 `json:"delaySeconds,omitempty"`
}

// HoneyEndpointStatus is the observed state.
type HoneyEndpointStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Placement records the objects created (Ingress, Service,
	// EndpointSlices), as for DecoyPolicy.
	// +optional
	Placement *Placement `json:"placement,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// Incidents are the most recent requests for the decoy paths, newest
	// first.
	// +optional
	// +kubebuilder:validation:MaxItems=50
	Incidents []Incident `json:"incidents,omitempty"`
}

// HoneyEndpoint adds decoy paths (/.env, /.git/config, ...) to the host of
// a real application, through an Ingress in the application's namespace.
// Requests are answered by the honey server and recorded as incidents.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=he
// +kubebuilder:printcolumn:name="Host",type=string,JSONPath=`.spec.host`
// +kubebuilder:printcolumn:name="Namespace",type=string,JSONPath=`.spec.namespace`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type HoneyEndpoint struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   HoneyEndpointSpec   `json:"spec,omitempty"`
	Status HoneyEndpointStatus `json:"status,omitempty"`
}

// HoneyEndpointList is a list of HoneyEndpoint.
// +kubebuilder:object:root=true
type HoneyEndpointList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []HoneyEndpoint `json:"items"`
}

// IncidentList gives the incident recorder access to the incidents.
func (h *HoneyEndpoint) IncidentList() *[]Incident { return &h.Status.Incidents }

// IncidentList gives the incident recorder access to the incidents.
func (p *DecoyPolicy) IncidentList() *[]Incident { return &p.Status.Incidents }
