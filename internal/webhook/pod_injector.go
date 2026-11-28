// Package webhook mounts decoys into pods as they are created.
package webhook

import (
	"context"
	"encoding/json"
	"path"
	"slices"
	"sort"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// Path is where the injector is served.
const Path = "/mutate-v1-pod"

// SkipAnnotation on a pod opts it out of injection. Set it on workloads that
// read every file they can see (backup or scanning agents), which would
// otherwise raise false alarms.
const SkipAnnotation = "decoy.mattsimons.dev/skip"

// PodInjector adds decoy volumes to new pods.
//
// It fails open: any doubt (a decode error, a missing placement, a clashing
// mount path) means the pod is admitted unchanged. It never denies a pod.
type PodInjector struct {
	Client            client.Reader
	Decoder           admission.Decoder
	OperatorNamespace string
	// Minter issues per-pod decoy tokens; nil mounts the shared baits.
	Minter *Minter
}

// Handle implements admission.Handler.
func (p *PodInjector) Handle(ctx context.Context, req admission.Request) admission.Response {
	logger := log.FromContext(ctx)
	if req.Operation != admissionv1.Create || req.Namespace == p.OperatorNamespace {
		return admission.Allowed("")
	}

	pod := &corev1.Pod{}
	if err := p.Decoder.Decode(req, pod); err != nil {
		logger.Error(err, "decode pod; admitting unchanged")
		return admission.Allowed("")
	}
	if pod.Annotations[SkipAnnotation] == "true" {
		return admission.Allowed("")
	}

	var policies decoyv1.DecoyPolicyList
	if err := p.Client.List(ctx, &policies); err != nil {
		logger.Error(err, "list policies; admitting unchanged")
		return admission.Allowed("")
	}
	sort.Slice(policies.Items, func(i, j int) bool { return policies.Items[i].Name < policies.Items[j].Name })

	var issue IssueFunc
	if p.Minter != nil && (req.DryRun == nil || !*req.DryRun) {
		issue = func(pol *decoyv1.DecoyPolicy, b decoyv1.Bait) string {
			name, err := p.Minter.Issue(ctx, pod, req.Namespace, pol, b)
			if err != nil {
				perPodIssued.WithLabelValues("failed").Inc()
				logger.Error(err, "per-pod decoy token; mounting the shared bait instead", "bait", b.Name)
				return ""
			}
			perPodIssued.WithLabelValues("issued").Inc()
			return name
		}
	}
	if !Inject(pod, req.Namespace, policies.Items, issue) {
		return admission.Allowed("")
	}
	raw, err := json.Marshal(pod)
	if err != nil {
		return admission.Allowed("")
	}
	return admission.PatchResponseFromRaw(req.Object.Raw, raw)
}

// IssueFunc creates a pod's own copy of a service-account bait and returns
// its name, or "" to mount the shared bait.
type IssueFunc func(pol *decoyv1.DecoyPolicy, b decoyv1.Bait) string

// Inject adds every decoy mount that applies to pod and reports whether it
// changed anything. issue, if set, gives the pod its own token in
// service-account baits.
func Inject(pod *corev1.Pod, namespace string, policies []decoyv1.DecoyPolicy, issue IssueFunc) bool {
	changed := false
	for i := range policies {
		pol := &policies[i]
		inj := pol.Spec.PodInjection
		if inj == nil || !pol.DeletionTimestamp.IsZero() {
			continue
		}
		placement := placementFor(pol, namespace)
		if placement == nil {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&inj.PodSelector)
		if err != nil || !sel.Matches(labels.Set(pod.Labels)) {
			continue
		}
		for _, m := range inj.Mounts {
			kind, ok := ResolveMount(pol, m.Name)
			if !ok {
				continue
			}
			// Only mount objects the operator itself created. If the name
			// belongs to a real Secret (a conflict), mounting it would hand
			// a real credential to the pod.
			if !slices.ContainsFunc(placement.Objects, func(o decoyv1.ObjectRef) bool {
				return o.Kind == kind && o.Name == m.Name
			}) {
				continue
			}
			source := func() string { return m.Name }
			if b, ok := saSecretBait(pol, m.Name); ok && issue != nil && inj.PerPod() {
				source = func() string {
					if name := issue(pol, b); name != "" {
						return name
					}
					return m.Name
				}
			}
			if mount(pod, kind, m, source) {
				changed = true
			}
		}
	}
	return changed
}

func placementFor(pol *decoyv1.DecoyPolicy, namespace string) *decoyv1.Placement {
	for i := range pol.Status.Placements {
		if pol.Status.Placements[i].Namespace == namespace {
			return &pol.Status.Placements[i]
		}
	}
	return nil
}

// saSecretBait returns the service-account bait a mount names, if it is a
// Secret: those get per-pod tokens.
func saSecretBait(pol *decoyv1.DecoyPolicy, name string) (decoyv1.Bait, bool) {
	if sa := pol.Spec.ServiceAccount; sa != nil {
		for _, b := range sa.Baits {
			if b.Name == name && b.Kind != decoyv1.BaitKindConfigMap {
				return b, true
			}
		}
	}
	return decoyv1.Bait{}, false
}

// ResolveMount returns the kind of the decoy object a mount names.
func ResolveMount(pol *decoyv1.DecoyPolicy, name string) (string, bool) {
	if sa := pol.Spec.ServiceAccount; sa != nil {
		for _, b := range sa.Baits {
			if b.Name == name {
				if b.Kind == decoyv1.BaitKindConfigMap {
					return "ConfigMap", true
				}
				return "Secret", true
			}
		}
	}
	for _, s := range pol.Spec.Secrets {
		if s.Name == name {
			return "Secret", true
		}
	}
	return "", false
}

// VolumeName is the pod volume name used for a mount.
func VolumeName(m decoyv1.DecoyMount) string {
	if m.VolumeName != "" {
		return m.VolumeName
	}
	n := strings.ToLower(m.Name)
	if len(n) > 63 {
		n = strings.TrimRight(n[:63], "-.")
	}
	return strings.ReplaceAll(n, ".", "-")
}

// mount adds the volume and its mounts. source names the object to mount;
// it is only called once the mount is certain, so no token is issued for a
// pod that doesn't get one.
func mount(pod *corev1.Pod, kind string, m decoyv1.DecoyMount, source func() string) bool {
	volName := VolumeName(m)
	if slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == volName }) {
		return false // already injected, or the pod has its own volume of that name
	}
	mountPath := path.Clean(m.MountPath)

	added := false
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if len(m.Containers) > 0 && !slices.Contains(m.Containers, c.Name) {
			continue
		}
		if slices.ContainsFunc(c.VolumeMounts, func(vm corev1.VolumeMount) bool {
			return path.Clean(vm.MountPath) == mountPath
		}) {
			continue // the API server would reject a duplicate mount path
		}
		c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: volName, MountPath: mountPath, ReadOnly: true})
		added = true
	}
	if !added {
		return false
	}

	// Optional, so a pod still starts if the decoy is missing (not yet
	// placed, or deleted later).
	optional := true
	vol := corev1.Volume{Name: volName}
	if kind == "ConfigMap" {
		vol.ConfigMap = &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: source()},
			Optional:             &optional,
		}
	} else {
		vol.Secret = &corev1.SecretVolumeSource{SecretName: source(), Optional: &optional}
	}
	pod.Spec.Volumes = append(pod.Spec.Volumes, vol)
	return true
}

var _ admission.Handler = &PodInjector{}
