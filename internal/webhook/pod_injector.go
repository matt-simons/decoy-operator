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
	"github.com/matt-simons/decoy-operator/internal/catalog"
)

// Path is where the injector is served.
const Path = "/mutate-v1-pod"

// SkipAnnotation on a pod opts it out of injection. Set it on workloads that
// read every file they can see (backup or scanning agents), which would
// otherwise raise false alarms.
const SkipAnnotation = "decoy.mattsimons.dev/skip"

// PodInjector adds decoy volumes to new pods.
//
// It fails open: any doubt (a decode error, a missing copy, a clashing
// mount path) means the pod is admitted unchanged. It never denies a pod.
type PodInjector struct {
	Client            client.Reader
	Decoder           admission.Decoder
	OperatorNamespace string
	// Minter issues per-pod decoy tokens; nil mounts the shared copies.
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

	cat, err := catalog.Load(ctx, p.Client)
	if err != nil {
		logger.Error(err, "list baits and plants; admitting unchanged")
		return admission.Allowed("")
	}

	var issue IssueFunc
	if p.Minter != nil && (req.DryRun == nil || !*req.DryRun) {
		issue = func(bait *decoyv1.ClusterBait, plant *decoyv1.Plant) string {
			name, err := p.Minter.Issue(ctx, pod, req.Namespace, bait, plant)
			if err != nil {
				perPodIssued.WithLabelValues("failed").Inc()
				logger.Error(err, "per-pod decoy token; mounting the shared copy instead", "plant", plant.Name)
				return ""
			}
			perPodIssued.WithLabelValues("issued").Inc()
			return name
		}
	}
	if !Inject(pod, req.Namespace, cat, issue) {
		return admission.Allowed("")
	}
	raw, err := json.Marshal(pod)
	if err != nil {
		return admission.Allowed("")
	}
	return admission.PatchResponseFromRaw(req.Object.Raw, raw)
}

// IssueFunc creates a pod's own copy of a bait and returns its name, or ""
// to mount the shared copy.
type IssueFunc func(bait *decoyv1.ClusterBait, plant *decoyv1.Plant) string

// Inject adds the mount of every pod Plant in the namespace whose selector
// matches the pod, and reports whether it changed anything. issue, if
// set, gives the pod its own copy of baits that support it.
func Inject(pod *corev1.Pod, namespace string, cat *catalog.Catalog, issue IssueFunc) bool {
	changed := false
	for i := range cat.Baits {
		b := &cat.Baits[i]
		if !b.DeletionTimestamp.IsZero() {
			continue
		}
		plants := b.PodPlants(namespace)
		sort.Slice(plants, func(i, j int) bool { return plants[i].Name < plants[j].Name })
		for _, plant := range plants {
			sel, err := metav1.LabelSelectorAsSelector(&plant.Spec.Pod.Selector)
			if err != nil || !sel.Matches(labels.Set(pod.Labels)) {
				continue
			}
			shared := plant.PodSecretName()
			// Only mount what the operator itself created. If the name
			// belongs to a real Secret (a conflict), mounting it would hand
			// a real credential to the pod.
			if !slices.ContainsFunc(plant.Status.Objects, func(o decoyv1.ObjectRef) bool {
				return o.Kind == "Secret" && o.Name == shared
			}) {
				continue
			}
			source := func() string { return shared }
			if b.Spec.PerPod() && issue != nil {
				source = func() string {
					if name := issue(b.ClusterBait, plant); name != "" {
						return name
					}
					return shared
				}
			}
			if mount(pod, plant, source) {
				changed = true
			}
		}
	}
	return changed
}

// VolumeName is the pod volume name a pod Plant uses.
func VolumeName(plant *decoyv1.Plant) string {
	if plant.Spec.Pod.VolumeName != "" {
		return plant.Spec.Pod.VolumeName
	}
	n := strings.ToLower(plant.PodSecretName())
	if len(n) > 63 {
		n = strings.TrimRight(n[:63], "-.")
	}
	return strings.ReplaceAll(n, ".", "-")
}

// mount adds the volume and its mounts. source names the object to mount;
// it is only called once the mount is certain, so no token is issued for a
// pod that doesn't get one.
func mount(pod *corev1.Pod, plant *decoyv1.Plant, source func() string) bool {
	m := plant.Spec.Pod
	volName := VolumeName(plant)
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

	// Optional, so a pod still starts if the copy is missing (deleted
	// later, say).
	optional := true
	pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: volName,
		VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: source(), Optional: &optional}}})
	return true
}

var _ admission.Handler = &PodInjector{}
