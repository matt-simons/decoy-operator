// Package catalog is the operator's view of every bait and where it is
// planted: each ClusterBait with its decoy identities and the Plants whose
// copies are in place. The rules, the alert receiver, the pod injection
// webhook and the per-pod token tracker all read it.
package catalog

import (
	"context"
	"slices"
	"sort"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

// Condition types shared by ClusterBait and Plant.
const (
	ConditionAccepted = "Accepted"
	ConditionReady    = "Ready"
)

// Bait is a ClusterBait and its Plants that are in place.
type Bait struct {
	*decoyv1.ClusterBait
	// Plants are the accepted Plants of this bait with copies in place.
	Plants []*decoyv1.Plant
}

// Catalog is every bait.
type Catalog struct {
	Baits []Bait
}

// Load reads every ClusterBait and Plant, normally from the informer
// cache.
func Load(ctx context.Context, r client.Reader) (*Catalog, error) {
	var baits decoyv1.ClusterBaitList
	if err := r.List(ctx, &baits); err != nil {
		return nil, err
	}
	var plants decoyv1.PlantList
	if err := r.List(ctx, &plants); err != nil {
		return nil, err
	}
	return New(baits.Items, plants.Items), nil
}

// New builds a catalog from objects already read.
func New(baits []decoyv1.ClusterBait, plants []decoyv1.Plant) *Catalog {
	c := &Catalog{}
	idx := map[string]int{}
	sort.Slice(baits, func(i, j int) bool { return baits[i].Name < baits[j].Name })
	for i := range baits {
		idx[baits[i].Name] = len(c.Baits)
		c.Baits = append(c.Baits, Bait{ClusterBait: &baits[i]})
	}
	for i := range plants {
		p := &plants[i]
		n, ok := idx[p.Spec.BaitRef.Name]
		if !ok || !Placed(p) {
			continue
		}
		c.Baits[n].Plants = append(c.Baits[n].Plants, p)
	}
	return c
}

// Placed reports whether a Plant is accepted and has copies in place.
func Placed(p *decoyv1.Plant) bool {
	return p.DeletionTimestamp.IsZero() && len(p.Status.Objects) > 0 &&
		meta.IsStatusConditionTrue(p.Status.Conditions, ConditionAccepted)
}

// Bait returns the named bait, or nil.
func (c *Catalog) Bait(name string) *Bait {
	for i := range c.Baits {
		if c.Baits[i].Name == name {
			return &c.Baits[i]
		}
	}
	return nil
}

// In returns the baits with copies or an identity in a namespace.
func (c *Catalog) In(ns string) []*Bait {
	var out []*Bait
	for i := range c.Baits {
		if c.Baits[i].In(ns) {
			out = append(out, &c.Baits[i])
		}
	}
	return out
}

// In reports whether the bait has copies or an identity in a namespace.
func (b *Bait) In(ns string) bool {
	return b.Identity(ns) != nil || slices.ContainsFunc(b.Plants, func(p *decoyv1.Plant) bool { return p.Namespace == ns })
}

// Namespaces are those the bait has copies or an identity in, sorted.
func (b *Bait) Namespaces() []string {
	set := map[string]bool{}
	for _, id := range b.Status.Identities {
		set[id.Namespace] = true
	}
	for _, p := range b.Plants {
		set[p.Namespace] = true
	}
	out := make([]string, 0, len(set))
	for ns := range set {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

// Identity returns the bait's decoy identity in a namespace, or nil.
func (b *Bait) Identity(ns string) *decoyv1.Identity {
	for i := range b.Status.Identities {
		if b.Status.Identities[i].Namespace == ns {
			return &b.Status.Identities[i]
		}
	}
	return nil
}

// Username is the decoy identity's username in a namespace, as audit logs
// record it, or "" if the bait has none there.
func (b *Bait) Username(ns string) string {
	if sa := b.Spec.ServiceAccountName(); sa != "" && b.Identity(ns) != nil {
		return decoy.Username(ns, sa)
	}
	return ""
}

// Objects are everything placed for the bait in a namespace: its identity
// and its Plants' copies.
func (b *Bait) Objects(ns string) []decoyv1.ObjectRef {
	var out []decoyv1.ObjectRef
	if id := b.Identity(ns); id != nil {
		out = append(out,
			decoyv1.ObjectRef{Kind: "ServiceAccount", Name: b.Spec.ServiceAccountName(), UID: id.ServiceAccountUID},
			decoyv1.ObjectRef{Kind: "Secret", Name: id.TokenSecret, UID: id.TokenSecretUID})
	}
	for _, p := range b.Plants {
		if p.Namespace == ns {
			out = append(out, p.Status.Objects...)
		}
	}
	return out
}

// PodPlants are the bait's Plants that mount it into pods in a namespace.
func (b *Bait) PodPlants(ns string) []*decoyv1.Plant {
	var out []*decoyv1.Plant
	for _, p := range b.Plants {
		if p.Namespace == ns && p.Spec.Pod != nil {
			out = append(out, p)
		}
	}
	return out
}

// Mounts reports whether a pod mounts a copy of the bait: the Secret or
// ConfigMap of one of its Plants in the pod's namespace, or a pod's own
// copy of one.
func (b *Bait) Mounts(pod *corev1.Pod) bool {
	names := map[string]bool{}
	for _, o := range b.Objects(pod.Namespace) {
		if o.Kind != "ServiceAccount" {
			names[o.Kind+"/"+o.Name] = true
		}
	}
	perPod := map[string]bool{}
	if b.Spec.PerPod() {
		for _, p := range b.PodPlants(pod.Namespace) {
			perPod[p.PodSecretName()] = true
		}
	}
	for _, v := range pod.Spec.Volumes {
		switch {
		case v.Secret != nil:
			n := v.Secret.SecretName
			// A pod's own copy: the shared Secret's name, a dash and an
			// 8-character suffix.
			if names["Secret/"+n] || (len(n) > 9 && n[len(n)-9] == '-' && perPod[n[:len(n)-9]]) {
				return true
			}
		case v.ConfigMap != nil:
			if names["ConfigMap/"+v.ConfigMap.Name] {
				return true
			}
		}
	}
	return false
}
