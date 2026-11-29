package alerts

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

// leakedFrom names the pod a per-pod decoy token was issued to, from the
// token's ID in the audit event: the pod it was stolen from, wherever it
// is being used. It returns "" for a shared token.
func (r *Receiver) leakedFrom(ctx context.Context, policies []decoyv1.DecoyPolicy, user, credentialID string) string {
	jti, ok := decoy.JTIFromCredentialID(credentialID)
	if !ok {
		return ""
	}
	parts := strings.Split(user, ":") // system:serviceaccount:<ns>:<name>
	if len(parts) != 4 {
		return ""
	}
	ns, sa := parts[2], parts[3]

	var candidates []string
	for _, p := range policies {
		if p.Spec.ServiceAccount == nil || p.Spec.ServiceAccount.Name != sa ||
			!slices.ContainsFunc(p.Status.Placements, func(pl decoyv1.Placement) bool { return pl.Namespace == ns }) {
			continue
		}
		// Recorded by the issued-token sweep: survives the pod.
		if r.OperatorNamespace != "" {
			if e, ok := r.issued(ctx, p.Name, jti); ok {
				var pod corev1.Pod
				err := r.Reader.Get(ctx, client.ObjectKey{Namespace: e.Namespace, Name: e.Pod}, &pod)
				if err == nil && string(pod.UID) == e.PodUID {
					return e.Namespace + "/" + e.Pod
				}
				return e.Namespace + "/" + e.Pod + " (deleted)"
			}
		}
		for _, b := range p.Spec.ServiceAccount.Baits {
			if b.Kind != decoyv1.BaitKindConfigMap {
				candidates = append(candidates, decoy.PerPodSecretName(b.Name, jti))
			}
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	// Not recorded yet (a new pod): the pod that mounts the token's Secret.
	var pods corev1.PodList
	if err := r.Reader.List(ctx, &pods, client.InNamespace(ns)); err != nil {
		r.Log.Error(err, "looking up the pod a decoy token was issued to")
		return ""
	}
	for _, pod := range pods.Items {
		for _, v := range pod.Spec.Volumes {
			if v.Secret != nil && slices.Contains(candidates, v.Secret.SecretName) {
				return pod.Namespace + "/" + pod.Name
			}
		}
	}
	return ""
}

// responseTarget is the incident as the automatic response sees it: when
// a per-pod token names the pod it was taken from, that pod is acted on.
// The token proves it came from that pod's decoy, so this is exact
// attribution ("credential"), wherever the token was used.
func responseTarget(inc decoyv1.Incident) decoyv1.Incident {
	if inc.LeakedFrom == "" || strings.HasSuffix(inc.LeakedFrom, " (deleted)") {
		return inc
	}
	t := inc
	t.Pod, t.Attribution, t.SourceIP = inc.LeakedFrom, "credential", ""
	return t
}

// issued looks a token up in its policy's record: in the shard its ID
// hashes to, then in shard 0, which held every token before the record
// was split (until the next sweep moves them).
func (r *Receiver) issued(ctx context.Context, policy, jti string) (decoy.Issued, bool) {
	for _, n := range []int{decoy.IssuedShard(jti), 0} {
		var cm corev1.ConfigMap
		if err := r.Reader.Get(ctx, client.ObjectKey{Namespace: r.OperatorNamespace, Name: decoy.IssuedShardName(policy, n)}, &cm); err != nil {
			continue
		}
		var e decoy.Issued
		if v, ok := cm.Data[jti]; ok && json.Unmarshal([]byte(v), &e) == nil {
			return e, true
		}
	}
	return decoy.Issued{}, false
}
