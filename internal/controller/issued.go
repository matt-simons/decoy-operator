package controller

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/decoy"
	"github.com/matt-simons/decoy-operator/internal/webhook"
)

// MaxIssued bounds the record of issued tokens per policy; the oldest are
// dropped first.
const MaxIssued = 5000

// IssuedTracker looks after per-pod decoy tokens once their pods exist:
//
//   - it records which pod each token was issued to, so an alert still
//     names the pod after the pod is gone;
//   - it ties each pod's decoy Secret to the pod, so Kubernetes deletes
//     the Secret with the pod (the token itself stays valid until it
//     expires: a copy stolen earlier must still raise the alarm);
//   - it renews tokens before they expire, in place.
type IssuedTracker struct {
	Client            client.Client
	Reader            client.Reader
	OperatorNamespace string
	Interval          time.Duration
	Lifetime          time.Duration
	KubeconfigServer  string
	CAData            []byte
	Log               logr.Logger
	Now               func() time.Time
}

// NeedLeaderElection: one sweep at a time.
func (t *IssuedTracker) NeedLeaderElection() bool { return true }

// Start sweeps until ctx is done.
func (t *IssuedTracker) Start(ctx context.Context) error {
	tick := time.NewTicker(t.Interval)
	defer tick.Stop()
	for {
		t.Sweep(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func (t *IssuedTracker) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Sweep does one pass over every policy with per-pod tokens.
func (t *IssuedTracker) Sweep(ctx context.Context) {
	var policies decoyv1.DecoyPolicyList
	if err := t.Reader.List(ctx, &policies); err != nil {
		t.Log.Error(err, "listing policies")
		return
	}
	for i := range policies.Items {
		pol := &policies.Items[i]
		inj := pol.Spec.PodInjection
		if inj == nil || !inj.PerPod() || pol.Spec.ServiceAccount == nil || !pol.DeletionTimestamp.IsZero() {
			continue
		}
		if err := t.sweepPolicy(ctx, pol); err != nil {
			t.Log.Error(err, "per-pod decoy tokens", "policy", pol.Name)
		}
	}
}

func (t *IssuedTracker) sweepPolicy(ctx context.Context, pol *decoyv1.DecoyPolicy) error {
	baits := map[string]decoyv1.Bait{}
	for _, b := range pol.Spec.ServiceAccount.Baits {
		if b.Kind != decoyv1.BaitKindConfigMap {
			baits[b.Name] = b
		}
	}
	found := map[string]decoy.Issued{}
	for _, pl := range pol.Status.Placements {
		var pods corev1.PodList
		if err := t.Reader.List(ctx, &pods, client.InNamespace(pl.Namespace)); err != nil {
			return err
		}
		for pi := range pods.Items {
			pod := &pods.Items[pi]
			for _, v := range pod.Spec.Volumes {
				if v.Secret == nil {
					continue
				}
				b, ok := perPodBait(baits, v.Secret.SecretName)
				if !ok {
					continue
				}
				if err := t.track(ctx, pol, pod, b, v.Secret.SecretName, found); err != nil {
					t.Log.Error(err, "per-pod decoy token", "pod", pod.Namespace+"/"+pod.Name, "secret", v.Secret.SecretName)
				}
			}
		}
	}
	return t.record(ctx, pol, found)
}

// perPodBait reports whether a Secret name is a per-pod copy of a bait:
// the bait's name, a dash and an 8-character suffix.
func perPodBait(baits map[string]decoyv1.Bait, secret string) (decoyv1.Bait, bool) {
	if len(secret) < 10 || secret[len(secret)-9] != '-' {
		return decoyv1.Bait{}, false
	}
	b, ok := baits[secret[:len(secret)-9]]
	return b, ok
}

func (t *IssuedTracker) track(ctx context.Context, pol *decoyv1.DecoyPolicy, pod *corev1.Pod, b decoyv1.Bait, name string, found map[string]decoy.Issued) error {
	var sec corev1.Secret
	if err := t.Reader.Get(ctx, client.ObjectKey{Namespace: pod.Namespace, Name: name}, &sec); err != nil {
		return client.IgnoreNotFound(err)
	}
	token, ok := decoy.TokenFromBait(b, sec.Data)
	if !ok {
		return nil
	}
	claims, err := decoy.ParseToken(token)
	if err != nil {
		return err
	}
	// Only a Secret holding a token for this policy's decoy identity is
	// ours: a real Secret can't hold one.
	if claims.Subject != decoy.Username(pod.Namespace, pol.Spec.ServiceAccount.Name) {
		return nil
	}
	entry := decoy.Issued{Namespace: pod.Namespace, Pod: pod.Name, PodUID: string(pod.UID), Node: pod.Spec.NodeName,
		Secret: name, Expires: claims.Expiry(), LastSeen: t.now().UTC()}
	found[claims.JTI] = entry

	changed := false
	// Tie the Secret to the pod, now that the pod's UID is known.
	if !ownedBy(&sec, string(pod.UID)) {
		f := false
		sec.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "Pod", Name: pod.Name, UID: pod.UID, BlockOwnerDeletion: &f}}
		changed = true
	}
	// Renew in place before it expires. The old token stays valid until
	// its own expiry and stays recorded.
	if claims.Expiry().Sub(t.now()) < t.Lifetime/10 {
		newTok, newClaims, err := webhook.MintToken(ctx, t.Client, pod.Namespace, pol.Spec.ServiceAccount.Name, t.Lifetime)
		if err != nil {
			return err
		}
		key, content, err := decoy.BaitContent(b, t.KubeconfigServer, t.CAData, pod.Namespace, pol.Spec.ServiceAccount.Name, newTok)
		if err != nil {
			return err
		}
		sec.Data[key] = []byte(content)
		e := entry
		e.Expires = newClaims.Expiry()
		found[newClaims.JTI] = e
		changed = true
		t.Log.Info("renewed per-pod decoy token", "pod", pod.Namespace+"/"+pod.Name)
	}
	if changed {
		return t.Client.Update(ctx, &sec)
	}
	return nil
}

func ownedBy(o metav1.Object, uid string) bool {
	for _, r := range o.GetOwnerReferences() {
		if string(r.UID) == uid {
			return true
		}
	}
	return false
}

// record merges what this sweep found into the policy's record, drops
// expired tokens and keeps at most MaxIssued.
func (t *IssuedTracker) record(ctx context.Context, pol *decoyv1.DecoyPolicy, found map[string]decoy.Issued) error {
	key := client.ObjectKey{Namespace: t.OperatorNamespace, Name: decoy.IssuedConfigMapName(pol.Name)}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		var cm corev1.ConfigMap
		err := t.Reader.Get(ctx, key, &cm)
		create := apierrors.IsNotFound(err)
		if err != nil && !create {
			return err
		}
		all := map[string]decoy.Issued{}
		for jti, v := range cm.Data {
			var e decoy.Issued
			if json.Unmarshal([]byte(v), &e) == nil {
				all[jti] = e
			}
		}
		for jti, e := range found {
			all[jti] = e
		}
		now := t.now()
		ids := make([]string, 0, len(all))
		for jti, e := range all {
			if e.Expires.Before(now) {
				continue // the token no longer works: nothing to attribute
			}
			ids = append(ids, jti)
		}
		sort.Slice(ids, func(i, j int) bool { return all[ids[i]].LastSeen.After(all[ids[j]].LastSeen) })
		if len(ids) > MaxIssued {
			t.Log.Info("record of per-pod decoy tokens full; dropping the oldest", "policy", pol.Name, "dropped", len(ids)-MaxIssued)
			ids = ids[:MaxIssued]
		}
		data := make(map[string]string, len(ids))
		for _, jti := range ids {
			b, _ := json.Marshal(all[jti])
			data[jti] = string(b)
		}
		if create {
			if len(data) == 0 {
				return nil
			}
			ctrl := true
			cm = corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name,
				OwnerReferences: []metav1.OwnerReference{{APIVersion: decoyv1.GroupVersion.String(), Kind: "DecoyPolicy",
					Name: pol.Name, UID: pol.UID, Controller: &ctrl}}}, Data: data}
			return t.Client.Create(ctx, &cm)
		}
		cm.Data = data
		return t.Client.Update(ctx, &cm)
	})
}
