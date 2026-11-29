package controller

import (
	"context"
	"encoding/json"
	"maps"
	"sort"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/decoy"
	"github.com/matt-simons/decoy-operator/internal/webhook"
)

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

// Sweep does one pass over every bait whose pod copies are per pod.
func (t *IssuedTracker) Sweep(ctx context.Context) {
	cat, err := catalog.Load(ctx, t.Reader)
	if err != nil {
		t.Log.Error(err, "listing baits and plants")
		return
	}
	for i := range cat.Baits {
		b := &cat.Baits[i]
		if !b.Spec.PerPod() || !b.DeletionTimestamp.IsZero() {
			continue
		}
		if err := t.sweepBait(ctx, b); err != nil {
			t.Log.Error(err, "per-pod decoy tokens", "bait", b.Name)
		}
	}
}

func (t *IssuedTracker) sweepBait(ctx context.Context, bait *catalog.Bait) error {
	pol := bait.ClusterBait
	sa := pol.Spec.ServiceAccountName()
	// Pods already recorded, with a token not yet due for renewal, need
	// no more reads: only new pods and renewals cost an API call.
	recorded, err := t.load(ctx, pol)
	if err != nil {
		return err
	}
	type podSecret struct{ uid, secret string }
	known := map[podSecret][]string{}
	for jti, e := range recorded {
		k := podSecret{e.PodUID, e.Secret}
		known[k] = append(known[k], jti)
	}
	found := map[string]decoy.Issued{}
	for _, ns := range bait.Namespaces() {
		shared := map[string]bool{} // the pod Plants' shared copies here
		for _, p := range bait.PodPlants(ns) {
			shared[p.PodSecretName()] = true
		}
		if len(shared) == 0 {
			continue
		}
		var pods corev1.PodList
		// From the API server's watch cache, not etcd.
		if err := t.Reader.List(ctx, &pods, &client.ListOptions{Namespace: ns,
			Raw: &metav1.ListOptions{ResourceVersion: "0"}}); err != nil {
			return err
		}
		for pi := range pods.Items {
			pod := &pods.Items[pi]
			for _, v := range pod.Spec.Volumes {
				if v.Secret == nil {
					continue
				}
				if !perPodCopy(shared, v.Secret.SecretName) {
					continue
				}
				if jtis := known[podSecret{string(pod.UID), v.Secret.SecretName}]; t.current(recorded, jtis) {
					for _, jti := range jtis {
						e := recorded[jti]
						e.LastSeen = t.seen()
						found[jti] = e
					}
					continue
				}
				if err := t.track(ctx, sa, pod, v.Secret.SecretName, found); err != nil {
					t.Log.Error(err, "per-pod decoy token", "pod", pod.Namespace+"/"+pod.Name, "secret", v.Secret.SecretName)
				}
			}
		}
	}
	return t.record(ctx, pol, found)
}

// perPodCopy reports whether a Secret name is a pod's own copy of a shared
// one: the shared copy's name, a dash and an 8-character suffix.
func perPodCopy(shared map[string]bool, secret string) bool {
	return len(secret) >= 10 && secret[len(secret)-9] == '-' && shared[secret[:len(secret)-9]]
}

func (t *IssuedTracker) track(ctx context.Context, sa string, pod *corev1.Pod, name string, found map[string]decoy.Issued) error {
	var sec corev1.Secret
	if err := t.Reader.Get(ctx, client.ObjectKey{Namespace: pod.Namespace, Name: name}, &sec); err != nil {
		return client.IgnoreNotFound(err)
	}
	token, ok := decoy.TokenFromCopy(sec.Data)
	if !ok {
		return nil
	}
	claims, err := decoy.ParseToken(token)
	if err != nil {
		return err
	}
	// Only a Secret holding a token for this bait's decoy identity is
	// ours: a real Secret can't hold one.
	if claims.Subject != decoy.Username(pod.Namespace, sa) {
		return nil
	}
	entry := decoy.Issued{Namespace: pod.Namespace, Pod: pod.Name, PodUID: string(pod.UID), Node: pod.Spec.NodeName,
		Secret: name, Expires: claims.Expiry(), LastSeen: t.seen()}
	add := map[string]decoy.Issued{claims.JTI: entry}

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
		newTok, newClaims, err := webhook.MintToken(ctx, t.Client, pod.Namespace, sa, t.Lifetime)
		if err != nil {
			return err
		}
		data, err := decoy.KubeconfigCopy(t.KubeconfigServer, t.CAData, pod.Namespace, sa, newTok)
		if err != nil {
			return err
		}
		sec.Data = data
		e := entry
		e.Expires = newClaims.Expiry()
		add[newClaims.JTI] = e
		changed = true
		t.Log.Info("renewed per-pod decoy token", "pod", pod.Namespace+"/"+pod.Name)
	}
	if changed {
		if err := t.Client.Update(ctx, &sec); err != nil {
			return err
		}
	}
	maps.Copy(found, add)
	return nil
}

// current reports whether a pod's recorded tokens include one that
// isn't due for renewal. A token is recorded only once its Secret is
// tied to the pod, so there is nothing left to do.
func (t *IssuedTracker) current(recorded map[string]decoy.Issued, jtis []string) bool {
	for _, jti := range jtis {
		if recorded[jti].Expires.Sub(t.now()) >= t.Lifetime/10 {
			return true
		}
	}
	return false
}

// seen is the time a pod was last seen, to the hour: the record is
// rewritten when a pod first appears, not on every sweep.
func (t *IssuedTracker) seen() time.Time { return t.now().UTC().Truncate(time.Hour) }

// load reads every shard of a bait's record.
func (t *IssuedTracker) load(ctx context.Context, pol *decoyv1.ClusterBait) (map[string]decoy.Issued, error) {
	all := map[string]decoy.Issued{}
	_, err := t.loadShards(ctx, pol, all)
	return all, err
}

func (t *IssuedTracker) loadShards(ctx context.Context, pol *decoyv1.ClusterBait, all map[string]decoy.Issued) ([]*corev1.ConfigMap, error) {
	shards := make([]*corev1.ConfigMap, decoy.IssuedShards)
	for i := range shards {
		var cm corev1.ConfigMap
		err := t.Reader.Get(ctx, client.ObjectKey{Namespace: t.OperatorNamespace, Name: decoy.IssuedShardName(pol.Name, i)}, &cm)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		shards[i] = &cm
		// Any shard may hold any token: shard 0 held them all before
		// the record was split.
		for jti, v := range cm.Data {
			var e decoy.Issued
			if json.Unmarshal([]byte(v), &e) == nil {
				all[jti] = e
			}
		}
	}
	return shards, nil
}

func ownedBy(o metav1.Object, uid string) bool {
	for _, r := range o.GetOwnerReferences() {
		if string(r.UID) == uid {
			return true
		}
	}
	return false
}

// record merges what this sweep found into the bait's record, drops
// expired tokens and writes each token to its shard. A shard over
// decoy.IssuedShardBytes drops its oldest records first.
func (t *IssuedTracker) record(ctx context.Context, pol *decoyv1.ClusterBait, found map[string]decoy.Issued) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		all := map[string]decoy.Issued{}
		shards, err := t.loadShards(ctx, pol, all)
		if err != nil {
			return err
		}
		for jti, e := range found {
			all[jti] = e
		}
		now := t.now()
		ids := make([][]string, decoy.IssuedShards)
		for jti, e := range all {
			if e.Expires.Before(now) {
				continue // the token no longer works: nothing to attribute
			}
			n := decoy.IssuedShard(jti)
			ids[n] = append(ids[n], jti)
		}
		for i := range shards {
			data, dropped := shardData(all, ids[i])
			if dropped > 0 {
				issuedDropped.WithLabelValues(pol.Name).Add(float64(dropped))
				t.Log.Info("record of per-pod decoy tokens full; dropped the oldest", "bait", pol.Name, "shard", i, "dropped", dropped)
			}
			if err := t.writeShard(ctx, pol, i, shards[i], data); err != nil {
				return err
			}
		}
		return nil
	})
}

// shardData is a shard's records, newest first, up to
// decoy.IssuedShardBytes, and how many didn't fit.
func shardData(all map[string]decoy.Issued, ids []string) (map[string]string, int) {
	sort.Slice(ids, func(i, j int) bool {
		a, b := all[ids[i]].LastSeen, all[ids[j]].LastSeen
		if a.Equal(b) {
			return ids[i] < ids[j]
		}
		return a.After(b)
	})
	data := make(map[string]string, len(ids))
	size := 0
	for n, jti := range ids {
		b, _ := json.Marshal(all[jti])
		if size+len(jti)+len(b) > decoy.IssuedShardBytes {
			return data, len(ids) - n
		}
		size += len(jti) + len(b)
		data[jti] = string(b)
	}
	return data, 0
}

func (t *IssuedTracker) writeShard(ctx context.Context, pol *decoyv1.ClusterBait, i int, cm *corev1.ConfigMap, data map[string]string) error {
	switch {
	case cm == nil && len(data) == 0:
		return nil
	case cm == nil:
		ctrl := true
		return t.Client.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
			Namespace: t.OperatorNamespace, Name: decoy.IssuedShardName(pol.Name, i),
			OwnerReferences: []metav1.OwnerReference{{APIVersion: decoyv1.GroupVersion.String(), Kind: "ClusterBait",
				Name: pol.Name, UID: pol.UID, Controller: &ctrl}}}, Data: data})
	case len(data) == 0 && i != 0:
		return client.IgnoreNotFound(t.Client.Delete(ctx, cm, client.Preconditions{ResourceVersion: &cm.ResourceVersion}))
	case maps.Equal(cm.Data, data):
		return nil
	}
	cm.Data = data
	return t.Client.Update(ctx, cm)
}

var issuedDropped = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "decoy_perpod_records_dropped_total",
	Help: "Records of per-pod decoy tokens dropped because the bait's record was full. A dropped token still raises alerts, but can't name its pod once the pod is gone.",
}, []string{"bait"})

func init() { ctrlmetrics.Registry.MustRegister(issuedDropped) }
