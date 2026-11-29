package controller

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

func jwt(jti, sub string, exp time.Time) string {
	c, _ := json.Marshal(map[string]any{"jti": jti, "sub": sub, "exp": exp.Unix()})
	return "h." + base64.RawURLEncoding.EncodeToString(c) + ".s"
}

const decoySub = "system:serviceaccount:shop:argocd-deployer"

func TestIssuedTracker(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	const shared = "argocd-deployer-kubeconfig"
	pol := &decoyv1.ClusterBait{
		ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "pol-uid"},
		Spec: decoyv1.ClusterBaitSpec{KubernetesToken: &decoyv1.KubernetesTokenGenerator{
			ServiceAccount: decoyv1.DecoyServiceAccount{Name: "argocd-deployer"}}},
		Status: decoyv1.ClusterBaitStatus{Identities: []decoyv1.Identity{{Namespace: "shop", TokenSecret: "t", ServiceAccountUID: "s"}}},
	}
	plant := &decoyv1.Plant{
		ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "web"},
		Spec:       decoyv1.PlantSpec{BaitRef: decoyv1.BaitRef{Name: "p"}, Pod: &decoyv1.PodLocation{MountPath: "/etc/x", SecretName: shared}},
		Status: decoyv1.PlantStatus{
			Conditions: []metav1.Condition{{Type: catalog.ConditionAccepted, Status: metav1.ConditionTrue}},
			Objects:    []decoyv1.ObjectRef{{Kind: "Secret", Name: shared, UID: "1"}},
		},
	}
	secret := func(jti, sub string, exp time.Time) *corev1.Secret {
		data, _ := decoy.KubeconfigCopy("https://api", nil, "shop", "argocd-deployer", jwt(jti, sub, exp))
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: decoy.PerPodSecretName(shared, jti)}, Data: data}
	}
	fresh := secret("fresh", decoySub, now.Add(80*24*time.Hour))
	expiring := secret("expiring", decoySub, now.Add(24*time.Hour))
	// Named like a per-pod copy, but not holding a decoy token: not ours.
	foreign := secret("foreign", "system:serviceaccount:shop:real-app", now.Add(80*24*time.Hour))
	podFor := func(name, uid string, sec *corev1.Secret) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, UID: types.UID("uid-" + uid)},
			Spec: corev1.PodSpec{NodeName: "worker-1", Volumes: []corev1.Volume{{Name: "x",
				VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: sec.Name}}}}}}
	}
	// An expired record from a pod long gone.
	old, _ := json.Marshal(decoy.Issued{Namespace: "shop", Pod: "gone", Expires: now.Add(-time.Hour)})
	record := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "decoy-system", Name: decoy.IssuedConfigMapName("p")},
		Data: map[string]string{"old": string(old)}}

	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)
	minted, secretReads := 0, 0
	c := fake.NewClientBuilder().WithScheme(s).
		WithObjects(pol, plant, fresh, expiring, foreign, record,
			podFor("web-1", "1", fresh), podFor("web-2", "2", expiring), podFor("app-3", "3", foreign)).
		WithInterceptorFuncs(interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.Secret); ok {
				secretReads++
			}
			return c.Get(ctx, key, obj, opts...)
		}, SubResourceCreate: func(ctx context.Context, c client.Client, sub string, obj, req client.Object, _ ...client.SubResourceCreateOption) error {
			minted++
			req.(*authenticationv1.TokenRequest).Status.Token = jwt("renewed", decoySub, now.Add(90*24*time.Hour))
			return nil
		}}).Build()
	tr := &IssuedTracker{Client: c, Reader: c, OperatorNamespace: "decoy-system", Lifetime: 90 * 24 * time.Hour,
		Log: logr.Discard(), Now: func() time.Time { return now }}
	tr.Sweep(context.Background())

	get := func(sec *corev1.Secret) *corev1.Secret {
		var cur corev1.Secret
		if err := c.Get(context.Background(), client.ObjectKeyFromObject(sec), &cur); err != nil {
			t.Fatal(err)
		}
		return &cur
	}
	if o := get(fresh).OwnerReferences; len(o) != 1 || o[0].Kind != "Pod" || o[0].UID != "uid-1" {
		t.Fatalf("fresh Secret owners %+v, want the pod", o)
	}
	if len(get(foreign).OwnerReferences) != 0 {
		t.Fatal("touched a Secret that doesn't hold a decoy token")
	}
	if minted != 1 || !strings.Contains(string(get(expiring).Data["kubeconfig"]), jwt("renewed", decoySub, now.Add(90*24*time.Hour))) {
		t.Fatalf("expiring token not renewed in place (minted %d)", minted)
	}

	rec := readIssued(t, c, "p")
	for jti, pod := range map[string]string{"fresh": "web-1", "expiring": "web-2", "renewed": "web-2"} {
		e, ok := rec[jti]
		if !ok || e.Pod != pod || e.PodUID == "" || e.Node != "worker-1" {
			t.Errorf("record for %s: %+v", jti, e)
		}
	}
	if _, ok := rec["old"]; ok {
		t.Error("expired record kept")
	}
	if _, ok := rec["foreign"]; ok {
		t.Error("recorded a token that isn't a decoy's")
	}

	// The next sweep reads no Secret of a recorded pod (only the foreign
	// one, which is never recorded), and renews nothing again.
	secretReads = 0
	tr.Sweep(context.Background())
	if secretReads != 1 || minted != 1 {
		t.Fatalf("second sweep read %d Secrets and minted %d tokens, want 1 and 1", secretReads, minted)
	}
	if got := readIssued(t, c, "p"); len(got) != len(rec) {
		t.Fatalf("second sweep changed the record: %d entries, had %d", len(got), len(rec))
	}

	// 75 days on, web-1's recorded token is due for renewal: it is read
	// and renewed. web-2's renewed token has 15 days left: left alone.
	tr.Now = func() time.Time { return now.Add(75 * 24 * time.Hour) }
	tr.Sweep(context.Background())
	if minted != 2 || !strings.Contains(string(get(fresh).Data["kubeconfig"]), jwt("renewed", decoySub, now.Add(90*24*time.Hour))) {
		t.Fatalf("recorded token due for renewal not renewed (minted %d)", minted)
	}
}

// readIssued reads every shard of a bait's record, checking each token
// is in the shard its ID hashes to and each shard is within its limit.
func readIssued(t *testing.T, c client.Client, policy string) map[string]decoy.Issued {
	t.Helper()
	out := map[string]decoy.Issued{}
	for i := 0; i < decoy.IssuedShards; i++ {
		var cm corev1.ConfigMap
		err := c.Get(context.Background(), client.ObjectKey{Namespace: "decoy-system", Name: decoy.IssuedShardName(policy, i)}, &cm)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		size := 0
		for jti, v := range cm.Data {
			size += len(jti) + len(v)
			if decoy.IssuedShard(jti) != i {
				t.Errorf("token %s in shard %d, want %d", jti, i, decoy.IssuedShard(jti))
			}
			var e decoy.Issued
			if err := json.Unmarshal([]byte(v), &e); err != nil {
				t.Fatal(err)
			}
			out[jti] = e
		}
		if size > decoy.IssuedShardBytes {
			t.Errorf("shard %d holds %d bytes, over %d", i, size, decoy.IssuedShardBytes)
		}
		if len(cm.Data) == 0 && i != 0 {
			t.Errorf("empty shard %d kept", i)
		}
	}
	return out
}

// A busy policy: far more records than one ConfigMap can hold, in a
// v0.1.0 record (everything in shard 0). The sweep spreads them across
// shards, keeps every one that fits, and drops only the oldest.
func TestIssuedRecordShards(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	pol := &decoyv1.ClusterBait{ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "pol-uid"}}
	entry := func(n int) (string, string) {
		jti := fmt.Sprintf("%08x-1d2c-4b7a-9e31-%012x", n, n)
		b, _ := json.Marshal(decoy.Issued{Namespace: "shop-frontend", Pod: fmt.Sprintf("web-7d9f8c6b5-%05d", n),
			PodUID: fmt.Sprintf("%08x-5b1e-4c0d-8f3a-%012x", n, n), Node: "ip-10-0-12-34.eu-west-1.compute.internal",
			Secret: fmt.Sprintf("argocd-deployer-kubeconfig-%08x", n), Expires: now.Add(60 * 24 * time.Hour),
			LastSeen: now.Add(-time.Duration(n) * time.Minute)})
		return jti, string(b)
	}

	for _, tc := range []struct {
		name    string
		records int
		dropped bool
	}{
		{"at the old cap", 5000, false},
		{"beyond what the shards hold", 60000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			legacy := map[string]string{}
			for n := 0; n < tc.records; n++ {
				jti, v := entry(n)
				legacy[jti] = v
			}
			s := runtime.NewScheme()
			_ = clientgoscheme.AddToScheme(s)
			_ = decoyv1.AddToScheme(s)
			c := fake.NewClientBuilder().WithScheme(s).WithObjects(pol,
				&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "decoy-system", Name: decoy.IssuedConfigMapName("p")}, Data: legacy}).Build()
			tr := &IssuedTracker{Client: c, Reader: c, OperatorNamespace: "decoy-system", Log: logr.Discard(), Now: func() time.Time { return now }}
			if err := tr.record(context.Background(), pol, nil); err != nil {
				t.Fatal(err)
			}
			rec := readIssued(t, c, "p")
			if !tc.dropped {
				if len(rec) != tc.records {
					t.Fatalf("kept %d of %d records", len(rec), tc.records)
				}
				return
			}
			if len(rec) < 35000 || len(rec) >= tc.records {
				t.Fatalf("kept %d of %d records", len(rec), tc.records)
			}
			// What was dropped is older than what was kept, shard by shard.
			newestDropped := make([]time.Time, decoy.IssuedShards)
			oldestKept := make([]time.Time, decoy.IssuedShards)
			for n := 0; n < tc.records; n++ {
				jti, _ := entry(n)
				i, seen := decoy.IssuedShard(jti), now.Add(-time.Duration(n)*time.Minute)
				if _, ok := rec[jti]; ok {
					if oldestKept[i].IsZero() || seen.Before(oldestKept[i]) {
						oldestKept[i] = seen
					}
				} else if seen.After(newestDropped[i]) {
					newestDropped[i] = seen
				}
			}
			for i := range oldestKept {
				if !newestDropped[i].IsZero() && !newestDropped[i].Before(oldestKept[i]) {
					t.Errorf("shard %d dropped a record newer than one it kept", i)
				}
			}
		})
	}
}
