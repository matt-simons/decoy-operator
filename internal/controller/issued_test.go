package controller

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

func jwt(jti, sub string, exp time.Time) string {
	c, _ := json.Marshal(map[string]any{"jti": jti, "sub": sub, "exp": exp.Unix()})
	return "h." + base64.RawURLEncoding.EncodeToString(c) + ".s"
}

const decoySub = "system:serviceaccount:shop:argocd-deployer"

func TestIssuedTracker(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	bait := decoyv1.Bait{Name: "argocd-deployer-kubeconfig", Format: decoyv1.BaitFormatToken}
	pol := &decoyv1.DecoyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "p", UID: "pol-uid"},
		Spec: decoyv1.DecoyPolicySpec{
			ServiceAccount: &decoyv1.ServiceAccountDecoy{Name: "argocd-deployer", Baits: []decoyv1.Bait{bait}},
			PodInjection:   &decoyv1.PodInjection{Mounts: []decoyv1.DecoyMount{{Name: bait.Name, MountPath: "/etc/x"}}},
		},
		Status: decoyv1.DecoyPolicyStatus{Placements: []decoyv1.Placement{{Namespace: "shop"}}},
	}
	secret := func(jti, sub string, exp time.Time) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: decoy.PerPodSecretName(bait.Name, jti)},
			Data: map[string][]byte{"token": []byte(jwt(jti, sub, exp))}}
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
	minted := 0
	c := fake.NewClientBuilder().WithScheme(s).
		WithObjects(pol, fresh, expiring, foreign, record,
			podFor("web-1", "1", fresh), podFor("web-2", "2", expiring), podFor("app-3", "3", foreign)).
		WithInterceptorFuncs(interceptor.Funcs{SubResourceCreate: func(ctx context.Context, c client.Client, sub string, obj, req client.Object, _ ...client.SubResourceCreateOption) error {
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
	if minted != 1 || !strings.Contains(string(get(expiring).Data["token"]), jwt("renewed", decoySub, now.Add(90*24*time.Hour))) {
		t.Fatalf("expiring token not renewed in place (minted %d)", minted)
	}

	var cm corev1.ConfigMap
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(record), &cm); err != nil {
		t.Fatal(err)
	}
	for jti, pod := range map[string]string{"fresh": "web-1", "expiring": "web-2", "renewed": "web-2"} {
		var e decoy.Issued
		if err := json.Unmarshal([]byte(cm.Data[jti]), &e); err != nil || e.Pod != pod || e.PodUID == "" || e.Node != "worker-1" {
			t.Errorf("record for %s: %+v %v", jti, e, err)
		}
	}
	if _, ok := cm.Data["old"]; ok {
		t.Error("expired record kept")
	}
	if _, ok := cm.Data["foreign"]; ok {
		t.Error("recorded a token that isn't a decoy's")
	}
}
