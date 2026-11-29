package heartbeat

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

func setup(t *testing.T, extra ...client.Object) (client.Client, *Runner) {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)
	tok := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "decoy-system", Name: tokenSecretName,
			Annotations: map[string]string{corev1.ServiceAccountNameKey: ServiceAccountName}},
		Type: corev1.SecretTypeServiceAccountToken,
		Data: map[string][]byte{"token": []byte("hb-token")},
	}
	pol := &decoyv1.ClusterBait{ObjectMeta: metav1.ObjectMeta{Name: "p"}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(append([]client.Object{tok, pol}, extra...)...).WithStatusSubresource(pol).Build()
	return c, &Runner{Client: c, Reader: c, Namespace: "decoy-system", Timeout: 2 * time.Second, Log: logr.Discard()}
}

func condition(t *testing.T, c client.Client) *metav1.Condition {
	t.Helper()
	var p decoyv1.ClusterBait
	if err := c.Get(context.Background(), client.ObjectKey{Name: "p"}, &p); err != nil {
		t.Fatal(err)
	}
	return meta.FindStatusCondition(p.Status.Conditions, Condition)
}

func TestHeartbeatDetected(t *testing.T) {
	c, h := setup(t)
	rec := &Recorder{Client: c, Namespace: "decoy-system", Log: logr.Discard()}
	var sentWith string
	// The pipeline: the request is audited, Falco alerts, the receiver
	// records the nonce.
	h.Send = func(ctx context.Context, _ Target, token, path string) error {
		sentWith = token
		nonce, ok := NonceFromURI(path)
		if !ok {
			t.Fatalf("no nonce in %s", path)
		}
		go func() { time.Sleep(100 * time.Millisecond); rec.Seen(ctx, nonce) }()
		return nil
	}
	h.Once(context.Background())
	if sentWith != "hb-token" {
		t.Fatalf("heartbeat sent with %q", sentWith)
	}
	if cond := condition(t, c); cond == nil || cond.Status != metav1.ConditionTrue || cond.Reason != "HeartbeatDetected" {
		t.Fatalf("condition %+v", cond)
	}
	var sa corev1.ServiceAccount
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "decoy-system", Name: ServiceAccountName}, &sa); err != nil || *sa.AutomountServiceAccountToken {
		t.Fatalf("heartbeat identity: %v %+v", err, sa)
	}
}

func TestHeartbeatLost(t *testing.T) {
	c, h := setup(t)
	h.Send = func(context.Context, Target, string, string) error { return nil } // alert never arrives
	start := time.Now()
	h.Once(context.Background())
	if time.Since(start) < 2*time.Second {
		t.Fatal("gave up before the timeout")
	}
	cond := condition(t, c)
	if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "audit feed, Falco") {
		t.Fatalf("condition %+v", cond)
	}
}

func TestNonceFromURI(t *testing.T) {
	if n, ok := NonceFromURI("/api/v1/namespaces/decoy-system/configmaps/decoy-heartbeat-0123456789abcdef"); !ok || n != "0123456789abcdef" {
		t.Fatal(n, ok)
	}
	if _, ok := NonceFromURI("/api/v1/namespaces/shop/secrets"); ok {
		t.Fatal("matched a non-heartbeat URI")
	}
}

func slice(ns, svc string, port int32, addrs ...string) *discoveryv1.EndpointSlice {
	sl := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Namespace: ns, Name: svc + "-x", Labels: map[string]string{discoveryv1.LabelServiceName: svc}},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       []discoveryv1.EndpointPort{{Port: &port}},
	}
	for _, a := range addrs {
		sl.Endpoints = append(sl.Endpoints, discoveryv1.Endpoint{Addresses: []string{a}})
	}
	return sl
}

// Three kube-apiservers and an openshift-apiserver; the audit log of one
// kube-apiserver is not watched.
func TestHeartbeatThroughEveryAPIServer(t *testing.T) {
	c, h := setup(t,
		slice("default", "kubernetes", 6443, "10.0.0.1", "10.0.0.2", "10.0.0.3"),
		slice("openshift-apiserver", "api", 8443, "10.128.0.9"))
	h.ServiceCAFile = "/var/run/secrets/kubernetes.io/serviceaccount/service-ca.crt"
	rec := &Recorder{Client: c, Namespace: "decoy-system", Log: logr.Discard()}
	sent := map[string]Target{}
	h.Send = func(ctx context.Context, tg Target, _, path string) error {
		sent[tg.Name] = tg
		if strings.Contains(path, "project.openshift.io") != strings.HasPrefix(tg.Name, "openshift-apiserver") {
			t.Errorf("%s got path %s", tg.Name, path)
		}
		if tg.Host != "10.0.0.2" && !strings.Contains(tg.Host, "10.0.0.2") {
			nonce, _ := NonceFromURI(path)
			go rec.Seen(ctx, nonce)
		}
		return nil
	}
	h.Once(context.Background())

	if len(sent) != 4 {
		t.Fatalf("heartbeats sent to %v, want 4 instances", sent)
	}
	if tg := sent["openshift-apiserver 10.128.0.9:8443"]; tg.ServerName != "api.openshift-apiserver.svc" || tg.CAFile != h.ServiceCAFile {
		t.Fatalf("openshift-apiserver target %+v", tg)
	}
	if tg := sent["kube-apiserver 10.0.0.1:6443"]; tg.Host != "https://10.0.0.1:6443" || tg.ServerName != "kubernetes.default.svc" || tg.CAFile != "" {
		t.Fatalf("kube-apiserver target %+v", tg)
	}
	cond := condition(t, c)
	if cond == nil || cond.Status != metav1.ConditionFalse || !strings.Contains(cond.Message, "through 1 of 4 API servers: kube-apiserver 10.0.0.2:6443") {
		t.Fatalf("condition %+v", cond)
	}
}

func TestHeartbeatFallsBackToConfiguredAddress(t *testing.T) {
	_, h := setup(t)
	ts := h.Targets(context.Background())
	if len(ts) != 1 || ts[0].Host != "" || !strings.Contains(ts[0].Name, "configured address") {
		t.Fatalf("targets %+v", ts)
	}
}
