package controller

import (
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/honey"
)

func honeyPod(name, ip string, ready bool) *corev1.Pod {
	st := corev1.ConditionFalse
	if ready {
		st = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "decoy-honey", Labels: map[string]string{HoneyPodLabel: HoneyPodLabelValue}},
		Status:     corev1.PodStatus{PodIP: ip, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: st}}},
	}
}

func honeyEndpoint() *decoyv1.HoneyEndpoint {
	class := "nginx"
	return &decoyv1.HoneyEndpoint{
		ObjectMeta: metav1.ObjectMeta{Name: "shop-web", UID: "he-uid"},
		Spec: decoyv1.HoneyEndpointSpec{
			Namespace: "shop", Host: "shop.example.com", Name: "static-content",
			IngressClassName: &class, TLSSecretName: "shop-tls",
			Annotations:           map[string]string{"route.openshift.io/termination": "edge"},
			CredentialsSecretName: "canary-aws", TrustedProxyHops: 2,
			Paths: []decoyv1.HoneyPath{
				{Path: "/.env", Preset: "dotenv"},
				{Path: "/.git/config", Preset: "git-config"},
			},
		},
	}
}

func (e *env) reconcileHoney(name string) {
	e.t.Helper()
	hr := &HoneyEndpointReconciler{DecoyPolicyReconciler: e.r}
	if _, err := hr.Reconcile(e.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
		e.t.Fatalf("reconcile honey: %v", err)
	}
}

func (e *env) honeyEndpoint(name string) *decoyv1.HoneyEndpoint {
	e.t.Helper()
	var he decoyv1.HoneyEndpoint
	e.mustGet(&he, "", name)
	return &he
}

func honeyReady(he *decoyv1.HoneyEndpoint) *metav1.Condition {
	return meta.FindStatusCondition(he.Status.Conditions, "Ready")
}

func TestHoneyEndpointObjects(t *testing.T) {
	e := newEnv(t, ns("shop", nil), ns(opNS, nil), ns("decoy-honey", nil), sourceSecret(), honeyEndpoint(),
		honeyPod("h1", "10.244.2.10", true), honeyPod("h2", "10.244.2.11", false))
	e.r.HoneyNamespace = "decoy-honey"
	e.reconcileHoney("shop-web")

	var svc corev1.Service
	e.mustGet(&svc, "shop", "static-content")
	if svc.Spec.Selector != nil || svc.Spec.Ports[0].Port != 80 || svc.Spec.Ports[0].TargetPort.IntValue() != 8080 {
		t.Fatalf("service %+v", svc.Spec)
	}
	var es discoveryv1.EndpointSlice
	e.mustGet(&es, "shop", "static-content")
	if es.Labels[discoveryv1.LabelServiceName] != "static-content" || len(es.Endpoints) != 2 ||
		es.Endpoints[0].Addresses[0] != "10.244.2.10" || !*es.Endpoints[0].Conditions.Ready || *es.Endpoints[1].Conditions.Ready {
		t.Fatalf("endpointslice %+v", es)
	}
	var ing networkingv1.Ingress
	e.mustGet(&ing, "shop", "static-content")
	rule := ing.Spec.Rules[0]
	if rule.Host != "shop.example.com" || len(rule.HTTP.Paths) != 2 || *rule.HTTP.Paths[0].PathType != networkingv1.PathTypeExact ||
		*ing.Spec.IngressClassName != "nginx" || ing.Spec.TLS[0].SecretName != "shop-tls" ||
		ing.Annotations["route.openshift.io/termination"] != "edge" || len(ing.OwnerReferences) != 0 {
		t.Fatalf("ingress %+v", ing)
	}

	var cm corev1.ConfigMap
	e.mustGet(&cm, "decoy-honey", HoneyConfigMapName)
	var cfg honey.Config
	if err := json.Unmarshal([]byte(cm.Data[HoneyConfigKey]), &cfg); err != nil {
		t.Fatal(err)
	}
	env := cfg.Hosts["shop.example.com"]["/.env"]
	if !strings.Contains(env.Body, "AWS_ACCESS_KEY_ID=AKIAEXAMPLE") || env.Endpoint != "shop-web" || env.Namespace != "shop" ||
		env.Ingress != "static-content" || env.TrustedProxyHops != 2 {
		t.Fatalf("honey config %+v", env)
	}
	he := e.honeyEndpoint("shop-web")
	if c := honeyReady(he); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("ready %+v", c)
	}
	if he.Status.Placement == nil || len(he.Status.Placement.Objects) != 3 { // Service, Ingress, IPv4 slice
		t.Fatalf("placement %+v", he.Status.Placement)
	}
	e.mustGet(&cm, opNS, inventoryName(kindHoneyEndpoint, "shop-web"))

	// Deleting the endpoint removes its objects and its configuration.
	if err := e.c.Delete(e.ctx, he); err != nil {
		t.Fatal(err)
	}
	e.reconcileHoney("shop-web")
	e.mustBeGone(&networkingv1.Ingress{}, "shop", "static-content")
	e.mustBeGone(&corev1.Service{}, "shop", "static-content")
	e.mustBeGone(&discoveryv1.EndpointSlice{}, "shop", "static-content")
	e.mustGet(&cm, "decoy-honey", HoneyConfigMapName)
	if strings.Contains(cm.Data[HoneyConfigKey], "shop.example.com") {
		t.Fatal("honey config still has the host")
	}
}

func TestHoneyEndpointMovesNamespace(t *testing.T) {
	e := newEnv(t, ns("shop", nil), ns("shop2", nil), ns(opNS, nil), ns("decoy-honey", nil), sourceSecret(), honeyEndpoint())
	e.r.HoneyNamespace = "decoy-honey"
	e.reconcileHoney("shop-web")
	he := e.honeyEndpoint("shop-web")
	he.Spec.Namespace = "shop2"
	if err := e.c.Update(e.ctx, he); err != nil {
		t.Fatal(err)
	}
	e.reconcileHoney("shop-web")
	e.mustBeGone(&networkingv1.Ingress{}, "shop", "static-content")
	e.mustGet(&networkingv1.Ingress{}, "shop2", "static-content")
}

func TestHoneyDualStack(t *testing.T) {
	h1 := honeyPod("h1", "10.244.2.10", true)
	h1.Status.PodIPs = []corev1.PodIP{{IP: "10.244.2.10"}, {IP: "fd00:10:244:2::a"}}
	e := newEnv(t, ns("shop", nil), ns(opNS, nil), ns("decoy-honey", nil), sourceSecret(), honeyEndpoint(), h1)
	e.r.HoneyNamespace = "decoy-honey"
	e.reconcileHoney("shop-web")
	var v4, v6 discoveryv1.EndpointSlice
	e.mustGet(&v4, "shop", "static-content")
	e.mustGet(&v6, "shop", "static-content-ipv6")
	if v4.AddressType != discoveryv1.AddressTypeIPv4 || v4.Endpoints[0].Addresses[0] != "10.244.2.10" ||
		v6.AddressType != discoveryv1.AddressTypeIPv6 || v6.Endpoints[0].Addresses[0] != "fd00:10:244:2::a" ||
		v6.Labels[discoveryv1.LabelServiceName] != "static-content" {
		t.Fatalf("v4 %+v\nv6 %+v", v4, v6)
	}
}

func TestHoneyNeverTakesOverExistingIngress(t *testing.T) {
	real := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "static-content", Namespace: "shop", UID: "real"}}
	e := newEnv(t, ns("shop", nil), ns(opNS, nil), ns("decoy-honey", nil), sourceSecret(), honeyEndpoint(), real)
	e.r.HoneyNamespace = "decoy-honey"
	e.reconcileHoney("shop-web")
	var got networkingv1.Ingress
	e.mustGet(&got, "shop", "static-content")
	if len(got.Spec.Rules) != 0 {
		t.Fatal("operator modified an Ingress it did not create")
	}
	if c := honeyReady(e.honeyEndpoint("shop-web")); c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "Ingress static-content") {
		t.Fatalf("want conflict, got %+v", c)
	}
}

func TestHoneyRefusals(t *testing.T) {
	e := newEnv(t, ns("shop", nil), ns(opNS, nil), sourceSecret(), honeyEndpoint())
	e.reconcileHoney("shop-web")
	if c := honeyReady(e.honeyEndpoint("shop-web")); !strings.Contains(c.Message, "--honey-namespace") {
		t.Fatalf("got %+v", c)
	}
	he := honeyEndpoint()
	he.Name, he.UID, he.Spec.Namespace = "sys", "sys-uid", "openshift-console"
	e2 := newEnv(t, ns("openshift-console", nil), ns(opNS, nil), ns("decoy-honey", nil), sourceSecret(), he)
	e2.r.HoneyNamespace = "decoy-honey"
	e2.reconcileHoney("sys")
	if c := honeyReady(e2.honeyEndpoint("sys")); !strings.Contains(c.Message, "platform namespace") {
		t.Fatalf("got %+v", c)
	}
	e2.mustBeGone(&networkingv1.Ingress{}, "openshift-console", "static-content")
}
