package controller

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/clientcmd"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/alerts"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

const opNS = "decoy-system"

type env struct {
	t   *testing.T
	ctx context.Context
	c   client.Client
	r   *DecoyPolicyReconciler
}

func newEnv(t *testing.T, objs ...client.Object) *env {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)

	var n atomic.Int64
	c := fake.NewClientBuilder().
		WithScheme(s).
		WithStatusSubresource(&decoyv1.DecoyPolicy{}, &decoyv1.HoneyEndpoint{}).
		WithObjects(objs...).
		WithInterceptorFuncs(interceptor.Funcs{
			// The fake client does not assign UIDs; the API server does.
			Create: func(ctx context.Context, cl client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if obj.GetUID() == "" {
					obj.SetUID(types.UID(fmt.Sprintf("uid-%d", n.Add(1))))
				}
				return cl.Create(ctx, obj, opts...)
			},
		}).
		Build()
	return &env{t: t, ctx: context.Background(), c: c, r: &DecoyPolicyReconciler{
		Client:             c,
		Reader:             c,
		OperatorNamespace:  opNS,
		OperatorUsername:   "system:serviceaccount:decoy-system:decoy-operator",
		RulesConfigMapName: "decoy-falco-rules",
		KubeconfigServer:   "https://api.example.internal:6443",
		CAData:             []byte("fake-ca"),
	}}
}

func (e *env) reconcile(name string) ctrl.Result {
	e.t.Helper()
	res, err := e.r.Reconcile(e.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Name: name}})
	if err != nil {
		e.t.Fatalf("reconcile: %v", err)
	}
	return res
}

func (e *env) get(obj client.Object, ns, name string) error {
	return e.c.Get(e.ctx, client.ObjectKey{Namespace: ns, Name: name}, obj)
}

func (e *env) mustGet(obj client.Object, ns, name string) {
	e.t.Helper()
	if err := e.get(obj, ns, name); err != nil {
		e.t.Fatalf("get %s/%s: %v", ns, name, err)
	}
}

func (e *env) mustBeGone(obj client.Object, ns, name string) {
	e.t.Helper()
	if err := e.get(obj, ns, name); !apierrors.IsNotFound(err) {
		e.t.Fatalf("%s/%s should be gone, got err=%v", ns, name, err)
	}
}

// populateToken does what kube-controller-manager's tokens controller does.
func (e *env) populateToken(ns, name, token string) {
	e.t.Helper()
	var s corev1.Secret
	e.mustGet(&s, ns, name)
	s.Data = map[string][]byte{corev1.ServiceAccountTokenKey: []byte(token)}
	if err := e.c.Update(e.ctx, &s); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) policy(name string) *decoyv1.DecoyPolicy {
	e.t.Helper()
	var p decoyv1.DecoyPolicy
	e.mustGet(&p, "", name)
	return &p
}

func (e *env) rules() string {
	e.t.Helper()
	var cm corev1.ConfigMap
	e.mustGet(&cm, opNS, "decoy-falco-rules")
	return cm.Data[RulesKey]
}

func ns(name string, lbls map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: lbls}}
}

func basePolicy() *decoyv1.DecoyPolicy {
	return &decoyv1.DecoyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "ci-creds", UID: "policy-uid"},
		Spec: decoyv1.DecoyPolicySpec{
			Namespaces:        []string{"team-a", opNS},
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"decoys": "on"}},
			ServiceAccount: &decoyv1.ServiceAccountDecoy{
				Name:     "argocd-deployer",
				Metadata: decoyv1.ObjectMetaTemplate{Labels: map[string]string{"app.kubernetes.io/part-of": "argocd"}},
				Baits: []decoyv1.Bait{
					{Name: "argocd-deployer-kubeconfig", Kind: decoyv1.BaitKindSecret, Format: decoyv1.BaitFormatKubeconfig},
					{Name: "deploy-settings", Kind: decoyv1.BaitKindConfigMap, Format: decoyv1.BaitFormatToken, Key: "DEPLOY_TOKEN"},
				},
			},
			Secrets: []decoyv1.SecretDecoy{{Name: "aws-backup-credentials", SourceSecretName: "canary-aws"}},
		},
	}
}

func sourceSecret() *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "canary-aws", Namespace: opNS},
		Data:       map[string][]byte{"AWS_ACCESS_KEY_ID": []byte("AKIAEXAMPLE"), "AWS_SECRET_ACCESS_KEY": []byte("s3cr3t")},
	}
}

func readyCondition(p *decoyv1.DecoyPolicy) *metav1.Condition {
	return meta.FindStatusCondition(p.Status.Conditions, "Ready")
}

func TestPlacesDecoysAndRules(t *testing.T) {
	e := newEnv(t, ns("team-a", nil), ns("team-b", map[string]string{"decoys": "on"}), ns("other", nil), ns(opNS, nil), sourceSecret(), basePolicy())
	tokenName := decoy.TokenSecretName("argocd-deployer", "policy-uid", "team-a")

	// First pass: identity and token Secret exist, baits wait for the token.
	res := e.reconcile("ci-creds")
	if res.RequeueAfter != tokenWaitInterval {
		t.Fatalf("want token-wait requeue, got %v", res.RequeueAfter)
	}
	var sa corev1.ServiceAccount
	e.mustGet(&sa, "team-a", "argocd-deployer")
	if sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken {
		t.Fatal("decoy SA must not automount")
	}
	if sa.Labels["app.kubernetes.io/part-of"] != "argocd" || len(sa.OwnerReferences) != 0 {
		t.Fatalf("unexpected SA metadata: %+v", sa.ObjectMeta)
	}
	var tok corev1.Secret
	e.mustGet(&tok, "team-a", tokenName)
	if tok.Type != corev1.SecretTypeServiceAccountToken || tok.Annotations[corev1.ServiceAccountNameKey] != "argocd-deployer" {
		t.Fatalf("bad token secret: %+v", tok)
	}
	e.mustBeGone(&corev1.Secret{}, "team-a", "argocd-deployer-kubeconfig")
	if c := readyCondition(e.policy("ci-creds")); c == nil || c.Reason != "WaitingForToken" {
		t.Fatalf("want WaitingForToken, got %+v", c)
	}
	// Operator namespace and unselected namespaces get nothing.
	e.mustBeGone(&corev1.ServiceAccount{}, opNS, "argocd-deployer")
	e.mustBeGone(&corev1.ServiceAccount{}, "other", "argocd-deployer")

	// Second pass: token populated, baits planted.
	e.populateToken("team-a", tokenName, "tok-a")
	e.populateToken("team-b", decoy.TokenSecretName("argocd-deployer", "policy-uid", "team-b"), "tok-b")
	res = e.reconcile("ci-creds")
	if res.RequeueAfter != driftCheckInterval {
		t.Fatalf("want drift requeue, got %v", res.RequeueAfter)
	}

	var kc corev1.Secret
	e.mustGet(&kc, "team-a", "argocd-deployer-kubeconfig")
	cfg, err := clientcmd.Load(kc.Data["kubeconfig"])
	if err != nil {
		t.Fatal(err)
	}
	ctx := cfg.Contexts[cfg.CurrentContext]
	if cfg.AuthInfos[ctx.AuthInfo].Token != "tok-a" || cfg.Clusters[ctx.Cluster].Server != "https://api.example.internal:6443" || ctx.Namespace != "team-a" {
		t.Fatalf("bad kubeconfig: %s", kc.Data["kubeconfig"])
	}
	var cm corev1.ConfigMap
	e.mustGet(&cm, "team-b", "deploy-settings")
	if cm.Data["DEPLOY_TOKEN"] != "tok-b" {
		t.Fatalf("bad token bait: %+v", cm.Data)
	}
	var aws corev1.Secret
	e.mustGet(&aws, "team-b", "aws-backup-credentials")
	if string(aws.Data["AWS_ACCESS_KEY_ID"]) != "AKIAEXAMPLE" {
		t.Fatalf("static secret not copied: %+v", aws.Data)
	}

	p := e.policy("ci-creds")
	if c := readyCondition(p); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("want Ready, got %+v", c)
	}
	if len(p.Status.Placements) != 2 || len(p.Finalizers) != 1 {
		t.Fatalf("bad status/finalizers: %+v %v", p.Status.Placements, p.Finalizers)
	}

	rules := e.rules()
	for _, want := range []string{
		"system:serviceaccount:team-a:argocd-deployer",
		"system:serviceaccount:team-b:argocd-deployer",
		"argocd-deployer-kubeconfig",
		"aws-backup-credentials",
		tokenName,
		"system:serviceaccount:decoy-system:decoy-operator",
		"Decoy Kubernetes Credential Used",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules missing %q:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "deploy-settings") {
		t.Error("ConfigMap baits should not be in the Secret-read list")
	}
}

func TestNeverTouchesExistingObjects(t *testing.T) {
	real := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "argocd-deployer-kubeconfig", Namespace: "team-a", UID: "real-uid"},
		Data:       map[string][]byte{"kubeconfig": []byte("the real one")},
	}
	p := basePolicy()
	p.Spec.NamespaceSelector = nil
	p.Spec.Namespaces = []string{"team-a"}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), sourceSecret(), real, p)
	e.reconcile("ci-creds")
	e.populateToken("team-a", decoy.TokenSecretName("argocd-deployer", "policy-uid", "team-a"), "tok")
	e.reconcile("ci-creds")

	var got corev1.Secret
	e.mustGet(&got, "team-a", "argocd-deployer-kubeconfig")
	if string(got.Data["kubeconfig"]) != "the real one" {
		t.Fatal("operator overwrote a Secret it did not create")
	}
	c := readyCondition(e.policy("ci-creds"))
	if c == nil || c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "not created by this policy") {
		t.Fatalf("want conflict condition, got %+v", c)
	}

	// Deleting the policy must leave the real Secret alone.
	pol := e.policy("ci-creds")
	if err := e.c.Delete(e.ctx, pol); err != nil {
		t.Fatal(err)
	}
	e.reconcile("ci-creds")
	e.mustGet(&got, "team-a", "argocd-deployer-kubeconfig")
	e.mustBeGone(&corev1.ServiceAccount{}, "team-a", "argocd-deployer")
}

func TestRemovesStaleDecoysAndCleansUp(t *testing.T) {
	e := newEnv(t, ns("team-a", nil), ns("team-b", map[string]string{"decoys": "on"}), ns(opNS, nil), sourceSecret(), basePolicy())
	e.reconcile("ci-creds")
	for _, n := range []string{"team-a", "team-b"} {
		e.populateToken(n, decoy.TokenSecretName("argocd-deployer", "policy-uid", n), "tok-"+n)
	}
	e.reconcile("ci-creds")

	// Drop a bait from the spec and un-label team-b.
	p := e.policy("ci-creds")
	p.Spec.ServiceAccount.Baits = p.Spec.ServiceAccount.Baits[:1]
	if err := e.c.Update(e.ctx, p); err != nil {
		t.Fatal(err)
	}
	var nb corev1.Namespace
	e.mustGet(&nb, "", "team-b")
	nb.Labels = nil
	if err := e.c.Update(e.ctx, &nb); err != nil {
		t.Fatal(err)
	}
	e.reconcile("ci-creds")

	e.mustBeGone(&corev1.ConfigMap{}, "team-a", "deploy-settings")
	e.mustGet(&corev1.Secret{}, "team-a", "argocd-deployer-kubeconfig")
	e.mustBeGone(&corev1.ServiceAccount{}, "team-b", "argocd-deployer")
	e.mustBeGone(&corev1.Secret{}, "team-b", "aws-backup-credentials")
	if strings.Contains(e.rules(), "team-b") {
		t.Fatal("rules still mention team-b")
	}

	// A deleted bait is recreated on the next drift check.
	if err := e.c.Delete(e.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "argocd-deployer-kubeconfig", Namespace: "team-a"}}); err != nil {
		t.Fatal(err)
	}
	e.reconcile("ci-creds")
	e.mustGet(&corev1.Secret{}, "team-a", "argocd-deployer-kubeconfig")

	// Deleting the policy removes everything and empties the rules.
	if err := e.c.Delete(e.ctx, e.policy("ci-creds")); err != nil {
		t.Fatal(err)
	}
	e.reconcile("ci-creds")
	e.mustBeGone(&corev1.ServiceAccount{}, "team-a", "argocd-deployer")
	e.mustBeGone(&corev1.Secret{}, "team-a", "argocd-deployer-kubeconfig")
	e.mustBeGone(&corev1.Secret{}, "team-a", "aws-backup-credentials")
	e.mustBeGone(&decoyv1.DecoyPolicy{}, "", "ci-creds")
	if strings.Contains(e.rules(), "argocd-deployer") {
		t.Fatalf("rules not emptied:\n%s", e.rules())
	}
}

func TestMissingSourceSecretReported(t *testing.T) {
	p := basePolicy()
	p.Spec.ServiceAccount = nil
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), p)
	e.reconcile("ci-creds")
	c := readyCondition(e.policy("ci-creds"))
	if c == nil || c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "canary-aws") {
		t.Fatalf("want missing-source condition, got %+v", c)
	}
}

func TestPodInjectionRulesAndValidation(t *testing.T) {
	p := basePolicy()
	p.Spec.PodInjection = &decoyv1.PodInjection{
		Mounts: []decoyv1.DecoyMount{
			{Name: "argocd-deployer-kubeconfig", MountPath: "/etc/argocd/"},
			{Name: "typo", MountPath: "/etc/typo"},
		},
	}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), sourceSecret(), p)
	e.reconcile("ci-creds")
	rules := e.rules()
	for _, want := range []string{"- /etc/argocd\n", "Decoy File Read In Container", "source: syscall"} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules missing %q:\n%s", want, rules)
		}
	}
	c := readyCondition(e.policy("ci-creds"))
	if c == nil || c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, `"typo" is not a bait`) {
		t.Fatalf("want invalid-mount condition, got %+v", c)
	}
}

func TestLostStatusIsRecoveredFromInventory(t *testing.T) {
	p := basePolicy()
	p.Spec.NamespaceSelector = nil
	p.Spec.Namespaces = []string{"team-a"}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), sourceSecret(), p)
	e.reconcile("ci-creds")
	e.populateToken("team-a", decoy.TokenSecretName("argocd-deployer", "policy-uid", "team-a"), "tok")
	e.reconcile("ci-creds")
	var cm corev1.ConfigMap
	e.mustGet(&cm, opNS, inventoryName(kindDecoyPolicy, "ci-creds"))
	if !strings.Contains(cm.Data[inventoryKey], "argocd-deployer-kubeconfig") || cm.OwnerReferences[0].UID != "policy-uid" {
		t.Fatalf("inventory: %+v", cm)
	}

	// Status lost (a restore without status, a replace).
	pol := e.policy("ci-creds")
	pol.Status = decoyv1.DecoyPolicyStatus{}
	if err := e.c.Status().Update(e.ctx, pol); err != nil {
		t.Fatal(err)
	}
	// A new process: no in-memory memory of what it created.
	e.r.created = nil
	e.reconcile("ci-creds")
	if c := readyCondition(e.policy("ci-creds")); c.Status != metav1.ConditionTrue {
		t.Fatalf("without the inventory this would be a conflict on every object: %+v", c)
	}
	if n := len(e.policy("ci-creds").Status.Placements[0].Objects); n < 4 {
		t.Fatalf("record not recovered: %d objects", n)
	}
	// And cleanup still works.
	e.r.created = nil
	pol = e.policy("ci-creds")
	pol.Status = decoyv1.DecoyPolicyStatus{}
	_ = e.c.Status().Update(e.ctx, pol)
	if err := e.c.Delete(e.ctx, e.policy("ci-creds")); err != nil {
		t.Fatal(err)
	}
	e.reconcile("ci-creds")
	e.mustBeGone(&corev1.ServiceAccount{}, "team-a", "argocd-deployer")
	e.mustBeGone(&corev1.Secret{}, "team-a", "argocd-deployer-kubeconfig")
}

func TestDeadDecoyTokenFailsReady(t *testing.T) {
	p := basePolicy()
	p.Spec.NamespaceSelector = nil
	p.Spec.Namespaces = []string{"team-a"}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), sourceSecret(), p)
	valid := true
	e.r.TokenReviewer = func(_ context.Context, token string) (string, bool, error) {
		return "system:serviceaccount:team-a:argocd-deployer", valid && token == "tok", nil
	}
	e.reconcile("ci-creds")
	e.populateToken("team-a", decoy.TokenSecretName("argocd-deployer", "policy-uid", "team-a"), "tok")
	e.reconcile("ci-creds")
	if c := readyCondition(e.policy("ci-creds")); c.Status != metav1.ConditionTrue {
		t.Fatalf("healthy token: %+v", c)
	}
	valid = false // the service account was recreated, say
	e.reconcile("ci-creds")
	if c := readyCondition(e.policy("ci-creds")); c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "no longer authenticates") {
		t.Fatalf("dead token: %+v", c)
	}
}

func TestQuarantinedPodsReported(t *testing.T) {
	p := basePolicy()
	p.Spec.NamespaceSelector = nil
	p.Spec.Namespaces = []string{"team-a"}
	q := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "web-1",
		Labels:      map[string]string{alerts.QuarantineLabel: "true"},
		Annotations: map[string]string{alerts.QuarantineReasonAnnotation: `{"time":"2026-11-28T11:00:00Z","rule":"Decoy File Read In Container"}`}}}
	other := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "elsewhere", Name: "x", Labels: map[string]string{alerts.QuarantineLabel: "true"}}}
	e := newEnv(t, ns("team-a", nil), ns("elsewhere", nil), ns(opNS, nil), sourceSecret(), p, q, other)
	e.reconcile("ci-creds")
	got := e.policy("ci-creds").Status.QuarantinedPods
	if len(got) != 1 || got[0].Pod != "team-a/web-1" || got[0].Rule != "Decoy File Read In Container" || got[0].Since == nil || got[0].Since.Hour() != 11 {
		t.Fatalf("quarantined pods %+v", got)
	}
}
