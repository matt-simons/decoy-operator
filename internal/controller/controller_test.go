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
	"github.com/matt-simons/decoy-operator/internal/catalog"
	"github.com/matt-simons/decoy-operator/internal/decoy"
)

const opNS = "decoy-system"

type env struct {
	t   *testing.T
	ctx context.Context
	c   client.Client
	r   *Core
}

func newEnv(t *testing.T, objs ...client.Object) *env {
	t.Helper()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)

	var n atomic.Int64
	c := fake.NewClientBuilder().
		WithScheme(s).
		WithStatusSubresource(&decoyv1.ClusterBait{}, &decoyv1.Plant{}, &decoyv1.ClusterPlant{}, &decoyv1.HoneyEndpoint{}).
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
	return &env{t: t, ctx: context.Background(), c: c, r: &Core{
		Client:             c,
		Reader:             c,
		OperatorNamespace:  opNS,
		OperatorUsername:   "system:serviceaccount:decoy-system:decoy-operator",
		RulesConfigMapName: "decoy-falco-rules",
		KubeconfigServer:   "https://api.example.internal:6443",
		CAData:             []byte("fake-ca"),
	}}
}

// settle runs every controller, and the rules writer, until things stop
// changing (a few rounds: a Plant waits for its bait's identity, which
// waits for the Plant to be accepted).
func (e *env) settle() {
	e.t.Helper()
	for range 4 {
		var cps decoyv1.ClusterPlantList
		e.must(e.c.List(e.ctx, &cps))
		for _, cp := range cps.Items {
			e.run(&ClusterPlantReconciler{Core: e.r}, "", cp.Name)
		}
		var plants decoyv1.PlantList
		e.must(e.c.List(e.ctx, &plants))
		for _, p := range plants.Items {
			e.run(&PlantReconciler{Core: e.r}, p.Namespace, p.Name)
		}
		var baits decoyv1.ClusterBaitList
		e.must(e.c.List(e.ctx, &baits))
		for _, b := range baits.Items {
			e.run(&ClusterBaitReconciler{Core: e.r}, "", b.Name)
		}
		falcoErr, err := e.r.syncRules(e.ctx)
		e.must(err)
		e.r.rules = rulesResult{synced: true, falcoErr: falcoErr}
	}
}

func (e *env) run(r reconcileFunc, ns, name string) {
	e.t.Helper()
	if _, err := r.Reconcile(e.ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: name}}); err != nil {
		e.t.Fatalf("reconcile %s/%s: %v", ns, name, err)
	}
}

type reconcileFunc interface {
	Reconcile(context.Context, ctrl.Request) (ctrl.Result, error)
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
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
func (e *env) populateToken(ns, token string) {
	e.t.Helper()
	var s corev1.Secret
	e.mustGet(&s, ns, tokenNameFor(ns))
	s.Data = map[string][]byte{corev1.ServiceAccountTokenKey: []byte(token)}
	e.must(e.c.Update(e.ctx, &s))
}

func (e *env) bait(name string) *decoyv1.ClusterBait {
	e.t.Helper()
	var b decoyv1.ClusterBait
	e.mustGet(&b, "", name)
	return &b
}

func (e *env) plant(ns, name string) *decoyv1.Plant {
	e.t.Helper()
	var p decoyv1.Plant
	e.mustGet(&p, ns, name)
	return &p
}

func (e *env) rules() string {
	e.t.Helper()
	var cm corev1.ConfigMap
	e.mustGet(&cm, opNS, "decoy-falco-rules")
	return cm.Data[RulesKey]
}

func cond(conds []metav1.Condition, t string) *metav1.Condition {
	return meta.FindStatusCondition(conds, t)
}

func ns(name string, lbls map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: lbls}}
}

func tokenNameFor(ns string) string {
	return decoy.TokenSecretName("argocd-deployer", "bait-uid", ns)
}

func tokenBait() *decoyv1.ClusterBait {
	return &decoyv1.ClusterBait{
		ObjectMeta: metav1.ObjectMeta{Name: "argocd-deployer", UID: "bait-uid"},
		Spec: decoyv1.ClusterBaitSpec{KubernetesToken: &decoyv1.KubernetesTokenGenerator{ServiceAccount: decoyv1.DecoyServiceAccount{
			Name: "argocd-deployer", Metadata: decoyv1.ObjectMetaTemplate{Labels: map[string]string{"app.kubernetes.io/part-of": "argocd"}},
		}}},
	}
}

func suppliedBait() *decoyv1.ClusterBait {
	return &decoyv1.ClusterBait{
		ObjectMeta: metav1.ObjectMeta{Name: "aws-backup", UID: "supplied-uid"},
		Spec:       decoyv1.ClusterBaitSpec{Supplied: &decoyv1.SuppliedGenerator{SecretName: "canary-aws"}},
	}
}

func sourceSecret() *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "canary-aws", Namespace: opNS},
		Data:       map[string][]byte{"AWS_ACCESS_KEY_ID": []byte("AKIAEXAMPLE"), "AWS_SECRET_ACCESS_KEY": []byte("s3cr3t")},
	}
}

func secretPlant(ns, name, bait, object string) *decoyv1.Plant {
	return &decoyv1.Plant{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: decoyv1.PlantSpec{BaitRef: decoyv1.BaitRef{Name: bait}, Secret: &decoyv1.ObjectLocation{Name: object}}}
}

func configMapPlant(ns, name, bait, object string) *decoyv1.Plant {
	return &decoyv1.Plant{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: decoyv1.PlantSpec{BaitRef: decoyv1.BaitRef{Name: bait}, ConfigMap: &decoyv1.ObjectLocation{Name: object}}}
}

func TestPlacesDecoysAndRules(t *testing.T) {
	e := newEnv(t, ns("team-a", nil), ns("team-b", nil), ns(opNS, nil), sourceSecret(), tokenBait(), suppliedBait(),
		secretPlant("team-a", "kc", "argocd-deployer", "argocd-deployer-kubeconfig"),
		configMapPlant("team-b", "settings", "argocd-deployer", "deploy-settings"),
		secretPlant("team-b", "aws", "aws-backup", "aws-backup-credentials"),
		secretPlant(opNS, "nope", "argocd-deployer", "x"))

	// The identity and its token Secret appear; copies wait for the token.
	e.settle()
	var sa corev1.ServiceAccount
	e.mustGet(&sa, "team-a", "argocd-deployer")
	if sa.AutomountServiceAccountToken == nil || *sa.AutomountServiceAccountToken {
		t.Fatal("decoy SA must not automount")
	}
	if sa.Labels["app.kubernetes.io/part-of"] != "argocd" || len(sa.OwnerReferences) != 0 {
		t.Fatalf("unexpected SA metadata: %+v", sa.ObjectMeta)
	}
	var tok corev1.Secret
	e.mustGet(&tok, "team-a", tokenNameFor("team-a"))
	if tok.Type != corev1.SecretTypeServiceAccountToken || tok.Annotations[corev1.ServiceAccountNameKey] != "argocd-deployer" {
		t.Fatalf("bad token secret: %+v", tok)
	}
	e.mustBeGone(&corev1.Secret{}, "team-a", "argocd-deployer-kubeconfig")
	if c := cond(e.plant("team-a", "kc").Status.Conditions, catalog.ConditionReady); c == nil || c.Reason != "WaitingForToken" {
		t.Fatalf("want WaitingForToken, got %+v", c)
	}
	// The operator's namespace is refused, and gets no identity.
	if c := cond(e.plant(opNS, "nope").Status.Conditions, catalog.ConditionAccepted); c == nil || c.Reason != "NotAllowedByBait" {
		t.Fatalf("operator namespace plant: %+v", c)
	}
	e.mustBeGone(&corev1.ServiceAccount{}, opNS, "argocd-deployer")
	// The supplied bait needs no identity: its copy is in place already.
	var aws corev1.Secret
	e.mustGet(&aws, "team-b", "aws-backup-credentials")
	if string(aws.Data["AWS_ACCESS_KEY_ID"]) != "AKIAEXAMPLE" {
		t.Fatalf("supplied copy: %+v", aws.Data)
	}

	e.populateToken("team-a", "tok-a")
	e.populateToken("team-b", "tok-b")
	e.settle()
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
	if len(kc.OwnerReferences) != 0 || len(kc.Labels) != 0 {
		t.Fatalf("a copy must look ordinary: %+v", kc.ObjectMeta)
	}
	var cm corev1.ConfigMap
	e.mustGet(&cm, "team-b", "deploy-settings")
	if !strings.Contains(cm.Data["kubeconfig"], "tok-b") {
		t.Fatalf("ConfigMap copy: %+v", cm.Data)
	}

	b := e.bait("argocd-deployer")
	if c := cond(b.Status.Conditions, catalog.ConditionReady); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("bait Ready: %+v", c)
	}
	if len(b.Status.Identities) != 2 || b.Status.Plants != 3 || len(b.Finalizers) != 1 {
		t.Fatalf("bait status %+v", b.Status)
	}
	p := e.plant("team-a", "kc")
	if c := cond(p.Status.Conditions, catalog.ConditionReady); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("plant Ready: %+v", c)
	}
	if !strings.Contains(p.Annotations[plantObjectsAnnotation], "argocd-deployer-kubeconfig") {
		t.Fatalf("record annotation: %v", p.Annotations)
	}

	rules := e.rules()
	for _, want := range []string{
		"system:serviceaccount:team-a:argocd-deployer",
		"system:serviceaccount:team-b:argocd-deployer",
		"argocd-deployer-kubeconfig",
		"aws-backup-credentials",
		tokenNameFor("team-a"),
		"system:serviceaccount:decoy-system:decoy-operator",
		"Decoy Kubernetes Credential Used",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules missing %q:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "deploy-settings") {
		t.Error("ConfigMap copies should not be in the Secret-read list")
	}
}

func TestNeverTouchesExistingObjects(t *testing.T) {
	real := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "argocd-deployer-kubeconfig", Namespace: "team-a", UID: "real-uid"},
		Data:       map[string][]byte{"kubeconfig": []byte("the real one")},
	}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), real, tokenBait(), secretPlant("team-a", "kc", "argocd-deployer", "argocd-deployer-kubeconfig"))
	e.settle()
	e.populateToken("team-a", "tok")
	e.settle()

	var got corev1.Secret
	e.mustGet(&got, "team-a", "argocd-deployer-kubeconfig")
	if string(got.Data["kubeconfig"]) != "the real one" {
		t.Fatal("operator overwrote a Secret it did not create")
	}
	c := cond(e.plant("team-a", "kc").Status.Conditions, catalog.ConditionReady)
	if c == nil || c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "not created by decoy-operator") {
		t.Fatalf("want conflict condition, got %+v", c)
	}

	// Removing the Plant, then the bait, leaves the real Secret alone.
	e.must(e.c.Delete(e.ctx, e.plant("team-a", "kc")))
	e.settle()
	e.must(e.c.Delete(e.ctx, e.bait("argocd-deployer")))
	e.settle()
	e.mustGet(&got, "team-a", "argocd-deployer-kubeconfig")
	e.mustBeGone(&corev1.ServiceAccount{}, "team-a", "argocd-deployer")
}

func TestPlantLifecycleAndBaitRetirement(t *testing.T) {
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), tokenBait(), secretPlant("team-a", "kc", "argocd-deployer", "argocd-deployer-kubeconfig"))
	e.settle()
	e.populateToken("team-a", "tok")
	e.settle()

	// Moving the copy removes the old one.
	p := e.plant("team-a", "kc")
	p.Spec.Secret.Name = "ci-kubeconfig"
	e.must(e.c.Update(e.ctx, p))
	e.settle()
	e.mustBeGone(&corev1.Secret{}, "team-a", "argocd-deployer-kubeconfig")
	e.mustGet(&corev1.Secret{}, "team-a", "ci-kubeconfig")

	// A deleted copy is put back on the next check.
	e.must(e.c.Delete(e.ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "ci-kubeconfig", Namespace: "team-a"}}))
	e.settle()
	e.mustGet(&corev1.Secret{}, "team-a", "ci-kubeconfig")

	// The bait can't be retired while planted: its decoys stay.
	e.must(e.c.Delete(e.ctx, e.bait("argocd-deployer")))
	e.settle()
	if c := cond(e.bait("argocd-deployer").Status.Conditions, catalog.ConditionReady); c == nil || c.Reason != "StillPlanted" {
		t.Fatalf("want StillPlanted, got %+v", c)
	}
	e.mustGet(&corev1.ServiceAccount{}, "team-a", "argocd-deployer")

	// Deleting the Plant removes its copy; the identity stays until the
	// bait goes, so copies stolen earlier still alert.
	e.must(e.c.Delete(e.ctx, e.plant("team-a", "kc")))
	e.run(&PlantReconciler{Core: e.r}, "team-a", "kc")
	e.mustBeGone(&corev1.Secret{}, "team-a", "ci-kubeconfig")
	e.mustGet(&corev1.ServiceAccount{}, "team-a", "argocd-deployer")

	e.settle()
	e.mustBeGone(&corev1.ServiceAccount{}, "team-a", "argocd-deployer")
	e.mustBeGone(&corev1.Secret{}, "team-a", tokenNameFor("team-a"))
	e.mustBeGone(&decoyv1.ClusterBait{}, "", "argocd-deployer")
	if strings.Contains(e.rules(), "argocd-deployer") {
		t.Fatalf("rules not emptied:\n%s", e.rules())
	}
}

func TestPlantRefusals(t *testing.T) {
	limited := tokenBait()
	limited.Spec.Conditions = []decoyv1.BaitCondition{{NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}}}}
	second := tokenBait()
	second.Name, second.UID = "argocd-deployer-2", "bait-2"
	second.CreationTimestamp = metav1.Now()
	e := newEnv(t, ns("team-a", nil), ns("team-b", map[string]string{"env": "prod"}), ns(opNS, nil), sourceSecret(), limited, second, suppliedBait(),
		secretPlant("team-a", "kc", "argocd-deployer", "kc"),
		secretPlant("team-b", "kc", "argocd-deployer", "kc"),
		configMapPlant("team-b", "aws", "aws-backup", "aws"),
		secretPlant("team-b", "missing", "no-such-bait", "x"),
		secretPlant("team-b", "dup", "argocd-deployer-2", "x"))
	e.settle()

	for _, tc := range []struct{ ns, name, reason string }{
		{"team-a", "kc", "NotAllowedByBait"},
		{"team-b", "aws", "LocationNotSupported"},
		{"team-b", "missing", "BaitNotFound"},
		{"team-b", "dup", "BaitNotAccepted"},
	} {
		if c := cond(e.plant(tc.ns, tc.name).Status.Conditions, catalog.ConditionAccepted); c == nil || c.Status != metav1.ConditionFalse || c.Reason != tc.reason {
			t.Errorf("%s/%s: want %s, got %+v", tc.ns, tc.name, tc.reason, c)
		}
	}
	if c := cond(e.plant("team-b", "missing").Status.Conditions, conditionResolvedRefs); c == nil || c.Status != metav1.ConditionFalse {
		t.Errorf("ResolvedRefs: %+v", c)
	}
	if c := cond(e.bait("argocd-deployer-2").Status.Conditions, catalog.ConditionAccepted); c == nil || c.Reason != "IdentityInUse" {
		t.Errorf("second bait for the same identity: %+v", c)
	}
	e.mustBeGone(&corev1.ServiceAccount{}, "team-a", "argocd-deployer")
	e.mustGet(&corev1.ServiceAccount{}, "team-b", "argocd-deployer")

	// Relabelling the namespace lets it in.
	var na corev1.Namespace
	e.mustGet(&na, "", "team-a")
	na.Labels = map[string]string{"env": "prod"}
	e.must(e.c.Update(e.ctx, &na))
	e.settle()
	if c := cond(e.plant("team-a", "kc").Status.Conditions, catalog.ConditionAccepted); c == nil || c.Status != metav1.ConditionTrue {
		t.Errorf("after relabelling: %+v", c)
	}
}

func TestMissingSourceSecretReported(t *testing.T) {
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), suppliedBait(), secretPlant("team-a", "aws", "aws-backup", "aws"))
	e.settle()
	if c := cond(e.bait("aws-backup").Status.Conditions, catalog.ConditionReady); c == nil || c.Reason != "SourceMissing" || !strings.Contains(c.Message, "canary-aws") {
		t.Fatalf("bait: %+v", c)
	}
	if c := cond(e.plant("team-a", "aws").Status.Conditions, catalog.ConditionReady); c == nil || c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "canary-aws") {
		t.Fatalf("plant: %+v", c)
	}
}

func TestPodPlantRules(t *testing.T) {
	p := &decoyv1.Plant{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "web"},
		Spec: decoyv1.PlantSpec{BaitRef: decoyv1.BaitRef{Name: "argocd-deployer"}, Pod: &decoyv1.PodLocation{MountPath: "/etc/argocd/"}}}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), tokenBait(), p)
	e.settle()
	e.populateToken("team-a", "tok")
	e.settle()
	e.mustGet(&corev1.Secret{}, "team-a", "web") // the shared copy, named after the Plant
	rules := e.rules()
	for _, want := range []string{"- /etc/argocd\n", "Decoy File Read In Container", "source: syscall"} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules missing %q:\n%s", want, rules)
		}
	}
}

func TestLostRecordsAreRecovered(t *testing.T) {
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), tokenBait(), secretPlant("team-a", "kc", "argocd-deployer", "argocd-deployer-kubeconfig"))
	e.settle()
	e.populateToken("team-a", "tok")
	e.settle()
	var cm corev1.ConfigMap
	e.mustGet(&cm, opNS, inventoryName(kindClusterBait, "argocd-deployer"))
	if !strings.Contains(cm.Data[inventoryKey], tokenNameFor("team-a")) || cm.OwnerReferences[0].UID != "bait-uid" {
		t.Fatalf("inventory: %+v", cm)
	}

	// Status lost on both (a restore without status), and a new process
	// with no memory of what it created.
	b := e.bait("argocd-deployer")
	b.Status = decoyv1.ClusterBaitStatus{}
	e.must(e.c.Status().Update(e.ctx, b))
	p := e.plant("team-a", "kc")
	p.Status = decoyv1.PlantStatus{}
	e.must(e.c.Status().Update(e.ctx, p))
	e.r.created = nil
	e.settle()
	if c := cond(e.plant("team-a", "kc").Status.Conditions, catalog.ConditionReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("without the records this would be a conflict: %+v", c)
	}
	if c := cond(e.bait("argocd-deployer").Status.Conditions, catalog.ConditionReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("without the inventory this would be a conflict: %+v", c)
	}
}

func TestDeadDecoyTokenFailsReady(t *testing.T) {
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), tokenBait(), secretPlant("team-a", "kc", "argocd-deployer", "kc"))
	valid := true
	e.r.TokenReviewer = func(_ context.Context, token string) (string, bool, error) {
		return "system:serviceaccount:team-a:argocd-deployer", valid && token == "tok", nil
	}
	e.settle()
	e.populateToken("team-a", "tok")
	e.settle()
	if c := cond(e.bait("argocd-deployer").Status.Conditions, catalog.ConditionReady); c.Status != metav1.ConditionTrue {
		t.Fatalf("healthy token: %+v", c)
	}
	valid = false // the service account was recreated, say
	e.settle()
	if c := cond(e.bait("argocd-deployer").Status.Conditions, catalog.ConditionReady); c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "no longer authenticates") {
		t.Fatalf("dead token: %+v", c)
	}
}

func TestQuarantinedPodsReported(t *testing.T) {
	q := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "web-1",
		Labels:      map[string]string{alerts.QuarantineLabel: "true"},
		Annotations: map[string]string{alerts.QuarantineReasonAnnotation: `{"time":"2026-11-28T11:00:00Z","rule":"Decoy File Read In Container","bait":"argocd-deployer"}`}}}
	other := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "x",
		Labels:      map[string]string{alerts.QuarantineLabel: "true"},
		Annotations: map[string]string{alerts.QuarantineReasonAnnotation: `{"time":"2026-11-28T11:00:00Z","rule":"r","bait":"another"}`}}}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), tokenBait(), q, other)
	e.settle()
	got := e.bait("argocd-deployer").Status.QuarantinedPods
	if len(got) != 1 || got[0].Pod != "team-a/web-1" || got[0].Rule != "Decoy File Read In Container" || got[0].Since == nil || got[0].Since.Hour() != 11 {
		t.Fatalf("quarantined pods %+v", got)
	}
}

func TestClusterPlant(t *testing.T) {
	cp := &decoyv1.ClusterPlant{
		ObjectMeta: metav1.ObjectMeta{Name: "everywhere", UID: "cp-uid"},
		Spec: decoyv1.ClusterPlantSpec{
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
			Namespaces:        []string{opNS}, // never: the operator's own
			PlantName:         "argocd",
			PlantSpec: decoyv1.PlantSpec{BaitRef: decoyv1.BaitRef{Name: "argocd-deployer"},
				Secret: &decoyv1.ObjectLocation{Name: "argocd-deployer-kubeconfig"}},
		},
	}
	theirs := secretPlant("team-c", "argocd", "argocd-deployer", "something")
	e := newEnv(t, ns("team-a", map[string]string{"env": "prod"}), ns("team-b", map[string]string{"env": "prod"}),
		ns("team-c", map[string]string{"env": "prod"}), ns("dev", nil), ns(opNS, nil), tokenBait(), cp, theirs)
	e.settle()
	for _, n := range []string{"team-a", "team-b", "team-c"} {
		e.populateToken(n, "tok-"+n)
	}
	e.settle()

	p := e.plant("team-a", "argocd")
	if !metav1.IsControlledBy(p, cp) || p.Labels[ClusterPlantLabel] != "everywhere" {
		t.Fatalf("stamped plant: %+v", p.ObjectMeta)
	}
	e.mustGet(&corev1.Secret{}, "team-b", "argocd-deployer-kubeconfig")
	e.mustBeGone(&decoyv1.Plant{}, "dev", "argocd")
	e.mustBeGone(&decoyv1.Plant{}, opNS, "argocd")
	if got := e.plant("team-c", "argocd"); metav1.IsControlledBy(got, cp) || got.Spec.Secret.Name != "something" {
		t.Fatal("took over a Plant it didn't create")
	}
	var cur decoyv1.ClusterPlant
	e.mustGet(&cur, "", "everywhere")
	if cur.Status.Provisioned != 2 || cur.Status.Failed != 1 || cur.Status.FailedNamespaces[0].Namespace != "team-c" || cur.Status.FailedNamespaces[0].Reason != "Conflict" {
		t.Fatalf("status %+v", cur.Status)
	}

	// An edit to a stamped Plant is put back.
	p.Spec.Secret.Name = "changed"
	e.must(e.c.Update(e.ctx, p))
	e.settle()
	if e.plant("team-a", "argocd").Spec.Secret.Name != "argocd-deployer-kubeconfig" {
		t.Fatal("edit not reverted")
	}

	// A namespace no longer selected loses its Plant (and with it the copy).
	var nb corev1.Namespace
	e.mustGet(&nb, "", "team-b")
	nb.Labels = nil
	e.must(e.c.Update(e.ctx, &nb))
	e.settle()
	if err := e.get(&decoyv1.Plant{}, "team-b", "argocd"); err == nil {
		e.run(&PlantReconciler{Core: e.r}, "team-b", "argocd") // the fake client keeps it for its finalizer
	}
	e.mustBeGone(&decoyv1.Plant{}, "team-b", "argocd")
	e.mustBeGone(&corev1.Secret{}, "team-b", "argocd-deployer-kubeconfig")
}

func TestRulesBudget(t *testing.T) {
	// A bait with identities in thousands of namespaces fills the rules.
	full := tokenBait()
	for i := range 7200 {
		full.Status.Identities = append(full.Status.Identities, decoyv1.Identity{
			Namespace: fmt.Sprintf("team-payments-service-%04d", i), TokenSecret: "argocd-deployer-token-x2k9p", ServiceAccountUID: "u"})
	}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), sourceSecret(), full, suppliedBait(), secretPlant("team-a", "aws", "aws-backup", "aws"))
	// Status survives WithObjects only via an update.
	b := e.bait("argocd-deployer")
	b.Status = full.Status
	e.must(e.c.Status().Update(e.ctx, b))
	e.run(&PlantReconciler{Core: e.r}, "team-a", "aws")
	c := cond(e.plant("team-a", "aws").Status.Conditions, catalog.ConditionAccepted)
	if c == nil || c.Reason != "RulesFull" || !strings.Contains(c.Message, "KiB") {
		t.Fatalf("want RulesFull, got %+v", c)
	}
	e.mustBeGone(&corev1.Secret{}, "team-a", "aws")
}
