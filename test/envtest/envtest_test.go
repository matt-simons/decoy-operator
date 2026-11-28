//go:build envtest

// Package envtest runs the operator against a real kube-apiserver (no
// kube-controller-manager, so token Secrets are filled in by the test).
// It checks the CRD's validation, that the generated ClusterRole is enough
// for the operator, and the admission policies.
//
//	KUBEBUILDER_ASSETS=$(bin/setup-envtest use 1.32.x --bin-dir bin/k8s -p path) \
//	  go test -tags envtest ./test/envtest/
package envtest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	ctrlwebhook "sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/controller"
	"github.com/matt-simons/decoy-operator/internal/decoy"
	"github.com/matt-simons/decoy-operator/internal/webhook"
)

const operatorUser = "system:serviceaccount:decoy-system:decoy-operator"

// crdDir is where the CRDs come from: as kustomize renders them (make
// envtest sets DECOY_CRD_DIR), or else the generated files.
func crdDir(root string) string {
	if d := os.Getenv("DECOY_CRD_DIR"); d != "" {
		return d
	}
	return filepath.Join(root, "config", "crd")
}

func applyFile(t *testing.T, ctx context.Context, c client.Client, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dec := utilyaml.NewYAMLOrJSONDecoder(f, 4096)
	for {
		var u unstructured.Unstructured
		if err := dec.Decode(&u.Object); err != nil {
			break
		}
		if len(u.Object) == 0 {
			continue
		}
		if err := c.Create(ctx, &u); err != nil {
			t.Fatalf("apply %s %s: %v", path, u.GetName(), err)
		}
	}
}

func TestAgainstAPIServer(t *testing.T) {
	root := filepath.Join("..", "..")
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{crdDir(root)},
		ErrorIfCRDPathMissing: true,
		// The real webhook configuration, pointed at a local server.
		WebhookInstallOptions: envtest.WebhookInstallOptions{
			Paths: []string{filepath.Join(root, "config", "injection", "mutating-webhook.yaml")},
		},
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest (is KUBEBUILDER_ASSETS set?): %v", err)
	}
	defer env.Stop()

	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = decoyv1.AddToScheme(s)
	ctx := context.Background()

	admin, err := client.New(cfg, client.Options{Scheme: s})
	if err != nil {
		t.Fatal(err)
	}
	wh := env.WebhookInstallOptions
	srv := ctrlwebhook.NewServer(ctrlwebhook.Options{Host: wh.LocalServingHost, Port: wh.LocalServingPort, CertDir: wh.LocalServingCertDir})
	reader, err := client.New(cfg, client.Options{Scheme: s})
	if err != nil {
		t.Fatal(err)
	}
	// The operator's client acts with only the generated ClusterRole.
	opCfg := rest.CopyConfig(cfg)
	opCfg.Impersonate = rest.ImpersonationConfig{UserName: operatorUser, Groups: []string{"system:serviceaccounts", "system:authenticated"}}
	op, err := client.New(opCfg, client.Options{Scheme: s})
	if err != nil {
		t.Fatal(err)
	}
	srv.Register(webhook.Path, &ctrlwebhook.Admission{Handler: &webhook.PodInjector{
		Client: reader, Decoder: admission.NewDecoder(s), OperatorNamespace: "decoy-system",
		Minter: &webhook.Minter{Client: op, KubeconfigServer: "https://api.test:6443", Lifetime: 24 * time.Hour, Timeout: 2 * time.Second},
	}})
	srvCtx, stopSrv := context.WithCancel(ctx)
	defer stopSrv()
	go func() { _ = srv.Start(srvCtx) }()

	for _, n := range []string{"decoy-system", "team-a", "team-b", "openshift-foo"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"rbac/role.yaml", "rbac/role_binding.yaml", "admission/allowed-identities.yaml", "admission/policy.yaml", "collector/collector.yaml"} {
		applyFile(t, ctx, admin, filepath.Join(root, "config", f))
	}
	// Policies take a moment to become active.
	time.Sleep(2 * time.Second)

	t.Run("CRD rejects a policy with no targets", func(t *testing.T) {
		bad := &decoyv1.DecoyPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "bad"},
			Spec:       decoyv1.DecoyPolicySpec{ServiceAccount: &decoyv1.ServiceAccountDecoy{Name: "x", Baits: []decoyv1.Bait{{Name: "y"}}}},
		}
		err := admin.Create(ctx, bad)
		if err == nil || !strings.Contains(err.Error(), "set namespaces or namespaceSelector") {
			t.Fatalf("want CEL rejection, got %v", err)
		}
	})

	t.Run("sample policies are accepted", func(t *testing.T) {
		applyFile(t, ctx, admin, filepath.Join(root, "config", "samples", "decoypolicy.yaml"))
		applyFile(t, ctx, admin, filepath.Join(root, "config", "samples", "honeyendpoints.yaml"))
	})

	t.Run("CRD rejects a honey path with both preset and content", func(t *testing.T) {
		bad := &decoyv1.HoneyEndpoint{
			ObjectMeta: metav1.ObjectMeta{Name: "bad-honey"},
			Spec: decoyv1.HoneyEndpointSpec{
				Namespace: "team-a", Host: "x.example.com",
				Paths: []decoyv1.HoneyPath{{Path: "/.env", Preset: "dotenv", Content: "x"}},
			},
		}
		if err := admin.Create(ctx, bad); err == nil || !strings.Contains(err.Error(), "exactly one of preset or content") {
			t.Fatalf("want CEL rejection, got %v", err)
		}
	})

	t.Run("CRD rejects a mount that names no bait", func(t *testing.T) {
		bad := &decoyv1.DecoyPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "bad-mount"},
			Spec: decoyv1.DecoyPolicySpec{
				Namespaces:     []string{"team-a"},
				ServiceAccount: &decoyv1.ServiceAccountDecoy{Name: "x", Baits: []decoyv1.Bait{{Name: "real-bait"}}},
				PodInjection:   &decoyv1.PodInjection{Mounts: []decoyv1.DecoyMount{{Name: "typo", MountPath: "/etc/x"}}},
			},
		}
		if err := admin.Create(ctx, bad); err == nil || !strings.Contains(err.Error(), "must name a bait") {
			t.Fatalf("want CEL rejection, got %v", err)
		}
	})

	t.Run("operator cannot mint tokens for real service accounts", func(t *testing.T) {
		if err := admin.Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "pipeline-admin", Namespace: "team-a"}}); err != nil {
			t.Fatal(err)
		}
		err := op.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "steal", Namespace: "team-a", Annotations: map[string]string{corev1.ServiceAccountNameKey: "pipeline-admin"}},
			Type:       corev1.SecretTypeServiceAccountToken,
		})
		if err == nil || !strings.Contains(err.Error(), "decoy-allowed-identities") {
			t.Fatalf("want admission denial, got %v", err)
		}
		// Nor through the TokenRequest API, which per-pod tokens use.
		_, _, err = webhook.MintToken(ctx, op, "team-a", "pipeline-admin", time.Hour)
		if err == nil || !strings.Contains(err.Error(), "decoy-allowed-identities") {
			t.Fatalf("want admission denial of the token request, got %v", err)
		}
	})

	t.Run("operator cannot edit its allow-list", func(t *testing.T) {
		var cm corev1.ConfigMap
		if err := op.Get(ctx, client.ObjectKey{Namespace: "decoy-system", Name: "decoy-allowed-identities"}, &cm); err != nil {
			t.Fatal(err)
		}
		cm.Data["allowedServiceAccounts"] = "argocd-deployer,pipeline-admin"
		if err := op.Update(ctx, &cm); err == nil || !strings.Contains(err.Error(), "allow-list") {
			t.Fatalf("want admission denial, got %v", err)
		}
	})

	t.Run("operator may only quarantine pods", func(t *testing.T) {
		f := false
		ctrl := true
		newPod := func(name string) *corev1.Pod {
			p := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name: name, Namespace: "team-b",
					Labels:          map[string]string{"app": "web", "tier": "frontend"},
					Annotations:     map[string]string{"team": "shop"},
					OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-1", UID: "11111111-1111-1111-1111-111111111111", Controller: &ctrl}},
				},
				Spec: corev1.PodSpec{AutomountServiceAccountToken: &f, Containers: []corev1.Container{{Name: "app", Image: "nginx"}}},
			}
			if err := admin.Create(ctx, p); err != nil {
				t.Fatal(err)
			}
			return p
		}
		patch := func(p *corev1.Pod, typ types.PatchType, body string) error {
			return op.Patch(ctx, p.DeepCopy(), client.RawPatch(typ, []byte(body)))
		}
		denied := []struct{ name, body, msg string }{
			{"image swap", `{"spec":{"containers":[{"name":"app","image":"evil:latest"}]}}`, "spec"},
			{"relabel into another Service", `{"metadata":{"labels":{"app":"payments","decoy.mattsimons.dev/quarantined":"true"}}}`, "only remove labels"},
			{"add a label", `{"metadata":{"labels":{"role":"db","decoy.mattsimons.dev/quarantined":"true"}}}`, "only remove labels"},
			{"remove a label without quarantining", `{"metadata":{"labels":{"app":null}}}`, "must quarantine"},
			{"quarantine label with other value", `{"metadata":{"labels":{"decoy.mattsimons.dev/quarantined":"false"}}}`, "must quarantine"},
			{"other annotation", `{"metadata":{"labels":{"decoy.mattsimons.dev/quarantined":"true"},"annotations":{"team":"x"}}}`, "annotation"},
			{"remove an annotation", `{"metadata":{"labels":{"decoy.mattsimons.dev/quarantined":"true"},"annotations":{"team":null}}}`, "annotation"},
			{"repoint owner", `{"metadata":{"labels":{"decoy.mattsimons.dev/quarantined":"true"},"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"gone","uid":"22222222-2222-2222-2222-222222222222"}]}}`, "owner references"},
			{"add finalizer", `{"metadata":{"labels":{"decoy.mattsimons.dev/quarantined":"true"},"finalizers":["stuck/forever"]}}`, "finalizers"},
		}
		for i, d := range denied {
			p := newPod(fmt.Sprintf("victim-%d", i))
			if err := patch(p, types.MergePatchType, d.body); err == nil || !strings.Contains(err.Error(), d.msg) {
				t.Errorf("%s: want denial mentioning %q, got %v", d.name, d.msg, err)
			}
		}
		// The edit the quarantiner makes.
		p := newPod("victim-ok")
		ok := `{"metadata":{"labels":{"app":null,"decoy.mattsimons.dev/quarantined":"true"},"annotations":{"decoy.mattsimons.dev/quarantine":"{\"rule\":\"x\"}"}}}`
		if err := patch(p, types.MergePatchType, ok); err != nil {
			t.Fatalf("quarantine edit should be allowed: %v", err)
		}
		if err := op.Delete(ctx, p.DeepCopy()); err == nil {
			t.Fatal("operator must not delete pods")
		}
	})

	t.Run("operator may not write in platform namespaces or outside the allow-list", func(t *testing.T) {
		mk := func(ns, name string) error {
			return op.Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}})
		}
		if err := mk("kube-system", "x"); err == nil || !strings.Contains(err.Error(), "platform namespaces") {
			t.Fatalf("kube-system: %v", err)
		}
		if err := mk("team-b", "allowed-anywhere"); err != nil {
			t.Fatalf("no allow-list set, team-b should be allowed: %v", err)
		}
		// An administrator limits decoys to team-a.
		var params corev1.ConfigMap
		if err := admin.Get(ctx, client.ObjectKey{Namespace: "decoy-system", Name: "decoy-allowed-identities"}, &params); err != nil {
			t.Fatal(err)
		}
		params.Data["allowedNamespaces"] = "team-a"
		if err := admin.Update(ctx, &params); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = admin.Get(ctx, client.ObjectKeyFromObject(&params), &params)
			params.Data["allowedNamespaces"] = ""
			_ = admin.Update(ctx, &params)
			time.Sleep(time.Second)
		}()
		var err error
		for range 20 { // policy params propagate asynchronously
			if err = mk("team-b", fmt.Sprintf("denied-%d", time.Now().UnixNano())); err != nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if err == nil || !strings.Contains(err.Error(), "allowedNamespaces") {
			t.Fatalf("team-b outside the allow-list: %v", err)
		}
		if err := mk("team-a", "inside"); err != nil {
			t.Fatalf("team-a is allowed: %v", err)
		}
		if err := mk("decoy-system", "own-namespace"); err != nil {
			t.Fatalf("the operator's own namespace is always allowed: %v", err)
		}
	})

	t.Run("operator cannot list Secrets", func(t *testing.T) {
		if err := op.List(ctx, &corev1.SecretList{}, client.InNamespace("team-a")); err == nil {
			t.Fatal("operator should not be able to list Secrets")
		}
	})

	t.Run("reconciles with only its ClusterRole", func(t *testing.T) {
		policy := &decoyv1.DecoyPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "envtest"},
			Spec: decoyv1.DecoyPolicySpec{
				Namespaces: []string{"team-a", "openshift-foo"},
				ServiceAccount: &decoyv1.ServiceAccountDecoy{
					Name:  "argocd-deployer",
					Baits: []decoyv1.Bait{{Name: "argocd-deployer-kubeconfig", Kind: decoyv1.BaitKindSecret, Format: decoyv1.BaitFormatKubeconfig}},
				},
				PodInjection: &decoyv1.PodInjection{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"tier": "frontend"}},
					Mounts:      []decoyv1.DecoyMount{{Name: "argocd-deployer-kubeconfig", MountPath: "/etc/argocd", VolumeName: "argocd-config"}},
				},
			},
		}
		if err := admin.Create(ctx, policy); err != nil {
			t.Fatal(err)
		}
		r := &controller.DecoyPolicyReconciler{
			Client: op, Reader: op,
			OperatorNamespace: "decoy-system", OperatorUsername: operatorUser,
			RulesConfigMapName: "decoy-falco-rules", KubeconfigServer: "https://api.test:6443",
		}
		req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "envtest"}}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("first reconcile: %v", err)
		}
		var p decoyv1.DecoyPolicy
		if err := admin.Get(ctx, req.NamespacedName, &p); err != nil {
			t.Fatal(err)
		}
		// Stand in for kube-controller-manager's tokens controller.
		for _, ns := range []string{"team-a"} { // platform namespaces never get decoys
			tokenName := decoy.TokenSecretName("argocd-deployer", string(p.UID), ns)
			var tok corev1.Secret
			if err := admin.Get(ctx, client.ObjectKey{Namespace: ns, Name: tokenName}, &tok); err != nil {
				t.Fatalf("token secret not created: %v", err)
			}
			tok.Data = map[string][]byte{"token": []byte("envtest-token")}
			if err := admin.Update(ctx, &tok); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("second reconcile: %v", err)
		}
		var bait corev1.Secret
		if err := admin.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "argocd-deployer-kubeconfig"}, &bait); err != nil {
			t.Fatalf("bait not created: %v", err)
		}
		if !strings.Contains(string(bait.Data["kubeconfig"]), "envtest-token") {
			t.Fatal("bait does not hold the token")
		}
		// The API server calls the webhook for new pods.
		newPod := func(ns, name, tier string) *corev1.Pod {
			t.Helper()
			f := false
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: map[string]string{"tier": tier}},
				Spec: corev1.PodSpec{
					AutomountServiceAccountToken: &f,
					Containers:                   []corev1.Container{{Name: "app", Image: "nginx"}},
				},
			}
			var lastErr error
			for i := 0; i < 50; i++ { // the webhook server may still be starting
				if lastErr = admin.Create(ctx, pod); lastErr == nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if lastErr != nil {
				t.Fatalf("create pod: %v", lastErr)
			}
			return pod
		}
		var web *corev1.Pod
		for i := 0; i < 50; i++ { // wait until the webhook is actually serving
			web = newPod("team-a", fmt.Sprintf("web-%d", i), "frontend")
			if len(web.Spec.Volumes) > 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if len(web.Spec.Volumes) != 1 || web.Spec.Volumes[0].Secret == nil ||
			!strings.HasPrefix(web.Spec.Volumes[0].Secret.SecretName, "argocd-deployer-kubeconfig-") ||
			len(web.Spec.Containers[0].VolumeMounts) != 1 || web.Spec.Containers[0].VolumeMounts[0].MountPath != "/etc/argocd" {
			t.Fatalf("webhook did not inject a per-pod decoy: %+v", web.Spec)
		}
		// The pod's own token, issued by the API server for the decoy
		// identity, with an ID the audit log will carry.
		var own corev1.Secret
		if err := admin.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: web.Spec.Volumes[0].Secret.SecretName}, &own); err != nil {
			t.Fatal(err)
		}
		tok, ok := decoy.TokenFromBait(policy.Spec.ServiceAccount.Baits[0], own.Data)
		if !ok {
			t.Fatalf("no token in %s", own.Name)
		}
		claims, err := decoy.ParseToken(tok)
		if err != nil || claims.Subject != "system:serviceaccount:team-a:argocd-deployer" ||
			decoy.PerPodSecretName("argocd-deployer-kubeconfig", claims.JTI) != own.Name {
			t.Fatalf("per-pod token %+v: %v", claims, err)
		}
		other := newPod("team-a", "web-other", "frontend")
		if other.Spec.Volumes[0].Secret.SecretName == own.Name {
			t.Fatal("two pods got the same token")
		}
		if db := newPod("team-a", "db", "backend"); len(db.Spec.Volumes) != 0 {
			t.Fatalf("unselected pod was changed: %+v", db.Spec.Volumes)
		}
		// matchConditions keep the webhook away from platform namespaces,
		// even though the policy targets this one.
		if sys := newPod("openshift-foo", "web", "frontend"); len(sys.Spec.Volumes) != 0 {
			t.Fatalf("platform-namespace pod was changed: %+v", sys.Spec.Volumes)
		}

		var rules corev1.ConfigMap
		if err := admin.Get(ctx, client.ObjectKey{Namespace: "decoy-system", Name: "decoy-falco-rules"}, &rules); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(rules.Data[controller.RulesKey], "system:serviceaccount:team-a:argocd-deployer") {
			t.Fatalf("rules missing decoy user:\n%s", rules.Data[controller.RulesKey])
		}

		// Deletion cleans up with the same permissions.
		if err := admin.Delete(ctx, &p); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, req); err != nil {
			t.Fatalf("delete reconcile: %v", err)
		}
		if err := admin.Get(ctx, client.ObjectKey{Namespace: "team-a", Name: "argocd-deployer-kubeconfig"}, &bait); err == nil {
			t.Fatal("bait not cleaned up")
		}
	})

	t.Run("evidence captures: own node only, results immutable", func(t *testing.T) {
		collector := func(node string) client.Client {
			c := rest.CopyConfig(cfg)
			// A projected service-account token names the node its pod
			// runs on; the API server passes it on as this extra.
			c.Impersonate = rest.ImpersonationConfig{
				UserName: "system:serviceaccount:decoy-collector:decoy-collector",
				Groups:   []string{"system:serviceaccounts", "system:authenticated"},
				Extra:    map[string][]string{"authentication.kubernetes.io/node-name": {node}},
			}
			cl, err := client.New(c, client.Options{Scheme: s})
			if err != nil {
				t.Fatal(err)
			}
			return cl
		}
		own, other := collector("node-a"), collector("node-b")
		key := client.ObjectKey{Namespace: "decoy-system", Name: "web-1-6f1c2d3e"}
		ec := &decoyv1.EvidenceCapture{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name,
				Labels: map[string]string{decoyv1.NodeLabel: decoyv1.NodeLabelValue("node-a")}},
			Spec: decoyv1.EvidenceCaptureSpec{NodeName: "node-a", Source: "DecoyPolicy/p",
				Pod:        decoyv1.CapturedPod{Namespace: "team-a", Name: "web-1", UID: "6f1c2d3e-x"},
				Containers: []decoyv1.CapturedContainer{{Name: "web", ContainerID: "cri-o://0123456789abcdef0123456789abcdef"}}},
		}
		if err := op.Create(ctx, ec); err != nil {
			t.Fatalf("operator can't create a capture: %v", err)
		}
		if err := own.Create(ctx, &decoyv1.EvidenceCapture{ObjectMeta: metav1.ObjectMeta{Namespace: "decoy-system", Name: "x"}, Spec: ec.Spec}); !apierrors.IsForbidden(err) {
			t.Fatalf("a collector created a capture: %v", err)
		}
		get := func(c client.Client) *decoyv1.EvidenceCapture {
			var cur decoyv1.EvidenceCapture
			if err := c.Get(ctx, key, &cur); err != nil {
				t.Fatal(err)
			}
			return &cur
		}

		cur := get(other)
		cur.Status.Phase = decoyv1.CaptureFailed
		if err := other.Status().Update(ctx, cur); err == nil || !strings.Contains(err.Error(), "its own node") {
			t.Fatalf("a collector on another node changed the result: %v", err)
		}
		cur = get(own)
		cur.Status.Phase, cur.Status.Location, cur.Status.SHA256, cur.Status.Size =
			decoyv1.CaptureSucceeded, "s3://evidence/k", "aa", 10
		if err := own.Status().Update(ctx, cur); err != nil {
			t.Fatalf("own node's collector can't record the result: %v", err)
		}

		for name, c := range map[string]client.Client{"collector": own, "cluster-admin": admin} {
			cur = get(c)
			cur.Status.SHA256 = "bb"
			if err := c.Status().Update(ctx, cur); err == nil || !strings.Contains(err.Error(), "can't be changed") {
				t.Fatalf("%s changed a finished result: %v", name, err)
			}
		}
		cur = get(own)
		cur.Status.Reported = true
		if err := own.Status().Update(ctx, cur); err == nil || !strings.Contains(err.Error(), "only the operator") {
			t.Fatalf("a collector marked the capture reported: %v", err)
		}
		cur = get(op)
		cur.Status.Reported = true
		if err := op.Status().Update(ctx, cur); err != nil {
			t.Fatalf("operator can't mark it reported: %v", err)
		}
		cur = get(admin)
		cur.Spec.Pod.Name = "something-else"
		if err := admin.Update(ctx, cur); err == nil || !strings.Contains(err.Error(), "spec is immutable") {
			t.Fatalf("spec changed: %v", err)
		}
	})
}
