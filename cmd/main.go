// Command manager runs the decoy operator.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	ctrlwebhook "sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/alerts"
	"github.com/matt-simons/decoy-operator/internal/auditfwd"
	"github.com/matt-simons/decoy-operator/internal/controller"
	"github.com/matt-simons/decoy-operator/internal/evidence"
	"github.com/matt-simons/decoy-operator/internal/heartbeat"
	"github.com/matt-simons/decoy-operator/internal/honey"
	"github.com/matt-simons/decoy-operator/internal/lifecycle"
	"github.com/matt-simons/decoy-operator/internal/notify"
	"github.com/matt-simons/decoy-operator/internal/sysdig"
	"github.com/matt-simons/decoy-operator/internal/webhook"
)

// version is set at build time (-X main.version=...).
var version = "dev"

func main() {
	// `manager honey ...` runs the decoy-path server instead of the operator.
	if len(os.Args) > 1 && os.Args[1] == "honey" {
		if err := honey.Main(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// `manager audit-forwarder ...` follows audit logs into Falco.
	if len(os.Args) > 1 && os.Args[1] == "audit-forwarder" {
		if err := auditfwd.Main(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// `manager collector ...` runs the evidence collector (one per node);
	// `manager evidence get <capture>` downloads and verifies an archive.
	if len(os.Args) > 1 && (os.Args[1] == "collector" || os.Args[1] == "evidence") {
		var err error
		switch {
		case os.Args[1] == "collector":
			err = evidence.CollectorMain(os.Args[2:], version)
		case len(os.Args) > 2 && os.Args[2] == "get":
			err = evidence.GetMain(os.Args[3:])
		default:
			err = fmt.Errorf("usage: manager evidence get <capture>")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	var (
		metricsAddr, probeAddr            string
		leaderElect                       bool
		operatorNS, operatorSA            string
		rulesCM, kubeconfigServer, caFile string
	)
	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8443", "Metrics address (HTTPS, authenticated and authorised); \"0\" disables.")
	var metricsCertDir string
	flag.StringVar(&metricsCertDir, "metrics-cert-dir", "", "Directory with tls.crt and tls.key for the metrics endpoint (on OpenShift, a service-ca serving cert). Empty uses a generated self-signed certificate.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "Health probe address.")
	flag.BoolVar(&leaderElect, "leader-elect", true, "Use leader election so only one replica acts.")
	flag.StringVar(&operatorNS, "operator-namespace", os.Getenv("POD_NAMESPACE"), "Namespace the operator runs in; holds source Secrets and the rules ConfigMap.")
	flag.StringVar(&operatorSA, "operator-service-account", os.Getenv("POD_SERVICE_ACCOUNT"), "The operator's own service account, excluded from Secret-read alerts.")
	flag.StringVar(&rulesCM, "rules-configmap", "decoy-falco-rules", "ConfigMap the generated Falco rules are written to.")
	flag.StringVar(&kubeconfigServer, "kubeconfig-server", "https://kubernetes.default.svc", "API server URL written into decoy kubeconfigs. Use your external API URL (https://api.<cluster>:6443) for kubeconfigs that look like they were copied off a laptop.")
	flag.StringVar(&caFile, "ca-file", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt", "CA bundle written into decoy kubeconfigs; empty writes insecure-skip-tls-verify.")
	var (
		enableInjection bool
		webhookPort     int
		webhookCertDir  string
	)
	flag.BoolVar(&enableInjection, "enable-pod-injection", false, "Serve the mutating webhook that mounts decoys into new pods.")
	var tokenLifetime, issuedSweep time.Duration
	flag.DurationVar(&tokenLifetime, "decoy-token-lifetime", 90*24*time.Hour, "Lifetime of per-pod decoy tokens. They are renewed in place before they expire; a copy stolen earlier keeps working (and alerting) until then.")
	flag.DurationVar(&issuedSweep, "issued-token-sweep-interval", 2*time.Minute, "How often per-pod decoy tokens are matched to their pods, tied to them and renewed.")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "Webhook server port.")
	flag.StringVar(&webhookCertDir, "webhook-cert-dir", "/tmp/k8s-webhook-server/serving-certs", "Directory holding tls.crt and tls.key (on OpenShift, the service-ca serving-cert Secret).")
	var (
		falcoAuditNS, falcoSyscallNS string
		falcoPriority                int
	)
	flag.StringVar(&falcoAuditNS, "falco-audit-namespace", "", "Namespace of a falco-operator Falco instance running the k8saudit plugin; the audit rules are written there as a Rulesfile.")
	flag.StringVar(&falcoSyscallNS, "falco-syscall-namespace", "", "Namespace of a falco-operator Falco instance watching syscalls; the file-read rule is written there as a Rulesfile.")
	flag.IntVar(&falcoPriority, "falco-rulesfile-priority", 10, "falco-operator Rulesfile and Config priority (0-99, lower loads first). Keep it low: with Falco's default rule_matching: first, an earlier rule matching the same event suppresses the decoy alert.")
	var (
		alertReceiver           bool
		alertReceiverURL, caCrt string
	)
	flag.BoolVar(&alertReceiver, "alert-receiver", false, "Receive Falco alerts, trace them to pods, and record Events and incidents. With --falco-*-namespace, also configures those Falco instances to send alerts here.")
	flag.StringVar(&alertReceiverURL, "alert-receiver-url", "", "Base URL Falco uses to reach the receiver. Default https://decoy-operator-webhook.<namespace>.svc")
	var (
		isolation   string
		anpPriority int
	)
	flag.StringVar(&isolation, "quarantine-isolation", "auto", "How quarantined pods are isolated: adminnetworkpolicy, networkpolicy, or auto (AdminNetworkPolicy if the API exists).")
	flag.IntVar(&anpPriority, "quarantine-anp-priority", 1, "AdminNetworkPolicy priority for the quarantine policy (0-1000, lower wins).")
	flag.StringVar(&caCrt, "alert-receiver-ca-file", controller.CABundleMountPath+"/"+controller.CABundleKey, "CA bundle path inside the Falco pods for verifying the receiver's certificate. The operator creates the decoy-ca ConfigMap in each Falco namespace; mount it there in the Falco CR.")
	var receiverInsecure bool
	flag.BoolVar(&receiverInsecure, "alert-receiver-insecure", false, "Let Falco skip verifying the receiver's certificate (testing only).")
	var (
		queueSize, workers int
		mergeWindow        time.Duration
		receiverQPS        float64
		falcoOutputsQueue  int
	)
	flag.IntVar(&queueSize, "alert-queue-size", 1000, "New incidents waiting to be traced; beyond this, alerts are dropped (and counted). Repeats of known activity never need a slot.")
	flag.IntVar(&workers, "alert-workers", 4, "Workers tracing new incidents.")
	flag.DurationVar(&mergeWindow, "alert-merge-window", time.Minute, "Repeats of the same activity within this window are merged into one incident.")
	flag.Float64Var(&receiverQPS, "alert-api-qps", 20, "API request rate for the alert receiver, separate from the controller's, so a burst cannot starve reconciling.")
	flag.IntVar(&falcoOutputsQueue, "falco-outputs-queue-capacity", 10000, "outputs_queue.capacity set in Falco's Config (0 = unbounded). When full, Falco drops alerts and counts them instead of growing its memory.")
	var apiQPS float64
	flag.Float64Var(&apiQPS, "kube-api-qps", 50, "API request rate for the controller (burst is twice this).")
	var quiet, minDrain, maxDrain time.Duration
	flag.DurationVar(&quiet, "shutdown-quiet", time.Second, "On shutdown, keep serving until no requests have arrived for this long...")
	flag.DurationVar(&minDrain, "shutdown-min-drain", 2*time.Second, "...but at least this long, so endpoint removal reaches every node first...")
	flag.DurationVar(&maxDrain, "shutdown-max-drain", 20*time.Second, "...and at most this long.")
	var hbInterval, hbTimeout time.Duration
	flag.DurationVar(&hbInterval, "heartbeat-interval", 5*time.Minute, "How often to test detection end to end by using a heartbeat decoy credential (0 disables). Needs --alert-receiver.")
	flag.DurationVar(&hbTimeout, "heartbeat-timeout", time.Minute, "How long the heartbeat alert may take to arrive.")
	var clusterName string
	flag.StringVar(&clusterName, "cluster-name", "", "Cluster name included in notifications.")
	var sysdigURL string
	flag.StringVar(&sysdigURL, "sysdig-url", "", "Sysdig Secure API URL (e.g. https://secure.sysdig.com, https://eu1.app.sysdig.com). Keeps the decoy rules in Sysdig; the API token is read from the decoy-sysdig Secret (key api-token).")
	var honeyNS string
	var capturePickup time.Duration
	flag.DurationVar(&capturePickup, "evidence-pickup-timeout", 5*time.Minute, "Fail an EvidenceCapture that no collector has started within this time.")
	flag.StringVar(&honeyNS, "honey-namespace", "", "Namespace of the honey server (config/honey). Enables honeyEndpoints. Needs --alert-receiver.")
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	setupLog := ctrl.Log.WithName("setup")

	if operatorNS == "" {
		fail(setupLog.Error, fmt.Errorf("--operator-namespace or POD_NAMESPACE is required"))
	}
	if honeyNS != "" && !alertReceiver {
		fail(setupLog.Error, fmt.Errorf("--honey-namespace needs --alert-receiver"))
	}
	var caData []byte
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			fail(setupLog.Error, fmt.Errorf("read --ca-file: %w", err))
		}
		caData = b
	}
	operatorUser := ""
	if operatorSA != "" {
		operatorUser = "system:serviceaccount:" + operatorNS + ":" + operatorSA
	}

	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		fail(setupLog.Error, err)
	}
	if err := decoyv1.AddToScheme(scheme); err != nil {
		fail(setupLog.Error, err)
	}

	restCfg := ctrl.GetConfigOrDie()
	restCfg.QPS, restCfg.Burst = float32(apiQPS), int(apiQPS*2)
	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme: scheme,
		// Metrics reveal decoy activity, so callers need a token allowed to
		// GET /metrics (see config/monitoring).
		Metrics: metricsserver.Options{
			BindAddress: metricsAddr, SecureServing: true, CertDir: metricsCertDir,
			FilterProvider: filters.WithAuthenticationAndAuthorization,
		},
		HealthProbeBindAddress:  probeAddr,
		LeaderElection:          leaderElect,
		LeaderElectionID:        "decoy-operator.decoy.mattsimons.dev",
		LeaderElectionNamespace: operatorNS,
		WebhookServer:           ctrlwebhook.NewServer(ctrlwebhook.Options{Port: webhookPort, CertDir: webhookCertDir}),
		Client: client.Options{Cache: &client.CacheOptions{
			// Never cache these: caching needs list/watch on every Secret in
			// the cluster. The operator only ever gets objects by name.
			DisableFor: []client.Object{&corev1.Secret{}, &corev1.ConfigMap{}, &corev1.ServiceAccount{}},
		}},
		Cache: cacheOptions(honeyNS, operatorNS),
		// After the drain: time for the HTTP server to finish requests in
		// flight and for runnables (the alert processor) to finish.
		GracefulShutdownTimeout: ptr(30 * time.Second),
	})
	if err != nil {
		fail(setupLog.Error, err)
	}

	watchRulesfiles := false
	if falcoAuditNS != "" || falcoSyscallNS != "" {
		if _, err := mgr.GetRESTMapper().RESTMapping(controller.RulesfileGVK.GroupKind(), controller.RulesfileGVK.Version); err != nil {
			setupLog.Info("falco-operator Rulesfile CRD not found; policies will report AlertsProgrammed=False until it is installed and the operator restarted", "error", err.Error())
		} else {
			watchRulesfiles = true
		}
	}

	r := &controller.Core{
		Client:             mgr.GetClient(),
		Reader:             mgr.GetAPIReader(),
		OperatorNamespace:  operatorNS,
		OperatorUsername:   operatorUser,
		RulesConfigMapName: rulesCM,
		KubeconfigServer:   kubeconfigServer,
		CAData:             caData,

		FalcoAuditNamespace:    falcoAuditNS,
		FalcoSyscallNamespace:  falcoSyscallNS,
		FalcoRulesfilePriority: int32(falcoPriority),
		WatchRulesfiles:        watchRulesfiles,
	}
	r.HoneyNamespace = honeyNS
	if sysdigURL != "" {
		r.Sysdig = &sysdig.Syncer{
			Client: &sysdig.Client{URL: sysdigURL}, Reader: mgr.GetAPIReader(), Writer: mgr.GetClient(), Namespace: operatorNS,
		}
	}
	r.TokenReviewer = func(ctx context.Context, token string) (string, bool, error) {
		tr := &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{Token: token}}
		if err := mgr.GetClient().Create(ctx, tr); err != nil {
			return "", false, err
		}
		return tr.Status.User.Username, tr.Status.Authenticated, nil
	}

	lc := &lifecycle.Lifecycle{Quiet: quiet, MinDrain: minDrain, MaxDrain: maxDrain, Log: ctrl.Log.WithName("lifecycle")}
	// Create the informers the webhook and receiver read at startup, on
	// every replica: otherwise the first request on a non-leader replica
	// would wait for an informer to be created and synced.
	synced := &cacheSync{cache: mgr.GetCache(), objects: []client.Object{&decoyv1.ClusterBait{}, &decoyv1.Plant{}}}
	if err := mgr.Add(synced); err != nil {
		fail(setupLog.Error, err)
	}
	lc.AddReadyCheck("caches", synced.Ready)
	if alertReceiver {
		token, err := alerts.EnsureToken(context.Background(), mgr.GetAPIReader(), directClient(mgr), operatorNS)
		if err != nil {
			fail(setupLog.Error, fmt.Errorf("alert receiver token: %w", err))
		}
		// Register the prefix only: registered paths are logged, the token
		// must not be. The receiver checks the token itself.
		useANP := isolation == "adminnetworkpolicy"
		if isolation == "auto" {
			_, err := mgr.GetRESTMapper().RESTMapping(alerts.AdminNetworkPolicyGVK.GroupKind(), alerts.AdminNetworkPolicyGVK.Version)
			useANP = err == nil
		}
		setupLog.Info("quarantine isolation", "adminNetworkPolicy", useANP)
		// The receiver's API calls get their own rate limit.
		rcfg := rest.CopyConfig(mgr.GetConfig())
		rcfg.QPS, rcfg.Burst = float32(receiverQPS), int(receiverQPS*2)
		rc, err := client.New(rcfg, client.Options{Scheme: mgr.GetScheme()})
		if err != nil {
			fail(setupLog.Error, err)
		}
		receiver := &alerts.Receiver{
			Quarantine: &alerts.Quarantiner{
				Client: rc, Reader: rc,
				UseAdminNetworkPolicy: useANP, ANPPriority: int64(anpPriority),
				OperatorNamespace: operatorNS,
			},
			Evidence:          &alerts.EvidenceRequester{Client: rc, Reader: rc, Namespace: operatorNS},
			OperatorNamespace: operatorNS,
			Token:             token,
			Reader:            rc,
			Baits:             mgr.GetClient(), // informer cache: no API call per alert
			Client:            rc,
			Recorder:          mgr.GetEventRecorder("decoy-operator"),
			Log:               ctrl.Log.WithName("alerts"),
			MergeWindow:       mergeWindow,
		}
		receiver.Processor = &alerts.Processor{
			Trace: receiver.Trace, Client: rc, Log: ctrl.Log.WithName("alerts"),
			QueueSize: queueSize, Workers: workers,
			WaitForSync: mgr.GetCache().WaitForCacheSync,
		}
		if err := mgr.Add(receiver.Processor); err != nil {
			fail(setupLog.Error, err)
		}
		notifier := &notify.Notifier{Reader: rc, Namespace: operatorNS, Cluster: clusterName, Log: ctrl.Log.WithName("notify")}
		receiver.Processor.OnNew = notifier.Notify
		if err := mgr.Add(notifier); err != nil {
			fail(setupLog.Error, err)
		}
		if err := (&controller.EvidenceReporter{
			Client: mgr.GetClient(), Recorder: mgr.GetEventRecorder("decoy-operator"),
			Notify: notifier.NotifyEvidence, PickupTimeout: capturePickup,
			Log: ctrl.Log.WithName("evidence"),
		}).SetupWithManager(mgr); err != nil {
			fail(setupLog.Error, err)
		}
		lc.AddReadyCheck("alerts", receiver.Processor.Ready)
		if hbInterval > 0 {
			receiver.HeartbeatUser = heartbeat.Username(operatorNS)
			receiver.Heartbeat = &heartbeat.Recorder{Client: rc, Namespace: operatorNS, Log: ctrl.Log.WithName("heartbeat")}
			r.HeartbeatUser = receiver.HeartbeatUser
			if err := mgr.Add(&heartbeat.Runner{
				Client: rc, Reader: rc, Namespace: operatorNS, RestConfig: mgr.GetConfig(),
				Interval: hbInterval, Timeout: hbTimeout, Log: ctrl.Log.WithName("heartbeat"),
				ServiceCAFile: "/var/run/secrets/kubernetes.io/serviceaccount/service-ca.crt",
			}); err != nil {
				fail(setupLog.Error, err)
			}
		}
		mgr.GetWebhookServer().Register(alerts.PathPrefix, lc.Wrap(receiver))
		// Sysdig Secure event forwarding: its own token, given to Sysdig as
		// a Bearer token (or in the URL).
		sysdigToken, err := alerts.EnsureNamedToken(context.Background(), mgr.GetAPIReader(), directClient(mgr), operatorNS, "decoy-sysdig-receiver-token", "")
		if err != nil {
			fail(setupLog.Error, fmt.Errorf("sysdig receiver token: %w", err))
		}
		mgr.GetWebhookServer().Register(alerts.SysdigPathPrefix, lc.Wrap(&alerts.SysdigReceiver{Token: sysdigToken, Receiver: receiver}))
		if honeyNS != "" {
			honeyToken, err := syncHoneyToken(mgr, operatorNS, honeyNS)
			if err != nil {
				fail(setupLog.Error, fmt.Errorf("honey report token: %w", err))
			}
			mgr.GetWebhookServer().Register(alerts.HoneyPathPrefix, lc.Wrap(&alerts.HoneyReceiver{Token: honeyToken, Receiver: receiver}))
			setupLog.Info("honey endpoints enabled", "namespace", honeyNS)
		}
		if alertReceiverURL == "" {
			alertReceiverURL = "https://decoy-operator-webhook." + operatorNS + ".svc"
		}
		r.AlertReceiverURL = strings.TrimRight(alertReceiverURL, "/") + alerts.PathPrefix + token
		r.AlertReceiverCAFile = caCrt
		if receiverInsecure {
			r.AlertReceiverCAFile = ""
		}
		r.FalcoOutputsQueueCapacity = falcoOutputsQueue
		setupLog.Info("alert receiver enabled")
	}
	// Set up the controllers only now: which watches they register depends
	// on the receiver and honey settings above.
	for _, c := range []interface{ SetupWithManager(ctrl.Manager) error }{
		&controller.ClusterBaitReconciler{Core: r},
		&controller.PlantReconciler{Core: r},
		&controller.ClusterPlantReconciler{Core: r},
		&controller.HoneyEndpointReconciler{Core: r},
	} {
		if err := c.SetupWithManager(mgr); err != nil {
			fail(setupLog.Error, err)
		}
	}
	if err := mgr.Add(r.RulesWriter()); err != nil {
		fail(setupLog.Error, err)
	}
	if enableInjection {
		// The webhook runs on every replica, not only the leader.
		// Per-pod tokens are issued during admission, with their own API
		// rate limit, well inside the webhook's 3s timeout.
		mcfg := rest.CopyConfig(mgr.GetConfig())
		mcfg.QPS, mcfg.Burst = 50, 100
		mc, err := client.New(mcfg, client.Options{Scheme: mgr.GetScheme()})
		if err != nil {
			fail(setupLog.Error, err)
		}
		mgr.GetWebhookServer().Register(webhook.Path, lc.Wrap(&ctrlwebhook.Admission{Handler: &webhook.PodInjector{
			Client:            mgr.GetClient(),
			Decoder:           admission.NewDecoder(scheme),
			OperatorNamespace: operatorNS,
			Minter: &webhook.Minter{Client: mc, KubeconfigServer: kubeconfigServer, CAData: caData,
				Lifetime: tokenLifetime, Timeout: 1500 * time.Millisecond},
		}}))
		if err := mgr.Add(&controller.IssuedTracker{
			Client: mc, Reader: mgr.GetAPIReader(), OperatorNamespace: operatorNS,
			Interval: issuedSweep, Lifetime: tokenLifetime, KubeconfigServer: kubeconfigServer, CAData: caData,
			Log: ctrl.Log.WithName("issued-tokens"),
		}); err != nil {
			fail(setupLog.Error, err)
		}
		setupLog.Info("pod injection webhook enabled", "path", webhook.Path)
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		fail(setupLog.Error, err)
	}
	if enableInjection || alertReceiver {
		lc.AddReadyCheck("webhook-server", mgr.GetWebhookServer().StartedChecker())
	}
	if err := mgr.AddReadyzCheck("readyz", lc.Ready); err != nil {
		fail(setupLog.Error, err)
	}

	setupLog.Info("starting manager", "namespace", operatorNS, "version", version)
	// SIGTERM starts the drain; the manager is stopped when it ends. A
	// second signal still exits at once.
	if err := mgr.Start(lc.Context(ctrl.SetupSignalHandler())); err != nil {
		fail(setupLog.Error, err)
	}
}

func fail(logErr func(error, string, ...any), err error) {
	logErr(err, "fatal")
	os.Exit(1)
}

// directClient is an uncached client, usable before the manager starts.
func directClient(mgr ctrl.Manager) client.Client {
	c, err := client.New(mgr.GetConfig(), client.Options{Scheme: mgr.GetScheme()})
	if err != nil {
		fail(ctrl.Log.Error, err)
	}
	return c
}

// cacheOptions limits the Pod informer to the honey server's pods. The
// controller watches them to keep honey EndpointSlices current; nothing
// else reads Pods from the cache.
// EvidenceCaptures are only ever in the operator's namespace.
func cacheOptions(honeyNS, operatorNS string) cache.Options {
	byObject := map[client.Object]cache.ByObject{
		&decoyv1.EvidenceCapture{}: {Namespaces: map[string]cache.Config{operatorNS: {}}},
	}
	if honeyNS != "" {
		byObject[&corev1.Pod{}] = cache.ByObject{
			Namespaces: map[string]cache.Config{honeyNS: {}},
			Label:      labels.SelectorFromSet(labels.Set{controller.HoneyPodLabel: controller.HoneyPodLabelValue}),
		}
	}
	return cache.Options{ByObject: byObject}
}

// syncHoneyToken returns the honey report token, kept in the operator's
// namespace, and copies it into the honey namespace for the honey pods.
func syncHoneyToken(mgr ctrl.Manager, operatorNS, honeyNS string) (string, error) {
	ctx := context.Background()
	c := directClient(mgr)
	token, err := alerts.EnsureNamedToken(ctx, mgr.GetAPIReader(), c, operatorNS, alerts.HoneyTokenSecretName, "")
	if err != nil {
		return "", err
	}
	copied, err := alerts.EnsureNamedToken(ctx, mgr.GetAPIReader(), c, honeyNS, alerts.HoneyTokenSecretName, token)
	if err != nil {
		return "", err
	}
	if copied != token {
		var sec corev1.Secret
		if err := mgr.GetAPIReader().Get(ctx, client.ObjectKey{Namespace: honeyNS, Name: alerts.HoneyTokenSecretName}, &sec); err != nil {
			return "", err
		}
		sec.Data = map[string][]byte{"token": []byte(token)}
		if err := c.Update(ctx, &sec); err != nil {
			return "", err
		}
	}
	return token, nil
}

func ptr[T any](v T) *T { return &v }

// cacheSync creates informers at startup and reports when they are synced.
// It runs on every replica (no leader election).
type cacheSync struct {
	cache   cache.Cache
	objects []client.Object
	synced  atomic.Bool
}

func (c *cacheSync) Start(ctx context.Context) error {
	for _, o := range c.objects {
		if _, err := c.cache.GetInformer(ctx, o); err != nil {
			return err
		}
	}
	if c.cache.WaitForCacheSync(ctx) {
		c.synced.Store(true)
	}
	<-ctx.Done()
	return nil
}

func (c *cacheSync) NeedLeaderElection() bool { return false }

func (c *cacheSync) Ready(*http.Request) error {
	if !c.synced.Load() {
		return errors.New("informer caches not synced")
	}
	return nil
}
