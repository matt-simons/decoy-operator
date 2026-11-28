package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

// s3Flags are the object-store settings. Each defaults to an environment
// variable (S3_ENDPOINT, S3_BUCKET, ...), so the collector can take them
// from a ConfigMap with envFrom.
func s3Flags(fs *flag.FlagSet) *S3Config {
	c := &S3Config{}
	fs.StringVar(&c.Endpoint, "s3-endpoint", os.Getenv("S3_ENDPOINT"), "Object store endpoint, e.g. https://s3.eu-west-1.amazonaws.com. Env S3_ENDPOINT.")
	fs.StringVar(&c.Bucket, "s3-bucket", os.Getenv("S3_BUCKET"), "Bucket for evidence archives. Env S3_BUCKET.")
	fs.StringVar(&c.Region, "s3-region", os.Getenv("S3_REGION"), "Bucket region. Env S3_REGION.")
	fs.StringVar(&c.Prefix, "s3-prefix", os.Getenv("S3_PREFIX"), "Key prefix for evidence archives. Env S3_PREFIX.")
	fs.StringVar(&c.CAFile, "s3-ca-file", os.Getenv("S3_CA_FILE"), "CA bundle for a private endpoint's certificate. Env S3_CA_FILE.")
	fs.StringVar(&c.SSE, "s3-sse", os.Getenv("S3_SSE"), `Server-side encryption: "" (bucket default), "s3" or "kms". Env S3_SSE.`)
	fs.StringVar(&c.KMSKeyID, "s3-kms-key-id", os.Getenv("S3_KMS_KEY_ID"), "KMS key for --s3-sse=kms. Env S3_KMS_KEY_ID.")
	days, _ := strconv.Atoi(os.Getenv("S3_RETENTION_DAYS"))
	fs.IntVar(&c.RetentionDays, "s3-retention-days", days, "Lock each archive for this many days (needs a bucket with Object Lock); 0 leaves it to the bucket's default. Env S3_RETENTION_DAYS.")
	mode := os.Getenv("S3_RETENTION_MODE")
	if mode == "" {
		mode = "GOVERNANCE"
	}
	fs.StringVar(&c.RetentionMode, "s3-retention-mode", mode, "Object Lock mode: GOVERNANCE or COMPLIANCE. Env S3_RETENTION_MODE.")
	return c
}

func quantity(name, s string) int64 {
	q, err := resource.ParseQuantity(s)
	if err != nil || q.Value() <= 0 {
		fmt.Fprintf(os.Stderr, "--%s: not a positive size: %q\n", name, s)
		os.Exit(2)
	}
	return q.Value()
}

// CollectorMain runs the collector: `manager collector ...`.
func CollectorMain(args []string, version string) error {
	fs := flag.NewFlagSet("collector", flag.ExitOnError)
	node := fs.String("node", os.Getenv("NODE_NAME"), "This node's name (from the downward API).")
	ns := fs.String("namespace", "decoy-system", "Namespace of the EvidenceCaptures (the operator's).")
	proc := fs.String("proc", "/proc", "The node's procfs (the collector runs with hostPID).")
	tmp := fs.String("temp-dir", "/var/tmp/decoy-capture", "Where archives are written before upload.")
	maxBytes := fs.String("max-bytes", "1Gi", "Most file content captured per capture (uncompressed).")
	maxFile := fs.String("max-file-bytes", "256Mi", "Most captured from one file.")
	timeout := fs.Duration("timeout", 15*time.Minute, "Time limit for one capture, upload included.")
	cluster := fs.String("cluster-name", os.Getenv("CLUSTER_NAME"), "Cluster name, used in object keys. Env CLUSTER_NAME.")
	probe := fs.String("health-probe-bind-address", ":8081", "Health probe address.")
	s3 := s3Flags(fs)
	opts := zap.Options{}
	opts.BindFlags(fs)
	_ = fs.Parse(args)
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))
	log := ctrl.Log.WithName("collector")

	if *node == "" || *ns == "" {
		return fmt.Errorf("--node (or NODE_NAME) is required")
	}
	store, err := NewS3(*s3)
	if err != nil {
		return fmt.Errorf("object store: %w", err)
	}
	if err := os.MkdirAll(*tmp, 0o700); err != nil {
		return err
	}

	scheme := runtime.NewScheme()
	if err := decoyv1.AddToScheme(scheme); err != nil {
		return err
	}
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: *probe,
		// Only this node's captures: the collector can't even see others.
		Cache: cache.Options{ByObject: map[client.Object]cache.ByObject{
			&decoyv1.EvidenceCapture{}: {
				Namespaces: map[string]cache.Config{*ns: {}},
				Label:      labels.SelectorFromSet(labels.Set{decoyv1.NodeLabel: decoyv1.NodeLabelValue(*node)}),
			},
		}},
	})
	if err != nil {
		return err
	}
	c := &Collector{
		Client: mgr.GetClient(), Node: *node, Host: Host{Proc: *proc}, Store: store,
		Limits:  Limits{MaxBytes: quantity("max-bytes", *maxBytes), MaxFileBytes: quantity("max-file-bytes", *maxFile)},
		TempDir: *tmp, Cluster: *cluster, Version: version, Timeout: *timeout, Log: log,
	}
	if err := c.SetupWithManager(mgr); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("ping", healthz.Ping); err != nil {
		return err
	}
	log.Info("starting", "node", *node, "bucket", s3.Bucket, "version", version)
	return mgr.Start(ctrl.SetupSignalHandler())
}

// GetMain downloads a capture's archive and checks it against the SHA-256
// the collector recorded: `manager evidence get <capture> [-o file]`. It
// uses the caller's kubeconfig and object-store credentials.
func GetMain(args []string) error {
	fs := flag.NewFlagSet("evidence get", flag.ExitOnError)
	ns := fs.String("namespace", "decoy-system", "Namespace of the EvidenceCaptures.")
	out := fs.String("o", "", "Output file (default <capture>.tar.gz; - for stdout).")
	s3 := s3Flags(fs)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: manager evidence get [flags] <capture>")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	name := fs.Arg(0)
	ctx := ctrl.SetupSignalHandler()

	scheme := runtime.NewScheme()
	_ = decoyv1.AddToScheme(scheme)
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	kc, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	var ec decoyv1.EvidenceCapture
	if err := kc.Get(ctx, client.ObjectKey{Namespace: *ns, Name: name}, &ec); err != nil {
		return err
	}
	if ec.Status.Phase != decoyv1.CaptureSucceeded {
		return fmt.Errorf("capture %s is %s: %s", name, ec.Status.Phase, ec.Status.Message)
	}
	if s3.Bucket == "" {
		s3.Bucket = "unused" // the location names the bucket
	}
	store, err := NewS3(*s3)
	if err != nil {
		return err
	}
	return download(ctx, store, ec.Status.Location, ec.Status.SHA256, name, *out)
}

func download(ctx context.Context, store *S3, location, want, name, out string) (err error) {
	r, err := store.Get(ctx, location)
	if err != nil {
		return err
	}
	defer r.Close()
	var w io.Writer = os.Stdout
	path := out
	if out != "-" {
		if path == "" {
			path = name + ".tar.gz"
		}
		f, ferr := os.OpenFile(path+".partial", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if ferr != nil {
			return ferr
		}
		// Nothing is left behind unless the archive verifies.
		defer func() {
			_ = f.Close()
			if err != nil {
				_ = os.Remove(path + ".partial")
			}
		}()
		w = f
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), r)
	if err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return fmt.Errorf("SHA-256 mismatch: the archive is %s, the capture recorded %s; the evidence has changed or is corrupt", got, want)
	}
	if out != "-" {
		if err = os.Rename(path+".partial", path); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "%s: %d bytes, SHA-256 %s verified\n", location, n, got)
	return nil
}
