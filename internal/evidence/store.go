package evidence

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/encrypt"
)

// S3Config is where archives go. Any S3-compatible store works: AWS S3,
// OpenShift Data Foundation (Ceph RGW), MinIO.
type S3Config struct {
	// Endpoint, e.g. "https://s3.eu-west-1.amazonaws.com". http:// only for
	// testing.
	Endpoint string
	Bucket   string
	Region   string
	// Prefix for object keys.
	Prefix string
	// CAFile verifies a private endpoint's certificate.
	CAFile string
	// SSE is "", "s3" (SSE-S3) or "kms" (SSE-KMS with KMSKeyID).
	SSE      string
	KMSKeyID string
	// RetentionDays, if set, locks each object (the bucket needs Object
	// Lock enabled) in RetentionMode, "GOVERNANCE" or "COMPLIANCE".
	RetentionDays int
	RetentionMode string
}

// S3 stores archives. Credentials come from, in order: AWS_ACCESS_KEY_ID
// and AWS_SECRET_ACCESS_KEY; MINIO_ACCESS_KEY and MINIO_SECRET_KEY; or IAM:
// a web-identity token (AWS_ROLE_ARN with AWS_WEB_IDENTITY_TOKEN_FILE, as
// on OpenShift with STS), or the instance role.
type S3 struct {
	cfg    S3Config
	client *minio.Client
}

// NewS3 checks the configuration and builds the client. It does not
// contact the store: the collector's credentials should only allow
// writing, so there's nothing it could check without writing.
func NewS3(cfg S3Config) (*S3, error) {
	if cfg.Bucket == "" {
		return nil, fmt.Errorf("no bucket")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("endpoint must be https://host[:port], got %q", cfg.Endpoint)
	}
	switch cfg.SSE {
	case "", "s3":
	case "kms":
		if cfg.KMSKeyID == "" {
			return nil, fmt.Errorf("SSE kms needs a KMS key ID")
		}
	default:
		return nil, fmt.Errorf("SSE must be empty, s3 or kms, got %q", cfg.SSE)
	}
	if cfg.RetentionDays > 0 && !minio.RetentionMode(cfg.RetentionMode).IsValid() {
		return nil, fmt.Errorf("retention mode must be GOVERNANCE or COMPLIANCE, got %q", cfg.RetentionMode)
	}
	tr, err := minio.DefaultTransport(u.Scheme == "https")
	if err != nil {
		return nil, err
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", cfg.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	creds := credentials.NewChainCredentials([]credentials.Provider{
		&credentials.EnvAWS{},
		&credentials.EnvMinio{},
		&credentials.IAM{Client: &http.Client{Transport: http.DefaultTransport, Timeout: 30 * time.Second}},
	})
	client, err := minio.New(u.Host, &minio.Options{
		Creds: creds, Secure: u.Scheme == "https", Region: cfg.Region, Transport: tr,
	})
	if err != nil {
		return nil, err
	}
	return &S3{cfg: cfg, client: client}, nil
}

// Key is where an archive goes: <prefix>/<cluster>/<namespace>/<pod>/<name>-<time>.tar.gz.
func (s *S3) Key(cluster, namespace, pod, name string, t time.Time) string {
	parts := []string{strings.Trim(s.cfg.Prefix, "/"), cluster, namespace, pod,
		fmt.Sprintf("%s-%s.tar.gz", name, t.UTC().Format("20060102T150405Z"))}
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "/")
}

// Put uploads an archive and returns its s3:// location. The archive's
// SHA-256 goes into the object's metadata; Content-MD5 makes the store
// reject a corrupted transfer.
func (s *S3) Put(ctx context.Context, key string, r io.Reader, size int64, sha256 string, meta map[string]string) (string, error) {
	opts := minio.PutObjectOptions{
		ContentType:    "application/gzip",
		SendContentMd5: true,
		UserMetadata:   map[string]string{"sha256": sha256},
	}
	for k, v := range meta {
		opts.UserMetadata[k] = v
	}
	switch s.cfg.SSE {
	case "s3":
		opts.ServerSideEncryption = encrypt.NewSSE()
	case "kms":
		sse, err := encrypt.NewSSEKMS(s.cfg.KMSKeyID, nil)
		if err != nil {
			return "", err
		}
		opts.ServerSideEncryption = sse
	}
	if s.cfg.RetentionDays > 0 {
		opts.Mode = minio.RetentionMode(s.cfg.RetentionMode)
		opts.RetainUntilDate = time.Now().AddDate(0, 0, s.cfg.RetentionDays)
	}
	info, err := s.client.PutObject(ctx, s.cfg.Bucket, key, r, size, opts)
	if err != nil {
		return "", err
	}
	if info.Size != size {
		return "", fmt.Errorf("store recorded %d bytes, sent %d", info.Size, size)
	}
	return fmt.Sprintf("s3://%s/%s", s.cfg.Bucket, key), nil
}

// Get opens a stored archive, for responders fetching evidence.
func (s *S3) Get(ctx context.Context, location string) (io.ReadCloser, error) {
	bucket, key, ok := strings.Cut(strings.TrimPrefix(location, "s3://"), "/")
	if !ok || !strings.HasPrefix(location, "s3://") {
		return nil, fmt.Errorf("not an s3:// location: %q", location)
	}
	return s.client.GetObject(ctx, bucket, key, minio.GetObjectOptions{})
}
