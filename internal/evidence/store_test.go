package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// fakeS3 serves one object, as a read-only S3 endpoint would.
func fakeS3(t *testing.T, body string) *S3 {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("ETag", `"abc"`)
		w.Header().Set("Last-Modified", "Sat, 28 Nov 2026 15:00:00 GMT")
		w.Header().Set("Content-Type", "application/gzip")
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(body))
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	s, err := NewS3(S3Config{Endpoint: srv.URL, Bucket: "evidence", Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDownloadVerifies(t *testing.T) {
	body := "archive bytes"
	sum := sha256.Sum256([]byte(body))
	want := hex.EncodeToString(sum[:])
	dir := t.TempDir()

	out := filepath.Join(dir, "good.tar.gz")
	if err := download(context.Background(), fakeS3(t, body), "s3://evidence/k", want, "c", out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != body {
		t.Fatalf("downloaded %q", b)
	}

	// Tampered: the hash recorded at capture time no longer matches.
	bad := filepath.Join(dir, "bad.tar.gz")
	if err := download(context.Background(), fakeS3(t, body+"!"), "s3://evidence/k", want, "c", bad); err == nil {
		t.Fatal("accepted an archive that doesn't match its recorded SHA-256")
	}
	left, _ := filepath.Glob(filepath.Join(dir, "bad*"))
	if len(left) != 0 {
		t.Fatalf("left files behind after a mismatch: %v", left)
	}
}

func TestNewS3Validates(t *testing.T) {
	for name, cfg := range map[string]S3Config{
		"no bucket":          {Endpoint: "https://s3.example.com"},
		"no scheme":          {Endpoint: "s3.example.com", Bucket: "b"},
		"kms without key":    {Endpoint: "https://s3.example.com", Bucket: "b", SSE: "kms"},
		"unknown sse":        {Endpoint: "https://s3.example.com", Bucket: "b", SSE: "aes"},
		"bad retention mode": {Endpoint: "https://s3.example.com", Bucket: "b", RetentionDays: 7, RetentionMode: "forever"},
	} {
		if _, err := NewS3(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
