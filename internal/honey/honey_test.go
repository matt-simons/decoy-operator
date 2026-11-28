package honey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
)

func TestPresetsRenderWithCredentialsAndStableFakes(t *testing.T) {
	v := Values{Seed: "uid/shop.example.com", Secret: map[string][]byte{"AWS_ACCESS_KEY_ID": []byte("AKIACANARYTOKEN00001")}}
	r, err := Render(decoyv1.HoneyPath{Path: "/.env", Preset: "dotenv"}, v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.Body, "AWS_ACCESS_KEY_ID=AKIACANARYTOKEN00001") || r.ContentType != "text/plain" || r.StatusCode != 200 || strings.Contains(r.Body, "{{") {
		t.Fatalf("bad render: %+v", r)
	}
	again, _ := Render(decoyv1.HoneyPath{Path: "/.env", Preset: "dotenv"}, v)
	if again.Body != r.Body {
		t.Fatal("generated values must be stable between renders")
	}
	other, _ := Render(decoyv1.HoneyPath{Path: "/.env", Preset: "dotenv"}, Values{Seed: "other"})
	if other.Body == r.Body {
		t.Fatal("different seeds should give different values")
	}
	if h := (Values{Seed: "x"}).Get("GIT_HOST"); !strings.HasPrefix(h, "git-") || !strings.HasSuffix(h, ".internal") {
		t.Fatalf("GIT_HOST %q", h)
	}
	if id := (Values{Seed: "x"}).Get("AWS_ACCESS_KEY_ID"); !strings.HasPrefix(id, "AKIA") || len(id) != 20 {
		t.Fatalf("fake key id %q", id)
	}
	for _, p := range []decoyv1.HoneyPreset{"git-config", "actuator-env", "aws-credentials"} {
		if _, err := Render(decoyv1.HoneyPath{Path: "/x", Preset: p}, v); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	var js map[string]any
	act, _ := Render(decoyv1.HoneyPath{Path: "/actuator/env", Preset: "actuator-env"}, v)
	if err := json.Unmarshal([]byte(act.Body), &js); err != nil {
		t.Fatalf("actuator-env is not valid JSON: %v", err)
	}
}

func TestCustomContent(t *testing.T) {
	r, err := Render(decoyv1.HoneyPath{Path: "/backup.sql", Content: `-- pg_dump
INSERT INTO users VALUES ('admin','{{ .Get "ADMIN_HASH" }}');`, ContentType: "application/sql", StatusCode: 200, DelaySeconds: 3}, Values{Seed: "s"})
	if err != nil || r.ContentType != "application/sql" || r.DelaySeconds != 3 || !strings.Contains(r.Body, "INSERT INTO users") {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Render(decoyv1.HoneyPath{Path: "/bad", Content: "{{ .Nope }}"}, Values{}); err == nil {
		t.Fatal("unknown template field should fail")
	}
}

func newServer(t *testing.T) (*Server, *[]Hit) {
	t.Helper()
	cfg := Config{Hosts: map[string]map[string]Response{"shop.example.com": {
		"/.env": {Body: "SECRET=x\n", ContentType: "text/plain", StatusCode: 200, Endpoint: "p", Namespace: "shop", Ingress: "static-content"},
	}}}
	raw, _ := json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	var hits []Hit
	var mu sync.Mutex
	s := &Server{ConfigPath: path, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Report: func(h Hit) {
		mu.Lock()
		defer mu.Unlock()
		hits = append(hits, h)
	}}
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	return s, &hits
}

func TestServesDecoyAndReports(t *testing.T) {
	s, hits := newServer(t)
	req := httptest.NewRequest(http.MethodGet, "http://Shop.Example.com:443/.env", nil)
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.7")
	req.Header.Set("User-Agent", "artex-enrich/1.0")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 || w.Body.String() != "SECRET=x\n" || w.Header().Get("Content-Type") != "text/plain" {
		t.Fatalf("response %d %q", w.Code, w.Body)
	}
	h := (*hits)[0]
	// The router appends the real client last; earlier entries are forgeable.
	if h.SourceIP != "203.0.113.7" || !h.Matched || h.Endpoint != "p" || h.Namespace != "shop" || h.UserAgent != "artex-enrich/1.0" {
		t.Fatalf("hit %+v", h)
	}
}

func TestUnconfiguredPathUnderDecoyIsReported(t *testing.T) {
	s, hits := newServer(t)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://shop.example.com/.env.bak", nil))
	if w.Code != 404 {
		t.Fatalf("status %d", w.Code)
	}
	if h := (*hits)[0]; h.Matched || h.Endpoint != "p" || h.Path != "/.env.bak" {
		t.Fatalf("hit %+v", h)
	}
}

func TestDelayIsCappedUnderLoad(t *testing.T) {
	s, _ := newServer(t)
	s.MaxDelayed = 2
	s.mu.Lock()
	r := s.cfg.Hosts["shop.example.com"]["/.env"]
	r.DelaySeconds = 2
	s.cfg.Hosts["shop.example.com"]["/.env"] = r
	s.mu.Unlock()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var fast, slow int
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			w := httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://shop.example.com/.env", nil))
			mu.Lock()
			defer mu.Unlock()
			if time.Since(start) > time.Second {
				slow++
			} else {
				fast++
			}
			if w.Code != 200 {
				t.Errorf("status %d", w.Code)
			}
		}()
	}
	wg.Wait()
	if slow != 2 || fast != 8 {
		t.Fatalf("slow=%d fast=%d, want 2 delayed and the rest answered at once", slow, fast)
	}
}

func TestHeadHasNoBody(t *testing.T) {
	s, _ := newServer(t)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(http.MethodHead, "http://shop.example.com/.env", nil))
	if w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

func TestPresetsVaryBetweenInstalls(t *testing.T) {
	// The same preset must not look the same everywhere.
	layouts := map[string]bool{}
	for i := range 30 {
		r, err := Render(decoyv1.HoneyPath{Path: "/.env", Preset: "dotenv"}, Values{Seed: fmt.Sprintf("install-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		first := strings.SplitN(r.Body, "=", 2)[0]
		layouts[first+fmt.Sprint(strings.Count(r.Body, "\n"))] = true
		if !strings.Contains(r.Body, "AWS_ACCESS_KEY_ID=AKIA") {
			t.Fatalf("every variant must carry the AWS key:\n%s", r.Body)
		}
	}
	if len(layouts) < 4 {
		t.Fatalf("only %d distinct .env layouts across 30 installs", len(layouts))
	}
}

func TestSourceIPTrustedHops(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	// forged by the client, then the client as the CDN saw it, then the CDN as the router saw it
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7, 198.51.100.1")
	if got := SourceIP(r, 1); got != "198.51.100.1" {
		t.Fatalf("1 hop: %s", got)
	}
	if got := SourceIP(r, 2); got != "203.0.113.7" {
		t.Fatalf("2 hops (CDN + router): %s", got)
	}
	if got := SourceIP(r, 9); got != "6.6.6.6" {
		t.Fatalf("more hops than entries: %s", got)
	}
}

func TestReportVerificationFollowsCARotation(t *testing.T) {
	// Each server gets its own self-signed certificate (httptest's default
	// certificate is shared by every test server).
	newServerWithCA := func() (*httptest.Server, []byte) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "decoy-operator-webhook"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
		srv.StartTLS()
		return srv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	old, oldCA := newServerWithCA()
	defer old.Close()
	rotated, newCA := newServerWithCA()
	defer rotated.Close()

	path := filepath.Join(t.TempDir(), "service-ca.crt")
	if err := os.WriteFile(path, oldCA, 0o600); err != nil {
		t.Fatal(err)
	}
	ca := &ReloadingCA{Path: path}
	post := func(url string) error {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: ca.ClientConfig()}}
		resp, err := c.Post(url, "application/json", strings.NewReader("{}"))
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	if err := post(old.URL); err != nil {
		t.Fatalf("old CA, old server: %v", err)
	}
	if err := post(rotated.URL); err == nil {
		t.Fatal("must reject a server the CA did not sign")
	}
	// The CA rotates and the mounted file changes in place.
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, newCA, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := post(rotated.URL); err != nil {
		t.Fatalf("after rotation, without a restart: %v", err)
	}
}
