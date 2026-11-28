package honey

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Hit is one request to a decoy path, as reported to the operator.
type Hit struct {
	Time         time.Time `json:"time"`
	Host         string    `json:"host"`
	Path         string    `json:"path"`
	Method       string    `json:"method"`
	SourceIP     string    `json:"sourceIP"`
	ForwardedFor string    `json:"forwardedFor,omitempty"`
	UserAgent    string    `json:"userAgent,omitempty"`
	// Matched is false when the request reached the honey server for a
	// path that is not configured exactly (OpenShift Routes match path
	// prefixes, so /.env.bak arrives here too). Still suspicious.
	Matched   bool   `json:"matched"`
	Endpoint  string `json:"endpoint,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Ingress   string `json:"ingress,omitempty"`
}

// Server answers decoy requests and reports them.
type Server struct {
	ConfigPath string
	Report     func(Hit)
	Log        *slog.Logger
	// MaxDelayed caps responses being held back by delaySeconds at once.
	// Beyond it, responses go out without the delay, so a flood of
	// requests cannot tie up the server. Default 64.
	MaxDelayed int

	mu      sync.RWMutex
	cfg     Config
	lastRaw []byte

	once      sync.Once
	delaySlot chan struct{}
	logMu     sync.Mutex
	lastLog   map[string]time.Time
}

func (s *Server) init() {
	s.once.Do(func() {
		if s.MaxDelayed <= 0 {
			s.MaxDelayed = 64
		}
		s.delaySlot = make(chan struct{}, s.MaxDelayed)
		s.lastLog = map[string]time.Time{}
	})
}

// shouldLog limits logging to one line per second per source IP; every
// request is still reported.
func (s *Server) shouldLog(ip string) bool {
	now := time.Now()
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if t, ok := s.lastLog[ip]; ok && now.Sub(t) < time.Second {
		return false
	}
	if len(s.lastLog) >= 10000 {
		s.lastLog = map[string]time.Time{}
	}
	s.lastLog[ip] = now
	return true
}

// Load reads the configuration if it changed. Kubernetes updates a mounted
// ConfigMap in place, so it is polled.
func (s *Server) Load() error {
	raw, err := os.ReadFile(s.ConfigPath)
	if err != nil {
		return err
	}
	s.mu.RLock()
	same := bytes.Equal(raw, s.lastRaw)
	s.mu.RUnlock()
	if same {
		return nil
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg, s.lastRaw = cfg, raw
	s.mu.Unlock()
	n := 0
	for _, paths := range cfg.Hosts {
		n += len(paths)
	}
	s.Log.Info("configuration loaded", "hosts", len(cfg.Hosts), "paths", n)
	return nil
}

// SourceIP is the client as seen by the outermost trusted proxy. Each proxy
// appends the address it received the request from, so with hops trusted
// proxies (the router, plus any load balancer or CDN in front of it) the
// client is the entry hops places from the end. Entries further left are
// supplied by the client and can be forged.
func SourceIP(r *http.Request, hops int) string {
	if hops < 1 {
		hops = 1
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		i := len(parts) - hops
		if i < 0 {
			i = 0
		}
		return strings.TrimSpace(parts[i])
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.init()
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	s.mu.RLock()
	resp, ok := s.cfg.Hosts[host][r.URL.Path]
	if !ok {
		// Attribute a prefix match to the configured path it extends.
		for p, rr := range s.cfg.Hosts[host] {
			if strings.HasPrefix(r.URL.Path, p) {
				resp.Endpoint, resp.Namespace, resp.Ingress, resp.TrustedProxyHops = rr.Endpoint, rr.Namespace, rr.Ingress, rr.TrustedProxyHops
				break
			}
		}
	}
	s.mu.RUnlock()

	hit := Hit{
		Time: time.Now().UTC(), Host: host, Path: r.URL.Path, Method: r.Method,
		SourceIP: SourceIP(r, int(resp.TrustedProxyHops)), ForwardedFor: r.Header.Get("X-Forwarded-For"),
		UserAgent: r.UserAgent(), Matched: ok,
		Endpoint: resp.Endpoint, Namespace: resp.Namespace, Ingress: resp.Ingress,
	}
	if s.shouldLog(hit.SourceIP) {
		s.Log.Info("decoy path requested", "host", hit.Host, "path", hit.Path, "method", hit.Method,
			"sourceIP", hit.SourceIP, "userAgent", hit.UserAgent, "matched", hit.Matched)
	}
	if s.Report != nil {
		s.Report(hit)
	}

	if !ok {
		http.NotFound(w, r)
		return
	}
	if resp.DelaySeconds > 0 {
		select {
		case s.delaySlot <- struct{}{}:
			select {
			case <-time.After(time.Duration(resp.DelaySeconds) * time.Second):
			case <-r.Context().Done():
				<-s.delaySlot
				return
			}
			<-s.delaySlot
		default:
			// At capacity: answer at once rather than pile up connections.
		}
	}
	w.Header().Set("Content-Type", resp.ContentType)
	w.WriteHeader(int(resp.StatusCode))
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(resp.Body))
	}
}

// Reporter posts hits to the operator in the background, dropping them if
// the operator is unreachable for long enough to fill the queue: serving
// must never block on reporting.
type Reporter struct {
	URL    string
	Client *http.Client
	Log    *slog.Logger
	queue  chan Hit
}

// NewReporter starts the background sender.
func NewReporter(ctx context.Context, url string, client *http.Client, log *slog.Logger) *Reporter {
	r := &Reporter{URL: url, Client: client, Log: log, queue: make(chan Hit, 1000)}
	go r.run(ctx)
	return r
}

// Send queues a hit.
func (r *Reporter) Send(h Hit) {
	select {
	case r.queue <- h:
	default:
		r.Log.Warn("report queue full, dropping hit", "path", h.Path, "sourceIP", h.SourceIP)
	}
}

func (r *Reporter) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case h := <-r.queue:
			body, _ := json.Marshal(h)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.URL, bytes.NewReader(body))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := r.Client.Do(req)
			if err != nil {
				r.Log.Error("report failed", "error", err)
				continue
			}
			resp.Body.Close()
			if resp.StatusCode >= 300 {
				r.Log.Error("report rejected", "status", resp.StatusCode)
			}
		}
	}
}

// ReloadingCA verifies a server against a CA bundle file that may change:
// OpenShift's service-ca rotates its CA, and the mounted ConfigMap is
// updated in place. The file is re-read when it changes, so verification
// never runs against a stale CA (which would silently drop every report).
type ReloadingCA struct {
	Path string

	mu      sync.Mutex
	pool    *x509.CertPool
	modTime time.Time
	size    int64
}

// Pool returns the current CA pool, re-reading the file if it changed.
func (c *ReloadingCA) Pool() (*x509.CertPool, error) {
	fi, err := os.Stat(c.Path)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pool != nil && fi.ModTime().Equal(c.modTime) && fi.Size() == c.size {
		return c.pool, nil
	}
	pem, err := os.ReadFile(c.Path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no certificates", c.Path)
	}
	c.pool, c.modTime, c.size = pool, fi.ModTime(), fi.Size()
	return pool, nil
}

// ClientConfig verifies the server's chain and name against the current
// pool on every new connection.
func (c *ReloadingCA) ClientConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Verification is done in VerifyConnection, against a pool that
		// can change; the built-in check would pin the pool at start.
		InsecureSkipVerify: true, //nolint:gosec // replaced by VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			pool, err := c.Pool()
			if err != nil {
				return err
			}
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("no server certificate")
			}
			inter := x509.NewCertPool()
			for _, ic := range cs.PeerCertificates[1:] {
				inter.AddCert(ic)
			}
			_, err = cs.PeerCertificates[0].Verify(x509.VerifyOptions{
				DNSName: cs.ServerName, Roots: pool, Intermediates: inter,
			})
			return err
		},
	}
}

// Main runs the honey server: `manager honey [flags]`.
func Main(args []string) error {
	fs := flag.NewFlagSet("honey", flag.ExitOnError)
	addr := fs.String("listen", ":8080", "Address for decoy requests.")
	health := fs.String("health", ":8081", "Address for health checks (not exposed through the Ingress).")
	cfgPath := fs.String("config", "/etc/honey/config.json", "Configuration written by the operator.")
	reportURL := fs.String("report-url", "", "Operator endpoint for hits; the token is appended from HONEY_REPORT_TOKEN.")
	insecure := fs.Bool("report-insecure", false, "Skip TLS verification of the operator (testing only).")
	caFile := fs.String("report-ca", "/etc/decoy-ca/service-ca.crt", "CA bundle for verifying the operator's certificate.")
	maxDelayed := fs.Int("max-delayed", 64, "Most responses held back by delaySeconds at once; beyond it, no delay.")
	_ = fs.Parse(args)

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	srv := &Server{ConfigPath: *cfgPath, Log: log, MaxDelayed: *maxDelayed}
	if err := srv.Load(); err != nil {
		log.Warn("no configuration yet", "error", err)
	}
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := srv.Load(); err != nil {
					log.Warn("reload failed", "error", err)
				}
			}
		}
	}()

	if *reportURL != "" {
		token := os.Getenv("HONEY_REPORT_TOKEN")
		if token == "" {
			return fmt.Errorf("HONEY_REPORT_TOKEN is not set")
		}
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: *insecure} //nolint:gosec // opt-in, testing only
		if !*insecure {
			ca := &ReloadingCA{Path: *caFile}
			if _, err := ca.Pool(); err != nil {
				return fmt.Errorf("--report-ca: %w", err)
			}
			tlsCfg = ca.ClientConfig()
		}
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
		srv.Report = NewReporter(ctx, strings.TrimRight(*reportURL, "/")+"/"+token, client, log).Send
	}

	hs := &http.Server{Addr: *addr, Handler: srv, ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout: 45 * time.Second, MaxHeaderBytes: 16 << 10}
	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	hh := &http.Server{Addr: *health, Handler: healthMux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = hh.ListenAndServe() }()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutdown)
		_ = hh.Shutdown(shutdown)
	}()
	log.Info("honey server listening", "addr", *addr)
	if err := hs.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
