package auditfwd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Forwarder sends the events of several audit logs to one k8saudit
// webhook endpoint.
type Forwarder struct {
	Files []string
	// URL of the k8saudit plugin's webhook, e.g. http://127.0.0.1:9765/k8s-audit.
	URL string
	// StateFile keeps the read positions across restarts.
	StateFile string
	// Batch is the most events per request.
	Batch int
	// MaxEvent is the largest event forwarded; larger ones are skipped and
	// logged. It should match the plugin's maxEventSize, which drops
	// larger events without a word.
	MaxEvent int
	Interval time.Duration
	HTTP     *http.Client
	Log      *slog.Logger

	tails  []*Tail
	state  map[string]Position
	saved  time.Time
	counts map[string]int
}

func (f *Forwarder) defaults() {
	if f.Batch <= 0 {
		f.Batch = 500
	}
	if f.Interval <= 0 {
		f.Interval = 200 * time.Millisecond
	}
	if f.HTTP == nil {
		f.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if f.Log == nil {
		f.Log = slog.Default()
	}
}

// Start opens every file where the last run left off.
func (f *Forwarder) Start() error {
	f.defaults()
	f.state = map[string]Position{}
	f.counts = map[string]int{}
	if b, err := os.ReadFile(f.StateFile); err == nil {
		_ = json.Unmarshal(b, &f.state)
	}
	for _, p := range f.Files {
		t := &Tail{Path: p, MaxLine: f.MaxEvent}
		var pos *Position
		if s, ok := f.state[p]; ok {
			pos = &s
		}
		if err := t.Open(pos); err != nil {
			return err
		}
		if t.f == nil {
			f.Log.Info("audit log not there yet; will follow it when it appears", "file", p)
		}
		f.tails = append(f.tails, t)
	}
	return nil
}

// Step forwards what is new in every file. It returns an error only when
// Falco can't be reached; the lines are then read again on the next step,
// because positions only move after a successful post.
func (f *Forwarder) Step(ctx context.Context) error {
	for _, t := range f.tails {
		for {
			lines, err := t.Poll(f.Batch)
			if err != nil {
				f.Log.Error("reading audit log", "file", t.Path, "error", err)
				break
			}
			if len(lines) == 0 {
				break
			}
			if err := f.post(ctx, lines); err != nil {
				// Rewind: the same lines are sent next time.
				if rerr := t.rewind(); rerr != nil {
					f.Log.Error("rewinding audit log", "file", t.Path, "error", rerr)
				}
				return err
			}
			f.counts[t.Path] += len(lines)
			f.state[t.Path] = t.Position()
		}
	}
	if time.Since(f.saved) > time.Second {
		f.save()
	}
	return nil
}

// rewind goes back to the start of the lines Poll last returned, which
// are always from the open file.
func (t *Tail) rewind() error {
	if t.f == nil {
		return errors.New("no open file")
	}
	if _, err := t.f.Seek(t.batchStart, 0); err != nil {
		return err
	}
	t.use(t.f, t.inode, t.batchStart)
	return nil
}

func (f *Forwarder) post(ctx context.Context, lines [][]byte) error {
	var body bytes.Buffer
	body.WriteString(`{"kind":"EventList","apiVersion":"audit.k8s.io/v1","items":[`)
	n := 0
	for _, l := range lines {
		// One malformed line must not make the plugin reject the batch.
		if !json.Valid(l) {
			continue
		}
		if n > 0 {
			body.WriteByte(',')
		}
		body.Write(l)
		n++
	}
	body.WriteString("]}")
	if n == 0 {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.URL, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("k8saudit endpoint answered HTTP %d", resp.StatusCode)
	}
	return nil
}

func (f *Forwarder) save() {
	b, _ := json.Marshal(f.state)
	tmp := f.StateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, f.StateFile)
	}
	f.saved = time.Now()
}

// Run forwards until ctx is done. While Falco is unreachable it retries
// with backoff, holding its place in every file.
func (f *Forwarder) Run(ctx context.Context) error {
	if err := f.Start(); err != nil {
		return err
	}
	backoff := time.Second
	report := time.NewTicker(time.Minute)
	defer report.Stop()
	for {
		wait := f.Interval
		if err := f.Step(ctx); err != nil {
			if ctx.Err() != nil {
				break
			}
			f.Log.Warn("Falco's k8saudit endpoint unreachable; holding position and retrying", "error", err, "retryIn", backoff)
			wait = backoff
			backoff = min(backoff*2, 30*time.Second)
		} else {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
		case <-report.C:
			f.Log.Info("forwarded", "events", f.counts)
			f.counts = map[string]int{}
			for _, t := range f.tails {
				if t.Skipped > 0 {
					f.Log.Warn("skipped audit events over the size limit", "file", t.Path, "events", t.Skipped, "limit", t.MaxLine)
					t.Skipped = 0
				}
			}
			continue
		case <-time.After(wait):
			continue
		}
		break
	}
	f.save()
	return nil
}

type files []string

func (f *files) String() string     { return strings.Join(*f, ",") }
func (f *files) Set(v string) error { *f = append(*f, v); return nil }

// Main runs the forwarder: `manager audit-forwarder ...`.
func Main(args []string) error {
	fs := flag.NewFlagSet("audit-forwarder", flag.ExitOnError)
	var fl files
	fs.Var(&fl, "file", "An audit log to follow; repeat for each. Missing files are followed once they appear.")
	url := fs.String("url", "http://127.0.0.1:9765/k8s-audit", "Falco's k8saudit webhook endpoint.")
	state := fs.String("state", "/var/lib/decoy-audit-forwarder/positions.json", "Where read positions are kept across restarts.")
	batch := fs.Int("batch", 500, "Most events per request.")
	maxEvent := fs.Int("max-event-size", 256<<10, "Largest event forwarded, in bytes; larger ones are skipped and logged. "+
		"Keep it equal to the k8saudit plugin's maxEventSize.")
	_ = fs.Parse(args)
	if len(fl) == 0 {
		return errors.New("no --file given")
	}
	if err := os.MkdirAll(filepath.Dir(*state), 0o700); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	log.Info("forwarding audit logs", "files", []string(fl), "url", *url)
	return (&Forwarder{Files: fl, URL: *url, StateFile: *state, Batch: *batch, MaxEvent: *maxEvent, Log: log}).Run(ctx)
}
