// Package lifecycle makes the operator start serving only when it can do
// its job, and stop without losing requests.
//
// Startup: the pod is ready only once every registered check passes (the
// webhook server is listening, informer caches are synced, the alert
// processor is running).
//
// Shutdown: on SIGTERM the operator goes not-ready at once and keeps
// serving while traffic still arrives, since endpoint changes take a
// moment to reach every node. It stops when there have been no requests
// for Quiet (and at least MinDrain has passed), or at MaxDrain. Only then
// is the manager stopped: the HTTP server finishes requests in flight, and
// runnables finish their queued work.
package lifecycle

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
)

// Lifecycle tracks readiness and drains traffic on shutdown.
type Lifecycle struct {
	// Quiet is how long without requests counts as "traffic has stopped".
	Quiet time.Duration
	// MinDrain is the least time to keep serving after SIGTERM: endpoint
	// removal must reach every node before the absence of traffic means
	// anything.
	MinDrain time.Duration
	// MaxDrain bounds the drain if traffic never stops.
	MaxDrain time.Duration
	Log      logr.Logger
	// Now is for tests.
	Now func() time.Time

	draining atomic.Bool
	inflight atomic.Int64
	last     atomic.Int64 // unix nanoseconds of the latest request

	mu     sync.Mutex
	checks map[string]healthz.Checker
}

func (l *Lifecycle) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// AddReadyCheck registers a condition for readiness.
func (l *Lifecycle) AddReadyCheck(name string, c healthz.Checker) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.checks == nil {
		l.checks = map[string]healthz.Checker{}
	}
	l.checks[name] = c
}

// ErrDraining is reported by the readiness check during shutdown.
var ErrDraining = errors.New("shutting down")

// Ready is the readiness check: not ready while draining, or while any
// registered check fails.
func (l *Lifecycle) Ready(req *http.Request) error {
	if l.draining.Load() {
		return ErrDraining
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for name, c := range l.checks {
		if err := c(req); err != nil {
			return errors.New(name + ": " + err.Error())
		}
	}
	return nil
}

// Draining reports whether shutdown has begun.
func (l *Lifecycle) Draining() bool { return l.draining.Load() }

// Wrap counts requests so the drain knows when traffic has stopped. While
// draining it answers with "Connection: close": clients holding a
// kept-alive connection to this pod (Falco's http_output, the API server's
// webhook client) reconnect for their next request, and the Service sends
// them to a pod that is staying.
func (l *Lifecycle) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if l.draining.Load() {
			w.Header().Set("Connection", "close")
		}
		l.inflight.Add(1)
		l.last.Store(l.now().UnixNano())
		defer func() {
			l.last.Store(l.now().UnixNano())
			l.inflight.Add(-1)
		}()
		h.ServeHTTP(w, r)
	})
}

// Context returns a context that is cancelled once parent is cancelled
// (SIGTERM) and the drain has finished. Pass it to the manager.
func (l *Lifecycle) Context(parent context.Context) context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-parent.Done()
		l.Drain()
		cancel()
	}()
	return ctx
}

// Drain goes not-ready and waits until traffic has stopped or MaxDrain.
func (l *Lifecycle) Drain() {
	l.draining.Store(true)
	start := l.now()
	l.Log.Info("shutting down: not ready, draining traffic", "quiet", l.Quiet, "minDrain", l.MinDrain, "maxDrain", l.MaxDrain)
	tick := 50 * time.Millisecond
	if l.Quiet < tick {
		tick = l.Quiet / 2
		if tick <= 0 {
			tick = time.Millisecond
		}
	}
	for {
		now := l.now()
		elapsed := now.Sub(start)
		idle := now.Sub(time.Unix(0, l.last.Load()))
		if elapsed >= l.MaxDrain {
			l.Log.Info("drain time limit reached", "inflight", l.inflight.Load(), "elapsed", elapsed)
			return
		}
		if elapsed >= l.MinDrain && l.inflight.Load() == 0 && idle >= l.Quiet {
			l.Log.Info("traffic has stopped", "elapsed", elapsed.Round(time.Millisecond))
			return
		}
		time.Sleep(tick)
	}
}
