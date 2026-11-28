package lifecycle

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
)

func newLC() *Lifecycle {
	return &Lifecycle{Quiet: 100 * time.Millisecond, MinDrain: 200 * time.Millisecond, MaxDrain: 2 * time.Second, Log: logr.Discard()}
}

func TestReadyGatesOnChecksAndDraining(t *testing.T) {
	l := newLC()
	var synced atomic.Bool
	l.AddReadyCheck("caches", func(*http.Request) error {
		if !synced.Load() {
			return errors.New("not synced")
		}
		return nil
	})
	if l.Ready(nil) == nil {
		t.Fatal("ready before caches synced")
	}
	synced.Store(true)
	if err := l.Ready(nil); err != nil {
		t.Fatalf("should be ready: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.Context(ctx)
	cancel()
	time.Sleep(20 * time.Millisecond)
	if !errors.Is(l.Ready(nil), ErrDraining) {
		t.Fatal("must go not-ready as soon as shutdown starts")
	}
}

func TestDrainingClosesKeptAliveConnections(t *testing.T) {
	l := newLC()
	h := l.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/", nil))
	if w.Header().Get("Connection") != "" {
		t.Fatal("must not close connections before shutdown")
	}
	l.draining.Store(true)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/", nil))
	if w.Header().Get("Connection") != "close" || w.Code != 202 {
		t.Fatalf("draining: %d %v", w.Code, w.Header())
	}
}

func TestDrainEndsAtMinWhenIdle(t *testing.T) {
	l := newLC()
	start := time.Now()
	l.Drain()
	if d := time.Since(start); d < 200*time.Millisecond || d > 500*time.Millisecond {
		t.Fatalf("idle drain took %v, want about MinDrain", d)
	}
}

func TestDrainWaitsForTrafficToStop(t *testing.T) {
	l := newLC()
	h := l.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	stop := time.Now().Add(700 * time.Millisecond)
	go func() {
		for time.Now().Before(stop) {
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil))
			time.Sleep(20 * time.Millisecond)
		}
	}()
	start := time.Now()
	l.Drain()
	// Traffic ran for 700ms; drain must outlast it by about Quiet.
	if d := time.Since(start); d < 750*time.Millisecond || d > 1200*time.Millisecond {
		t.Fatalf("drain took %v, want traffic (700ms) + quiet (100ms)", d)
	}
}

func TestDrainWaitsForInflight(t *testing.T) {
	l := newLC()
	release := make(chan struct{})
	h := l.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { <-release }))
	go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil))
	time.AfterFunc(600*time.Millisecond, func() { close(release) })
	start := time.Now()
	l.Drain()
	if d := time.Since(start); d < 650*time.Millisecond {
		t.Fatalf("drain ended at %v with a request still in flight", d)
	}
}

func TestDrainIsBounded(t *testing.T) {
	l := newLC()
	l.MaxDrain = 400 * time.Millisecond
	h := l.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			default:
				h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil))
				time.Sleep(10 * time.Millisecond)
			}
		}
	}()
	defer close(done)
	start := time.Now()
	l.Drain()
	if d := time.Since(start); d > 600*time.Millisecond {
		t.Fatalf("drain took %v with endless traffic, want MaxDrain", d)
	}
}
