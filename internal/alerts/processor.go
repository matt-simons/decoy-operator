package alerts

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	decoyv1 "github.com/matt-simons/decoy-operator/api/v1alpha1"
	"github.com/matt-simons/decoy-operator/internal/honey"
)

// Item is one alert or honey hit waiting to be processed.
type Item struct {
	// Key identifies "the same activity": alerts with the same key within
	// Window are merged into one incident.
	Key    string
	Window time.Duration
	Time   time.Time
	Alert  *Alert
	Hit    *honey.Hit

	e *entry
}

// TraceFunc turns an item into an incident: it attributes it to a
// workload, quarantines if configured, and emits Events. It returns the
// incident and the targets (ClusterBait/<name>, HoneyEndpoint/<name>) to
// record it on. It runs once per
// incident, not once per alert.
type TraceFunc func(context.Context, Item) (decoyv1.Incident, []string, error)

// entry tracks one incident while repeats are merged into it.
type entry struct {
	id      string
	expires time.Time
	count   int32
	last    time.Time

	traced  bool
	inc     decoyv1.Incident
	targets []string

	writtenCount int32
}

// Processor decouples receiving alerts from handling them, so a burst
// cannot overwhelm the operator or hold up Falco:
//
//   - Submit is cheap and never blocks. A repeat of activity already seen
//     only increments a counter. New activity goes onto a bounded queue;
//     when that is full the item is dropped and counted.
//   - A few workers trace each new incident once.
//   - One flusher writes each target's new and updated incidents in a
//     single status update every FlushInterval, so concurrent alerts never
//     race each other on the status.
type Processor struct {
	Trace TraceFunc
	// Client reads and writes ClusterBait and HoneyEndpoint status.
	Client        client.Client
	Log           logr.Logger
	QueueSize     int
	Workers       int
	FlushInterval time.Duration
	Now           func() time.Time
	// WaitForSync, if set, blocks until the caches tracing reads from are
	// synced; the processor is not ready before.
	WaitForSync func(context.Context) bool
	// DrainTimeout bounds finishing queued work on shutdown. Default 10s.
	DrainTimeout time.Duration
	// OnNew is called once per new incident, after tracing (notifications).
	OnNew func(decoyv1.Incident, []string)

	running atomic.Bool
	closed  bool // under mu: no new items accepted

	once    sync.Once
	mu      sync.Mutex
	entries map[string]*entry
	queue   chan Item
}

func (p *Processor) init() {
	p.once.Do(func() {
		if p.QueueSize <= 0 {
			p.QueueSize = 1000
		}
		if p.Workers <= 0 {
			p.Workers = 4
		}
		if p.FlushInterval <= 0 {
			p.FlushInterval = 2 * time.Second
		}
		if p.Now == nil {
			p.Now = time.Now
		}
		if p.DrainTimeout <= 0 {
			p.DrainTimeout = 10 * time.Second
		}
		p.entries = map[string]*entry{}
		p.queue = make(chan Item, p.QueueSize)
	})
}

func newID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Submit accepts an item. It returns false only if the item was dropped
// because the queue is full.
func (p *Processor) Submit(it Item) bool {
	p.init()
	now := p.Now()
	if it.Time.IsZero() {
		it.Time = now
	}
	source := "falco"
	if it.Hit != nil {
		source = "honey"
	}
	alertsReceived.WithLabelValues(source).Inc()

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		alertsDropped.WithLabelValues(source).Inc()
		return false
	}
	if e, ok := p.entries[it.Key]; ok && now.Before(e.expires) {
		e.count++
		if it.Time.After(e.last) {
			e.last = it.Time
		}
		p.mu.Unlock()
		alertsMerged.WithLabelValues(source).Inc()
		return true
	}
	e := &entry{id: newID(), expires: now.Add(it.Window), count: 1, last: it.Time}
	it.e = e
	// Enqueue under the lock, so an item can never slip in after shutdown
	// has drained the queue.
	select {
	case p.queue <- it:
		p.entries[it.Key] = e
		p.mu.Unlock()
		queueDepth.Set(float64(len(p.queue)))
		return true
	default:
		p.mu.Unlock()
		alertsDropped.WithLabelValues(source).Inc()
		p.Log.Info("alert queue full, dropping alert", "rule", ruleOf(it), "queueSize", p.QueueSize)
		return false
	}
}

// Ready reports whether the processor is running (and its caches synced).
func (p *Processor) Ready(*http.Request) error {
	if !p.running.Load() {
		return errNotRunning
	}
	return nil
}

var errNotRunning = errors.New("alert processor not running")

func ruleOf(it Item) string {
	if it.Alert != nil {
		return it.Alert.Rule
	}
	return RuleHoneyPath
}

func (p *Processor) process(ctx context.Context, it Item) {
	inc, targets, err := p.Trace(ctx, it)
	if err != nil {
		// Keep the entry: repeats keep merging into it rather than each
		// retrying an expensive trace against a struggling API server.
		traceErrors.Inc()
		p.Log.Error(err, "tracing alert", "rule", ruleOf(it))
	}
	p.mu.Lock()
	inc.ID = it.e.id
	it.e.inc, it.e.targets, it.e.traced = inc, targets, true
	p.mu.Unlock()
	if p.OnNew != nil && len(targets) > 0 {
		inc.Count = 1
		p.OnNew(inc, targets)
	}
}

// pending is one incident to write, as of a snapshot.
type pending struct {
	e     *entry
	inc   decoyv1.Incident
	count int32
}

// Flush writes all new and updated incidents, one status update per
// target, and forgets incidents whose window has passed and that are fully
// written.
func (p *Processor) Flush(ctx context.Context) {
	p.init()
	now := p.Now()
	byTarget := map[string][]pending{}
	p.mu.Lock()
	for key, e := range p.entries {
		if e.traced && e.count != e.writtenCount {
			inc := e.inc
			inc.Count = e.count
			if e.count > 1 {
				last := metav1.NewTime(e.last)
				inc.LastSeen = &last
			}
			for _, t := range e.targets {
				byTarget[t] = append(byTarget[t], pending{e: e, inc: inc, count: e.count})
			}
			if len(e.targets) == 0 {
				e.writtenCount = e.count // nowhere to record it; it was logged
			}
		}
		if now.After(e.expires) && e.traced && e.count == e.writtenCount {
			delete(p.entries, key)
		}
	}
	p.mu.Unlock()

	for name, items := range byTarget {
		if err := p.write(ctx, name, items); err != nil {
			flushErrors.Inc()
			p.Log.Error(err, "recording incidents; will retry", "target", name, "incidents", len(items))
			continue
		}
		statusWrites.Inc()
		p.mu.Lock()
		for _, it := range items {
			if it.count > it.e.writtenCount {
				it.e.writtenCount = it.count
			}
		}
		p.mu.Unlock()
	}
}

// incidentHolder is a ClusterBait or HoneyEndpoint.
type incidentHolder interface {
	client.Object
	IncidentList() *[]decoyv1.Incident
}

// Target names where an incident is recorded: "ClusterBait/<name>" or
// "HoneyEndpoint/<name>".
func Target(kind, name string) string { return kind + "/" + name }

func holderFor(target string) (incidentHolder, string, error) {
	kind, name, ok := strings.Cut(target, "/")
	if !ok {
		return nil, "", fmt.Errorf("bad incident target %q", target)
	}
	switch kind {
	case "ClusterBait":
		return &decoyv1.ClusterBait{}, name, nil
	case "HoneyEndpoint":
		return &decoyv1.HoneyEndpoint{}, name, nil
	}
	return nil, "", fmt.Errorf("bad incident target %q", target)
}

func (p *Processor) write(ctx context.Context, target string, items []pending) error {
	sort.Slice(items, func(i, j int) bool { return items[i].inc.Time.Before(&items[j].inc.Time) })
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur, name, err := holderFor(target)
		if err != nil {
			return err
		}
		if err := p.Client.Get(ctx, types.NamespacedName{Name: name}, cur); err != nil {
			return err
		}
		incs := *cur.IncidentList()
		for _, it := range items {
			found := false
			for i := range incs {
				if incs[i].ID == it.inc.ID {
					incs[i].Count, incs[i].LastSeen = it.inc.Count, it.inc.LastSeen
					found = true
					break
				}
			}
			if !found {
				incs = append([]decoyv1.Incident{it.inc}, incs...)
			}
		}
		if len(incs) > MaxIncidents {
			incs = incs[:MaxIncidents]
		}
		*cur.IncidentList() = incs
		return p.Client.Status().Update(ctx, cur)
	})
}

// Sync processes everything queued and flushes, in the caller's goroutine.
// For tests, and for a final flush on shutdown.
func (p *Processor) Sync(ctx context.Context) {
	p.init()
	for {
		select {
		case it := <-p.queue:
			p.process(ctx, it)
			continue
		default:
		}
		break
	}
	p.Flush(ctx)
}

// Start runs the workers and the flusher until ctx is done. It implements
// manager.Runnable.
func (p *Processor) Start(ctx context.Context) error {
	p.init()
	if p.WaitForSync != nil && !p.WaitForSync(ctx) {
		return nil // shut down before the caches synced
	}
	p.running.Store(true)
	var wg sync.WaitGroup
	for range p.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case it := <-p.queue:
					queueDepth.Set(float64(len(p.queue)))
					// Not ctx: an item being handled when shutdown starts
					// must still be traced properly.
					ictx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.DrainTimeout)
					p.process(ictx, it)
					cancel()
				}
			}
		}()
	}
	t := time.NewTicker(p.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			p.shutdown()
			return nil
		case <-t.C:
			p.Flush(ctx)
		}
	}
}

// shutdown stops accepting items, finishes everything already queued,
// and writes all incidents. The HTTP server has stopped accepting requests
// by now, so this is the last work the processor does.
func (p *Processor) shutdown() {
	p.running.Store(false)
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), p.DrainTimeout)
	defer cancel()
	n := 0
	for {
		select {
		case it := <-p.queue:
			p.process(ctx, it)
			n++
			continue
		default:
		}
		break
	}
	// Keep trying until everything is written: a write can lose a run of
	// conflicts (the new leader writing the same status as it starts), and
	// what isn't written now is lost with this process.
	for {
		p.Flush(ctx)
		if p.unwritten() == 0 || ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(shutdownRetry):
		}
	}
	p.Log.Info("alert processor stopped", "drainedFromQueue", n, "unwrittenIncidents", p.unwritten())
}

// shutdownRetry spaces the final flushes.
const shutdownRetry = 200 * time.Millisecond

// unwritten counts incidents whose latest count isn't in status yet.
func (p *Processor) unwritten() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, e := range p.entries {
		if e.traced && e.count != e.writtenCount && len(e.targets) > 0 {
			n++
		}
	}
	return n
}

// NeedLeaderElection is false: every replica receives alerts.
func (p *Processor) NeedLeaderElection() bool { return false }
