package auditfwd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func poll(t *testing.T, tl *Tail) []string {
	t.Helper()
	lines, err := tl.Poll(1000)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = string(l)
	}
	return out
}

func TestTailFollowsAppendsPartialLinesRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.log")
	appendTo(t, p, "old\n")
	tl := &Tail{Path: p}
	if err := tl.Open(nil); err != nil {
		t.Fatal(err)
	}
	if got := poll(t, tl); len(got) != 0 {
		t.Fatalf("a new tail starts at the end, got %v", got)
	}

	appendTo(t, p, "a\nb")
	if got := poll(t, tl); strings.Join(got, ",") != "a" {
		t.Fatalf("got %v, want only the whole line", got)
	}
	appendTo(t, p, "c\n")
	if got := poll(t, tl); strings.Join(got, ",") != "bc" {
		t.Fatalf("got %v, want the completed line", got)
	}

	// Rotation: lines written to the old file just before the rename are
	// still read, then the new file from its start.
	appendTo(t, p, "last-in-old\n")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p, "first-in-new\n")
	if got := strings.Join(append(poll(t, tl), poll(t, tl)...), ","); got != "last-in-old,first-in-new" {
		t.Fatalf("across rotation got %q", got)
	}

	// Truncation in place (copytruncate).
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p, "x\n")
	if got := strings.Join(poll(t, tl), ","); got != "x" {
		t.Fatalf("after truncation got %q", got)
	}
}

func TestTailSkipsOverlongLinesAndWaitsForMissingFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "oauth.log")
	tl := &Tail{Path: p, MaxLine: 100}
	if err := tl.Open(nil); err != nil {
		t.Fatal(err)
	}
	if got := poll(t, tl); len(got) != 0 {
		t.Fatal(got)
	}
	// Appears later: read from its start.
	appendTo(t, p, "one\n"+strings.Repeat("z", 100000)+"\ntwo\n")
	if got := strings.Join(poll(t, tl), ","); got != "one,two" {
		t.Fatalf("got %q", got)
	}
}

func TestTailResumesFromPosition(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.log")
	appendTo(t, p, "seen\n")
	tl := &Tail{Path: p}
	if err := tl.Open(&Position{}); err != nil { // inode 0: stale, start at end
		t.Fatal(err)
	}
	appendTo(t, p, "a\n")
	poll(t, tl)
	pos := tl.Position()
	appendTo(t, p, "while-stopped\n")

	again := &Tail{Path: p}
	if err := again.Open(&pos); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(poll(t, again), ","); got != "while-stopped" {
		t.Fatalf("got %q", got)
	}
}

// falco is a k8saudit webhook endpoint that can be made to fail.
type falco struct {
	mu      sync.Mutex
	events  []string
	fail    int
	largest int
}

func (f *falco) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		http.Error(w, "starting", http.StatusServiceUnavailable)
		return
	}
	if r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "content type", http.StatusBadRequest)
		return
	}
	b, _ := io.ReadAll(r.Body)
	f.largest = max(f.largest, len(b))
	if len(b) > 12582912 { // k8saudit's default webhookMaxBatchSize
		http.Error(w, "too large", http.StatusRequestEntityTooLarge)
		return
	}
	var list struct {
		Kind  string           `json:"kind"`
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(b, &list); err != nil || list.Kind != "EventList" {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	for _, i := range list.Items {
		f.events = append(f.events, fmt.Sprint(i["auditID"]))
	}
}

func TestForwarderAllFilesNoLossWhileFalcoIsDown(t *testing.T) {
	dir := t.TempDir()
	kube, osapi := filepath.Join(dir, "kube.log"), filepath.Join(dir, "openshift.log")
	appendTo(t, kube, "")
	appendTo(t, osapi, "")
	fc := &falco{}
	srv := httptest.NewServer(fc)
	defer srv.Close()
	f := &Forwarder{Files: []string{kube, osapi}, URL: srv.URL, StateFile: filepath.Join(dir, "state.json"),
		Batch: 2, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := f.Start(); err != nil {
		t.Fatal(err)
	}
	ev := func(id string) string { return `{"kind":"Event","auditID":"` + id + `"}` + "\n" }
	appendTo(t, kube, ev("k1")+ev("k2")+ev("k3"))
	appendTo(t, osapi, ev("o1")+"not json\n"+ev("o2"))

	fc.fail = 2
	ctx := context.Background()
	for range 2 {
		if err := f.Step(ctx); err == nil {
			t.Fatal("no error while Falco is down")
		}
	}
	if err := f.Step(ctx); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(fc.events, ",")
	if got != "k1,k2,k3,o1,o2" {
		t.Fatalf("forwarded %q, want every event once, in order, without the malformed line", got)
	}

	// A restart carries on where the last run left off.
	appendTo(t, kube, ev("k4"))
	f.save()
	f2 := &Forwarder{Files: f.Files, URL: srv.URL, StateFile: f.StateFile, Log: f.Log}
	if err := f2.Start(); err != nil {
		t.Fatal(err)
	}
	if err := f2.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fc.events, ","); got != "k1,k2,k3,o1,o2,k4" {
		t.Fatalf("after restart %q", got)
	}
}

// Large events (request bodies logged by the audit policy): every
// request stays within the plugin's limit, so none is refused for ever.
func TestForwarderLargeEventsStayWithinTheRequestLimit(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "kube.log")
	appendTo(t, log, "")
	fc := &falco{}
	srv := httptest.NewServer(fc)
	defer srv.Close()
	f := &Forwarder{Files: []string{log}, URL: srv.URL, StateFile: filepath.Join(dir, "state.json"),
		MaxEvent: 4 << 20, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := f.Start(); err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("x", 3<<20)
	var want []string
	for i := range 12 {
		id := fmt.Sprintf("big%d", i)
		want = append(want, id)
		appendTo(t, log, `{"kind":"Event","auditID":"`+id+`","requestObject":{"data":"`+pad+`"}}`+"\n")
	}
	if err := f.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fc.events, ","); got != strings.Join(want, ",") {
		t.Fatalf("forwarded %q", got)
	}
	if fc.largest > 12582912 {
		t.Fatalf("largest request %d bytes", fc.largest)
	}
}
