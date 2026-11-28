package alerts

import (
	"bufio"
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// SysdigPathPrefix is where Sysdig Secure event forwarding posts runtime
// policy events. Its token is separate from Falco's: Sysdig is an outside
// system, and its token can be rotated on its own.
const SysdigPathPrefix = "/sysdig/"

// SysdigReceiver accepts Sysdig Secure "Runtime Policy Events" forwarded
// to a webhook, and handles them like Falco alerts.
//
// The format follows Sysdig's documentation of forwarded runtime policy
// events: a JSON object, an array of them, or newline-delimited JSON, with
// content.ruleName, content.output, content.fields (the Falco fields) and
// top-level labels (Kubernetes scope), and a timestamp in nanoseconds
// (or seconds, milliseconds, microseconds, detected by size). It has not
// been tested against a live Sysdig tenant.
type SysdigReceiver struct {
	Token    string
	Receiver *Receiver
}

type sysdigEvent struct {
	Type      string            `json:"type"`
	Source    string            `json:"source"`
	Timestamp json.RawMessage   `json:"timestamp"`
	Labels    map[string]string `json:"labels"`
	Content   struct {
		RuleName string         `json:"ruleName"`
		Output   string         `json:"output"`
		Fields   map[string]any `json:"fields"`
	} `json:"content"`
}

// Kubernetes labels Sysdig attaches, used when an event's Falco fields do
// not include the workload.
var sysdigLabelFallbacks = map[string]string{
	"k8s.ns.name":                "kubernetes.namespace.name",
	"k8s.pod.name":               "kubernetes.pod.name",
	"container.name":             "container.name",
	"container.image.repository": "container.image.repo",
	"container.image.tag":        "container.image.tag",
}

func (s *SysdigReceiver) authorized(req *http.Request) bool {
	if s.Token == "" {
		return false
	}
	got := strings.TrimPrefix(req.URL.Path, SysdigPathPrefix)
	if bearer, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer "); ok {
		got = bearer
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) == 1
}

func (s *SysdigReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if !s.authorized(req) {
		http.NotFound(w, req)
		return
	}
	if req.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 8<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	events, err := parseSysdigEvents(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	code := http.StatusAccepted
	for _, ev := range events {
		if ev.Type != "" && ev.Type != "policy" {
			continue
		}
		a := ev.alert()
		if s.Receiver.accept(req.Context(), &a) == http.StatusServiceUnavailable {
			code = http.StatusServiceUnavailable
		}
	}
	w.WriteHeader(code)
}

// parseSysdigEvents accepts an object, an array, or NDJSON.
func parseSysdigEvents(body []byte) ([]sysdigEvent, error) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, nil
	}
	if body[0] == '[' {
		var evs []sysdigEvent
		if err := json.Unmarshal(body, &evs); err != nil {
			return nil, fmt.Errorf("bad event array: %w", err)
		}
		return evs, nil
	}
	var evs []sysdigEvent
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev sysdigEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			// Not NDJSON: a single (possibly pretty-printed) object.
			var one sysdigEvent
			if err2 := json.Unmarshal(body, &one); err2 != nil {
				return nil, fmt.Errorf("bad event: %w", err)
			}
			return []sysdigEvent{one}, nil
		}
		evs = append(evs, ev)
	}
	return evs, sc.Err()
}

func (ev sysdigEvent) alert() Alert {
	fields := map[string]any{}
	for k, v := range ev.Content.Fields {
		fields[k] = v
	}
	for field, label := range sysdigLabelFallbacks {
		if _, ok := fields[field]; !ok {
			if v, ok := ev.Labels[label]; ok {
				fields[field] = v
			}
		}
	}
	return Alert{Rule: ev.Content.RuleName, Output: ev.Content.Output, OutputFields: fields, Time: sysdigTime(ev.Timestamp)}
}

// sysdigTime reads a numeric timestamp whose unit depends on the forwarder
// setting (nanoseconds by default), or an RFC 3339 string.
func sysdigTime(raw json.RawMessage) time.Time {
	s := strings.Trim(string(raw), `"`)
	if s == "" {
		return time.Time{}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		switch {
		case n > 1e17:
			return time.Unix(0, n).UTC()
		case n > 1e14:
			return time.UnixMicro(n).UTC()
		case n > 1e11:
			return time.UnixMilli(n).UTC()
		default:
			return time.Unix(n, 0).UTC()
		}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	return time.Time{}
}
