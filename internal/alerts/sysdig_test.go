package alerts

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const sysdigToken = "abcdefabcdefabcdefabcdefabcdef12"

// sysdigEventJSON is one event on one line, as in NDJSON.
func sysdigEventJSON(ip string, ts string) string {
	return strings.ReplaceAll(`{"id":"e1","type":"policy","timestamp":`+ts+`,"source":"k8s_audit","severity":0,"name":"Decoys",
"labels":{"kubernetes.namespace.name":"shop"},
"content":{"policyId":1,"ruleName":"Decoy Kubernetes Credential Used","ruleType":"RULE_TYPE_FALCO","output":"x",
"fields":{"ka.user.name":"system:serviceaccount:shop:argocd-deployer","ka.verb":"list","ka.uri":"/api/v1/namespaces/shop/secrets","ka.sourceips[0]":"`+ip+`"}}}`, "\n", "")
}

func postSysdig(t *testing.T, f *fixture, auth, path, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	w := httptest.NewRecorder()
	(&SysdigReceiver{Token: sysdigToken, Receiver: f.r}).ServeHTTP(w, req)
	f.r.Processor.Sync(t.Context())
	return w.Code
}

func TestSysdigEventsBecomeIncidents(t *testing.T) {
	f := newFixture(t)
	// Wrong token: nothing.
	if code := postSysdig(t, f, "nope", SysdigPathPrefix, sysdigEventJSON("10.244.1.7", "1795864800000000000")); code != http.StatusNotFound {
		t.Fatalf("bad token: %d", code)
	}
	// Bearer token, array of events, nanosecond timestamps.
	body := "[" + sysdigEventJSON("10.244.1.7", "1795864800000000000") + "," + sysdigEventJSON("10.244.1.7", "1795864801000000000") + "]"
	if code := postSysdig(t, f, sysdigToken, SysdigPathPrefix, body); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	inc := f.incidents(t)
	if len(inc) != 1 || inc[0].Count != 2 || inc[0].Pod != "shop/web-7d9" || inc[0].SourceIP != "10.244.1.7" ||
		inc[0].Time.Unix() != 1795864800 {
		t.Fatalf("incidents %+v", inc)
	}
}

func TestSysdigFormats(t *testing.T) {
	f := newFixture(t)
	// NDJSON, token in the path, millisecond timestamps; a non-policy event is ignored.
	ndjson := sysdigEventJSON("203.0.113.1", "1795864800000") + "\n" + `{"type":"kubernetes","content":{}}` + "\n" + sysdigEventJSON("203.0.113.2", "\"2026-11-28T12:00:00Z\"") + "\n"
	if code := postSysdig(t, f, "", SysdigPathPrefix+sysdigToken, ndjson); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	if n := len(f.incidents(t)); n != 2 {
		t.Fatalf("incidents %d", n)
	}
	// A single pretty-printed object.
	pretty := strings.ReplaceAll(sysdigEventJSON("203.0.113.3", "1795864800"), ",", ",\n  ")
	if code := postSysdig(t, f, sysdigToken, SysdigPathPrefix, pretty); code != http.StatusAccepted {
		t.Fatalf("status %d", code)
	}
	if n := len(f.incidents(t)); n != 3 {
		t.Fatalf("incidents %d", n)
	}
}

func TestSysdigFileReadUsesLabelFallbacks(t *testing.T) {
	ev := `{"type":"policy","timestamp":1795864800000000000,"labels":{"kubernetes.namespace.name":"shop","kubernetes.pod.name":"web-7d9","container.image.repo":"shop/web"},
"content":{"ruleName":"Decoy File Read In Container","fields":{"proc.name":"cat","proc.cmdline":"cat /etc/argocd/kubeconfig","fd.name":"/etc/argocd/kubeconfig"}}}`
	evs, err := parseSysdigEvents([]byte(ev))
	if err != nil || len(evs) != 1 {
		t.Fatal(err, len(evs))
	}
	a := evs[0].alert()
	if a.field("k8s.pod.name") != "web-7d9" || a.field("k8s.ns.name") != "shop" || a.field("container.image.repository") != "shop/web" ||
		!a.Time.Equal(time.Unix(1795864800, 0)) {
		t.Fatalf("alert %+v", a)
	}
}

func TestSysdigTimestampUnits(t *testing.T) {
	want := time.Unix(1795864800, 0).UTC()
	for _, ts := range []string{"1795864800", "1795864800000", "1795864800000000", "1795864800000000000", `"2026-11-28T12:00:00Z"`} {
		got := sysdigTime([]byte(ts))
		if ts[0] == '"' {
			want = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
		}
		if !got.Equal(want) {
			t.Errorf("%s -> %v, want %v", ts, got, want)
		}
	}
}
