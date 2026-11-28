package sysdig

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// fakeSysdig implements the rules, lists and macros endpoints.
type fakeSysdig struct {
	mu      sync.Mutex
	nextID  int
	objects map[string]map[string]any // path/id -> object
	calls   []string
	authOK  bool
}

func (f *fakeSysdig) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authOK = r.Header.Get("Authorization") == "Bearer tok"
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	var base string
	for _, b := range []string{"/api/secure/falco/lists", "/api/secure/falco/macros", "/api/secure/rules"} {
		if strings.HasPrefix(r.URL.Path, b) {
			base = b
		}
	}
	if base == "" || !f.authOK {
		http.Error(w, "no", http.StatusForbidden)
		return
	}
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, base), "/")
	switch r.Method {
	case http.MethodPost:
		var obj map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &obj)
		f.nextID++
		obj["id"], obj["version"] = f.nextID, 1
		f.objects[fmt.Sprintf("%s/%d", base, f.nextID)] = obj
		_ = json.NewEncoder(w).Encode(obj)
	case http.MethodGet:
		obj, ok := f.objects[base+"/"+id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(obj)
	case http.MethodPut:
		var obj map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &obj)
		cur := f.objects[base+"/"+id]
		if fmt.Sprint(obj["version"]) != fmt.Sprint(cur["version"]) {
			http.Error(w, "version conflict", http.StatusConflict)
			return
		}
		v, _ := strconv.Atoi(fmt.Sprint(cur["version"]))
		obj["version"] = v + 1
		f.objects[base+"/"+id] = obj
		_ = json.NewEncoder(w).Encode(obj)
	}
}

func objects(users ...string) []Object {
	items := []map[string]any{
		{"list": "decoy_k8s_users", "items": users},
		{"macro": "decoy_open_read", "condition": "evt.type = open"},
		{"rule": "Decoy Kubernetes Credential Used", "desc": "d", "condition": "ka.user.name in (decoy_k8s_users)",
			"output": "o", "priority": "CRITICAL", "source": "k8s_audit", "tags": []string{"deception"}},
	}
	objs, _ := ObjectsFrom(items)
	return objs
}

func TestSyncCreatesThenUpdates(t *testing.T) {
	api := &fakeSysdig{objects: map[string]map[string]any{}}
	srv := httptest.NewServer(api)
	defer srv.Close()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	c := fake.NewClientBuilder().WithScheme(s).Build()
	sy := &Syncer{Client: &Client{URL: srv.URL, Token: "tok"}, Reader: c, Writer: c, Namespace: "decoy-system"}
	ctx := context.Background()

	if err := sy.Sync(ctx, objects("system:serviceaccount:a:x")); err != nil {
		t.Fatal(err)
	}
	if len(api.objects) != 3 {
		t.Fatalf("created %d objects", len(api.objects))
	}
	rule := api.objects["/api/secure/rules/3"]
	details := rule["details"].(map[string]any)
	if rule["name"] != "Decoy Kubernetes Credential Used" || details["ruleType"] != "FALCO" || details["source"] != "k8s_audit" ||
		details["priority"] != "critical" || details["condition"].(map[string]any)["condition"] != "ka.user.name in (decoy_k8s_users)" {
		t.Fatalf("rule body %+v", rule)
	}

	// Unchanged: no API calls.
	api.calls = nil
	if err := sy.Sync(ctx, objects("system:serviceaccount:a:x")); err != nil {
		t.Fatal(err)
	}
	if len(api.calls) != 0 {
		t.Fatalf("unchanged sync made calls: %v", api.calls)
	}

	// Changed list: updated in place, with the current version.
	if err := sy.Sync(ctx, objects("system:serviceaccount:a:x", "system:serviceaccount:b:x")); err != nil {
		t.Fatal(err)
	}
	if len(api.objects) != 3 {
		t.Fatalf("updates must not create: %d objects", len(api.objects))
	}
	items := api.objects["/api/secure/falco/lists/1"]["items"].(map[string]any)["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("list not updated: %v", items)
	}

	// Deleted in Sysdig: created again.
	delete(api.objects, "/api/secure/rules/3")
	if err := sy.Sync(ctx, objects("system:serviceaccount:c:x")); err != nil {
		t.Fatal(err)
	}
	if _, ok := api.objects["/api/secure/rules/4"]; !ok {
		t.Fatalf("rule not recreated: %v", api.calls)
	}
}

func TestSyncReportsAPIErrors(t *testing.T) {
	api := &fakeSysdig{objects: map[string]map[string]any{}}
	srv := httptest.NewServer(api)
	defer srv.Close()
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	c := fake.NewClientBuilder().WithScheme(s).Build()
	sy := &Syncer{Client: &Client{URL: srv.URL, Token: "wrong"}, Reader: c, Writer: c, Namespace: "decoy-system"}
	err := sy.Sync(context.Background(), objects("u"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("want auth error, got %v", err)
	}
}
