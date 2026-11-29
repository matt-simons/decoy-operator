// Package manifests checks that the deployment manifests agree with the
// code, so a rename in one place cannot silently break another.
package manifests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/matt-simons/decoy-operator/internal/heartbeat"
	"github.com/matt-simons/decoy-operator/internal/platform"
)

const root = "../.."

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// metricNames are the metrics defined in Go code.
func metricNames(t *testing.T) map[string]bool {
	t.Helper()
	names := map[string]bool{}
	re := regexp.MustCompile(`Name:\s+"(decoy_[a-z_]+)"`)
	err := filepath.Walk(filepath.Join(root, "internal"), func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			names[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return names
}

func TestAlertRulesUseExistingMetrics(t *testing.T) {
	defined := metricNames(t)
	var rule struct {
		Spec struct {
			Groups []struct {
				Rules []struct {
					Alert string `json:"alert"`
					Expr  string `json:"expr"`
				} `json:"rules"`
			} `json:"groups"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "config/monitoring/prometheusrule.yaml")), &rule); err != nil {
		t.Fatal(err)
	}
	used := regexp.MustCompile(`decoy_[a-z_]+`)
	n := 0
	for _, g := range rule.Spec.Groups {
		for _, r := range g.Rules {
			for _, m := range used.FindAllString(r.Expr, -1) {
				n++
				if !defined[m] {
					t.Errorf("alert %s uses %s, which no code defines", r.Alert, m)
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("no metrics found in the alert rules")
	}
}

type doc map[string]any

func docs(t *testing.T, path string) []doc {
	t.Helper()
	var out []doc
	for _, part := range strings.Split(read(t, path), "\n---\n") {
		var d doc
		if err := yaml.Unmarshal([]byte(part), &d); err == nil && len(d) > 0 {
			out = append(out, d)
		}
	}
	return out
}

func get(d any, path ...string) any {
	if dd, ok := d.(doc); ok {
		d = map[string]any(dd)
	}
	for _, p := range path {
		m, ok := d.(map[string]any)
		if !ok {
			return nil
		}
		d = m[p]
	}
	return d
}

func operatorUser(t *testing.T) string {
	t.Helper()
	sa := docs(t, "config/rbac/service_account.yaml")[0]
	return "system:serviceaccount:" + get(sa, "metadata", "namespace").(string) + ":" + get(sa, "metadata", "name").(string)
}

// matchConditionExprs returns every matchCondition expression in a file.
func matchConditionExprs(t *testing.T, path string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, d := range docs(t, path) {
		name, _ := get(d, "metadata", "name").(string)
		var conds []any
		if c, ok := get(d, "spec", "matchConditions").([]any); ok {
			conds = c
		}
		if hooks, ok := get(d, "webhooks").([]any); ok {
			for _, h := range hooks {
				if c, ok := get(h, "matchConditions").([]any); ok {
					conds = append(conds, c...)
				}
			}
		}
		for _, c := range conds {
			out[name] = append(out[name], get(c, "expression").(string))
		}
	}
	return out
}

func TestAdmissionPoliciesNameTheOperator(t *testing.T) {
	want := "'" + operatorUser(t) + "'"
	n := 0
	for name, exprs := range matchConditionExprs(t, "config/admission/policy.yaml") {
		for _, e := range exprs {
			if strings.Contains(e, "request.userInfo.username") {
				n++
				if !strings.Contains(e, want) {
					t.Errorf("%s matches %q, but the operator runs as %s", name, e, want)
				}
			}
		}
	}
	if n < 4 {
		t.Fatalf("found %d operator match conditions, expected one per policy", n)
	}
}

func TestProtectedNamespacesAgreeEverywhere(t *testing.T) {
	// Every place that excludes platform namespaces must exclude the same
	// ones as the Go code (alerts.ProtectedNamespace*).
	places := map[string]string{
		"pod-guard":   exprOf(t, "config/admission/policy.yaml", "decoy-operator-pod-guard"),
		"write-guard": exprOf(t, "config/admission/policy.yaml", "decoy-operator-write-guard"),
		"webhook":     strings.Join(matchConditionExprs(t, "config/injection/mutating-webhook.yaml")["decoy-operator-pod-injector"], " "),
	}
	for place, text := range places {
		for _, p := range platform.NamespacePrefixes {
			if !strings.Contains(text, "startsWith('"+p+"')") {
				t.Errorf("%s does not exclude namespaces starting with %q", place, p)
			}
		}
		for _, n := range platform.Namespaces {
			if !strings.Contains(text, "'"+n+"'") {
				t.Errorf("%s does not exclude namespace %q", place, n)
			}
		}
	}
}

// exprOf is all of a policy's expressions, joined.
func exprOf(t *testing.T, path, name string) string {
	t.Helper()
	for _, d := range docs(t, path) {
		if get(d, "metadata", "name") == name && get(d, "kind") == "ValidatingAdmissionPolicy" {
			var exprs []string
			var walk func(any)
			walk = func(v any) {
				switch x := v.(type) {
				case map[string]any:
					for k, vv := range x {
						if s, ok := vv.(string); ok && k == "expression" {
							exprs = append(exprs, s)
						}
						walk(vv)
					}
				case []any:
					for _, vv := range x {
						walk(vv)
					}
				}
			}
			walk(get(d, "spec"))
			return strings.Join(exprs, " ")
		}
	}
	t.Fatalf("%s not found in %s", name, path)
	return ""
}

func TestAllowListCoversOperatorIdentitiesAndNamespaces(t *testing.T) {
	cm := docs(t, "config/admission/allowed-identities.yaml")[0]
	allowed := get(cm, "data", "allowedServiceAccounts").(string)
	if !strings.Contains(allowed, heartbeat.ServiceAccountName) {
		t.Errorf("allowedServiceAccounts %q lacks the heartbeat identity %s: the heartbeat could not get a token", allowed, heartbeat.ServiceAccountName)
	}
	own := get(cm, "data", "operatorNamespaces").(string)
	for _, path := range []string{"config/rbac/service_account.yaml", "config/honey/honey.yaml"} {
		ns, _ := get(docs(t, path)[0], "metadata", "name").(string)
		if d := docs(t, path)[0]; get(d, "kind") != "Namespace" {
			ns, _ = get(d, "metadata", "namespace").(string)
		}
		if !strings.Contains(own, ns) {
			t.Errorf("operatorNamespaces %q lacks %s", own, ns)
		}
	}
}

// The metrics reference page is written by hand: every metric must be on it,
// and nothing on it may be a metric that no longer exists.
func TestMetricsReferenceListsEveryMetric(t *testing.T) {
	page := read(t, "docs/operator/reference/metrics.md")
	defined := metricNames(t)
	for name := range defined {
		if !strings.Contains(page, "`"+name+"`") {
			t.Errorf("metric %s is not documented in docs/operator/reference/metrics.md", name)
		}
	}
	for _, m := range regexp.MustCompile("`(decoy_[a-z_]+)`").FindAllStringSubmatch(page, -1) {
		if !defined[m[1]] {
			t.Errorf("docs/operator/reference/metrics.md documents %s, which no metric defines", m[1])
		}
	}
}

// The sample Grafana dashboards: every one is packaged, valid, and uses
// only metrics that exist; between them they show every decoy metric.
func TestGrafanaDashboards(t *testing.T) {
	defined := metricNames(t)
	files, err := filepath.Glob(filepath.Join(root, "config/grafana/dashboards/*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no dashboards: %v", err)
	}
	kustomization := read(t, "config/grafana/kustomization.yaml")
	shown := map[string]bool{}
	uids := map[string]string{}
	for _, f := range files {
		name := filepath.Base(f)
		if !strings.Contains(kustomization, "dashboards/"+name) {
			t.Errorf("%s isn't in config/grafana/kustomization.yaml", name)
		}
		b, _ := os.ReadFile(f)
		var d struct {
			UID    string `json:"uid"`
			Panels []struct {
				Title   string `json:"title"`
				ID      int    `json:"id"`
				Targets []struct {
					Expr string `json:"expr"`
				} `json:"targets"`
			} `json:"panels"`
		}
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if other, ok := uids[d.UID]; ok || d.UID == "" {
			t.Errorf("%s: uid %q missing or also used by %s", name, d.UID, other)
		}
		uids[d.UID] = name
		titles, ids := map[string]bool{}, map[int]bool{}
		for _, p := range d.Panels {
			if titles[p.Title] || ids[p.ID] {
				t.Errorf("%s: panel %q (id %d) is not unique", name, p.Title, p.ID)
			}
			titles[p.Title], ids[p.ID] = true, true
		}
		for _, m := range regexp.MustCompile(`decoy_[a-z_]+`).FindAllString(string(b), -1) {
			m = strings.TrimSuffix(m, "_bucket")
			if !defined[m] {
				t.Errorf("%s uses %s, which no metric defines", name, m)
			}
			shown[m] = true
		}
	}
	for m := range defined {
		if !shown[m] {
			t.Errorf("no dashboard shows %s", m)
		}
	}
}
