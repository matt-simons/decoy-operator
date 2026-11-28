package falco

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestRenderEmptyUsesPlaceholder(t *testing.T) {
	out, err := Render(Inventory{})
	if err != nil {
		t.Fatal(err)
	}
	var doc []map[string]any
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc) != 13 {
		t.Fatalf("want 8 lists + 1 macro + 4 rules, got %d", len(doc))
	}
	lists := 0
	for _, d := range doc {
		if _, ok := d["list"]; !ok {
			continue
		}
		lists++
		items := d["items"].([]any)
		if len(items) != 1 || items[0] != placeholder {
			t.Fatalf("empty list should hold the placeholder: %v", d)
		}
	}
	if lists != 8 {
		t.Fatalf("want 8 lists, got %d", lists)
	}
}

func TestRulesfilesDeclareRequirementsAndSplitSources(t *testing.T) {
	sources := func(items []map[string]any) map[string]bool {
		out := map[string]bool{}
		for _, i := range items {
			if s, ok := i["source"].(string); ok {
				out[s] = true
			}
		}
		return out
	}
	audit := AuditRulesfile(Inventory{})
	if _, ok := audit[0]["required_engine_version"]; !ok {
		t.Fatal("audit rulesfile must start with required_engine_version")
	}
	if _, ok := audit[1]["required_plugin_versions"]; !ok {
		t.Fatal("audit rulesfile must require the k8saudit plugin")
	}
	if got := sources(audit); !got["k8s_audit"] || got["syscall"] {
		t.Fatalf("audit rulesfile sources: %v", got)
	}
	sys := SyscallRulesfile(Inventory{})
	if _, ok := sys[0]["required_engine_version"]; !ok {
		t.Fatal("syscall rulesfile must declare an engine version")
	}
	if got := sources(sys); !got["syscall"] || got["k8s_audit"] {
		t.Fatalf("syscall rulesfile sources: %v", got)
	}
}

func TestRenderDeterministicAndDeduped(t *testing.T) {
	inv := Inventory{Users: []string{"b", "a", "b"}, SecretNames: []string{"s"}}
	a, _ := Render(inv)
	inv.Users = []string{"a", "b"}
	b, _ := Render(inv)
	if string(a) != string(b) {
		t.Fatal("render is not deterministic")
	}
	if strings.Count(string(a), "- b\n") != 1 {
		t.Fatalf("duplicates not removed:\n%s", a)
	}
}

func rule(t *testing.T, items []map[string]any, name string) map[string]any {
	t.Helper()
	for _, i := range items {
		if i["rule"] == name {
			return i
		}
	}
	t.Fatalf("no rule %q", name)
	return nil
}

func TestSecretListRule(t *testing.T) {
	inv := Inventory{ListNamespaces: []string{"shop"}, ListExcludedUsers: []string{"system:serviceaccount:argocd:controller"},
		ListExcludedPrefixes: []string{"system:serviceaccount:velero:", `bad"prefix`}}
	cond := rule(t, AuditRulesfile(inv), RuleSecretsListed)["condition"].(string)
	for _, want := range []string{
		"ka.verb in (list, watch)", "ka.target.namespace in (decoy_k8s_list_namespaces)",
		`ka.user.name startswith "system:serviceaccount:openshift-"`,
		`ka.user.name startswith "system:node:"`,
		`ka.user.name startswith "system:serviceaccount:velero:"`,
		"not ka.user.name in (decoy_k8s_excluded_listers)",
	} {
		if !strings.Contains(cond, want) {
			t.Errorf("condition lacks %q:\n%s", want, cond)
		}
	}
	if strings.Contains(cond, "bad") {
		t.Error("a prefix with a quote reached the condition")
	}
	if strings.Contains(cond, `ka.target.namespace = ""`) {
		t.Error("cluster-wide lists alert without ClusterWide")
	}
	inv.ListClusterWide = true
	if cond := rule(t, AuditRulesfile(inv), RuleSecretsListed)["condition"].(string); !strings.Contains(cond, `ka.target.namespace = ""`) {
		t.Error("ClusterWide not applied")
	}
}

func TestCredentialIDOnlyInFalcoRules(t *testing.T) {
	out := rule(t, AuditRulesfile(Inventory{}), RuleCredentialUsed)["output"].(string)
	if !strings.Contains(out, "credential=%"+CredentialIDJSONField) {
		t.Errorf("Falco output lacks the credential ID: %s", out)
	}
	if out := rule(t, SysdigItems(Inventory{}), RuleCredentialUsed)["output"].(string); strings.Contains(out, "json.value") {
		t.Errorf("Sysdig output uses the json plugin: %s", out)
	}
}

func TestSecretReadIgnoresKubelets(t *testing.T) {
	if c := rule(t, AuditRulesfile(Inventory{}), RuleSecretRead)["condition"].(string); !strings.Contains(c, `not ka.user.name startswith "system:node:"`) {
		t.Errorf("kubelets reading mounted decoys would alert: %s", c)
	}
}
