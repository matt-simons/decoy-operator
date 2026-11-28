package controller

import (
	"fmt"

	"github.com/matt-simons/decoy-operator/internal/decoy"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func (e *env) rulesfile(ns, name string) *unstructured.Unstructured {
	e.t.Helper()
	u := newRulesfile(ns, name)
	if err := e.c.Get(e.ctx, client.ObjectKeyFromObject(u), u); err != nil {
		e.t.Fatalf("get Rulesfile %s/%s: %v", ns, name, err)
	}
	return u
}

func (e *env) setRulesfileStatus(ns, name string, conds ...map[string]any) {
	e.t.Helper()
	u := e.rulesfile(ns, name)
	items := make([]any, 0, len(conds))
	for _, c := range conds {
		c["lastTransitionTime"] = "2026-01-01T00:00:00Z"
		items = append(items, c)
	}
	if err := unstructured.SetNestedSlice(u.Object, items, "status", "conditions"); err != nil {
		e.t.Fatal(err)
	}
	if err := e.c.Update(e.ctx, u); err != nil {
		e.t.Fatal(err)
	}
}

func alertsCond(e *env) *metav1.Condition {
	return meta.FindStatusCondition(e.policy("ci-creds").Status.Conditions, AlertsCondition)
}

func TestRulesfilesWrittenAndStatusReported(t *testing.T) {
	p := basePolicy()
	p.Spec.Namespaces = []string{"team-a"}
	p.Spec.NamespaceSelector = nil
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), ns("falco-audit", nil), ns("falco", nil), sourceSecret(), p)
	e.r.FalcoAuditNamespace, e.r.FalcoSyscallNamespace, e.r.FalcoRulesfilePriority = "falco-audit", "falco", 60
	e.reconcile("ci-creds")

	audit := e.rulesfile("falco-audit", AuditRulesfileName)
	if audit.GetLabels()[managedByLabel] != managedByValue {
		t.Fatalf("missing managed-by label: %v", audit.GetLabels())
	}
	if prio, _, _ := unstructured.NestedInt64(audit.Object, "spec", "priority"); prio != 60 {
		t.Fatalf("priority = %d", prio)
	}
	rules, _, _ := unstructured.NestedSlice(audit.Object, "spec", "inlineRules")
	if len(rules) == 0 || rules[0].(map[string]any)["required_engine_version"] == nil {
		t.Fatalf("audit rules must start with requirements: %v", rules)
	}
	if sys := e.rulesfile("falco", SyscallRulesfileName); sys == nil {
		t.Fatal("syscall Rulesfile missing")
	}
	if c := alertsCond(e); c == nil || c.Status != metav1.ConditionUnknown || c.Reason != "RulesfilePending" {
		t.Fatalf("want pending, got %+v", c)
	}

	// Rulesfile content follows the placements once tokens are in.
	e.populateToken("team-a", tokenNameFor("team-a"), "tok")
	e.reconcile("ci-creds")
	rules, _, _ = unstructured.NestedSlice(e.rulesfile("falco-audit", AuditRulesfileName).Object, "spec", "inlineRules")
	if !strings.Contains(stringify(rules), "system:serviceaccount:team-a:argocd-deployer") {
		t.Fatalf("rulesfile missing decoy user: %v", rules)
	}

	// falco-operator reports success.
	for _, rf := range [][2]string{{"falco-audit", AuditRulesfileName}, {"falco", SyscallRulesfileName}} {
		e.setRulesfileStatus(rf[0], rf[1],
			map[string]any{"type": "Programmed", "status": "True", "reason": "Programmed", "message": "ok"},
			map[string]any{"type": "DependenciesSatisfied", "status": "True", "reason": "Satisfied", "message": "ok"})
	}
	e.reconcile("ci-creds")
	if c := alertsCond(e); c == nil || c.Status != metav1.ConditionTrue {
		t.Fatalf("want programmed, got %+v", c)
	}

	// ...then a missing plugin on the audit instance.
	e.setRulesfileStatus("falco-audit", AuditRulesfileName,
		map[string]any{"type": "Programmed", "status": "False", "reason": "Blocked", "message": "blocked"},
		map[string]any{"type": "DependenciesSatisfied", "status": "False", "reason": "Unsatisfied", "message": "plugin k8saudit not loaded"})
	e.reconcile("ci-creds")
	if c := alertsCond(e); c == nil || c.Status != metav1.ConditionFalse || c.Reason != "DependenciesNotSatisfied" || !strings.Contains(c.Message, "k8saudit") {
		t.Fatalf("want dependencies failure, got %+v", c)
	}
	// Ready is about the decoys, not the alerting pipeline.
	if c := readyCondition(e.policy("ci-creds")); c.Status != metav1.ConditionTrue {
		t.Fatalf("Ready should stay true: %+v", c)
	}
}

func TestForeignRulesfileLeftAlone(t *testing.T) {
	foreign := newRulesfile("falco-audit", AuditRulesfileName)
	foreign.Object["spec"] = map[string]any{"priority": int64(10)}
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), ns("falco-audit", nil), sourceSecret(), basePolicy(), foreign)
	e.r.FalcoAuditNamespace = "falco-audit"
	e.reconcile("ci-creds")
	got := e.rulesfile("falco-audit", AuditRulesfileName)
	if _, found, _ := unstructured.NestedSlice(got.Object, "spec", "inlineRules"); found {
		t.Fatal("operator modified a Rulesfile it does not manage")
	}
	if c := alertsCond(e); c == nil || c.Status != metav1.ConditionFalse || !strings.Contains(c.Message, "not managed by decoy-operator") {
		t.Fatalf("want conflict, got %+v", c)
	}
}

func TestNoFalcoNamespacesNoCondition(t *testing.T) {
	e := newEnv(t, ns("team-a", nil), ns(opNS, nil), sourceSecret(), basePolicy())
	e.reconcile("ci-creds")
	if c := alertsCond(e); c != nil {
		t.Fatalf("unexpected condition %+v", c)
	}
}

func tokenNameFor(ns string) string {
	return decoy.TokenSecretName("argocd-deployer", "policy-uid", ns)
}

func stringify(v any) string {
	b, _ := jsonValue(v)
	return strings.ReplaceAll(strings.TrimSpace(fmtAny(b)), "\n", " ")
}

func fmtAny(v any) string { return fmt.Sprintf("%v", v) }
