// Package falco renders Falco rules that alert on use of the decoys.
package falco

import (
	"path"
	"slices"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"
)

// Inventory is everything the rules need to know about the placed decoys.
type Inventory struct {
	// Users are decoy service account usernames, as in audit logs.
	Users []string
	// SecretNames are names of decoy Secrets (bait and token Secrets).
	SecretNames []string
	// SecretNamespaces are namespaces that hold decoy Secrets.
	SecretNamespaces []string
	// ExcludedUsers may read decoy Secrets without an alert, for example
	// the operator itself.
	ExcludedUsers []string
	// MountPaths are directories where decoys are mounted into pods.
	MountPaths []string
	// MountNamespaces are namespaces whose pods may have decoys mounted.
	MountNamespaces []string
	// ListNamespaces are namespaces where listing Secrets raises an alert.
	ListNamespaces []string
	// ListClusterWide also alerts on lists across all namespaces.
	ListClusterWide bool
	// ListExcludedUsers and ListExcludedPrefixes may list Secrets without
	// an alert (in addition to ExcludedUsers and DefaultListExcludedPrefixes).
	ListExcludedUsers    []string
	ListExcludedPrefixes []string
}

// DefaultListExcludedPrefixes are the platform's own identities, which
// list Secrets as part of their normal work.
var DefaultListExcludedPrefixes = []string{
	"system:kube-",
	"system:apiserver",
	// Kubelets watch the Secrets mounted into their pods, decoys included;
	// the Node authorizer already limits them to those.
	"system:node:",
	"system:serviceaccount:kube-system:",
	"system:serviceaccount:openshift-",
}

// placeholder keeps lists non-empty so the rule conditions always parse.
const placeholder = "__no_decoys_placed__"

func list(name string, items []string) map[string]any {
	set := map[string]struct{}{}
	for _, i := range items {
		set[i] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for i := range set {
		out = append(out, i)
	}
	sort.Strings(out)
	if len(out) == 0 {
		out = []string{placeholder}
	}
	return map[string]any{"list": name, "items": out}
}

// Requirements written into falco-operator Rulesfiles. falco-operator
// refuses a Rulesfile that declares none.
const (
	// RequiredEngineVersion is the oldest Falco engine the rules are known
	// to load on.
	RequiredEngineVersion = "0.31.0"
	// RequiredK8sAuditVersion is the oldest k8saudit plugin providing every
	// ka.* field the audit rules use.
	RequiredK8sAuditVersion = "0.7.0"
	// RequiredJSONVersion is the json plugin, used for the source IP.
	RequiredJSONVersion = "0.7.0"
)

// Source IP fields. The k8saudit plugin's ka.sourceips reads the wrong JSON
// path (requestObject.rules[].sourceIPs) and is always empty, so Falco
// Rulesfiles read the raw field through the json plugin. The rules file for
// Sysdig keeps ka.sourceips, which Sysdig implements itself.
const (
	SourceIPJSONField     = "json.value[/sourceIPs/0]"
	SourceIPK8sAuditField = "ka.sourceips[0]"
)

// Rule names, matched by the alert receiver.
const (
	RuleCredentialUsed = "Decoy Kubernetes Credential Used"
	RuleSecretRead     = "Decoy Kubernetes Secret Read"
	RuleFileRead       = "Decoy File Read In Container"
	RuleSecretsListed  = "Secrets Listed In Decoy Namespace"
)

// CredentialIDJSONField is the token's credential ID ("JTI=<id>") from the
// audit event. Each per-pod decoy token has its own, so it names the pod
// the token was taken from wherever it is used.
const CredentialIDJSONField = "json.value[/user/extra/authentication.kubernetes.io~1credential-id/0]"

// auditItems are the lists and rules for the Kubernetes audit log
// (source k8s_audit, from the k8saudit plugin).
func auditItems(inv Inventory, sourceIP, credentialID string) []map[string]any {
	credential := ""
	if credentialID != "" {
		credential = " credential=%" + credentialID
	}
	listScope := "ka.target.namespace in (decoy_k8s_list_namespaces)"
	if inv.ListClusterWide {
		listScope = "(" + listScope + " or ka.target.namespace = \"\")"
	}
	var prefixes []string
	for _, p := range append(append([]string{}, DefaultListExcludedPrefixes...), inv.ListExcludedPrefixes...) {
		if p != "" && !strings.ContainsAny(p, `"\`) {
			prefixes = append(prefixes, "ka.user.name startswith \""+p+"\"")
		}
	}
	sort.Strings(prefixes)
	prefixes = slices.Compact(prefixes)
	return []map[string]any{

		list("decoy_k8s_users", inv.Users),
		list("decoy_k8s_secret_names", inv.SecretNames),
		list("decoy_k8s_secret_namespaces", inv.SecretNamespaces),
		list("decoy_k8s_excluded_readers", inv.ExcludedUsers),
		list("decoy_k8s_list_namespaces", inv.ListNamespaces),
		list("decoy_k8s_excluded_listers", append(append([]string{}, inv.ExcludedUsers...), inv.ListExcludedUsers...)),
		{
			"rule": RuleCredentialUsed,
			"desc": "A request was authenticated as a decoy service account. These " +
				"accounts are used by nothing legitimate, so this means a planted " +
				"token was stolen and used.",
			"condition": "ka.user.name in (decoy_k8s_users)",
			"output": "Decoy Kubernetes credential used (user=%ka.user.name verb=%ka.verb " +
				"uri=%ka.uri sourceip=%" + sourceIP + " useragent=%ka.useragent " +
				"response=%ka.response.code" + credential + ")",
			"priority": "CRITICAL",
			"source":   "k8s_audit",
			"tags":     []string{"deception", "k8s", "MITRE_TA0006_credential_access", "T1552.007"},
		},
		{
			"rule": RuleSecretRead,
			"desc": "A decoy Secret was read by name. Lower confidence than credential " +
				"use: backup and GitOps tools may read Secrets. Add them to " +
				"decoy_k8s_excluded_readers.",
			"condition": "ka.verb = get and ka.target.resource = secrets and " +
				"ka.target.name in (decoy_k8s_secret_names) and " +
				"ka.target.namespace in (decoy_k8s_secret_namespaces) and " +
				"not ka.user.name in (decoy_k8s_excluded_readers) and " +
				"not ka.user.name startswith \"system:kube-\" and " +
				// Kubelets read the Secrets mounted into their pods.
				"not ka.user.name startswith \"system:node:\"",
			"output": "Decoy Kubernetes Secret read (user=%ka.user.name " +
				"secret=%ka.target.namespace/%ka.target.name sourceip=%" + sourceIP + " " +
				"useragent=%ka.useragent)",
			"priority": "WARNING",
			"source":   "k8s_audit",
			"tags":     []string{"deception", "k8s", "MITRE_TA0006_credential_access", "T1552.007"},
		},
		{
			"rule": RuleSecretsListed,
			"desc": "Secrets were listed or watched in a namespace holding decoys. " +
				"A list returns every Secret's contents, decoys included, without " +
				"naming them: the usual way credentials are harvested. Exclude " +
				"tools that do this legitimately in the policy's secretListAlert.",
			"condition": "ka.verb in (list, watch) and ka.target.resource = secrets and " +
				listScope + " and " +
				"not ka.user.name in (decoy_k8s_excluded_listers) and " +
				"not ka.user.name in (decoy_k8s_users) and " +
				"not (" + strings.Join(prefixes, " or ") + ")",
			"output": "Secrets listed in decoy namespace (user=%ka.user.name verb=%ka.verb " +
				"ns=%ka.target.namespace sourceip=%" + sourceIP + " useragent=%ka.useragent " +
				"response=%ka.response.code)",
			"priority": "WARNING",
			"source":   "k8s_audit",
			"tags":     []string{"deception", "k8s", "MITRE_TA0006_credential_access", "MITRE_TA0007_discovery", "T1552.007"},
		},
	}
}

// syscallItems are the lists, macro and rule for file reads in containers
// (source syscall).
func syscallItems(inv Inventory) []map[string]any {
	return []map[string]any{
		list("decoy_mount_paths", cleanPaths(inv.MountPaths)),
		list("decoy_mount_namespaces", inv.MountNamespaces),
		{
			"macro": "decoy_open_read",
			"condition": "(evt.type in (open, openat, openat2) and evt.is_open_read=true " +
				"and fd.typechar='f' and fd.num>=0)",
		},
		{
			"rule": RuleFileRead,
			"desc": "A process in a container opened a decoy file the operator mounted " +
				"into the pod. The application never reads it, so this is someone " +
				"looking for credentials. Exclude scanning or backup agents by " +
				"annotating their pods decoy.mattsimons.dev/skip=true.",
			"condition": "decoy_open_read and container.id != host and " +
				"fd.name pmatch (decoy_mount_paths) and " +
				"k8s.ns.name in (decoy_mount_namespaces)",
			"output": "Decoy file read in container (file=%fd.name proc=%proc.name " +
				"cmdline=%proc.cmdline user=%user.name container=%container.name " +
				"image=%container.image.repository:%container.image.tag pod=%k8s.pod.name " +
				"ns=%k8s.ns.name container_id=%container.id)",
			"priority": "CRITICAL",
			"source":   "syscall",
			"tags":     []string{"deception", "container", "MITRE_TA0006_credential_access", "T1552.001"},
		},
	}
}

// Render returns one rules file holding both the audit and the syscall
// rules, for loading into Sysdig Secure. It is deterministic so that
// unchanged inventories produce byte-identical output.
func Render(inv Inventory) ([]byte, error) {
	return yaml.Marshal(append(auditItems(inv, SourceIPK8sAuditField, ""), syscallItems(inv)...))
}

// SysdigItems are the audit and syscall rules for Sysdig Secure, which
// implements ka.sourceips itself.
func SysdigItems(inv Inventory) []map[string]any {
	return append(auditItems(inv, SourceIPK8sAuditField, ""), syscallItems(inv)...)
}

// AuditRulesfile is the content for a falco-operator Rulesfile loaded by a
// Falco instance running the k8saudit plugin.
func AuditRulesfile(inv Inventory) []map[string]any {
	return append([]map[string]any{
		{"required_engine_version": RequiredEngineVersion},
		{"required_plugin_versions": []map[string]any{
			{"name": "k8saudit", "version": RequiredK8sAuditVersion},
			{"name": "json", "version": RequiredJSONVersion},
		}},
	}, auditItems(inv, SourceIPJSONField, CredentialIDJSONField)...)
}

// SyscallRulesfile is the content for a falco-operator Rulesfile loaded by
// a Falco instance watching syscalls.
func SyscallRulesfile(inv Inventory) []map[string]any {
	return append([]map[string]any{
		{"required_engine_version": RequiredEngineVersion},
	}, syscallItems(inv)...)
}

// cleanPaths normalises mount directories for pmatch, which matches a
// path and everything below it.
func cleanPaths(in []string) []string {
	out := make([]string, 0, len(in))
	for _, p := range in {
		out = append(out, path.Clean(p))
	}
	return out
}
