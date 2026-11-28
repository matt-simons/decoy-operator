# k8saudit: `ka.sourceips` is always empty (reads the wrong JSON path)

Draft issue for <https://github.com/falcosecurity/plugins/issues/new>.

> Related: #236 "ka.sourceips is always N/A" (Feb 2023). It was closed by
> the stale bot without a root cause or fix. A user confirmed in Apr 2025
> that it still happens. This report gives the cause and a fix.

**Describe the bug**

The `ka.sourceips` field of the k8saudit plugin never returns a value,
even when the audit event contains `sourceIPs`. Output prints `<NA>`, and
`ka.sourceips exists` is false for every event. This happens with and
without an index argument (`ka.sourceips[0]`).

**Cause**

`ka.sourceips` is extracted with `extractRulesField`, the helper for the
RBAC fields `ka.req.role.rules.*`. That helper prefixes the path with
`requestObject.rules`, so the plugin looks for
`requestObject.rules[].sourceIPs` instead of the event's top-level
`sourceIPs`:

[`plugins/k8saudit/pkg/k8saudit/extract.go#L351-L352`](https://github.com/falcosecurity/plugins/blob/0adb9b3c7e2c8bad53f30d01c057e038b2afa5e1/plugins/k8saudit/pkg/k8saudit/extract.go#L351-L352)

```go
case "ka.sourceips":
	return e.extractRulesField(req, jsonValue, "sourceIPs")
```

[`extract.go#L721-L722`](https://github.com/falcosecurity/plugins/blob/0adb9b3c7e2c8bad53f30d01c057e038b2afa5e1/plugins/k8saudit/pkg/k8saudit/extract.go#L721-L722)

```go
func (e *Plugin) extractRulesField(req sdk.ExtractRequest, jsonValue *fastjson.Value, keys ...string) error {
	arr, err := e.getValuesRecursive(jsonValue, e.argIndexFilter(req), append([]string{"requestObject", "rules"}, keys...)...)
```

The same code is in the `plugins/k8saudit/v0.18.0` tag. No shipped rule in
`k8s_audit_rules.yaml` uses `ka.sourceips`, which is probably why it went
unnoticed.

**How to reproduce it**

Falco 0.45.2 (engine 0.65.0), k8saudit 0.18.0, json plugin (any
version), reading one event from a file.

`ev.json`, one line:

```json
{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"x","stage":"ResponseComplete","requestURI":"/api","verb":"get","user":{"username":"u"},"sourceIPs":["10.244.1.7"],"userAgent":"t","responseStatus":{"code":403},"requestReceivedTimestamp":"2026-11-28T11:00:00.000000Z","stageTimestamp":"2026-11-28T11:00:00.000000Z"}
```

`falco.yaml`:

```yaml
load_plugins: [k8saudit, json]
plugins:
  - name: k8saudit
    library_path: /usr/share/falco/plugins/k8saudit.so
    open_params: ./ev.json
  - name: json
    library_path: /usr/share/falco/plugins/json.so
rules_files: [./rules.yaml]
stdout_output: {enabled: true}
priority: debug
```

`rules.yaml`:

```yaml
- rule: sourceips
  desc: repro
  condition: ka.user.name = "u"
  output: "all=%ka.sourceips idx0=%ka.sourceips[0] json=%json.value[/sourceIPs/0]"
  priority: WARNING
  source: k8s_audit
```

```
$ falco -c falco.yaml --disable-source syscall
11:00:00.000000000: Warning all=<NA> idx0=<NA> json=10.244.1.7
```

Conditions agree: with `ka.user.name = "u" and ka.sourceips exists`, or
with `ka.sourceips intersects ("10.244.1.7")`, Falco detects 0 events. The
control `ka.user.name = "u" and ka.useragent = "t"` matches.

The same happens with live events from a kube-apiserver audit webhook
(kind, Kubernetes 1.37).

**Expected behaviour**

`all=(10.244.1.7) idx0=10.244.1.7`. `ka.sourceips` should be the event's
top-level `sourceIPs`, and `ka.sourceips[N]` should be its Nth entry.

**Suggested fix**

Read the top-level array and honour the index argument, which the field
declares (`IsIndex: true`):

```go
case "ka.sourceips":
	arr := jsonValue.GetArray("sourceIPs")
	if arr == nil {
		return ErrExtractNotAvailable
	}
	if req.ArgPresent() {
		i := int(req.ArgIndex())
		if i >= len(arr) {
			return ErrExtractNotAvailable
		}
		arr = arr[i : i+1]
	}
	req.SetValue(e.arrayAsStringsSkipNil(arr))
	return nil
```

Please add a test with an event like the one above, covering both
`ka.sourceips` and `ka.sourceips[0]`.

**Workaround**

Load the json plugin and use `json.value[/sourceIPs/0]`.

**Environment**

- Falco 0.45.2 (default image of falco-operator v0.5.0)
- k8saudit plugin 0.18.0, from `ghcr.io/falcosecurity/plugins/plugin/k8saudit:latest`
- json plugin from `ghcr.io/falcosecurity/plugins/plugin/json:latest`
- Kubernetes 1.37 (kind v0.33.0), audit webhook backend
- Linux 7.3, x86_64

**Impact**

Every rule that wants to know where an API request came from (stolen
credentials, unexpected clients) gets nothing. For incident response the
source IP is often the only link from an audit event to a workload.
