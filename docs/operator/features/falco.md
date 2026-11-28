# Falco integration

The operator writes Falco rules for its decoys and keeps them current as
decoys are added and removed. With
[falco-operator](https://github.com/falcosecurity/falco-operator), it loads
them into Falco and has Falco send alerts straight back to the operator.

## Rules

The same rules are used for every detection backend:

| Rule | Source | Priority | Fires when |
|---|---|---|---|
| **Decoy Kubernetes Credential Used** | k8s audit | CRITICAL | An API request is authenticated as a decoy identity (or the [heartbeat](heartbeat.md) identity) |
| **Decoy Kubernetes Secret Read** | k8s audit | WARNING | A decoy Secret is read by name, by anyone but the operator, kubelets and excluded readers |
| **Secrets Listed In Decoy Namespace** | k8s audit | WARNING | Secrets are listed or watched in a namespace with decoys ([Secret-list alert](secret-list.md)) |
| **Decoy File Read In Container** | syscall | CRITICAL | A process in a container opens a decoy file mounted by [pod injection](pod-injection.md) |

The rules use lists that the operator keeps up to date: `decoy_k8s_users`,
`decoy_k8s_secret_names`, `decoy_k8s_secret_namespaces`,
`decoy_k8s_excluded_readers`, `decoy_k8s_list_namespaces`,
`decoy_k8s_excluded_listers`, `decoy_mount_paths` and
`decoy_mount_namespaces`.

The credential rule's output includes the token's credential ID (read
through the json plugin), which identifies a [per-pod
token](pod-injection.md#per-pod-tokens) and so the pod it was taken from. An empty list holds a placeholder value, so the
rules always compile.

The full rules file is always in the ConfigMap `decoy-system/decoy-falco-rules`
(`make rules` prints it).

## falco-operator

```text
--falco-audit-namespace=falco-audit     # Falco instance with the k8saudit plugin
--falco-syscall-namespace=falco         # Falco instance watching syscalls
--falco-rulesfile-priority=10
```

falco-operator allows one Falco per namespace, and a Rulesfile's `selector`
picks nodes, not instances. The audit rules need a Falco with the k8saudit
plugin and the file-read rule needs one watching syscalls, so they go to
two instances.

### Rulesfile

The operator manages the Rulesfiles `decoy-operator-audit` and
`decoy-operator-syscall` (labelled `app.kubernetes.io/managed-by:
decoy-operator`; it never modifies one it didn't create).

- **Requirements.** Each declares `required_engine_version`. The audit
  rules also require the **k8saudit** and **json** plugins, so
  falco-operator refuses to load them where those plugins are missing,
  rather than loading rules that can never fire.
- **Why json.** The k8saudit plugin's `ka.sourceips` field reads the wrong
  JSON path and is always empty, so the Falco rules read the source IP as
  `json.value[/sourceIPs/0]`. See the
  [upstream bug report](../../background/k8saudit-sourceips-bug.md).
- **Load order.** Falco's default `rule_matching: first` fires only the
  first matching rule for an event, so a rule loaded earlier that matches
  the same audit event silently suppresses ours. Priority 10 loads the decoy
  rules before typical rulesets. If something still shadows them, the
  [heartbeat](heartbeat.md) notices.

### Config

The Config `decoy-operator-alerts` adds a configuration fragment to each
Falco instance:

| Setting | Why |
|---|---|
| `json_output`, `http_output.url` | Falco posts each alert as JSON to the operator's receiver |
| `http_output.keep_alive: true` | One connection per Falco, not one per alert, so deliveries aren't lost at high alert rates. |
| `http_output.ca_cert` | Verifies the receiver's certificate (see [TLS](#tls)) |
| `outputs_queue.capacity: 10000` | Bounded. When full, Falco drops and counts alerts ("Outputs queue out of memory. Drop event and continue on") instead of growing its memory without limit, which is what the default of 0 does. |

!!! warning "This Config affects the whole Falco instance"
    Falco's outputs share one queue and one worker, and `json_output`
    changes the format of all its output, stdout included. Use dedicated
    Falco instances for decoys if other tools parse their logs.

### TLS

The operator creates a `decoy-ca` ConfigMap in each Falco namespace, which
service-ca fills with the CA bundle. **Mount it at `/etc/decoy-ca` in the
Falco CR:**

```yaml
apiVersion: instance.falcosecurity.dev/v1alpha1
kind: Falco
metadata: {name: falco, namespace: falco-audit}
spec:
  type: Deployment
  podTemplateSpec:
    spec:
      containers:
      - name: falco
        volumeMounts:
        - {name: decoy-ca, mountPath: /etc/decoy-ca, readOnly: true}
      volumes:
      - name: decoy-ca
        configMap: {name: decoy-ca}
```

If you forget, Falco can't deliver alerts, and the [heartbeat](heartbeat.md)
reports it: Falco logs *"SSL peer certificate ... was not OK"* and
`DetectionVerified` turns False within about 30 seconds.

### Status

`AlertsProgrammed` on every DecoyPolicy mirrors falco-operator's
`Programmed` and `DependenciesSatisfied` conditions on the Rulesfiles and
the Config. The operator watches them, so the condition follows promptly.

| Reason | Meaning |
|---|---|
| `Programmed` | Falco loaded the rules and configuration |
| `DependenciesNotSatisfied` | A required plugin (k8saudit, json) is missing |
| `FalcoOperatorNotInstalled` | No Rulesfile CRD in the cluster |
| `RulesfilePending` / `NotProgrammed` | falco-operator hasn't finished, or failed |

## Getting audit events to Falco on OpenShift

OpenShift has no audit webhook, and each control-plane node writes three
audit logs. Run the audit Falco on the control-plane nodes with the
[audit forwarder](audit-forwarder.md) beside it; that page has a complete
example.

## Related

- [Audit log forwarding](audit-forwarder.md): feeding every audit log to Falco.

- [Sysdig Secure integration](sysdig.md): the same rules, kept in Sysdig.
- [Detection self-test](heartbeat.md): proves the whole chain works.
