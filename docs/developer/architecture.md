# Architecture

## Components

| Component | Runs as | Leader only? | Role |
|---|---|---|---|
| `DecoyPolicy` controller | operator | yes | Places credential decoys; writes the rules (ConfigMap, Rulesfiles, Config, Sysdig); reports conditions and quarantined pods |
| `HoneyEndpoint` controller | operator | yes | Places Ingress, Service and EndpointSlices; writes the honey server's configuration |
| Pod-injection webhook | operator | no | Mutating admission for Pods |
| Alert receivers | operator | no | `/falco/<token>`, `/honey/<token>`, `/sysdig/` on the webhook server |
| Alert processor | operator | no | Queue, merge, trace, quarantine, batched status writes |
| Notifier | operator | no | Webhook and Slack delivery |
| Heartbeat | operator | yes | End-to-end detection test |
| Cache sync | operator | no | Creates and syncs informers on every replica (readiness) |
| Honey server | `manager honey` in `decoy-honey` | n/a | Serves decoy paths, reports hits |
| Evidence reporter | operator | yes | Reports finished EvidenceCaptures (Event, notification, metric); fails ones no collector starts |
| Evidence collector | `manager collector`, DaemonSet in `decoy-collector` | n/a (one per node) | Captures pods on its node, uploads to S3 |
| Audit forwarder | `manager audit-forwarder`, beside Falco on each control-plane node | n/a | Follows every audit log on the node into the k8saudit plugin over localhost |
| Issued-token sweep | operator | yes | Ties per-pod decoy Secrets to their pods, records token ID → pod, renews tokens |

The operator runs two replicas. Controllers and the heartbeat run on the
leader; everything that serves traffic runs on both.

## Code layout

| Path | Contents |
|---|---|
| `api/v1alpha1` | `DecoyPolicy`, `HoneyEndpoint` types and kubebuilder markers; `zz_generated.deepcopy.go` is generated |
| `cmd/main.go` | Flags, manager setup, wiring, lifecycle |
| `internal/controller` | `DecoyPolicyReconciler` (`decoypolicy_controller.go`); `HoneyEndpointReconciler` (`honey.go`); falco-operator Rulesfiles and Config (`rulesfile.go`); ownership inventory (`inventory.go`) |
| `internal/webhook` | `PodInjector` |
| `internal/alerts` | Receivers (Falco, honey, Sysdig); `Processor` (queue, merge, flush); attribution; `Quarantiner`; metrics |
| `internal/falco` | Renders the rules: the Sysdig and ConfigMap file, and the audit and syscall Rulesfiles |
| `internal/honey` | Honey server; presets and templating |
| `internal/auditfwd` | Audit log tailing (rotation, truncation, resume) and forwarding |
| `internal/decoy` | Bait content, per-pod token parsing and naming |
| `internal/evidence` | Collector: finding a container's processes (`/proc/*/cgroup`) and overlay upper layer (`mountinfo`), archiving through `os.Root`, S3 upload, `manager evidence get` |
| `internal/heartbeat` | The detection self-test |
| `internal/notify` | Notifications |
| `internal/sysdig` | Sysdig Secure API client and syncer |
| `internal/lifecycle` | Readiness gating, traffic-aware drain |
| `internal/platform` | The platform-namespace list |
| `internal/decoy` | Kubeconfig and token-Secret naming |
| `config/` | kustomize: `crd`, `rbac`, `manager`, `admission`, `injection`, `honey`, `monitoring`, `sysdig`, `openshift` (full install), `samples` |
| `hack/kind`, `hack/openshift` | Local environment, e2e and load scripts; OpenShift test kit |
| `test/envtest` | Tests against real kube-apiservers |
| `test/manifests` | Consistency between code and manifests |

## Main flows

### Placing a decoy

```mermaid
sequenceDiagram
  participant C as DecoyPolicy controller
  participant A as kube-apiserver
  participant KCM as token controller
  C->>A: get SA (by name, uncached)
  C->>A: create SA (UID recorded)
  C->>A: create token Secret (token-guard admits: identity allowed)
  KCM-->>A: fill in token
  C->>A: get token, TokenReview
  C->>A: create baits (kubeconfig Secret, ConfigMap)
  C->>A: inventory ConfigMap, then status (placements with UIDs)
  C->>A: rules ConfigMap, Rulesfiles, Config, Sysdig
```

### Handling an alert

```mermaid
sequenceDiagram
  participant F as Falco
  participant R as Receiver
  participant P as Processor
  participant A as kube-apiserver
  F->>R: POST /falco/<token> (keep-alive)
  R->>P: Submit (merged if known activity)
  R-->>F: 202
  P->>A: pods by IP, nodes (cached)
  P->>A: quarantine (isolation policy, pod label patch)
  P-->>P: OnNew: notify
  P->>A: every 2s: one status update per policy
```

### Capturing evidence

```mermaid
sequenceDiagram
  participant P as Processor (operator)
  participant A as kube-apiserver
  participant C as Collector (pod's node)
  participant S as Object store
  P->>A: quarantine, then create EvidenceCapture (node label)
  A-->>C: watch: captures for this node only
  C->>A: status Running (admission: own node)
  C->>C: /proc: cgroup → PIDs, mountinfo → upperdir, processes, deleted exes
  C->>C: tar.gz through os.Root, SHA-256 while writing
  C->>S: PutObject (Content-MD5, write-only credentials)
  C->>A: status Succeeded, location, sha256
  A-->>P: reporter: Event, notification, metric, reported=true
```

## Design decisions

| Decision | Why | Where |
|---|---|---|
| No owner references, labels or field-manager names on decoys | They would reveal the decoys | `controller.ensure` |
| UID-checked ownership, plus an inventory | Never touch real objects; survive status loss | `ensure`, `inventory.go` |
| Get by name, never cache Secrets | No list/watch privilege; no cluster Secrets in memory | `cmd/main.go` cache options |
| Fail open in the webhook | A decoy feature must never break workloads | `internal/webhook` |
| Answer alerts immediately; merge, then batch writes | Falco's single output worker; status write conflicts | `internal/alerts/processor.go` |
| Separate tokens per sender | A compromised honey server can't post Falco alerts | `alerts/token.go` |
| Honey hits never quarantine | An internet-facing reporter is forgeable | `alerts/honey.go` |
| Rules via json plugin for source IP | k8saudit's `ka.sourceips` is broken | `internal/falco` |
| Heartbeat through the real rule | Catches rule shadowing, not just "Falco is up" | `internal/heartbeat` |
| Heartbeat metrics only on the leader | A 0 from non-leaders would read as "broken" | `heartbeat.register` |
| Never rotate decoy tokens | Rotated tokens hide later use of stolen copies | (absence of rotation) |
| Forward audit logs ourselves, not k8saudit file mode | The plugin reads a plain path once and stops; its watch mode follows one file; OpenShift has three logs per node | `internal/auditfwd` |
| Heartbeat each API server instance directly | Each writes its own log; through the load balancer a gap would go unseen | `heartbeat.Targets` |
| Per-pod tokens via TokenRequest, named after their ID | The audit log carries the token ID; the ID leads to the Secret, the Secret to the pod; no lookup table needed for live pods | `webhook.Minter`, `alerts.leakedFrom` |
| Per-pod tokens outlive their Secrets | A token stolen before the pod died must still alert | `IssuedTracker` |
| Issued-token record split across 16 ConfigMaps by a hash of the token ID, each capped at 900 KiB | One ConfigMap holds 1 MiB, about 3,000 records: ordinary rollout churn fills that within a token's 90-day lifetime. A lookup still reads one ConfigMap | `decoy.IssuedShard`, `IssuedTracker.record` |
| Sweep skips pods already recorded, unless their token is due for renewal; pod lists from the watch cache (`resourceVersion=0`) | Reading every per-pod Secret every 2 minutes was about 85 reads a second at 10,000 pods. A token is recorded only once its Secret is tied to the pod, so a recorded pod has nothing left to do | `IssuedTracker.current` |
| Check the rules for every policy before placing in a new namespace | The rules cover all policies' namespaces in one ConfigMap (1 MiB): splitting policies doesn't raise that limit, and a decoy the rules don't cover would go unwatched | `withinBudgets` |
| Forwarder batches capped at 7 MiB as well as 500 events | The plugin refuses requests over 12 MiB: a refused batch would be retried for ever | `Tail.MaxBatch` |
| Forwarder skips and logs events over the plugin's `maxEventSize` (256 KiB), rather than raising it | The plugin drops larger events silently. falco-operator 0.5.0 can't raise it: it writes `initConfig` numbers as `4194304.0`, which the plugin rejects, and Falco won't start. Raising it also costs memory: the plugin SDK preallocates 128 events of that size | `--max-event-size` |
| Refuse new namespaces past a size budget, keep existing ones | A placement record that can't be written leaves decoys the operator can't track or remove | `withinPlacementBudget` |
| No decoy-mount inference for Secret reads and lists | The caller used its own identity, not the decoy | `traceAlert` |
| Capture from the node, never `exec` | The container's binaries are the attacker's; `exec` would mean `pods/exec` on every workload | `internal/evidence` |
| Capture the overlay upper layer, not the whole root | Exactly what changed since the image, and small | `Host.UpperDir` |
| `os.Root` for every path in a container | Paths and symlinks inside a container are attacker-controlled; resolving them from the node could read node files | `capture.tree` |
| Pod UID must appear in the cgroup path | A container ID alone could match a reused or forged cgroup | `Host.PIDs` |
| Collector in its own namespace, node-bound by admission | It needs the privileged Pod Security level; a compromised node must not touch other nodes' evidence | `config/collector` |
| Hash recorded in the cluster, immutable by CRD rule | Tamper evidence that doesn't depend on the bucket | `EvidenceCaptureStatus` validation |
| Admission policies instead of narrower RBAC | Kubernetes RBAC can't express "only quarantine edits" or "only decoy identities" | `config/admission` |
