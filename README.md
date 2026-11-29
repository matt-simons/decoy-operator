<h1 align="center"><img src="docs/assets/banner.svg" alt="decoy-operator: decoys for OpenShift and Kubernetes that tell you, within seconds, which pod was compromised, and isolate it" width="100%"></h1>

**Documentation: [matt-simons.github.io/decoy-operator](https://matt-simons.github.io/decoy-operator/)**,
with an [Operator guide](https://matt-simons.github.io/decoy-operator/operator/) for running it and a
[Developer guide](https://matt-simons.github.io/decoy-operator/developer/) for changing it.

A Kubernetes operator for OpenShift that plants decoys and responds when
they are touched. Nothing legitimate ever uses a decoy, so any use is an
intruder. That matters against AI attack agents such as ARTEX, which harvest
credentials and fuzz hosts at machine speed (see
[docs/background/artex-ttps-and-decoys.md](docs/background/artex-ttps-and-decoys.md)).

The resources:

- **`ClusterBait`**: a decoy credential, owned by security. Either the
  token of a service account with no permissions, or a credential you
  supply (keys for a cloud user with no permissions, say). It also says
  which namespaces may plant it and how the operator responds.
- **`Plant`**: one copy of a bait in a namespace, as a Secret, a
  ConfigMap, or a file mounted read-only into matching pods. Application
  teams write these: they know which paths their pods never read.
- **`ClusterPlant`**: security's way to plant a bait across many
  namespaces at once. It creates a Plant in each.
- **`HoneyEndpoint`**: decoy paths (`/.env`, `/.git/config`, ...) on a real
  application's public host, answered by an isolated honey server.

The operator then:
- writes detection rules for Falco (falco-operator) and Sysdig Secure;
- receives their alerts and traces each one to the pod involved;
- records incidents, sends notifications, and can quarantine the pod
  automatically and capture forensic evidence from it into S3;
- gives every pod its own decoy token, so a stolen token names the pod it
  was taken from wherever it's used;
- alerts when Secrets are listed in a decoy namespace;
- proves continuously that all of this works, through every API server.

![Animation: an AI attack agent exploits shop/web and copies out its decoy token, then uses it from outside the cluster; the API server audits the request, Falco alerts decoy-operator, which traces the token to shop/web, quarantines it, captures evidence to S3 and notifies Slack, all within seconds](docs/assets/bait-taken.svg)

![How it works: plant decoys, the attacker takes the bait, the use is seen in every audit log, traced to the pod, and answered with quarantine, evidence capture and a notification](docs/assets/how-it-works.svg)

![An attack, second by second: the attacker exploits a pod, reads the decoy and uses its token; decoy-operator alerts, traces, quarantines, captures evidence and notifies, all within seconds](docs/assets/attack-timeline.svg)

## Install (OpenShift 4.17+)

```bash
# 1. Build and push the image (see "Build and release"), then set it in config/openshift.
oc apply -k config/openshift

# 2. Allow the decoy identities the operator may mint tokens for (admins only).
oc -n decoy-system edit configmap decoy-allowed-identities
#    allowedServiceAccounts: "argocd-deployer,decoy-heartbeat"
#    allowedNamespaces: ""   # optional: restrict the operator's writes to these

# 3. Optional: notifications, and Sysdig.
oc -n decoy-system create secret generic decoy-notifications \
  --from-literal=webhook-url=https://... --from-literal=slack-webhook-url=https://hooks.slack.com/...
oc -n decoy-system create secret generic decoy-sysdig --from-literal=api-token=...

# 4. Decoys.
oc apply -f config/samples/baits.yaml
oc apply -f config/samples/honeyendpoints.yaml
oc get clusterbaits,clusterplants,honeyendpoints
```

`config/openshift` includes:
- the operator, with the pod-injection webhook and the alert receiver;
- the honey server;
- metrics and alert rules (`config/monitoring`), and sample Grafana
  dashboards (`config/grafana`).

Add `config/sysdig` for Sysdig Secure. `make undeploy` deletes plants, baits
and endpoints first, so the operator can clean up.

## Baits and plants

See `config/samples/baits.yaml` and
[docs/operator/features/decoy-credentials.md](docs/operator/features/decoy-credentials.md).

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: ClusterBait
metadata: {name: argocd-deployer}
spec:
  kubernetesToken: {serviceAccount: {name: argocd-deployer}}
  conditions: [{namespaceSelector: {matchLabels: {environment: production}}}]
  response: {quarantine: {enabled: true}}
---
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: Plant
metadata: {name: web-argocd, namespace: shop}
spec:
  baitRef: {name: argocd-deployer}
  pod: {selector: {matchLabels: {tier: frontend}}, mountPath: /etc/argocd}
```

| Object | Purpose |
|---|---|
| ServiceAccount (e.g. `argocd-deployer`) | A `kubernetesToken` bait's decoy identity, in each namespace it's planted in. No RoleBindings, `automountServiceAccountToken: false`. Kept while the bait exists. |
| Secret `<sa>-token-xxxxx` | Long-lived token, filled in by Kubernetes. Checked with a TokenReview on every reconcile; a dead token fails `Ready`. |
| Each Plant's copy | A Secret or ConfigMap holding a kubeconfig with the token, or the keys you supplied |
| Volumes in new pods | Copies mounted read-only into a pod Plant's matching pods, each with its own token |

**Roles:** `decoy-bait-editor` for security; `decoy-plant-editor`, bound in
a namespace, for its application team. A Plant only takes effect if the
bait's `conditions` allow its namespace.

**Hiding and ownership:**
- Decoys carry **no owner references or operator labels**, so an intruder
  sees ordinary objects.
- The operator records what it created (with UIDs) in the status, and
  again in an inventory ConfigMap (a bait's identities) or an annotation
  (a Plant's copy). If the status is lost, for example after a backup
  restore, it recovers from those.
- It never modifies or deletes an object whose UID it did not record, and
  it never places decoys in platform namespaces.
- A bait can't be deleted while Plants refer to it, and its identities
  outlive its Plants: a copy stolen earlier must still raise the alarm.

**Validation:**
- A bait has exactly one generator; a Plant exactly one location.
- A decoy identity belongs to one ClusterBait.
- Lists are size-limited.
- Mounts may not cover the pod's real service-account token.

**Pod injection** (mutating webhook):
- It fails open: if anything is unclear the pod is admitted unchanged, and
  pods are never denied.
- The API server never calls it for platform namespaces.
- It only mounts objects the operator created, skips clashing paths, and
  changes Pods, not Deployments, so GitOps tools see no drift.

## HoneyEndpoint

See `config/samples/honeyendpoints.yaml`.

**Objects in the application's namespace:**
- an Ingress with one `Exact` path per decoy. On OpenShift each path
  becomes a Route that takes precedence over the app's `/`. The Ingress
  must be in the app's namespace because Routes sharing a host must be.
- a Service with no selector;
- EndpointSlices (IPv4, and IPv6 on dual-stack) pointing at the honey pods.

**Content:**
- Presets `dotenv`, `git-config`, `actuator-env`, `aws-credentials`, or your
  own text as a Go template.
- `{{ .Get "KEY" }}` placeholders are filled from `credentialsSecretName`
  (canary keys) or with stable generated values.
- **Presets vary per install** (Laravel, Node or Django `.env`, different
  branches, regions and optional sections), so they can't be fingerprinted
  across deployments.
- `delaySeconds` slows scanners down, capped at 64 delayed responses at a
  time.

**Client IP:**
- `trustedProxyHops` (default 1, the router) picks the real client out of
  `X-Forwarded-For`.
- Set it to 2 when a load balancer or CDN sits in front.

**The honey server** (`decoy-honey`) faces the internet, so it runs with no
service-account token and the restricted SCC. Its NetworkPolicy allows
traffic in on 8080, and out only to DNS and the operator. It reports hits
with a token of its own over verified TLS, and re-reads the CA bundle when
service-ca rotates it. **Honey hits never trigger quarantine**: reports from
an internet-facing component must be assumed forgeable.

## Detection

![The pieces: decoy-operator in decoy-system places decoys in your application namespace, gets alerts from Falco (fed by the audit forwarder on each control-plane node), Sysdig Secure or the honey server, and responds by quarantining the pod, having the collector capture evidence to S3, and notifying Slack or a webhook](docs/assets/architecture.svg)

The operator writes the same rules wherever detection runs:

| Rule | Source | Priority |
|---|---|---|
| Decoy Kubernetes Credential Used | k8s audit | CRITICAL; no false positives |
| Decoy Kubernetes Secret Read | k8s audit | WARNING; backup and GitOps tools may read Secrets (exclude them in `decoy_k8s_excluded_readers`) |
| Decoy File Read In Container | syscall | CRITICAL; names the pod, container, image and process |

### Falco (falco-operator)

`--falco-audit-namespace` and `--falco-syscall-namespace` name the Falco
instances. In each, the operator manages:

- **a Rulesfile**, declaring its requirements: the engine version, and for
  the audit rules the **k8saudit and json** plugins. The json plugin
  supplies the source IP, because k8saudit's `ka.sourceips` is broken
  upstream ([bug report](docs/background/k8saudit-sourceips-bug.md)).
  Priority 10 loads the rules early, because Falco's `rule_matching: first`
  lets an earlier matching rule suppress ours. The heartbeat catches it if
  that happens anyway.
- **a Config**, which sets:
  - `json_output` and `http_output` to the receiver, with `keep_alive`.
    New connections per alert lose SYNs at high rates.
  - TLS verified against the `decoy-ca` bundle the operator creates in the
    namespace. **Mount it at `/etc/decoy-ca` in the Falco CR.**
  - a bounded `outputs_queue`, so a slow receiver cannot grow Falco's
    memory.

**OpenShift has no audit webhook.** Run the k8saudit Falco on the
control-plane nodes, reading `/var/log/kube-apiserver/audit.log`.

`AlertsProgrammed` on each bait mirrors falco-operator's status for these
objects.

### Sysdig Secure (`config/sysdig`, `--sysdig-url`)

- **Rule sync.** Lists, macros and rules are kept in Sysdig through its API.
  Endpoints and payloads follow Sysdig's own Terraform provider. The token
  is read from the `decoy-sysdig` Secret on every sync, and the IDs of the
  objects created are kept in `decoy-sysdig-state`. **Add the decoy rules to
  a runtime policy once, in Sysdig:** rules don't fire until they are in a
  policy, and that API is not wired up here. The `SysdigRulesSynced`
  condition reports the sync.
- **Event intake.** Configure Sysdig event forwarding to a webhook for
  Runtime Policy Events:
  - endpoint: the `decoy-sysdig-intake` Route at `/sysdig/`, restricted to
    Sysdig's source IPs;
  - authentication: Bearer, with the token in `decoy-sysdig-receiver-token`;
  - accepted formats: a single event, an array, or NDJSON, with timestamps
    in any unit.

  From then on, Sysdig events get the same attribution, incidents,
  notifications and quarantine as Falco alerts.

## Is it working?

- **`DetectionVerified` (heartbeat).**
  - The leader regularly uses a dedicated decoy credential
    (`decoy-heartbeat`) with a unique nonce. That request goes through the
    real pipeline: audit log, Falco and its plugins, our rule, the
    receiver.
  - If the alert does not come back within `--heartbeat-timeout`, every
    bait goes False and `DecoyDetectionBroken` fires.
  - Verified on kind against: another ruleset shadowing ours
    (`rule_matching: first`), and a wrong CA breaking Falco's TLS.
- **`Ready`:** decoys in place and their tokens still authenticate
  (TokenReview).
- **`AlertsProgrammed` / `SysdigRulesSynced`:** the rules are loaded where
  detection runs.

## Alerts and response

**Attribution.** Each alert is traced to a workload:

| Attribution | Meaning |
|---|---|
| `falco` | File read: Falco named the pod. |
| `pod-ip` | The API request came from that pod's IP. |
| `node-decoy-mount` | From a node IP (the network translated the pod address); the only pod on that node with the decoy mounted. An inference. |
| `host-network` / `outside-cluster` | A node or host-network pod / used elsewhere. The decoy's namespace says where it was stolen. |

Pods created after the alert are never blamed, which matters because pod
IPs are reused.

![Every pod gets its own decoy token: a token copied out of a pod and used elsewhere is traced back to that pod through its ID in the audit log](docs/assets/per-pod-tokens.svg)

**Incidents** (`status.incidents` on the ClusterBait or HoneyEndpoint):
- Repeats of the same activity within `--alert-merge-window` (60s; 5 minutes
  for honey hits) become one incident, with `count` and `lastSeen`.
- A Warning Event goes on the pod or Ingress.
- A structured `decoy triggered` log line is written.

**Notifications:**
- Each new incident goes to the generic JSON webhook and/or Slack configured
  in the `decoy-notifications` Secret.
- Delivery uses retries with backoff, a bounded queue, and a final flush on
  shutdown.
- One notification per incident, not per repeat.

**Quarantine** (`response.quarantine` on a ClusterBait):
- **Isolation.** One cluster-wide AdminNetworkPolicy where the API exists,
  otherwise a deny-all NetworkPolicy per namespace.
- **Detach** (default). The pod is released from its ReplicaSet, the
  Deployment starts a clean replacement, and Services stop routing to it.
  The compromised pod keeps running for forensics.
- **Guards:**
  - only pods with a copy of the bait mounted, checked on the live pod;
  - exact attribution only, unless `includeInferred`;
  - never platform namespaces or host-network pods;
  - never a pod created after the alert.
- **Reporting.** `status.quarantinedPods` and `decoy_quarantined_pods` list
  them; `DecoyPodsQuarantined` fires after a day. Release a pod by removing
  the `decoy.mattsimons.dev/quarantined` label.

**Evidence capture** (`response.capture` on a ClusterBait, with
`config/collector`): a collector on the pod's node archives the files the
container added or changed, its emptyDir volumes, its processes, and any
executable deleted from disk, and uploads it to an S3-compatible bucket. The
archive's SHA-256 is recorded in an `EvidenceCapture` that can't be changed
afterwards; `manager evidence get <capture>` downloads and verifies it. See
[docs/operator/features/evidence-capture.md](docs/operator/features/evidence-capture.md).

## Monitoring (`config/monitoring`)

**Metrics** are served over HTTPS on :8443 with a service-ca certificate.
Callers must be authenticated and allowed `GET /metrics`: anonymous callers
get 401, a token without the role gets 403.

**Collection** is through OpenShift user-workload monitoring: a
ServiceMonitor plus a dedicated scraper token.

**Alerts:**

| Alert | When |
|---|---|
| `DecoyTriggered` | a decoy was touched |
| `DecoyDetectionBroken` | the heartbeat is failing |
| `DecoyDetectionHeartbeatMissing` | no heartbeat is being reported |
| `DecoyAlertsDropped` | the alert queue overflowed |
| `DecoyIncidentsNotRecorded` | incidents fail to be written |
| `DecoyNotReady` | a bait or honey endpoint isn't ready |
| `DecoyAlertsNotProgrammed` | Falco hasn't loaded the rules |
| `DecoyPodsQuarantined` | quarantined pods older than a day |
| `DecoyEvidenceCaptureFailed` | an evidence capture failed |

A test fails if an alert references a metric that the code doesn't define.

**Dashboards** (`config/grafana`): sample Grafana dashboards, *Overview*
for security teams and *Pipeline* for the operator's own health, as a
ConfigMap for the Grafana dashboard sidecar or JSON to import. See
[Monitoring](docs/operator/features/monitoring.md#grafana-dashboards).

## Operations

**Bursts.**
- The receiver answers in milliseconds and queues, merges repeats, writes
  each bait's incidents in one status update every 2s, and has its own API
  rate limit.
- Measured on kind:
  - 500 alerts from one source in about 1s, none lost (the first version:
    59s, 47% failed);
  - 300 distinct sources, 0 dropped;
  - across operator rollouts, every accepted alert recorded (about 1.07
    million alerts in the two runs checked).

**Startup and shutdown.**
- A replica is ready only when the webhook server is listening, its caches
  are synced (on every replica, not just the leader) and the processor is
  running.
- On SIGTERM it goes not-ready and answers `Connection: close`. It keeps
  serving until traffic stops (1s quiet, at least 2s, at most 20s), then
  finishes requests and queued alerts. There is no `preStop` hook.

**Scale.** Up to 4 concurrent reconciles; namespace events only for creates,
deletes and label changes; `--kube-api-qps`.

## Security design

- **No list/watch on Secrets.** Secrets, ConfigMaps and ServiceAccounts are
  read by name and never cached.
- **Admission policies** (OpenShift 4.17+), all tested against real API
  servers (Kubernetes 1.30 and 1.37):
  - `token-guard`: the operator may mint tokens only for the decoy
    identities in `decoy-allowed-identities`;
  - `allowlist-guard`: it may not edit that list;
  - `pod-guard`: on pods it may only quarantine:
    - remove labels and add the quarantine label;
    - every edit must leave the pod quarantined;
    - no spec changes (a changed image would mean code execution), no owner
      references or finalizers, no creates or deletes, nothing in platform
      namespaces;
  - `write-guard`: never in platform namespaces; with `allowedNamespaces`
    set, only there.
- **What the write guard cannot do:** tell the operator's objects from real
  ones in an allowed namespace. Any marker it could check would also reveal
  the decoys to an intruder, and any list the operator keeps, a compromised
  operator could edit. The operator can read any Secret whose name it knows.
- **TLS** is verified everywhere by default (Falco, honey server, metrics).
  Tokens in URLs are never logged.
- **Inventory confidentiality.** Baits, Plants, endpoints, their
  inventories and the rules show where decoys are. The CRDs are not
  aggregated into view, edit or admin roles. Keep `decoy-system` and the
  Falco namespaces restricted.
- **Tokens are never rotated**: an old stolen copy would stop
  authenticating, and failed logins carry no username.
- **Consistency tests** check that every copy of the operator's identity
  and of the platform-namespace list (in Go, the admission policies and the
  webhook) agree.

## Build and release

- **Image.** The production `Containerfile` builds on UBI 9.9, with both
  base images pinned by digest (`make image-bases` prints current digests).
  The binary is static, built with Go 1.27.4 from `go.mod` (the go-toolset
  image's 1.27.3 has GO-2026-6859), and runs as non-root.
- **CI** (`.github/workflows/ci.yaml`):
  - generated files are current; `gofmt`, `vet`, `staticcheck`;
  - race-tested unit tests;
  - envtest on Kubernetes 1.30 and 1.37;
  - `govulncheck` on the shipped binary;
  - the kind end-to-end, load and rollout tests;
  - the image is built, given an SBOM, scanned with Trivy, and signed with
    cosign (keyless) on release tags;
  - optionally, the OpenShift test kit against a real cluster.
- **Local:**

  ```bash
  make check          # lint, vuln, race tests, envtest (1.30 + 1.37), render checks
  make kind-up kind-deploy kind-e2e kind-load
  ROLLOUT=1 make kind-load
  ```

## Status

**Verified on kind (rootless podman), with falco-operator 0.5.0, Falco
0.45.2 and ingress-nginx:**
- placement, pod injection and exact detection;
- the heartbeat, against two ways of breaking the pipeline;
- attribution, quarantine (NetworkPolicy) and honey paths;
- TLS verification, and certificate rotation without a restart;
- metrics authorisation;
- the load and rollout tests.

**Verified against real API servers (1.30, 1.37):** the CRD validation, RBAC
and every admission policy.

**Not yet run:**
- **OpenShift.** `hack/openshift` is the test kit. It answers whether
  OVN-Kubernetes keeps pod IPs (exact versus inferred attribution) and
  tests AdminNetworkPolicy, service-ca, the restricted-v2 SCC and Route
  conversion.
- **A live Sysdig tenant.** The rule-sync calls follow Sysdig's Terraform
  provider; the event format follows Sysdig's documentation, without a
  verbatim example.
- **The file-read rule on a syscall sensor.** eBPF is not available under
  rootless podman.
- **The production image build on this machine.** Podman has Red Hat's GPG
  key but not its signature location. CI builds it.
- **The CI workflow itself.** It hasn't run yet; check the action versions
  on the first run.

## License

Copyright (C) 2026 Matt Simons

This program is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option)
any later version. See [LICENSE](LICENSE).
