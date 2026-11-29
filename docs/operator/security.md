# Security model

A decoy operator holds privileged rights and knows where every trap is. This
page sets out what it can do, how it's fenced in, and what it can't protect
against.

## What the operator can do

| Permission | Why |
|---|---|
| `get`, `create`, `update`, `delete` Secrets, ConfigMaps, ServiceAccounts in any namespace, **by name** | Place and maintain decoys |
| `create`, `update`, `delete` Services, EndpointSlices, Ingresses | [Honey endpoints](features/honey-endpoints.md) |
| `get`, `list`, `patch` Pods | [Attribution](features/attribution.md) (pod by IP) and [quarantine](features/quarantine.md) |
| `create` NetworkPolicies, AdminNetworkPolicies | Quarantine isolation |
| `create` TokenReviews, SubjectAccessReviews | [Token health](features/decoy-credentials.md#token-health); metrics authorisation |
| falco-operator Rulesfiles and Configs | [Falco integration](features/falco.md) |
| `create` EvidenceCaptures in its own namespace | [Evidence capture](features/evidence-capture.md) requests |
| `create` service-account tokens (TokenRequest) | [Per-pod decoy tokens](features/pod-injection.md#per-pod-tokens); limited to decoy identities by admission policy |
| `list` EndpointSlices | Finding every API server instance for the [detection self-test](features/heartbeat.md) |

It has **no list or watch on Secrets**. Secrets, ConfigMaps and
ServiceAccounts are read by name, never cached, so the operator never holds
the cluster's Secrets in memory. A test against a real API server confirms
it can't list them.

## Admission policies

Four ValidatingAdmissionPolicies (OpenShift 4.17+) limit what the operator's
own identity can do. Each is tested against real API servers running
Kubernetes 1.30 and 1.37.

| Policy | Allows the operator only to... | Protects against |
|---|---|---|
| `decoy-operator-token-guard` | Create service-account token Secrets for identities listed in `decoy-allowed-identities` | A compromised operator minting a token for a real, privileged service account |
| `decoy-operator-tokenrequest-guard` | Request tokens (TokenRequest API) only for identities listed in `decoy-allowed-identities` | A compromised operator minting a token for a real service account the other way |
| `decoy-operator-allowlist-guard` | Not edit `decoy-allowed-identities` at all | The operator widening its own allow-list |
| `decoy-operator-pod-guard` | Quarantine pods: remove labels and add `decoy.mattsimons.dev/quarantined=true`, set its annotation. Every edit must leave the pod quarantined. No spec, owner-reference or finalizer changes; no create or delete; nothing in platform namespaces. | Changing a pod's image (the kubelet restarts the same pod on the new image: code execution in any workload); relabelling pods into other Services; repointing owner references so the garbage collector deletes pods |
| `decoy-operator-write-guard` | Write Secrets, ConfigMaps, ServiceAccounts, Services, Ingresses, EndpointSlices, NetworkPolicies outside platform namespaces; and, if `allowedNamespaces` is set, only there (plus its own namespaces) | Writes to platform namespaces; with the allow-list, writes anywhere decoys are not meant to be |
| `decoy-collector-node-guard` | (The evidence collector, not the operator.) Update only captures of pods on its own node, and never mark them reported | A compromised node forging or spoiling other nodes' evidence |

**The admin-owned parameters** (`decoy-system/decoy-allowed-identities`):

```yaml
data:
  allowedServiceAccounts: "argocd-deployer,decoy-heartbeat"
  operatorNamespaces: "decoy-system,decoy-honey,falco-audit,falco"
  allowedNamespaces: ""     # set for least privilege
```

## What the guards cannot do

- **Tell the operator's objects from real ones in an allowed namespace.**
  Any marker a policy could check, such as a label or a field-manager name,
  would also tell an intruder which objects are decoys. Any list the
  operator keeps for itself, a compromised operator could edit.
- **Stop it reading Secrets it can name.** Admission control doesn't apply
  to reads.

So treat `decoy-system` as privileged. Use `allowedNamespaces` for least
privilege.

## Keeping decoys secret

The ClusterBait, Plant, ClusterPlant and HoneyEndpoint objects, their
inventories, the rules ConfigMap, the Falco Rulesfiles and the Sysdig rules
all show where decoys are.

- The CRDs are **not aggregated** into the `view`, `edit` or `admin`
  roles. Only cluster administrators, and those you give
  `decoy-bait-editor` or (in their namespace) `decoy-plant-editor`, can
  read them.
- An application team that plants a bait knows where it is in their
  namespace. That's the trade for letting them choose safe places in
  their own pods; security can plant without telling anyone with a
  ClusterPlant, though the Plants it creates are visible to whoever can
  read Plants in that namespace.
- Keep `decoy-system`, `decoy-honey` and the Falco namespaces restricted.
- Metrics require the `decoy-operator-metrics-reader` role.

What an intruder **can** see:
- a decoy volume in a pod spec ([pod injection](features/pod-injection.md));
- honey Ingresses and EndpointSlices in an application namespace;
- the decoy objects themselves, which look ordinary.

Choose ordinary names.

## The evidence collector

The optional [evidence collector](features/evidence-capture.md#security-of-the-collector)
is the only privileged component: it reads other containers' processes and
files. It runs in its own namespace (`decoy-collector`), is not a
privileged container, has no access to pods or Secrets through the API, is
bound to its own node by an admission policy, and holds write-only storage
credentials. Finished results can't be changed by anyone. Install it only
if you want evidence capture.

## Transport security

| Connection | Protection |
|---|---|
| API server → pod-injection webhook | TLS; service-ca certificate and injected CA bundle |
| Falco → alert receiver | TLS verified against `decoy-ca`; secret token in the path; one kept-alive connection |
| Honey server → receiver | TLS verified against the service CA (reloaded when it rotates); a separate token |
| Sysdig → receiver | TLS (Route, re-encrypt); Bearer token; source-IP allow-list |
| Prometheus → metrics | TLS; Bearer token; authorisation via SubjectAccessReview |
| Audit forwarder → Falco's k8saudit plugin | Localhost only (in the Falco pod); nothing else can post audit events |
| Collector → object store | TLS (custom CA possible); write-only credentials; Content-MD5 checked by the store |

Tokens are compared in constant time and never logged: receivers are
registered by path prefix and check the token themselves. Each sender has
its own token: Falco, the honey server, and Sysdig.

## Internet-facing components

The **honey server** is the only component designed to be reached from the
internet. It has:
- no service-account token, the restricted SCC and a read-only filesystem;
- egress limited to DNS and the receiver;
- a token that can only report honey hits, which never trigger quarantine.

The **Sysdig intake Route**, if used, exposes only `/sysdig/` to an
allow-listed source range.

## Design choices

- **Fail open on workloads.** The pod-injection webhook never denies or
  delays a pod beyond its 3s timeout.
- **Never touch what it didn't create.** Every update and delete checks the
  object's UID against the operator's records.
- **Decoy tokens are never rotated.** A rotated token stops authenticating,
  and a failed login carries no username.
- **Supply chain.** Base images are pinned by digest. Release images are
  signed (cosign, keyless) and carry an SBOM attestation. CI fails on any
  reachable vulnerability in the shipped binary (`govulncheck`) and on
  fixable high or critical image vulnerabilities (Trivy).
- **Consistency tests.** The operator's identity and the platform-namespace
  list are repeated across Go, the admission policies and the webhook; a
  test fails if any copy drifts.
