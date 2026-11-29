# Design: baits and plants

Status: **implemented** (the first cut: two generators). Replaces `DecoyPolicy`.

## Why

`DecoyPolicy` mixed two concerns in one object: *what* the decoy
credential is (a service account and its token) and *where* copies of it
go (namespaces, Secrets, ConfigMaps, pod mounts). That made it hard to:

- add other kinds of credential (a GitHub token, a TLS key) without
  everything hanging off `serviceAccount`;
- let application teams choose safe places in their own pods while
  security keeps control of the credential and the response.

The split follows External Secrets Operator's shapes, which solve the same
problem for real secrets.

| External Secrets | Decoys | Scope | Owner |
|---|---|---|---|
| ClusterSecretStore | **ClusterBait** | Cluster | Security |
| ExternalSecret | **Plant** | Namespace | Application team |
| ClusterExternalSecret | **ClusterPlant** | Cluster | Security |

## Principles

- **A bait is what; a plant is where.** A plant has no say over the
  credential's content, shape or response.
- **One shape per bait.** A bait type fixes what its copies contain and
  their key names. Nobody uses a decoy, so there are no formats or
  templates to choose. Another shape is another bait type.
- **Both sides agree.** A Plant refers to a ClusterBait; the ClusterBait's
  `conditions` say which namespaces may plant it. Either side can refuse,
  and the Plant's status says which did.
- **Plants never change how a pod behaves.** Read-only mounts that never
  overlap an existing mount, nothing else in the pod spec changes, the
  webhook fails open, and the workload's controller is never modified.
- **Decoys stay unmarked.** Placed objects carry no owner references or
  operator labels. Plants themselves reveal where decoys are, so Plant is
  not aggregated into the built-in `view` and `edit` roles.
- **Falco is the detector.** Every bait type pairs a generator with the
  Falco rules that see its copies read and its credential used.

## Kinds

### ClusterBait

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: ClusterBait
metadata: {name: argocd-deployer}
spec:
  kubernetesToken:                    # exactly one generator
    serviceAccount:
      name: argocd-deployer
      metadata: {labels: {app.kubernetes.io/part-of: argocd}}
  conditions:                         # empty: any namespace but platform ones
  - namespaceSelector: {matchLabels: {environment: production}}
  - namespaces: [team-payments]
  response:
    quarantine: {enabled: true}
    capture: {enabled: true}
  secretListAlert: {enabled: true}
status:
  conditions: [Accepted, Ready, AlertsProgrammed, DetectionVerified]
  plants: 37                          # Plants that refer to it
  identities: [...]                   # kubernetesToken only: per namespace
  incidents: [...]
  quarantinedPods: [...]
```

Generators in the first cut:

| Generator | Copies hold | Per-pod copies | Detected by Falco |
|---|---|---|---|
| `kubernetesToken` | A kubeconfig under `kubeconfig`, for the bait's service account | Yes: each pod gets its own token | Use (audit log), Secret read, file read |
| `supplied` | The keys of a Secret you create in the operator's namespace | No | Secret read, file read |

### Plant

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: Plant
metadata: {name: web-argocd, namespace: shop}
spec:
  baitRef: {name: argocd-deployer}    # kind: ClusterBait (the only kind)
  pod:                                # exactly one location: pod, secret or configMap
    selector: {matchLabels: {app: web}}
    mountPath: /etc/argocd
    secretName: argocd-config         # the Secret mounted; defaults to the Plant's name
    volumeName: argocd-config         # defaults to secretName
    containers: [web]                 # defaults to every container
status:
  conditions: [Accepted, ResolvedRefs, Ready]
  objects: [{kind: Secret, name: argocd-config, uid: ...}]
```

A `secret: {name, metadata}` or `configMap: {name, metadata}` location
places one object instead. A `supplied` bait can't be planted as a
ConfigMap: the Plant is not accepted.

### ClusterPlant

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: ClusterPlant
metadata: {name: argocd-everywhere}
spec:
  namespaceSelector: {matchLabels: {environment: production}}
  namespaces: [team-payments]
  plantName: argocd-deployer-kubeconfig   # defaults to the ClusterPlant's name
  plantSpec:
    baitRef: {name: argocd-deployer}
    secret: {name: argocd-deployer-kubeconfig}
status:
  provisioned: 42
  failedNamespaces: [{namespace: billing, reason: NotAllowedByBait}]  # at most 20
```

It creates a Plant called `plantName` in every selected namespace, owned
by the ClusterPlant, and puts the spec back if someone changes it. A
Plant of that name the ClusterPlant doesn't own is left alone and the
namespace is reported as failed.

## Lifecycle

- **Identities belong to the bait.** For a `kubernetesToken` bait, the
  operator creates the service account and its long-lived token Secret in
  a namespace when the first Plant there is accepted. They stay while the
  bait exists, even when the Plants go: a copy stolen earlier must still
  raise the alarm.
- **A bait can't be retired while it's planted.** Deleting a ClusterBait
  waits, with a condition saying how many Plants refer to it. Once none
  do, its identities are removed and it leaves the rules.
- **Deleting a Plant removes its copies.** Per-pod copies are owned by
  their pods and go with them; their tokens stay valid until they expire.
- **Records.** A ClusterBait records its identities in its status and in
  an inventory ConfigMap, as DecoyPolicy did. A Plant records its objects
  in its status and in an annotation on itself, which survives a backup
  restore that drops status.

## Limits

- **Identities:** a bait's identity record grows about 150 bytes a
  namespace. A bait stops adding namespaces at about 5,500, with a
  condition.
- **Rules:** the rules cover every bait and plant together (about 7,000
  namespaces). A Plant that would push them over is not accepted, with a
  reason naming the limit. Recommend a ResourceQuota on Plants per
  namespace.
- **ClusterPlant status** counts namespaces and lists at most 20 failures.

## Rules

Rules are written by one loop that coalesces changes, at most every few
seconds, instead of on every reconcile: with thousands of Plants, a
render per reconcile would be quadratic at startup. It builds the
inventory from every ClusterBait and accepted Plant and writes the rules
ConfigMap, Rulesfiles and Sysdig, then updates each bait's
`AlertsProgrammed`.

## Roles

| Role | Can |
|---|---|
| Security | Create ClusterBaits and ClusterPlants; read incidents |
| Namespace admin (`decoy-plant-editor`) | Create Plants in their namespace |
| Everyone else | Nothing; Plants aren't in `view` or `edit` |

## Not in this cut

- A namespaced `Bait` (needs a per-namespace allow-list of identities; see
  the discussion in the commit history).
- A `DetectionClass` kind: an optional `detectionClassName` on ClusterBait
  can be added later without breaking anything.
- New generators (GitHub token, TLS key pair, Kubernetes client
  certificate).
- A per-namespace consent object for ClusterPlant pod plants.
