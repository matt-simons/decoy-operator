# Baits and plants

Decoy credentials look valuable and grant nothing. An intruder who finds
one and uses it reveals themselves. An agent like ARTEX tries every
credential it harvests, and shares them between its sub-agents.

Two things describe a decoy:

- **A bait** is *what*: the credential, how it's made, and what the
  operator does when it's touched. Security owns baits, as
  **ClusterBaits**.
- **A plant** is *where*: one copy of a bait in a namespace, as a Secret, a
  ConfigMap, or a file mounted into pods. Application teams plant baits in
  their own namespaces with a **Plant**. Security plants across many
  namespaces at once with a **ClusterPlant**, which creates a Plant in
  each.

A Plant only takes effect if both sides agree: it names a bait, and the
bait's `conditions` allow the Plant's namespace.

## ClusterBait

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: ClusterBait
metadata:
  name: argocd-deployer
spec:
  kubernetesToken:                 # exactly one generator
    serviceAccount:
      name: argocd-deployer        # must be in decoy-allowed-identities
      metadata:
        labels:
          app.kubernetes.io/part-of: argocd
  conditions:                      # where it may be planted; empty: anywhere
  - namespaces: [team-payments]
  - namespaceSelector:
      matchLabels:
        environment: production    # use labels you already have
  response:                        # see Automatic quarantine, Evidence capture
    quarantine: {enabled: true}
```

Each bait has one **generator**, which decides what its copies hold:

| Generator | Copies hold | Use detected | Per-pod copies |
|---|---|---|---|
| `kubernetesToken` | A kubeconfig (key `kubeconfig`) with a token for the bait's decoy service account | By the operator: any API request made with it, through the audit log | Yes: every pod gets its own token, so a stolen copy names its pod |
| `supplied` | The keys of a Secret you create in `decoy-system`: for example keys for a cloud user with no permissions that alerts through CloudTrail | By whoever issued the credential | No |

Reads of every copy are detected by Falco: a Secret read by name, or a
mounted file opened in a pod.

A copy has one shape: there are no formats to choose. Nobody uses a decoy,
so all that matters is that it looks like what an attacker hopes to find.

!!! tip "Choosing names"
    Name baits and copies after things your environment really has: CI
    deployers, backup jobs, GitOps controllers. Select namespaces with
    labels you already use: a label such as `decoys=enabled` would tell an
    intruder where the traps are.

## Plant

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: Plant
metadata:
  name: ci-kubeconfig
  namespace: team-payments
spec:
  baitRef:
    name: argocd-deployer
  secret:                          # exactly one location: secret, configMap or pod
    name: argocd-deployer-kubeconfig
```

| Location | Places |
|---|---|
| `secret: {name, metadata}` | A Secret |
| `configMap: {name, metadata}` | A ConfigMap. Not for `supplied` baits, whose data may not be text. |
| `pod: {selector, mountPath, ...}` | A Secret mounted into matching pods as they are created: see [Pod injection](pod-injection.md) |

Each Plant's copy is its own object: two Plants can't share one.

## ClusterPlant

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: ClusterPlant
metadata:
  name: argocd-deployer
spec:
  namespaceSelector:
    matchLabels:
      environment: production
  namespaces: [team-payments]
  plantName: argocd-deployer       # defaults to the ClusterPlant's name
  plantSpec:
    baitRef:
      name: argocd-deployer
    pod:
      selector: {matchLabels: {tier: frontend}}
      mountPath: /etc/argocd
```

It creates a Plant called `plantName` in each selected namespace and owns
it: an edit to one is put back, and a namespace that stops matching loses
its Plant. A Plant of that name it didn't create is left alone, and the
namespace is reported as failed.

```console
$ oc get clusterplants
NAME              BAIT              PROVISIONED   FAILED   AGE
argocd-deployer   argocd-deployer   42            1        3d
$ oc get clusterplant argocd-deployer -o jsonpath='{.status.failedNamespaces}'
[{"namespace":"billing","reason":"NotAllowedByBait","message":"..."}]
```

## What gets created

For a `kubernetesToken` bait, in each namespace it's planted in:

| Object | Purpose |
|---|---|
| **ServiceAccount**, e.g. `argocd-deployer` | The decoy identity. No RoleBindings and `automountServiceAccountToken: false`, so it can do nothing and no pod picks it up by accident. |
| **Token Secret** `<sa>-token-xxxxx` | A long-lived token Kubernetes issues for the decoy, named like the auto-generated tokens of older clusters. |
| **Each Plant's copy** | A Secret or ConfigMap holding a kubeconfig with the token |

For a `supplied` bait, only each Plant's copy.

## Lifecycle

- **Identities belong to the bait.** The service account and token Secret
  are created when the first Plant in a namespace is accepted, and stay
  while the bait exists, even after the Plants go: a copy stolen earlier
  must still raise the alarm.
- **A bait can't be retired while it's planted.** Deleting a ClusterBait
  waits, with `Ready` False and reason `StillPlanted`, until no Plant
  refers to it. Then its identities are removed.
- **Deleting a Plant removes its copy.** A pod's own copy is deleted with
  the pod; its token stays valid until it expires.

## Who can do what

| Role | ClusterRole | Can |
|---|---|---|
| Security | `decoy-bait-editor` | ClusterBaits, ClusterPlants, HoneyEndpoints; read Plants, incidents and evidence captures |
| Namespace admin | `decoy-plant-editor` (bound in their namespace) | Plants in that namespace |
| Everyone else | | Nothing |

Neither role is added to the built-in `view`, `edit` or `admin` roles:
Plants say where decoys are, so only the people who manage them should
see them.

## How decoys stay hidden

- **No owner references, no operator labels, no field-manager names** on
  the copies or identities. Reading one shows an ordinary object.
- The operator records what it owns, with each object's UID: a Plant in
  its status and in an annotation on itself; a ClusterBait's identities in
  its status and in an [inventory ConfigMap](../tuning.md#backup-and-restore)
  in `decoy-system`.
- **It never touches what it didn't create.** If an object with a copy's
  name already exists, the Plant reports a conflict in `Ready` and leaves
  it alone. UIDs are re-checked before any update or delete, so a real
  object that later reuses the name is safe.
- **It never places decoys in platform namespaces** (`openshift*`,
  `kube-*`, `default`).

## Limits

!!! note "About 7,000 namespaces with decoys"
    The detection rules cover every bait and Plant together, in one
    ConfigMap. A Plant that would take them over the limit (about 7,000
    namespaces) is not accepted, with reason `RulesFull`. Consider a
    ResourceQuota on Plants in each namespace, so one team can't use up
    the cluster's share: `count/plants.decoy.mattsimons.dev`.

A `kubernetesToken` bait records its identities in its status: it can be
planted in up to about 5,500 namespaces.

**Kubeconfig contents:**

- `--kubeconfig-server` sets the API server URL (default
  `https://kubernetes.default.svc`). Use your external API URL for
  kubeconfigs that look like they were copied off a laptop.
- `--ca-file` sets the CA, which defaults to the cluster CA.

## Detection

Two rules cover these decoys (see [Falco](falco.md) and [Sysdig](sysdig.md)):

| Rule | Fires when | Confidence |
|---|---|---|
| **Decoy Kubernetes Credential Used** (CRITICAL) | Any API request is authenticated as a decoy identity | No false positives: nothing legitimate uses these identities |
| **Decoy Kubernetes Secret Read** (WARNING) | A decoy Secret is read by name | Lower: backup and GitOps tools read Secrets; list them in `decoy_k8s_excluded_readers` |

A bulk `list secrets` returns every Secret without naming any, so it does
not trigger the read rule: see the [Secret-list alert](secret-list.md).
Credential use is the reliable signal.

## Token health

Whenever it checks a bait (on every change, and every 10 minutes), the
operator checks each decoy token with a **TokenReview**, which confirms
the token still authenticates as its decoy identity. A review is not a use
of the token, so it raises no alert.

If a service account was recreated or a token revoked, the planted
credentials are dead and would never alert, so the bait's `Ready` turns
False with *"decoy token no longer authenticates"*.

## Why tokens are never rotated

Rotating would make an already-stolen copy stop authenticating. A failed
login carries no username, so its later use would go unnoticed. Decoy tokens
are designed to stay valid indefinitely.

Kubernetes' legacy-token cleaner only marks tokens referenced in a service
account's `.secrets` field, and the operator never adds them there.

## Guard rails

The token-minting [admission policy](../security.md#admission-policies)
only lets the operator create token Secrets for identities in the
admin-owned `decoy-allowed-identities` ConfigMap. A compromised operator
could otherwise mint a token for any service account in a namespace. A
decoy identity belongs to one ClusterBait: a second one naming it is not
accepted (`IdentityInUse`).

## Related

- [Pod injection](pod-injection.md): mount baits into workloads.
- [Automatic quarantine](quarantine.md): respond when they are used.
- [API reference: ClusterBait](../reference/api.md#clusterbait).
