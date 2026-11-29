# Decoy credentials

A `DecoyPolicy` plants credentials that look valuable and grant nothing. An
intruder who finds one and uses it reveals themselves. An agent like ARTEX
tries every credential it harvests, and shares them between its sub-agents.

## What gets created

In each namespace the policy selects:

| Object | Purpose |
|---|---|
| **ServiceAccount**, e.g. `argocd-deployer` | The decoy identity. No RoleBindings and `automountServiceAccountToken: false`, so it can do nothing and no pod picks it up by accident. |
| **Token Secret** `<sa>-token-xxxxx` | A long-lived token Kubernetes issues for the decoy, named like the auto-generated tokens of older clusters. |
| **Bait Secrets and ConfigMaps** | The token planted where careless real credentials end up: a kubeconfig Secret, a token in a ConfigMap. |
| **Decoy Secrets** (optional) | Copies of fake cloud keys you supply, for example a Canarytokens AWS key, or keys for an IAM user with no permissions that alerts through CloudTrail. |

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: DecoyPolicy
metadata:
  name: argocd-deployer
spec:
  namespaces: ["team-payments"]
  namespaceSelector:
    matchLabels:
      environment: production      # use labels you already have
  serviceAccount:
    name: argocd-deployer          # must be in decoy-allowed-identities
    metadata:
      labels:
        app.kubernetes.io/part-of: argocd
    baits:
    - kind: Secret
      name: argocd-deployer-kubeconfig
      format: Kubeconfig
    - kind: ConfigMap
      name: deploy-pipeline-settings
      format: Token
      key: DEPLOY_TOKEN
  secrets:
  - name: s3-backup-credentials
    sourceSecretName: canary-aws    # a Secret you create in decoy-system
```

!!! tip "Choosing namespaces and names"
    Select namespaces with labels you already use. A label such as
    `decoys=enabled` would tell an intruder where the traps are. Name decoys
    after things your environment really has: CI deployers, backup jobs,
    GitOps controllers.

!!! note "Up to about 1,500 namespaces per policy"
    A policy keeps a record of every decoy it placed, so it can update and
    remove them, and Kubernetes limits how large that record can be. A
    policy can track about 1,500 namespaces, fewer with many baits. Beyond
    that, namespaces that already have decoys keep them, new ones get none,
    and `Ready` is False with reason `TooManyNamespaces`. For a larger
    estate, split the namespaces across several policies, for example by a
    label you already have.

    The detection rules cover every policy's namespaces together, and can
    watch about 7,000 in all. Past that, new namespaces get no decoys
    either, whichever policy selects them.

**Kubeconfig contents:**
- `--kubeconfig-server` sets the API server URL (default
  `https://kubernetes.default.svc`). Use your external API URL for
  kubeconfigs that look like they were copied off a laptop.
- `--ca-file` sets the CA, which defaults to the cluster CA.

## How decoys stay hidden

- **No owner references, no operator labels, no field-manager names** that
  give them away. Reading a decoy shows an ordinary object.
- The operator records what it owns, with each object's UID, in the
  policy's `status.placements` and in an
  [inventory ConfigMap](../tuning.md#backup-and-restore) in `decoy-system`.
- **It never touches what it didn't create.** If an object with a bait's
  name already exists, the operator leaves it alone and reports a conflict
  in `Ready`. It also re-checks UIDs before any update or delete, so a real
  object that later reuses the name is safe.
- **It never places decoys in platform namespaces** (`openshift*`, `kube-*`,
  `default`).

## Detection

Two rules cover these decoys (see [Falco](falco.md) and [Sysdig](sysdig.md)):

| Rule | Fires when | Confidence |
|---|---|---|
| **Decoy Kubernetes Credential Used** (CRITICAL) | Any API request is authenticated as a decoy identity | No false positives: nothing legitimate uses these identities |
| **Decoy Kubernetes Secret Read** (WARNING) | A decoy Secret is read by name | Lower: backup and GitOps tools read Secrets; list them in `decoy_k8s_excluded_readers` |

A bulk `list secrets` returns every Secret without naming any, so it does
not trigger the read rule. Credential use is the reliable signal.

Fake cloud keys are detected wherever they are checked: Canarytokens, or
CloudTrail for an IAM user with no permissions.

## Token health

Whenever it checks a policy (on every change, and every 10 minutes), the
operator checks each decoy token with a
**TokenReview**, which confirms the token still authenticates as its decoy
identity. A review is not a use of the token, so it raises no alert.

If a service account was recreated or a token revoked, the planted
credentials are dead and would never alert, so `Ready` turns False with
*"decoy token no longer authenticates"*.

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
could otherwise mint a token for any service account in a namespace.

## Related

- [Pod injection](pod-injection.md): mount these baits into workloads.
- [Automatic quarantine](quarantine.md): respond when they are used.
- [API reference: DecoyPolicy](../reference/api.md#decoypolicy).
