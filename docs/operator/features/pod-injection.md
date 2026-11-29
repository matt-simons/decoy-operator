# Pod injection

A mutating webhook mounts decoys read-only into real workloads as they are
created. When an exploit gets code execution in a pod (T1190), the first
thing an agent does is look for credentials in files (T1552.001). A decoy
kubeconfig at `/etc/argocd/kubeconfig` is exactly what it hopes to find.

A [Plant](decoy-credentials.md#plant) with a `pod` location says which
pods get which bait, and where:

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: Plant
metadata:
  name: web-argocd
  namespace: shop
spec:
  baitRef:
    name: argocd-deployer
  pod:
    selector:
      matchLabels:
        tier: frontend                 # internet-facing workloads
    mountPath: /etc/argocd             # appears as /etc/argocd/kubeconfig
    secretName: argocd-deployer-kubeconfig  # the shared copy; default: the Plant's name
    volumeName: argocd-config          # choose something unremarkable
    containers: [app]                  # optional; default: every container
```

Application teams know which paths their application never reads, so a
pod plant is theirs to write. Security can plant into many namespaces'
pods at once with a [ClusterPlant](decoy-credentials.md#clusterplant).

Enable it with `--enable-pod-injection`; the `config/injection` and
`config/openshift` installs include it.

## Two signals from one decoy

| Signal | Detected by | Tells you |
|---|---|---|
| The file is **read** | **Decoy File Read In Container** ([syscall rule](falco.md#rules)) | The pod, container, image, process and command line, at the moment of reading, before the token is used |
| The token is **used** | **Decoy Kubernetes Credential Used** | The request, and the pod it came from ([attribution](attribution.md)) |

!!! tip "Pick paths the application never reads"
    Any read raises a CRITICAL alert. Programs that read every file they
    can see (config reloaders, malware scanners, backup agents) cause false
    alarms. Annotate their pods `decoy.mattsimons.dev/skip: "true"`, or narrow
    the Plant's `selector`.

## Per-pod tokens

![Every pod gets its own decoy token: a token copied out of shop/api and used from the attacker's laptop is traced, through its ID in the audit log, back to shop/api, which is quarantined](../../assets/per-pod-tokens.svg)

Each pod gets **its own decoy token**, not the namespace's shared one.
When a pod is created, the webhook requests a new token for the decoy
service account and puts it, as a kubeconfig, into a Secret of its own
(the shared copy's name and 8 characters, `argocd-deployer-kubeconfig-x2k9pbqz`),
which is mounted instead.

Every token has its own ID, which Kubernetes writes into each audit event.
So wherever a stolen token is used, even from the attacker's own machine,
the incident's `leakedFrom` names **the pod it was taken from**:

```yaml
attribution: outside-cluster
leakedFrom: shop/api-85b57888b-jstqc
response: 'quarantined: NetworkPolicy, detached from ReplicaSet api-85b57888b'
```

- **Exact, not inferred.** The token can only have come from that pod's
  mount, so [quarantine](quarantine.md) and
  [evidence capture](evidence-capture.md) act on that pod, whatever the
  source IP.
- **Still named after the pod is gone.** The operator records which pod
  each token was issued to: `leakedFrom: shop/api-85b57888b-jstqc (deleted)`.
  The record holds about 40,000 tokens per bait: with the 90-day
  lifetime, about 440 new tokens a day (one per pod plant in each new
  pod). When it's full, the oldest records
  of deleted pods are dropped first, and
  `decoy_perpod_records_dropped_total` counts them.
- **Tokens outlive their pods.** The pod's Secret is deleted with the pod,
  but its token keeps working until it expires (`--decoy-token-lifetime`,
  90 days), so a copy stolen earlier still raises the alarm. Tokens are
  renewed in place before they expire.
- **Limited to the decoy identities.** Requesting tokens is a powerful
  permission; the `decoy-operator-tokenrequest-guard` admission policy
  allows it only for the identities in `decoy-allowed-identities`.
- **Falls back safely.** If a token can't be issued in time, the pod gets
  the shared bait, and `decoy_perpod_tokens_total{result="failed"}` counts
  it. Each pod's decoy is a Secret, so a ResourceQuota on the number of
  Secrets in a namespace needs room for one per pod for each Secret bait.

Requires Kubernetes 1.30 or later (OpenShift 4.17), for token IDs in audit
events, and the [Falco integration](falco.md): Sysdig Secure rules don't
carry the token ID. Only `kubernetesToken` baits get per-pod tokens;
`supplied` baits are mounted as their shared copy.

## Safety

The webhook is designed so it can never break a workload:

- **It fails open.** `failurePolicy: Ignore` with a 3-second timeout. On any
  doubt, such as a decode error, a clashing path, or a missing copy,
  the pod is admitted unchanged. It never denies a pod.
- **It never sees platform namespaces.** Match conditions stop the API
  server from calling it for `openshift*`, `kube-*`, `default` and
  `decoy-system`.
- **It only mounts objects the operator created.** If the shared copy's
  name belongs to a real Secret, that Secret is not mounted, so a real
  credential is never handed to a pod.
- **It steps aside on clashes.** It skips containers that already use the
  path or volume name, and skips init containers.
- **Volumes are optional**, so a pod still starts if the copy is missing.
- **No side effects on dry runs.** Per-pod tokens are only issued for real
  pod creations.
- **It changes Pods, not Deployments.** Argo CD and other GitOps tools see
  no drift.
- **Pods created while the operator restarts still get decoys**: a
  replica only accepts pods once it is fully started.

Existing pods get decoys when they are recreated:
`oc rollout restart deployment/<name>`.

## Validation

The API server rejects:
- a Plant without exactly one location;
- a `mountPath` under `/var/run/secrets/kubernetes.io` or
  `/run/secrets/kubernetes.io`, which would cover the pod's real token.

## Visibility

Anyone who can read the pod spec sees the decoy volume. Choose volume names
and paths that look normal for the application.

## Related

- [Baits and plants](decoy-credentials.md): the baits being mounted.
- [Alert attribution](attribution.md): the `decoyMounted` flag.
- [Automatic quarantine](quarantine.md): only pods with a decoy mounted are
  quarantined.
