# Automatic quarantine

A decoy alert has no false positives, which makes it safe to act on without
waiting for a person. ARTEX-style intrusions have reached privileged access
in under three hours; quarantine isolates the pod within seconds of the
stolen token being used.

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: DecoyPolicy
spec:
  response:
    quarantine:
      enabled: true
      detach: true            # default
      includeInferred: false  # default
```

## What happens

When an alert is traced to a pod that qualifies (see [Guards](#guards)):

1. **Isolate.** A deny-all policy cuts the pod off, both ingress and egress:

    | Where available | Mechanism |
    |---|---|
    | OpenShift 4.14+ with OVN-Kubernetes | One cluster-wide **AdminNetworkPolicy** (`decoy-quarantine`). Its Deny overrides every namespace NetworkPolicy. |
    | Elsewhere | A deny-all **NetworkPolicy** (`decoy-quarantine`) in the pod's namespace |

    `--quarantine-isolation=auto` picks AdminNetworkPolicy when the API
    exists.

2. **Label.** The pod gets `decoy.mattsimons.dev/quarantined=true`. The
    annotation `decoy.mattsimons.dev/quarantine` records the time, rule,
    attribution and original labels.
3. **Detach** (`detach: true`, ReplicaSet-owned pods only). The labels the
    ReplicaSet selects on are removed, so:
    - the ReplicaSet releases the pod, and the Deployment starts a **clean
      replacement**;
    - Services stop routing to it;
    - it drops out of label-based allow policies.

    StatefulSet, DaemonSet and Job pods are isolated but not detached.
4. **Keep it running for forensics.** The operator never deletes it.
5. **Report.** A `DecoyQuarantined` Event goes on the pod, the incident's
    `response` records what was done, and the pod is listed in
    `status.quarantinedPods`.

## Guards

| Guard | Why |
|---|---|
| **Only pods with this policy's decoy mounted**, checked on the live pod | A forged or misattributed alert cannot isolate an arbitrary workload. A pod that used a decoy token handed to it from elsewhere is reported, not quarantined. |
| **Exact attribution only** (`falco`, `pod-ip`, or a [per-pod token](pod-injection.md#per-pod-tokens) naming the pod), unless `includeInferred: true` | `node-decoy-mount` is an inference ([attribution](attribution.md)). |
| **A per-pod token acts on the pod it was taken from** | Wherever the token is used, that pod is the compromised one. |
| **Never on Secret reads or lists by inference** | The caller used its own identity, so a decoy mount on the same node says nothing about it. |
| **Never a pod created after the alert**, or one that no longer has the source IP | Pod IPs are reused. |
| **Never platform namespaces** (`openshift*`, `kube-*`, `default`) **or host-network pods** | A mistake there could take down the platform. |
| **Never on honey hits** | Their reports come from an internet-facing server and must be assumed forgeable. |
| **Pod edits limited by an admission policy** | The operator may only remove labels and add the quarantine label: never the spec, owner references or finalizers, never create or delete pods. See [Security model](../security.md#admission-policies). |

## Releasing a pod

The operator never releases a pod. After investigating:

```bash
oc delete pod <pod>                                       # usually
oc label pod <pod> decoy.mattsimons.dev/quarantined-        # to release it instead
```

Pods still quarantined are listed in `status.quarantinedPods` and counted in
`decoy_quarantined_pods`. The `DecoyPodsQuarantined` alert fires once one
has waited more than a day.

## NetworkPolicy fallback limits

NetworkPolicies only add permissions. Any other policy that still selects
the pod and allows traffic still applies. Detaching removes the app's
labels, which takes the pod out of most such policies, but not a policy that
selects all pods (`podSelector: {}`). Prefer AdminNetworkPolicy.

## Related

- [Alert attribution](attribution.md)
- [Incidents and notifications](incidents.md)
- [API reference: `response.quarantine`](../reference/api.md#decoypolicy-spec)
