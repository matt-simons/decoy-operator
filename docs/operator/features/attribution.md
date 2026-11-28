# Alert attribution

The alert receiver (`--alert-receiver`) traces every decoy alert to the
workload responsible, and answers the question responders ask first:
**which pod has been compromised?**

## How each alert is traced

| Alert | Traced by |
|---|---|
| **Decoy File Read In Container** | Falco names the pod, container, image, process and command line directly. |
| **Decoy Kubernetes Credential Used** | The request's source IP: the pod with that IP, or a node. For a [per-pod token](pod-injection.md#per-pod-tokens), also the token's own ID: the pod it was taken from (`leakedFrom`). |
| **Secret Read** and **Secrets Listed** | The request's source IP: the pod with that IP, or a node. Never inferred from decoy mounts: the caller used its own identity. |
| **Honey path hit** | The client IP the router saw: a pod if the request came from inside the cluster (for example SSRF), otherwise outside. |

## Attribution values

Every [incident](incidents.md) has an `attribution` saying how its `pod` was
found:

| Attribution | Meaning | Confidence |
|---|---|---|
| `falco` | The syscall alert named the pod | Exact |
| `credential` | Used for the response only: the per-pod token named the pod in `leakedFrom` | Exact |
| `pod-ip` | The request came from the pod's own IP | Exact |
| `node-decoy-mount` | The request came from a **node's** IP, and this was the only pod on that node with the decoy mounted | Inferred |
| `host-network` | A node, or a host-network pod (`pod: node/<name>`) | Node only |
| `outside-cluster` | No pod or node has that IP: the credential was taken and used elsewhere | The decoy's namespace says where it was stolen |
| `unknown` | No source IP | none |

`decoyMounted: true` means the pod had a decoy from that namespace mounted.
That's the signature of an exploited workload, and a requirement for
[quarantine](quarantine.md).

## Where it was used, and where it was taken from

![A token copied out of a pod and used elsewhere is traced back to that pod through its ID](../../assets/per-pod-tokens.svg)

An incident can name two pods:

- **`pod`**: where the request came from, by source IP;
- **`leakedFrom`**: the pod a [per-pod token](pod-injection.md#per-pod-tokens)
  was issued to, from the token's ID.

When an attacker copies a token out of an exploited pod and uses it
elsewhere (from their own machine, or from another pod they control),
`pod` says where it was used and `leakedFrom` says which pod was
compromised. A `DecoyCredentialLeaked` Event goes on that pod.

## Why `node-decoy-mount` exists

Some networks translate pod traffic to the API server to the node's
address. kind does, which is why the kind demo shows `node-decoy-mount`.
The API server then only sees the node, but the operator knows which pods
on that node have the decoy mounted: if exactly one does, it's almost
certainly the source.

**Whether OpenShift's OVN-Kubernetes keeps pod IPs** on traffic to the API
server decides whether you get `pod-ip` (exact) or `node-decoy-mount`. The
[OpenShift test kit](../../developer/testing.md#openshift-test-kit) checks
this on your cluster.

Honey hits never use this inference: their node IPs are usually the router,
not a compromised pod.

## Guarding against IP reuse

Pod IPs are reused. A pod **created after the alert** can't have caused it,
so it is never blamed. Quarantine re-checks the live pod again: still
existing, still holding the source IP, created before the alert.

## Related

- [Incidents and notifications](incidents.md): where attribution is
  recorded.
- [Automatic quarantine](quarantine.md): acts on exact attribution by
  default.
