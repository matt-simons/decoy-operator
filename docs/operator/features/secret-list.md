# Secret-list alert

`kubectl get secrets -o yaml` returns the contents of every Secret in a
namespace, decoys included, without naming any of them. It's the usual way
credentials are harvested, and without this alert it raises nothing until
a stolen decoy is used.

So listing or watching Secrets in a namespace that holds decoys raises
**Secrets Listed In Decoy Namespace** (WARNING), traced to a pod like any
other alert. The alert fires even when the request is refused (403): the
attempt alone is worth knowing about.

It's **on by default** for every namespace a bait is planted in.

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: ClusterBait
spec:
  secretListAlert:
    enabled: true          # default
    clusterWide: false     # default; also alert on lists across all namespaces
    excludedUsers:
    - system:serviceaccount:argocd:argocd-application-controller
    excludedUserPrefixes:
    - "system:serviceaccount:velero:"
```

## Excluding tools that list Secrets

Unlike using a decoy credential, listing Secrets has legitimate uses:
Helm, GitOps controllers, backup tools, and operators that cache Secrets.
After enabling decoys in a namespace, watch for the alert, then exclude the
identities that list Secrets as part of their work.

These are always excluded:

| Prefix | Who |
|---|---|
| `system:kube-` | Kubernetes control-plane components |
| `system:apiserver` | The API server itself |
| `system:node:` | Kubelets, which watch the Secrets mounted into their pods, decoys included |
| `system:serviceaccount:kube-system:` | Kubernetes controllers |
| `system:serviceaccount:openshift-` | OpenShift's own controllers |

So are the operator itself and the baits' excluded readers.

## Cluster-wide lists

`kubectl get secrets -A` lists every namespace at once. Many controllers
watch Secrets cluster-wide, so alerting on these is off by default. With
`clusterWide: true`, cluster-wide lists by identities that aren't excluded
are recorded on that bait.

## Response

A Secret list never triggers [quarantine](quarantine.md) or
[evidence capture](evidence-capture.md) of a pod with a decoy mounted,
because the lister used its own identity, not a decoy. It's recorded,
traced to the pod by source IP where possible, and
[notified](incidents.md).

## Related

- [Falco integration: rules](falco.md#rules)
- [Decoy credentials](decoy-credentials.md)
