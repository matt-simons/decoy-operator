# Troubleshooting

Start from the conditions: they say what's wrong, and usually why.

```bash
oc get clusterbaits,clusterplants,honeyendpoints
oc get plants -A
oc get clusterbait <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
oc -n decoy-system logs deploy/decoy-operator | grep -v certwatcher
```

## `DetectionVerified` is False

The heartbeat's test use of a decoy credential was not detected. **Real
decoy use would go unnoticed too.** Check the chain in order:

1. **Which API servers?** If the message names some API servers ("through
   1 of 9"), the others work: Falco or the
   [audit forwarder](features/audit-forwarder.md) isn't running on that
   node, or doesn't read that log. Check the Falco pods on every
   control-plane node, and the forwarder's "forwarded" log lines.
2. **Audit feed.** Does Falco (or Sysdig) receive audit events at all? On
   OpenShift, use the [audit forwarder](features/audit-forwarder.md): the
   k8saudit plugin given a file path reads it once and stops.
3. **Falco running, rules loaded.** Is `AlertsProgrammed` True? A missing
   k8saudit or json plugin shows as `DependenciesNotSatisfied`.
4. **Rule shadowing.** Under Falco's default `rule_matching: first`, any
   rule loaded before ours that matches the same audit events suppresses
   the decoy rule. Look for Rulesfiles with a priority below
   `--falco-rulesfile-priority` (10).
5. **Delivery.** Falco's log will show `libcurl failed to perform call`
   if it can't reach the receiver. *"SSL peer certificate ... was not OK"*
   means the `decoy-ca` ConfigMap is missing, empty or not mounted at
   `/etc/decoy-ca` in the Falco CR.
6. **Sysdig.** Are the decoy rules in a runtime policy? Is event
   forwarding configured with the right token?
7. **Identity.** `decoy-heartbeat` must be in `decoy-allowed-identities`,
   or the operator can't get its token.

## A Plant isn't accepted

`oc -n <namespace> get plant <name>` and its `Accepted` condition:

| Reason | Meaning | Fix |
|---|---|---|
| `BaitNotFound` | No ClusterBait has the name in `baitRef` | Fix the name, or ask security for the bait |
| `NotAllowedByBait` | The bait's `conditions` don't allow this namespace, or it's a platform namespace | Ask security to allow the namespace in the bait's `conditions` |
| `BaitNotAccepted` | The bait itself is refused, usually `IdentityInUse` | Give each ClusterBait its own service account |
| `LocationNotSupported` | A `supplied` bait planted as a ConfigMap | Plant it as a Secret |
| `RulesFull` | The rules for every bait and Plant would be too large (about 7,000 namespaces). Copies already in place stay; new ones aren't placed | Plant in the namespaces that matter most; see [limits](features/decoy-credentials.md#limits) |

## `Ready` is False

On a Plant or a ClusterBait:

| Message contains | Meaning | Fix |
|---|---|---|
| `exists and was not created by decoy-operator` | An object with the copy's (or identity's) name already exists | Rename the copy, or delete the object if it's left over |
| `waiting for Kubernetes to populate` | A new token Secret isn't filled in yet | Wait. If it persists, check that kube-controller-manager's token controller is running. |
| `decoy token no longer authenticates` | The decoy SA was recreated, or the token revoked | Delete the token Secret; the operator creates a new one. The old planted copies are dead. |
| `decoy-allowed-identities` | The token-guard policy refused the token | Add the SA name to `allowedServiceAccounts` |
| `allowedNamespaces` / `platform namespaces` | The write-guard policy refused a write | Add the namespace to `allowedNamespaces`, or don't plant in platform namespaces |
| `source Secret` | A `supplied` bait's `secretName` doesn't exist in `decoy-system` | Create it |
| `Plant(s) still refer to this bait` | The ClusterBait is being deleted, and waits | Delete its Plants and ClusterPlants first |

A ClusterPlant reports the namespaces whose Plant isn't ready in
`status.failedNamespaces`, with the reason from that Plant.

## Alerts fire but no incident is recorded

- **Check the receiver.** `--alert-receiver` must be set, and the operator
  log should show `decoy triggered` lines.
- **`decoy_alerts_dropped_total` rising.** The queue overflows: raise
  `--alert-queue-size` or `--alert-workers`.
- **`decoy_incident_flush_errors_total` rising.** Status writes fail; the
  log says why.
- **An incident with no `pod`.** Look at `attribution` in
  [Alert attribution](features/attribution.md): `outside-cluster` means the
  credential was used from elsewhere.

## A pod wasn't quarantined

The incident's `response` says why, for example:

| Response | Meaning |
|---|---|
| `not quarantined: attribution is inferred (set includeInferred)` | The network translated the pod's IP to the node's; see [attribution](features/attribution.md#why-node-decoy-mount-exists) |
| `not quarantined: pod has no decoy mounted` | The token was used from a pod that didn't have the decoy: reported, not quarantined, by design |
| `not quarantined: protected namespace` / `host-network pod` | Never quarantined, by design |
| `not quarantined: pod was created after the alert` | IP reuse guard |
| `quarantine failed: ...` | An API or admission error; see the operator log |

## An evidence capture failed

`oc -n decoy-system get evidencecapture <name> -o jsonpath='{.status.message}'`:

| Message contains | Meaning | Fix |
|---|---|---|
| `no collector started the capture` | No collector on that node | Install `config/collector`; check `oc -n decoy-collector get pods -o wide` |
| `no processes of the container` | The pod stopped or moved before the capture | Turn on [quarantine](features/quarantine.md), which keeps the pod |
| `upload:` | The object store refused or failed | Check the endpoint, bucket and credentials in `decoy-collector`; with KMS, the key policy |
| `not overlay` | The container's root filesystem isn't overlay | Not supported |
| `stopped during the capture 3 times` | The collector crashed or ran out of memory | `oc -n decoy-collector logs --previous`; lower `--max-file-bytes` or raise its memory limit |

If the collector pods don't start on OpenShift, check that
`config/collector-openshift` (its SCC) is installed.

## Secret-list alerts from a legitimate tool

Helm, GitOps controllers, backup tools and some operators list Secrets as
part of their work. Add the identity in the incident's `user` to the
bait's `secretListAlert.excludedUsers` (or a prefix to
`excludedUserPrefixes`). See [Secret-list alert](features/secret-list.md).

## Pods get the shared decoy instead of their own

`decoy_perpod_tokens_total{result="failed"}` is rising, and the operator
logs *"per-pod decoy token; mounting the shared copy instead"* with the
reason:

| Reason contains | Fix |
|---|---|
| `decoy-allowed-identities` | Add the decoy service account to `allowedServiceAccounts` |
| `context deadline exceeded` | The API server was slow during pod creation; the pod still has a (shared) decoy |
| `exceeded quota` | The namespace's ResourceQuota limits the number of Secrets (`count/secrets`), and each pod's decoy is a Secret | Allow one more Secret per pod for each pod plant |

## Honey paths aren't served

- **Check the HoneyEndpoint.** Is it `Ready`?
- **Routes.** On OpenShift: `oc -n <ns> get routes`. There should be one
  Route per decoy path on the app's host.
- **New paths take up to a minute.** The honey server picks up new
  configuration when Kubernetes updates the mounted ConfigMap.
- **Wrong client IP in incidents.** Set `trustedProxyHops` to the number
  of proxies in front of the router, plus one.

## Pods aren't getting decoys

- **Only new pods are mutated.** Recreate them:
  `oc rollout restart deployment/<name>`.
- **Platform namespaces** are never mutated.
- **The pod must match a Plant's `pod.selector`**, the Plant must be
  accepted (`oc -n <namespace> get plants`), and the pod must not carry
  `decoy.mattsimons.dev/skip: "true"`.
- **The webhook fails open:** if the operator was unavailable when the pod
  was created, the pod has no decoys.
