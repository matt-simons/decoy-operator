# Conditions

```bash
oc get clusterbait <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
oc -n <namespace> get plant <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

## ClusterBait

| Type | Present when | True means | Typical False / Unknown reasons |
|---|---|---|---|
| `Accepted` | always | The bait can work | `IdentityInUse` (another ClusterBait already uses its service account) |
| `Ready` | always | Its decoy identities are in place and every token still authenticates; for a `supplied` bait, its source Secret exists | `WaitingForToken` (Kubernetes hasn't filled in a new token yet); `IdentityFailed` (a name conflict with an object the operator didn't create, a dead decoy token, a write refused by an admission policy, the identity limit); `SourceMissing`; `StillPlanted` (being deleted, and Plants still refer to it); `NotAccepted` |
| `AlertsProgrammed` | `--falco-*-namespace` set | falco-operator loaded the Rulesfiles and the alert Config | `RulesfilePending`, `NotProgrammed`, `DependenciesNotSatisfied` (k8saudit or json plugin missing), `FalcoOperatorNotInstalled`, `SyncFailed` |
| `SysdigRulesSynced` | `--sysdig-url` set | The rules are in Sysdig Secure | `Pending`, `SyncFailed` (bad token, API error) |
| `DetectionVerified` | heartbeat enabled | The last test use of a decoy credential was detected end to end through every API server instance | `HeartbeatNotDetected`; see [troubleshooting](../troubleshooting.md#detectionverified-is-false) |

## Plant

| Type | True means | Typical False reasons |
|---|---|---|
| `ResolvedRefs` | The bait it names exists | `BaitNotFound` |
| `Accepted` | The bait may be planted here, like this | `NotAllowedByBait` (the bait's `conditions` don't allow the namespace, or it's a platform namespace); `BaitNotAccepted`; `LocationNotSupported` (a `supplied` bait as a ConfigMap); `RulesFull` (the rules for every bait and Plant would be too large, about 7,000 namespaces); `BaitDeleting` |
| `Ready` | The copy is in place | `WaitingForIdentity`, `WaitingForToken` (briefly, for a new namespace); `PlacementFailed` (a name conflict with an object the operator didn't create, a missing source Secret, a write refused by an admission policy); `NotAccepted` |

## ClusterPlant

| Type | True means | False reasons |
|---|---|---|
| `Ready` | Every selected namespace's Plant is ready | `SomeNamespacesFailed`: see `status.failedNamespaces` (the first 20) and each Plant's conditions; `Conflict` there means a Plant of that name exists that the ClusterPlant didn't create |

## HoneyEndpoint

| Type | True means | Typical False reasons |
|---|---|---|
| `Ready` | Ingress, Service and EndpointSlices are in place and the honey server has the configuration | `PlacementFailed`: honey server not enabled (`--honey-namespace`), a platform namespace, a conflict with an existing Ingress or Service of the same name, a missing credentials Secret |
