# Conditions

```bash
oc get decoypolicy <name> -o jsonpath='{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}'
```

## DecoyPolicy

| Type | Present when | True means | Typical False / Unknown reasons |
|---|---|---|---|
| `Ready` | always | Every decoy is placed and every decoy token still authenticates | `WaitingForToken` (Kubernetes hasn't filled in a new token yet); `TooManyNamespaces` (new namespaces get no decoys: the policy selects more namespaces than it can track, about 1,500, or the rules for every policy's namespaces would be too large, about 7,000 in all); `PlacementFailed` (a name conflict with an object the operator didn't create, a missing source Secret, a dead decoy token, a write refused by an admission policy) |
| `AlertsProgrammed` | `--falco-*-namespace` set | falco-operator loaded the Rulesfiles and the alert Config | `RulesfilePending`, `NotProgrammed`, `DependenciesNotSatisfied` (k8saudit or json plugin missing), `FalcoOperatorNotInstalled`, `SyncFailed` |
| `SysdigRulesSynced` | `--sysdig-url` set | The rules are in Sysdig Secure | `Pending`, `SyncFailed` (bad token, API error) |
| `DetectionVerified` | heartbeat enabled | The last test use of a decoy credential was detected end to end through every API server instance | `HeartbeatNotDetected`; see [troubleshooting](../troubleshooting.md#detectionverified-is-false) |

## HoneyEndpoint

| Type | True means | Typical False reasons |
|---|---|---|
| `Ready` | Ingress, Service and EndpointSlices are in place and the honey server has the configuration | `PlacementFailed`: honey server not enabled (`--honey-namespace`), a platform namespace, a conflict with an existing Ingress or Service of the same name, a missing credentials Secret |
