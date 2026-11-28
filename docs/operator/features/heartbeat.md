# Detection self-test

A detection system fails silently. If the audit feed, Falco, a plugin, a
rule or the alert receiver breaks, the decoys keep sitting there and nothing
ever fires. You find out during an incident, when it's too late.

So the operator keeps testing itself:

| Check | Condition | What it proves |
|---|---|---|
| **Heartbeat** | `DetectionVerified` | A real use of a decoy credential is detected end to end, through every API server |
| **Token health** | `Ready` | Every planted token still authenticates (see [decoy credentials](decoy-credentials.md#token-health)) |
| **Rules loaded** | `AlertsProgrammed`, `SysdigRulesSynced` | The rules are where detection runs |

## How the heartbeat works

```mermaid
sequenceDiagram
  participant L as Operator (leader)
  participant A as kube-apiserver
  participant F as Falco / Sysdig
  participant R as Alert receiver (any replica)
  L->>A: GET .../configmaps/decoy-heartbeat-<nonce><br/>as decoy-heartbeat (403)
  A->>F: audit event
  F->>R: "Decoy Kubernetes Credential Used"
  R->>R: nonce recorded (decoy-heartbeat ConfigMap)<br/>not an incident
  L->>L: nonce seen within timeout?
  L->>L: DetectionVerified on every policy
```

1. The leader makes an API request as its own decoy identity,
   `decoy-heartbeat`, with a unique nonce in the path. The identity has no
   permissions, so the request is refused, but it is audited.
2. The request goes through the same pipeline as a real attack: audit log,
   Falco and its plugins (or Sysdig), the same rule, the alert delivery,
   the receiver.
3. Whichever replica receives the alert records the nonce. It is not
   treated as an incident, and no notification or quarantine follows.
4. If every nonce comes back within `--heartbeat-timeout`, the result is
   True with the slowest round trip:
   *"a test use of a decoy credential was detected end to end through all
   9 API servers, the slowest in 510ms"*. If not, False with what to check.

## Every API server, separately

Each API server instance writes its own audit log, and a load balancer
spreads requests across them. A single heartbeat could pass while one
instance's log goes unwatched, so decoy use that happened to land there
would go unseen.

So the heartbeat is sent to **each instance directly**:

- every kube-apiserver (the `kubernetes` Service's endpoints);
- on OpenShift, every openshift-apiserver and oauth-apiserver pod, with a
  request to their own APIs (projects, OAuth clients). They log to separate
  files.

`DetectionVerified` is True only if all of them came back. Otherwise the
message names the ones that didn't:

*"a test use of a decoy credential was not detected within 1m0s through 1
of 9 API servers: kube-apiserver 10.0.0.7:6443. Decoy use there would go
unnoticed: check that Falco and the audit forwarder run on that node and
read its audit log"*

`decoy_detection_heartbeat_target_success{target}` shows each instance.

```text
--heartbeat-interval=5m    # 0 disables
--heartbeat-timeout=1m
```

`decoy-heartbeat` must be in `decoy-allowed-identities` (the default
install includes it).

## What it catches

Tested by breaking the pipeline:

| Failure | Result |
|---|---|
| Another ruleset loaded first, shadowing the decoy rule (`rule_matching: first`) | False within 25s; True again 11s after removing it |
| A wrong CA, so Falco can't deliver alerts over TLS | False within 30s; Falco logged *"SSL peer certificate ... was not OK"* |
| Falco removed from one of three control-plane nodes | False, naming that node's kube-apiserver; True again once Falco is back |

By the same mechanism it also covers these, which were not deliberately
tested: Falco not running, a missing plugin, a crashed or misconfigured
receiver, a wrong receiver token, and broken audit forwarding. Any of these
stops the nonce coming back.

## Alerting on it

- **`DecoyDetectionBroken`** (critical) fires when
  `max(decoy_detection_heartbeat_success) == 0` for 10 minutes.
- **`DecoyDetectionHeartbeatMissing`** fires when no replica reports a
  heartbeat at all, for example because no leader is running.

The heartbeat metrics exist only on the replica running heartbeats. Other
replicas export nothing, rather than a 0 that would read as "broken". See
[Monitoring](monitoring.md).

## Related

- [Conditions reference](../reference/conditions.md)
- [Troubleshooting a failed heartbeat](../troubleshooting.md#detectionverified-is-false)
