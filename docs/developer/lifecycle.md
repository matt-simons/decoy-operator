# Startup, shutdown and recovery

The operator manages its own lifecycle: it is only ready when it can do its
job, it doesn't lose work when it stops, and it recovers what it owns if its
records are lost. There is no `preStop` hook.

## Readiness

A replica reports ready only when all of these hold:

| Check | Why |
|---|---|
| The webhook server is listening | It serves pod injection and the alert receivers |
| Informer caches are synced, **on every replica** | The pod-injection webhook reads baits and Plants from the cache. Without this, a replica that isn't the leader would create the cache on its first request, which could exceed the webhook's 3s timeout and let the pod through without decoys. |
| The alert processor is running | Alerts can be accepted |

## Shutdown

On SIGTERM:

1. **Go not-ready at once.**
2. **Send `Connection: close`** with every response, so Falco and the API
   server reconnect to another replica on their next request.
3. **Keep serving until traffic stops.** That's no request for
   `--shutdown-quiet` (1s), after at least `--shutdown-min-drain` (2s) and
   at most `--shutdown-max-drain` (20s). The minimum exists because a lack
   of traffic only means something once the endpoint change has reached
   every node.
4. **Stop the HTTP server gracefully**, finishing requests in flight.
5. **Finish queued alerts.** The processor refuses new ones (503), traces
   everything already queued, writes every incident, and logs
   `drainedFromQueue` and `unwrittenIncidents`.

`terminationGracePeriodSeconds` is 60. Two replicas and a
PodDisruptionBudget keep one serving through drains.

In the two test rollouts under load that were checked for recording (about
1.07 million alerts), every accepted alert was recorded.

## Ownership recovery

Decoys carry no owner references or labels, so the operator's record of
what it owns has to be kept somewhere else:

- in the resource's `status` (a ClusterBait's `identities`, a Plant's
  `objects`, a HoneyEndpoint's `placement`), with each object's UID;
- and again: in an **inventory ConfigMap** in `decoy-system` for a
  ClusterBait or HoneyEndpoint (`decoy-inventory-<bait>`,
  `decoy-inventory-honey-<endpoint>`), owned by the resource and removed
  with it; in the `decoy.mattsimons.dev/objects` annotation on a Plant.

If the status is lost, for example after a backup restore that drops it or
a `kubectl replace`, the operator recovers the record from the inventory.
It only trusts an inventory written for the same object UID. Without the
inventory, every decoy would become an unmanageable conflict; the tests
confirm both behaviours.

## Certificate rotation

| Component | How it handles a rotated certificate |
|---|---|
| Operator (webhook, receivers, metrics) | Reloads its serving certificate when it changes |
| Honey server | Re-reads the CA bundle when the mounted file changes. Verified on kind: a certificate rotated without restarting the honey pods, and the next hit was recorded. |
| Falco | Not verified. If Falco keeps a stale CA and delivery breaks, the [heartbeat](../operator/features/heartbeat.md) reports it |

## Scale

- Up to 4 baits, and 4 Plants, reconcile concurrently. One writer writes
  the shared rules, gathering changes for 2 seconds.
- Namespace events trigger reconciles only on creation, deletion and label
  changes.
- `--kube-api-qps` (50) sets the controller's API rate; the alert receiver
  has its own (`--alert-api-qps`).
- Every 10 minutes the operator checks decoys for drift, recreating deleted
  baits.
