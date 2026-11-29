# Sizing and tuning

The defaults handle an attacker hammering a stolen decoy token: repeats of
the same activity are merged into one incident, and in testing, bursts of
hundreds of alerts a second were recorded without loss. Most clusters need
no tuning.

## When to tune

Watch the `DecoyAlertsDropped` alert (from `config/monitoring`). It fires
when alerts arrive faster than the operator can trace new incidents.

| Flag | Default | Raise it when |
|---|---|---|
| `--alert-queue-size` | `1000` | `decoy_alerts_dropped_total` rises during short bursts |
| `--alert-workers` | `4` | `decoy_alerts_dropped_total` rises during sustained activity |
| `--alert-api-qps` | `20` | Tracing is slow on large clusters (many pods per node) |
| `--kube-api-qps` | `50` | You have many baits, Plants or namespaces and reconciling lags |
| `--falco-outputs-queue-capacity` | `10000` | Falco logs *"Outputs queue out of memory"* |

Every flag is in the [flag reference](reference/flags.md).

## Availability

- **Two replicas and a PodDisruptionBudget.** One replica keeps serving
  pod injection and alerts through node drains and upgrades.
- **Upgrades and restarts lose no alerts.** Allow the default
  `terminationGracePeriodSeconds` of 60.
- **Certificates rotate without restarts.** The operator and the honey
  server pick up new certificates as service-ca rotates them.
- **Decoys are re-checked every 10 minutes**, and a deleted bait is put
  back.

## Backup and restore

The operator records what it placed in each resource's status, with a
copy elsewhere: an inventory ConfigMap in `decoy-system` for a ClusterBait's
identities and a HoneyEndpoint (`decoy-inventory-<bait>`,
`decoy-inventory-honey-<endpoint>`), and the
`decoy.mattsimons.dev/objects` annotation on each Plant.

Back up and restore these ConfigMaps together with the `ClusterBait`,
`Plant`, `ClusterPlant` and `HoneyEndpoint` resources. Backup tools often drop `status`; without the
inventory, the operator can't tell its own decoys from other objects,
reports them as conflicts and won't manage or remove them.
