# Alert processing and bursts

An AI agent with a stolen decoy token can make dozens of API requests a
second, and each one is an alert. The alert receiver is built so a burst
cannot overwhelm the operator, the API server or Falco.

## Measured

On kind, with `make kind-load`:

| Burst | First version | Now |
|---|---|---|
| 500 alerts from one source | 59s, **47% failed**, p95 5.0s | about 1s, **0 failed**, p95 0.02s; all 500 recorded as merged counts |
| 300 alerts from 300 different sources | not tested | under 1s, 0 failed, 0 dropped |
| Three 45-second bursts across operator rollouts (about 1.57 million alerts) | 1 to 5 connections lost per rollout | one new TCP connection lost to kind's network; in the two runs checked for recording (about 1.07 million alerts), every accepted alert was recorded |

## How

```mermaid
flowchart LR
  A[Falco / Sysdig / honey server] -->|POST| H[Handler: check token,<br/>parse, 202 at once]
  H -->|repeat of known activity| M[Merge: count++]
  H -->|new activity| Q[(Bounded queue)]
  Q --> W[Workers: trace,<br/>quarantine, notify]
  W --> P[Pending incidents]
  M --> P
  P -->|every 2s, one write per bait| S[(status.incidents)]
```

- **Answer at once.** The handler checks the token, queues and returns 202
  in milliseconds. Falco's outputs share one queue and one worker, so a slow
  receiver would delay all of Falco's output.
- **Merge before work.** A repeat of known activity only increments a
  counter. Only new activity is traced ([incidents](../operator/features/incidents.md#merging)).
- **A bounded queue.** `--alert-queue-size` (1000) holds new incidents for
  `--alert-workers` (4). When it's full, the alert gets 503 and is counted
  (`decoy_alerts_dropped_total`, alert `DecoyAlertsDropped`). Nothing ever
  blocks.
- **Batched status writes.** Every 2s, each bait's new and updated
  incidents go out in one status update. The first version wrote per alert,
  and concurrent writes collided; that caused every one of its failures.
- **No reconcile storms.** Status-only changes don't trigger reconciles.
- **Cheap lookups.** Baits and Plants come from the informer cache; IP and node
  lookups are cached; the receiver has its own API rate limit
  (`--alert-api-qps`).

## Around the receiver

- **Falco** keeps one connection open (`keep_alive`) and has a bounded
  output queue (`--falco-outputs-queue-capacity`). See
  [Falco integration](../operator/features/falco.md#config).
- **The honey server** caps delayed responses at 64, rate-limits its logs
  per IP, and caps its report queue at 1000.
- **Notifications** use their own bounded queue, with retries.

## Test it

```bash
make kind-load                                # 500 from one source, 300 distinct
N1=10000 CONC=10 make kind-load               # bigger
ROLLOUT=1 DURATION=45 make kind-load          # across an operator restart
```

The load test fails on any error, timeout, or accepted alert that wasn't
recorded.
