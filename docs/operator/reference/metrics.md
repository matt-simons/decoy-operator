# Metrics

Served on `:8443` (HTTPS, authenticated; see [Monitoring](../features/monitoring.md)).
Standard controller-runtime metrics (reconcile counts, workqueue depth,
REST client latencies) are exported as well.

## Detection health

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `decoy_detection_heartbeat_success` | gauge | | 1 if the last [heartbeat](../features/heartbeat.md) came back, 0 if not. Exported only by the replica running heartbeats. |
| `decoy_detection_heartbeat_latency_seconds` | gauge | | Time from the heartbeat request to its alert reaching the operator |
| `decoy_detection_heartbeat_failures_total` | counter | | Heartbeats whose alert did not come back in time through at least one API server |
| `decoy_detection_heartbeat_target_success` | gauge | `target` (e.g. `kube-apiserver 10.0.0.3:6443`) | 1 if the last heartbeat through that API server instance was detected, else 0 |
| `decoy_policy_condition` | gauge | `policy`, `type` | 1 if the condition is True, else 0. `Ready` and `AlertsProgrammed` for policies; `Ready` for honey endpoints, as `policy="honeyendpoint/<name>"`. |

## Alerts and incidents

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `decoy_alerts_received_total` | counter | `source` (`falco`, `honey`) | Alerts accepted by the receiver (Sysdig events count as `falco`) |
| `decoy_alerts_merged_total` | counter | `source` | Alerts merged into an incident already being tracked |
| `decoy_alerts_dropped_total` | counter | `source` | Alerts dropped because the queue was full |
| `decoy_alert_queue_depth` | gauge | | New incidents waiting to be traced |
| `decoy_alert_trace_errors_total` | counter | | Incidents whose attribution failed (they are still recorded) |
| `decoy_incident_status_writes_total` | counter | | Status updates made to record incidents |
| `decoy_incident_flush_errors_total` | counter | | Failed attempts to record incidents (retried on the next flush) |
| `decoy_notifications_total` | counter | `sink` (`webhook`, `slack`, `all`), `result` (`sent`, `failed`, `dropped`) | Incident notifications |

## Response

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `decoy_quarantined_pods` | gauge | `policy` | Pods quarantined by the operator that still exist (all of them; the policy's status lists up to 100) |
| `decoy_perpod_tokens_total` | counter | `result` (`issued`, `failed`) | [Per-pod decoy tokens](../features/pod-injection.md#per-pod-tokens); `failed` means the pod got the shared bait |
| `decoy_perpod_records_dropped_total` | counter | `policy` | Records of per-pod tokens dropped because the policy's record was full (about 40,000 tokens). A dropped token still raises alerts, but can't name its pod once the pod is gone. |
| `decoy_evidence_captures_total` | counter | `phase` (`Succeeded`, `Failed`) | Finished [evidence captures](../features/evidence-capture.md) |
