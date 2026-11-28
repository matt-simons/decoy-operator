# Monitoring and alerting

The operator exports Prometheus metrics. The `config/monitoring` component
(included in `config/openshift`) wires them into OpenShift user-workload
monitoring, with alert rules.

## The metrics endpoint

- HTTPS on `:8443`, with a service-ca certificate (`--metrics-cert-dir`).
- **Authenticated and authorised.** Metrics reveal decoy activity, so the
  caller needs a token allowed to `GET /metrics` (role
  `decoy-operator-metrics-reader`):

| Caller | Result |
|---|---|
| Anonymous | 401 |
| Token without the role | 403 |
| Token with the role | 200 |

`config/monitoring` contains:
- the `decoy-operator-metrics` Service;
- a **ServiceMonitor** that verifies the certificate against the service CA
  and authenticates with a dedicated scraper token;
- the reader role, bound to `prometheus-user-workload`.

## Alert rules

| Alert | Severity | Fires when |
|---|---|---|
| `DecoyTriggered` | critical | A decoy alert arrived in the last 5 minutes |
| `DecoyDetectionBroken` | critical | The [heartbeat](heartbeat.md) has failed for 10 minutes: real decoy use would go unnoticed |
| `DecoyDetectionHeartbeatMissing` | warning | No replica has reported a heartbeat for 15 minutes |
| `DecoyAlertsDropped` | warning | The alert queue overflowed ([sizing and tuning](../tuning.md)) |
| `DecoyIncidentsNotRecorded` | warning | Incidents keep failing to be written to status |
| `DecoyPodsQuarantined` | warning | [Quarantined pods](quarantine.md) have waited more than a day for investigation |
| `DecoyEvidenceCaptureFailed` | warning | An [evidence capture](evidence-capture.md) failed in the last hour |
| `DecoyPolicyNotReady` | warning | A policy's decoys are not all in place for 15 minutes |
| `DecoyAlertsNotProgrammed` | warning | Falco has not loaded a policy's rules for 15 minutes |

A test fails the build if an alert references a metric the code doesn't
define.

## Metrics

See the [metrics reference](../reference/metrics.md) for the full list.

## Related

- [Detection self-test](heartbeat.md)
- [Conditions](../reference/conditions.md): the same health, on the
  resources.
