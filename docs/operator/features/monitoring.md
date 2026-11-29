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
| `DecoyNotReady` | warning | A ClusterBait or HoneyEndpoint has not been Ready for 15 minutes |
| `DecoyAlertsNotProgrammed` | warning | Falco has not loaded a bait's rules for 15 minutes |

A test fails the build if an alert references a metric the code doesn't
define.

## Grafana dashboards

Two sample dashboards are in `config/grafana/dashboards`:

| Dashboard | For | Shows |
|---|---|---|
| **decoy-operator / Overview** | Security teams | Whether detection works, decoys triggered, quarantined pods, capture failures, the self-test through each API server, bait conditions, notifications |
| **decoy-operator / Pipeline** | Platform teams | The operator's own health: self-test misses and latency, alert queue, incident recording, notifications, per-pod tokens, the pod injection webhook's latency and errors, evidence captures, reconciles, API requests, memory and CPU |

They query a Prometheus data source chosen in the dashboard, and the
operator's namespace (`decoy-system` by default). Queries select the
`service="decoy-operator-metrics"` label, which the ServiceMonitor in
`config/monitoring` gives every series.

**With the Grafana dashboard sidecar** (the Grafana Helm chart's
`sidecar.dashboards`), add the component: it creates a ConfigMap labelled
`grafana_dashboard: "1"`.

```yaml
components:
- ../monitoring
- ../grafana
```

**With the Grafana Operator** (v5), point a `GrafanaDashboard` at that
ConfigMap, once per dashboard:

```yaml
apiVersion: grafana.integreatly.org/v1beta1
kind: GrafanaDashboard
metadata:
  name: decoy-operator-overview
  namespace: decoy-system
spec:
  instanceSelector:
    matchLabels:
      dashboards: grafana          # your Grafana instance's labels
  folder: decoy-operator
  configMapRef:
    name: decoy-operator-dashboards
    key: decoy-operator-overview.json
```

**Otherwise**, import the JSON files in Grafana (*Dashboards → New →
Import*).

On OpenShift, the console has its own dashboards, but not these: use a
Grafana whose Prometheus data source is the cluster's Thanos Querier
(`https://thanos-querier.openshift-monitoring.svc:9091`), queried with
the token of a service account bound to the `cluster-monitoring-view`
cluster role.

!!! note "Samples"
    The dashboards are a starting point, tested on Grafana 12. Adapt the
    thresholds and layout to your environment. A test fails the build if a
    dashboard uses a metric that doesn't exist, or if a metric is on no
    dashboard.

## Metrics

See the [metrics reference](../reference/metrics.md) for the full list.

## Related

- [Detection self-test](heartbeat.md)
- [Conditions](../reference/conditions.md): the same health, on the
  resources.
