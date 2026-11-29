# Features

Each feature has its own page. This table shows what each one does and
what it needs.

| Feature | What it does | Needs |
|---|---|---|
| [Baits and plants](decoy-credentials.md) | Decoy credentials (service-account tokens, keys you supply) and where copies go | `ClusterBait`, `Plant`, `ClusterPlant` |
| [Pod injection](pod-injection.md) | Mounts decoys read-only into new pods | `--enable-pod-injection` (in `config/injection`) |
| [Honey endpoints](honey-endpoints.md) | Decoy paths on application hosts, served by an isolated honey server | `HoneyEndpoint`, `--honey-namespace`, `config/honey` |
| [Audit log forwarding](audit-forwarder.md) | Feeds every API server's audit log (OpenShift's three per node) to Falco | Falco on the control-plane nodes |
| [Secret-list alert](secret-list.md) | Alerts when Secrets are listed in a decoy namespace, the usual way credentials are harvested | On by default |
| [Falco integration](falco.md) | Rules and alert delivery through falco-operator | `--falco-audit-namespace` and/or `--falco-syscall-namespace` |
| [Sysdig Secure integration](sysdig.md) | Rule sync and runtime-event intake | `--sysdig-url`, `config/sysdig` |
| [Detection self-test](heartbeat.md) | Proves end to end that alerts still work; checks decoy tokens | `--alert-receiver` (on by default in `config/openshift`) |
| [Alert attribution](attribution.md) | Traces each alert to a pod, container and image | `--alert-receiver` |
| [Incidents and notifications](incidents.md) | Merged incidents, Events, webhook and Slack notifications | `--alert-receiver`; `decoy-notifications` Secret |
| [Automatic quarantine](quarantine.md) | Isolates and replaces the compromised pod | `response.quarantine` in a `ClusterBait` |
| [Evidence capture](evidence-capture.md) | Copies the attacker's files, processes and dropped executables to S3, with a tamper-evident hash | `response.capture`; `config/collector`; a bucket |
| [Monitoring and alerting](monitoring.md) | Authenticated metrics, ServiceMonitor, alert rules | `config/monitoring` |

Features build on each other, but each can be used without the next:

- [Decoy credentials](decoy-credentials.md) with [Falco](falco.md) or
  [Sysdig](sysdig.md) rules already gives you alerts.
- The [alert receiver](attribution.md) adds attribution, incidents and
  notifications.
- [Quarantine](quarantine.md) adds an automatic response, and
  [evidence capture](evidence-capture.md) keeps what the attacker left.
