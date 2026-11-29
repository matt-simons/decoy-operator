# Operator guide

For platform and security teams **running** decoy-operator.

## Start here

1. [Install on OpenShift](install.md): requirements, install, connecting
   Falco or Sysdig, first decoys.
2. [Features](features/index.md): one page per feature. What it does, how
   to configure it, what it protects against, and its limits.
3. [Security model](security.md): what the operator can do, how it's fenced
   in, and what it can't protect against. Read this before installing in
   production.
4. [Troubleshooting](troubleshooting.md): what to check when a condition is
   False or an alert fires.

## Features at a glance

| Feature | Page |
|---|---|
| Decoy service-account tokens and fake cloud keys | [Decoy credentials](features/decoy-credentials.md) |
| Decoys mounted into real workloads | [Pod injection](features/pod-injection.md) |
| Decoy web paths on application hosts | [Honey endpoints](features/honey-endpoints.md) |
| Rules and alert delivery with falco-operator | [Falco integration](features/falco.md) |
| Every API server's audit log into Falco | [Audit log forwarding](features/audit-forwarder.md) |
| Harvesting by listing Secrets | [Secret-list alert](features/secret-list.md) |
| Rule sync and event intake with Sysdig Secure | [Sysdig Secure integration](features/sysdig.md) |
| Proving detection works, continuously | [Detection self-test](features/heartbeat.md) |
| Which pod was compromised | [Alert attribution](features/attribution.md) |
| Incidents, Events, webhook and Slack | [Incidents and notifications](features/incidents.md) |
| Isolating the compromised pod | [Automatic quarantine](features/quarantine.md) |
| Forensic copy of the compromised pod | [Evidence capture](features/evidence-capture.md) |
| Metrics and alert rules | [Monitoring and alerting](features/monitoring.md) |

## Reference

- [API](reference/api.md): every `ClusterBait`, `Plant`, `ClusterPlant` and `HoneyEndpoint` field,
  generated from the CRDs.
- [Command-line flags](reference/flags.md): generated from the binary.
- [Metrics](reference/metrics.md)
- [Conditions](reference/conditions.md)

## Day 2

- [Sizing and tuning](tuning.md)
- [Upgrading](upgrading.md)
- [Troubleshooting](troubleshooting.md)
