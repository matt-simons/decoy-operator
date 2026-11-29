# Sysdig Secure integration

With Sysdig Secure as your runtime detector, the operator:

1. **keeps the decoy rules in Sysdig**, updating them as decoys change;
2. **receives Sysdig's runtime policy events**, so they get the same
   [attribution](attribution.md), [incidents](incidents.md),
   notifications and [quarantine](quarantine.md) as Falco alerts.

!!! warning "Not yet tested against a live Sysdig tenant"
    The API calls follow Sysdig's own Terraform provider
    (`sysdiglabs/terraform-provider-sysdig`). The event format follows
    Sysdig's documentation, which has no complete example payload. Check
    both on first use.

## Enable

```bash
oc -n decoy-system create secret generic decoy-sysdig --from-literal=api-token=<Secure API token>
```

Add the component to your install (`config/openshift/kustomization.yaml`):

```yaml
components:
- ../monitoring
- ../sysdig
```

It adds `--sysdig-url` (set your region, for example
`https://eu1.app.sysdig.com`) and the intake Route.

## Rule sync

The operator creates and updates, through the Sysdig Secure API:

| Sysdig object | API | Content |
|---|---|---|
| Falco lists | `/api/secure/falco/lists` | Decoy users, Secret names and namespaces, mount paths |
| Falco macro | `/api/secure/falco/macros` | `decoy_open_read` |
| Falco rules | `/api/secure/rules` | The [three decoy rules](falco.md#rules) |

- **Tracking.** Lists and macros can't be looked up by name, so the IDs of
  the objects it creates are kept in the `decoy-sysdig-state` ConfigMap.
- **Updates.** These use the object's current `version`. An object deleted
  in Sysdig is recreated.
- **Change detection.** A sync is skipped when nothing changed, except once
  an hour, which repairs edits made in Sysdig.
- **Token rotation.** The token is read from the `decoy-sysdig` Secret on
  every sync, so it can be rotated without a restart.
- **Status.** Shown as `SysdigRulesSynced` on every ClusterBait.

!!! important "One manual step: add the rules to a runtime policy"
    Sysdig rules only fire once they are part of a runtime policy, and that
    API isn't wired up here. In Sysdig Secure, create a runtime policy
    once, containing **Decoy Kubernetes Credential Used**, **Decoy
    Kubernetes Secret Read** and **Decoy File Read In Container**.

The k8s-audit rules need Sysdig's Kubernetes audit integration enabled for
your cluster.

## Event intake

Configure **Integrations → Event Forwarding → Webhook** in Sysdig Secure:

| Setting | Value |
|---|---|
| Endpoint | `https://<decoy-sysdig-intake route host>/sysdig/` |
| Authentication | Bearer token: `oc -n decoy-system get secret decoy-sysdig-receiver-token -o jsonpath='{.data.token}' \| base64 -d` |
| Data | Runtime Policy Events |

- **The Route** exposes only `/sysdig/`, re-encrypts to the operator, and is
  restricted to an allow-list of source addresses
  (`haproxy.router.openshift.io/ip_whitelist`). **Replace the placeholder
  with Sysdig's published egress ranges for your region.**
- **Agent-local forwarding.** With Sysdig's agent forwarding events from
  inside the cluster instead, point it at
  `https://decoy-operator-webhook.decoy-system.svc/sysdig/` and drop the
  Route.
- **Its own token.** The intake token is separate from Falco's and the
  honey server's, so it can be rotated on its own.

What the intake accepts:

- a single event, a JSON array of events, or NDJSON;
- timestamps in seconds, milliseconds, microseconds or nanoseconds
  (detected by size), or RFC 3339;
- only events with `type: policy` and a decoy rule name in
  `content.ruleName`; anything else is ignored.

Falco fields come from `content.fields`. If the pod or namespace is
missing, they are taken from Sysdig's Kubernetes labels
(`kubernetes.pod.name`, `kubernetes.namespace.name`, `container.image.repo`).

The [heartbeat](heartbeat.md) works through Sysdig as well: its test use of
a decoy comes back as a Sysdig event.

## Related

- [Falco integration](falco.md): the rules themselves.
- [Command-line flags: `--sysdig-url`](../reference/flags.md).
