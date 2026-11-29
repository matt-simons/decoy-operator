# Incidents and notifications

Every decoy alert becomes an **incident**, recorded where responders will
look: in the resource's status, as a Kubernetes Event, in the operator's
log, and in your notification channels.

## Incidents

Incidents are recorded in `status.incidents` of the `ClusterBait` whose copy
was touched (credential, Secret and file alerts) or the `HoneyEndpoint` (honey hits), newest first. The
latest 20 are kept.

```yaml
status:
  incidents:
  - id: 3f9a1c2e7b4d
    rule: Decoy Kubernetes Credential Used
    time: "2026-11-28T12:11:25Z"          # first alert
    lastSeen: "2026-11-28T12:11:58Z"      # latest merged alert
    count: 417                            # alerts merged into this incident
    namespace: shop                       # where the decoy was
    pod: shop/web-789647dc9b-mjfp6
    container: web
    image: quay.io/example/web:2.3
    attribution: pod-ip
    decoyMounted: true
    leakedFrom: shop/web-789647dc9b-mjfp6   # the pod a per-pod token was issued to
    sourceIP: 10.128.2.41
    user: system:serviceaccount:shop:argocd-deployer
    detail: list /api/v1/namespaces/shop/secrets
    response: 'quarantined: AdminNetworkPolicy, detached from ReplicaSet web-789647dc9b'
```

See the [field reference](../reference/api.md#clusterbait-status).

### Merging

An agent hammering the API with one stolen token produces hundreds of
alerts a second. Repeats of **the same activity** within the merge window
become one incident, with `count` and `lastSeen`:

| Alert | "Same activity" means | Window |
|---|---|---|
| Credential used | same rule, decoy identity, source IP | `--alert-merge-window` (60s) |
| Secret read | same rule, reader, Secret, source IP | `--alert-merge-window` |
| Secrets listed | same rule, user, namespace, source IP | `--alert-merge-window` |
| File read | same pod | `--alert-merge-window` |
| Honey hit | same HoneyEndpoint, client IP | 5 minutes |

Only the first alert is traced, quarantined and notified. Repeats cost a
counter increment. A new window starts a new incident.

## Events

Warning Events (`events.k8s.io`) appear in `oc describe` and in
event-based alerting:

| Reason | On | When |
|---|---|---|
| `DecoyCredentialUsed` | the pod | A decoy token was used |
| `DecoySecretRead` | the pod | A decoy Secret was read |
| `DecoyFileRead` | the pod | A mounted decoy was read |
| `DecoySecretsListed` | the pod | Secrets were listed in a decoy namespace |
| `DecoyCredentialLeaked` | the pod a per-pod token was taken from | Its token was used somewhere else |
| `DecoyQuarantined` | the pod | The pod was [quarantined](quarantine.md) |
| `DecoyHoneyPathHit` | the Ingress | A decoy path was requested |
| the same reasons | the ClusterBait | The bait's own summary |

```text
Warning  DecoyCredentialUsed  pod/web-789647dc9b-mjfp6  Decoy Kubernetes Credential Used: list /api/v1/namespaces/shop/secrets from 10.128.2.41. This pod is likely compromised.
```

Kubernetes keeps Events for about an hour; incidents and notifications
outlast them.

## Log

Every alert, merged or not, is logged as one JSON line for your SIEM:

```json
{"level":"info","logger":"alerts","msg":"decoy triggered","rule":"Decoy Kubernetes Credential Used","decoyNamespace":"shop","pod":"shop/web-789647dc9b-mjfp6","attribution":"pod-ip","decoyMounted":true,"sourceIP":"10.128.2.41","user":"system:serviceaccount:shop:argocd-deployer","detail":"list /api/v1/namespaces/shop/secrets","response":"quarantined: ..."}
```

## Notifications

Each **new incident** is sent to the destinations in the `decoy-notifications`
Secret:

```bash
oc -n decoy-system create secret generic decoy-notifications \
  --from-literal=webhook-url=https://siem.example.com/hooks/decoy \
  --from-literal=slack-webhook-url=https://hooks.slack.com/services/...
```

Webhook URLs are credentials, so they live in a Secret. It is re-read every
minute.

=== "Generic webhook"

    ```json
    {
      "type": "decoy.incident",
      "cluster": "prod-1",
      "targets": ["ClusterBait/argocd-deployer"],
      "incident": { "rule": "Decoy Kubernetes Credential Used", "pod": "shop/web-7d9", "...": "..." }
    }
    ```

=== "Slack"

    > :rotating_light: **Decoy Kubernetes Credential Used** on prod-1
    > Traced to `shop/web-7d9` (pod-ip), image `quay.io/example/web:2.3`
    > Source IP 10.128.2.41, user `system:serviceaccount:shop:argocd-deployer`
    > list /api/v1/namespaces/shop/secrets
    > Response: quarantined: AdminNetworkPolicy, detached from ReplicaSet web-7d9

**Delivery:**
- One notification per incident, not per repeat.
- Retries with exponential backoff (5 attempts from 1s).
- `--cluster-name` labels the messages.
- Outcomes are counted in the `decoy_notifications_total{sink,result}`
  metric.

## Related

- [Alert attribution](attribution.md)
- [Sizing and tuning](../tuning.md): alert queue and rate settings.
