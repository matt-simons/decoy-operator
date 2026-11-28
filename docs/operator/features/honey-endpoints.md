# Honey endpoints

A `HoneyEndpoint` adds decoy paths (`/.env`, `/.git/config`,
`/actuator/env`, ...) to the public host of a real application. Scanners and
AI agents fuzz hosts for exactly these files (T1595), and ARTEX was reported
exploiting credentials left in front-end bundles (T1552.001). A request for
a decoy path is recorded with the client's IP. The response carries canary
credentials, so using what was found raises a second alert wherever those
credentials are checked.

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: HoneyEndpoint
metadata:
  name: shop-web
spec:
  namespace: shop
  host: shop.apps.example.com
  name: static-content               # Ingress and Service name; keep it dull
  annotations:
    route.openshift.io/termination: edge
  tlsSecretName: shop-tls            # the app's certificate, so the decoys match it
  trustedProxyHops: 1                # 2 with a load balancer or CDN in front of the router
  credentialsSecretName: shop-canaries
  paths:
  - {path: /.env, preset: dotenv}
  - {path: /.git/config, preset: git-config}
  - {path: /actuator/env, preset: actuator-env}
  - path: /backup/db.sql
    contentType: application/sql
    delaySeconds: 5
    content: |
      -- PostgreSQL database dump
      INSERT INTO admin_users VALUES (1, 'ops@example.com', '{{ .Get "ADMIN_PASSWORD_HASH" }}');
```

Needs the honey server (`config/honey`, included in `config/openshift`) and
`--honey-namespace`.

## How routing works

In the application's namespace the operator creates:

| Object | Purpose |
|---|---|
| **Ingress** | One `Exact` path per decoy, for the application's host |
| **Service** | No selector |
| **EndpointSlices** | Point at the honey server pods; IPv4, plus IPv6 on dual-stack clusters |

On OpenShift the ingress-to-route controller turns each path into a Route.
The decoy paths are longer than the application's `/` Route, so the router
sends them to the honey server and everything else to the application.

- **Same namespace.** Routes sharing a host must be in one namespace, which
  is why the Ingress goes in the application's.
- **TLS.** `route.openshift.io/termination: edge` and `tlsSecretName` make
  the decoys present the same certificate as the real site.
- **Prefix matching.** Routes match paths by prefix, so `/.env.bak` also
  reaches the honey server. It answers 404 and still records the request.

## Content

| Preset | Content |
|---|---|
| `dotenv` | An application `.env` with database, Redis, mail and AWS credentials |
| `git-config` | `.git/config` with an HTTPS remote carrying a token |
| `actuator-env` | Spring Boot `/actuator/env` JSON with datasource and AWS settings |
| `aws-credentials` | `~/.aws/credentials`, sometimes with a second profile |

Or write `content` yourself as a Go template.

**Credentials.** `{{ .Get "KEY" }}` is filled from the Secret named in
`credentialsSecretName` (in `decoy-system`); use canary keys there.
Missing keys get plausible generated values that stay the same between
reconciles, such as `AKIA...` key IDs, `ghp_...` tokens and `db-xxxx.internal`
hosts.

**No fixed fingerprint.** Every preset has several variants, picked
deterministically per install: Laravel, Node or Django `.env`, different
branch names, regions, users and optional sections. A fixed layout would
let anyone who has seen this project's decoys recognise them everywhere.

**Tarpit.** `delaySeconds` holds a response back, up to 30s. At most 64
responses are delayed at once (`--max-delayed`); beyond that they go out
immediately, so a flood cannot tie up the server.

## The honey server

It faces the internet, so it is built to be expendable:

- runs in its own namespace (`decoy-honey`) with **no service-account
  token**, under the restricted SCC, with a read-only filesystem;
- its **NetworkPolicy** lets anyone in on port 8080, and lets it out only
  to DNS and the operator's receiver;
- reports hits with **its own token**, so a compromised honey server
  cannot post Falco alerts;
- verifies the operator's certificate against the service CA, and
  **re-reads the CA bundle when it rotates**;
- limits its logging per client IP, so a scanner can't flood the logs.

## Client IP

The honey server takes the client from `X-Forwarded-For`, counting
`trustedProxyHops` entries from the end:

| Setup | `trustedProxyHops` |
|---|---|
| OpenShift router only | `1` (default) |
| Load balancer or CDN in front of the router | `2` |

Entries further left are supplied by the client and can be forged.

## What happens on a hit

- An **incident** is recorded on the HoneyEndpoint, with client IP, path
  and user agent ([incidents](incidents.md)). Repeats from one source
  within 5 minutes are merged.
- A **`DecoyHoneyPathHit`** Warning Event goes on the Ingress.
- If the client is a pod, for example SSRF from a compromised workload, the
  incident names it ([attribution](attribution.md)).
- **Never quarantine.** The reports come from an internet-facing component
  and must be assumed forgeable.

## Visibility

Anyone who can read Ingresses or EndpointSlices in the application's
namespace can see the decoy paths and where they lead.

## Related

- [API reference: HoneyEndpoint](../reference/api.md#honeyendpoint)
