# Install on OpenShift

## Requirements

- **OpenShift 4.17 or later** (Kubernetes 1.30). The operator's guard
  policies are ValidatingAdmissionPolicies, and the pod-injection webhook
  uses match conditions.
- **Cluster-admin** to install.
- **A detection pipeline:** [Falco through falco-operator](features/falco.md),
  [Sysdig Secure](features/sysdig.md), or both.
- **User-workload monitoring**, optional, for
  [metrics and alerts](features/monitoring.md).

## 1. Build and push the image

```bash
make image IMG=quay.io/<org>/decoy-operator:v0.1.0 VERSION=0.1.0
podman push quay.io/<org>/decoy-operator:v0.1.0
```

Set that image in `config/openshift/kustomization.yaml` under `images:`.
See [Build and release](../developer/build.md) for the signed images CI
produces.

## 2. Install

```bash
oc apply -k config/openshift
```

This installs:

| Component | Namespace | What |
|---|---|---|
| Operator | `decoy-system` | Controllers, pod-injection webhook, alert receiver; 2 replicas, PodDisruptionBudget |
| Honey server | `decoy-honey` | Answers [honey endpoints](features/honey-endpoints.md) |
| CRDs | cluster | `ClusterBait`, `Plant`, `ClusterPlant`, `HoneyEndpoint`, `EvidenceCapture` |
| Roles | cluster | `decoy-bait-editor` for security, `decoy-plant-editor` for application teams ([who can do what](features/decoy-credentials.md#who-can-do-what)) |
| Admission policies | cluster | The [operator's guard rails](security.md#admission-policies) |
| Monitoring | `decoy-system` | ServiceMonitor, PrometheusRule ([details](features/monitoring.md)) |

service-ca issues every certificate automatically: the webhook, the metrics
endpoint, and the CA bundles that clients verify against.

## 3. Allow the decoy identities

Only identities in this admin-owned allow-list can get decoy tokens. The
operator itself cannot edit it:

```bash
oc -n decoy-system edit configmap decoy-allowed-identities
```

```yaml
data:
  allowedServiceAccounts: "argocd-deployer,decoy-heartbeat"  # every decoy SA name, plus the heartbeat
  operatorNamespaces: "decoy-system,decoy-honey,falco-audit,falco"
  allowedNamespaces: ""   # optional: confine the operator's writes to these namespaces
```

## 4. Connect detection

=== "falco-operator"

    Add the operator flags to `config/openshift/deployment-patch.yaml`:

    ```yaml
    - --falco-audit-namespace=falco-audit
    - --falco-syscall-namespace=falco
    ```

    In each Falco CR, mount the `decoy-ca` ConfigMap at `/etc/decoy-ca`
    (see [Falco integration](features/falco.md#tls)). The audit Falco runs
    on the control-plane nodes with the [audit forwarder](features/audit-forwarder.md),
    which feeds it every API server's audit log; that page has a complete
    example.

=== "Sysdig Secure"

    ```bash
    oc -n decoy-system create secret generic decoy-sysdig --from-literal=api-token=<Secure API token>
    ```

    Add `../sysdig` to `components:` in `config/openshift/kustomization.yaml`.
    Then follow [Sysdig Secure integration](features/sysdig.md) to
    forward events and add the rules to a runtime policy.

## 5. Optional: notifications

```bash
oc -n decoy-system create secret generic decoy-notifications \
  --from-literal=webhook-url=https://siem.example.com/hooks/decoy \
  --from-literal=slack-webhook-url=https://hooks.slack.com/services/...
```

See [Incidents and notifications](features/incidents.md).

## 6. Place decoys

```bash
oc apply -f config/samples/baits.yaml
oc apply -f config/samples/honeyendpoints.yaml
oc get clusterbaits,clusterplants,honeyendpoints
```

The sample is a [ClusterBait and a ClusterPlant](features/decoy-credentials.md):
a decoy deployer identity, mounted into the frontend pods of
`team-payments` and every namespace labelled `environment=production`.

A healthy bait shows these [conditions](reference/conditions.md):

```console
$ oc get clusterbait argocd-deployer -o jsonpath='{range .status.conditions[*]}{.type}={.status}{"\n"}{end}'
Ready=True
AlertsProgrammed=True
DetectionVerified=True
```

`DetectionVerified` appears after the first [heartbeat](features/heartbeat.md),
within `--heartbeat-interval` (5 minutes by default).

## 7. Verify on your cluster

Run the OpenShift test kit:

```bash
make openshift-e2e IMG=quay.io/<org>/decoy-operator:v0.1.0
```

It checks the parts that depend on OpenShift: service-ca, the
restricted-v2 SCC, AdminNetworkPolicy quarantine, Route conversion, and
whether attribution is exact on your network. See
[Testing and CI](../developer/testing.md#openshift-test-kit).

## Uninstall

```bash
make undeploy
```

This deletes the plants, baits and endpoints first, so the operator removes
its decoys, then the install.
