# Testing

Five layers. Each catches what the one before can't.

| Layer | Command | Needs | Catches |
|---|---|---|---|
| Unit | `make test` / `make test-race` | Go | Logic: attribution, merging, quarantine decisions, rule rendering, honey templating, lifecycle |
| Manifest consistency | part of `make test` | Go | Code and YAML disagreeing |
| envtest | `make envtest` | `setup-envtest` (downloaded) | What only a real API server does: CRD validation and pruning, CEL in the admission policies, RBAC |
| Render check | `make render-check` | kustomize (in kubectl) | Every install and component combination renders |
| kind end to end | `make kind-e2e`, `make kind-load` | kind, podman or docker | The real pipeline: three API servers' audit logs, the forwarder, Falco, falco-operator, ingress-nginx, network policy, object storage |
| OpenShift | `make openshift-e2e` | an OpenShift cluster | What only OpenShift has: service-ca, SCCs, OVN-Kubernetes, Routes |

`make check` runs everything except kind and OpenShift.

## Unit tests

Next to the code, as `*_test.go`, using controller-runtime's fake client.
Run them with the race detector before sending a change: the receiver,
processor and lifecycle are concurrent.

## Manifest consistency

`test/manifests/consistency_test.go` reads `config/` and checks it against
the code:

- every metric used in the `PrometheusRule` exists;
- the admission policies name the operator's real service account;
- the platform namespaces agree between `internal/platform`, the webhook
  and the policies;
- the allow-list covers the operator's own identities and namespaces.

When you add a metric, a platform namespace, or an identity, these tests
tell you which YAML to update.

## envtest

```bash
make envtest                                 # 1.30.x and 1.37.x
make envtest ENVTEST_VERSIONS=1.33.x         # one version
```

`test/envtest` (build tag `envtest`) starts a real kube-apiserver and etcd,
installs the CRDs and admission policies, and tests what fake clients
can't: field validation, pruning of unknown fields, every
ValidatingAdmissionPolicy's CEL (including the collector's node binding, using an
impersonated token with a node name), the EvidenceCapture immutability
rules, and the RBAC in `config/rbac`. Run it
against the oldest and newest supported Kubernetes.

## kind end to end

```bash
make kind-up kind-deploy
make kind-e2e      # 40 checks
make kind-load     # bursts; fails on errors, timeouts or lost alerts
ROLLOUT=1 DURATION=45 N2=50 make kind-load   # the same, across an operator rollout
```

`hack/kind/e2e.sh` plants decoys and plays the attacker, checking:

- an exploited pod using its injected, per-pod token: detection, the
  token's ID naming the pod, quarantine, evidence capture (the archive
  downloaded with a read-only identity, its SHA-256 verified, the implant
  and a deleted executable found in it);
- a token copied out of a second pod and used from the host: the pod it
  was taken from is named and quarantined;
- a Secret list with a pod's own identity: recorded, nothing quarantined,
  no false alarms from kubelets;
- decoy use written to a second audit log (the openshift-apiserver
  stand-in) on one control-plane node;
- the heartbeat through all three API servers, going False and naming the
  node when Falco is removed from it, and True again when it's back;
- honey paths. See [Local environment](local-environment.md) for
the stack and how to poke at it by hand.

!!! note "Writing checks"
    Use the script's `has` helper rather than `| grep -q`: under
    `set -o pipefail`, `grep -q` exiting early makes the writer fail with
    SIGPIPE, which shows up as a flaky check.

## OpenShift test kit

```bash
oc login ...
make openshift-e2e IMG=<image the cluster can pull>
```

`hack/openshift/e2e.sh` checks what kind can't:

- service-ca issues the webhook, metrics and CA-bundle certificates;
- the operator and honey server run under the restricted-v2 SCC;
- whether OVN-Kubernetes keeps a pod's IP on its requests to the API
  server (exact `pod-ip` attribution) or not (set `includeInferred`);
- AdminNetworkPolicy quarantine isolates the pod;
- honey-path Ingresses become Routes and are served over edge TLS;
- detection end to end, via `DetectionVerified`.

It needs OpenShift 4.17+, cluster-admin, and a detection pipeline (Falco
with k8saudit reading the audit log, or Sysdig with forwarding). It
creates and removes the namespace `decoy-e2e`; `KEEP=1` keeps it.

!!! warning "Not run yet"
    The kit was written without access to an OpenShift cluster. Expect to
    adjust it on the first run.

## Testing that a test can fail

When you add a check, break the thing it checks once and see it fail.
Several early checks here passed for the wrong reason: a "broken" Falco
that the CRD rejected outright, or a Service change that didn't affect the
already-open connection.
