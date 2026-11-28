# Project status

decoy-operator is **pre-release**. The API is `v1alpha1` and may change.

## Verified

On kind (Kubernetes 1.37, three control-plane nodes, falco-operator 0.5.0,
Falco with k8saudit fed by the audit forwarder):

- the end-to-end suite, 40 checks: decoy placement, a simulated exploited
  pod, per-pod tokens (a stolen token used from outside the cluster names
  and quarantines the pod it was taken from), attribution, quarantine
  isolation, evidence capture (implant and deleted executable recovered,
  SHA-256 verified, write-only credentials can't read), the Secret-list
  alert without kubelet false alarms, decoy use in a second audit log, the
  heartbeat through every API server (and naming one left unwatched),
  honey paths;
- load: bursts with no lost alerts, including across an operator rollout;
- the heartbeat detects rule shadowing and a wrong CA;
- TLS verification is enforced on alert delivery;
- the metrics endpoint answers 401, 403 or 200 as authorization requires.

Also:

- envtest on Kubernetes 1.30 and 1.37;
- `make check`: lint, staticcheck, race tests, consistency tests and
  render checks;
- govulncheck finds no reachable vulnerabilities in the binary. One
  vulnerability (GO-2026-6094, cel-go) is in a dependency of the Kubernetes
  libraries, in code the binary doesn't call.

## Not yet verified

| What | Why it matters | How to verify |
|---|---|---|
| OpenShift | service-ca, SCCs, OVN-Kubernetes source IPs, Routes | [OpenShift test kit](developer/testing.md#openshift-test-kit) |
| A live Sysdig Secure tenant | API paths and event format come from documentation | Connect a tenant; check `AlertsProgrammed` and the heartbeat |
| A Falco syscall sensor | The file-read rules have only been rendered, not run | Deploy the syscall Falco from `hack/kind/falco-syscall.yaml` |
| GitHub Actions | The workflows haven't run | Push the repository |
| The audit forwarder on OpenShift | Log paths, SCC and SELinux (`spc_t`) for reading `/var/log/*-apiserver` were tested only on kind | Deploy the Falco from [Audit log forwarding](operator/features/audit-forwarder.md); `DetectionVerified` must name all 9 API servers |
| The heartbeat to openshift-apiserver and oauth-apiserver | Direct requests to their pods, verified with the service CA, were tested only with fake endpoints | Same: `DetectionVerified` on OpenShift |
| Evidence capture on OpenShift | The collector's SCC, SELinux (`spc_t`) and CRI-O paths were tested only on kind (containerd) | Install `config/collector` and `collector-openshift` on a test cluster and run the OpenShift test kit |
| AWS S3 with KMS, Object Lock, STS roles | Tested against SeaweedFS only | Point the collector at a test bucket |

## Known upstream issue

The Falco k8saudit plugin's `ka.sourceips` field reads the wrong part of
the audit event. The operator works around it with the json plugin. See
[k8saudit `ka.sourceips` bug](background/k8saudit-sourceips-bug.md).
