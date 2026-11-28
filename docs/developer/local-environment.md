# Try it on kind

The repository includes a complete local environment: a
[kind](https://kind.sigs.k8s.io) cluster on podman or docker, laid out
like OpenShift, with three control-plane nodes and a worker. Each API
server writes its audit log to a file. On every control-plane node a Falco
(falco-operator, k8saudit and json plugins, no syscall driver) is fed by
the audit forwarder, which also follows a second log standing in for
OpenShift's openshift-apiserver. ingress-nginx stands in for the OpenShift
router, and SeaweedFS for an S3 bucket.

## Bring it up

```bash
make kind-up        # cluster, falco-operator 0.5.0, Falco (k8saudit + json), ingress-nginx, S3 store
make kind-deploy    # build the operator, load it, deploy it with the webhook, receiver, honey server and collector
```

On a cluster created before the S3 store existed: `make kind-s3`. The store
is SeaweedFS (`hack/kind/s3.yaml`) with a write-only `collector` and a
read-only `responder` identity, like a production bucket.

With docker instead of podman: `make kind-up kind-deploy CONTAINER_TOOL=docker`.

## Watch an attack get caught

```bash
make kind-e2e
```

It plays an intruder in a compromised pod and checks every step:

```text
decoys
  PASS policy Ready
  PASS Falco loaded the rules (AlertsProgrammed)
  PASS bait planted in selected namespace
pod injection
  PASS decoy kubeconfig mounted into shop/web-789647dc9b-9dk5s
  PASS Deployment unchanged (no GitOps drift)
  PASS the pod has its own decoy token (Secret argocd-deployer-kubeconfig-gcqfcnhq)
attacker activity in the pod
  PASS implant written, deleted executable running
exploited pod uses the planted credential
  PASS request refused (decoy has no permissions)
  PASS Falco raised: Critical Decoy Kubernetes credential used
  PASS traced to shop/web-789647dc9b-9dk5s by the token's ID (by source IP: shop/web-789647dc9b-9dk5s node-decoy-mount)
  PASS Warning event DecoyCredentialUsed on the pod
automatic quarantine
  PASS pod labelled quarantined: quarantined: NetworkPolicy, detached from ReplicaSet web-789647dc9b; evidence capture requested: web-789647dc9b-9dk5s-162ad1eb
  PASS pod released by its ReplicaSet
  PASS pod left running for forensics
  PASS Deployment started a clean replacement
  PASS egress blocked (pod cannot reach the API server)
  PASS Warning event DecoyQuarantined on the pod
evidence capture
  PASS capture web-789647dc9b-9dk5s-162ad1eb: s3://evidence/kind-decoy/shop/web-789647dc9b-9dk5s/web-789647dc9b-9dk5s-162ad1eb-20261128T193908Z.tar.gz (526791 bytes, 13 files)
  PASS incident records the capture
  PASS archive downloaded, SHA-256 98b6088602253b99... verified
  PASS implant in the archive: curl/rootfs/home/curl_user/.implant
  PASS deleted executable recovered: curl/exe/20956
  PASS the collector's credentials can't read evidence
  PASS Event EvidenceCaptured
stolen token used outside the cluster
  PASS stolen token used from outside the cluster (HTTP 403)
  PASS incident: used outside the cluster, leaked from shop/api-85b57888b-b5rjq
  PASS the pod it was stolen from is quarantined
  PASS Warning event DecoyCredentialLeaked on shop/api-85b57888b-b5rjq
Secrets listed in a decoy namespace
  PASS Secret-list alert for system:serviceaccount:shop:default (host-network)
  PASS nothing quarantined on an inferred guess
  PASS no false alarms from kubelets mounting the decoys
every audit log is watched
  PASS decoy use in a second audit log detected (get /apis/project.openshift.io/.../e2e-2287720723)
heartbeat through every API server
  PASS DetectionVerified through all 3 API servers
  PASS Falco removed from decoy-control-plane3: DetectionVerified False, naming kube-apiserver 10.89.0.7
  PASS Falco back on decoy-control-plane3: DetectionVerified True again
honey paths
  PASS HoneyEndpoint Ready
  PASS /.env served with canary credentials
  PASS / still served by the real application
  PASS hit recorded and traced to scanner/scanner (10.244.3.40)
  PASS Warning event DecoyHoneyPathHit on the Ingress
```

!!! note "Attribution on kind"
    kind's network translates pod traffic to the API server to the node's
    address, so the trace above is the inferred `node-decoy-mount`. The
    e2e script sets `includeInferred: true` to quarantine anyway. See
    [Alert attribution](../operator/features/attribution.md).

## Stress it

```bash
make kind-load               # 500 alerts from one source, 300 from distinct sources
ROLLOUT=1 make kind-load     # 45s of alerts while the operator restarts
```

## Limits of the local environment

- **Syscall detection can't run.** Rootless podman can't load Falco's eBPF
  probe, so the [file-read rule](../operator/features/falco.md#rules) isn't
  exercised here.
- **No OpenShift pieces.** There's no service-ca (a script issues the
  certificates), no AdminNetworkPolicy (quarantine falls back to
  NetworkPolicy), and no Routes.
- **ingress-nginx is test-only.** It was retired upstream in March 2026.

```bash
make kind-down
```
