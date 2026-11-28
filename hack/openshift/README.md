# OpenShift test kit

`make openshift-e2e IMG=<image>` runs `e2e.sh` against the cluster `oc` is
logged in to. It checks what kind cannot:

- service-ca issues the webhook, metrics and CA-bundle certificates;
- the operator and honey server run under the restricted-v2 SCC;
- **whether OVN-Kubernetes keeps a pod's IP on its requests to the API
  server.** If it does, attribution is exact (`pod-ip`) and quarantine works
  with `includeInferred: false`. If it doesn't, the script says so; set
  `includeInferred: true`.
- AdminNetworkPolicy quarantine isolates the pod;
- the Ingress-to-Route conversion of honey paths, served over edge TLS;
- the detection pipeline end to end, through the heartbeat
  (`DetectionVerified`).

Prerequisites:

- OpenShift 4.17+;
- cluster-admin;
- an operator image the cluster can pull;
- a detection pipeline:
  - **falco-operator:** a Falco instance with the k8saudit plugin on the
    control-plane nodes, fed by the audit forwarder from all three audit
    logs (kube-apiserver, openshift-apiserver, oauth-apiserver), as in
    docs/operator/features/audit-forwarder.md; run the operator with
    `--falco-audit-namespace`. The heartbeat then checks every API server
    instance.
  - **or Sysdig Secure:** the `config/sysdig` component, with the rules
    added to a runtime policy and Runtime Policy Events forwarded to the
    receiver.

The script creates and removes the namespace `decoy-e2e` (`KEEP=1` keeps it).
It has not been run yet: it was written without an OpenShift cluster, so
expect to adjust it on the first run.
