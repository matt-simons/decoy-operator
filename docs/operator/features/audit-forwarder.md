# Audit log forwarding

A decoy credential can be used against any API server in the cluster, and
each API server writes its own audit log. On OpenShift every control-plane
node has three:

| API server | Serves | Audit log |
|---|---|---|
| kube-apiserver | Kubernetes APIs (pods, secrets, ...) | `/var/log/kube-apiserver/audit.log` |
| openshift-apiserver | OpenShift APIs (projects, routes, builds, image streams, ...) | `/var/log/openshift-apiserver/audit.log` |
| oauth-apiserver | OAuth tokens and clients | `/var/log/oauth-apiserver/audit.log` |

A decoy token used only against an OpenShift API, such as
`oc get projects`, appears only in the openshift-apiserver log. With three
control-plane nodes, that makes nine logs to watch.

The **audit forwarder** (`manager audit-forwarder`, from the operator's
image) runs beside Falco on each control-plane node. It follows that node's
audit logs and passes every event to Falco's k8saudit plugin.

!!! warning "Don't point the k8saudit plugin at the log file directly"
    Given a file path, the k8saudit plugin reads the file **once** and
    stops: events written after Falco starts are never seen. Its newer
    `file://` mode follows a file, but only one.

## What it does

- **Follows each log**, including a log that only appears later.
- **Survives log rotation and truncation** without losing what was written
  just before.
- **Resumes where it left off** after a container restart.
- **Never drops events while Falco is down.** It waits and retries from
  the same place.
- **Talks to the plugin over localhost only**, so nothing else in the
  cluster can post audit events to Falco.

## Setting it up on OpenShift

A Falco instance in its own namespace, running as a DaemonSet on the
control-plane nodes, with the forwarder as a second container:

```yaml
apiVersion: instance.falcosecurity.dev/v1alpha1
kind: Falco
metadata: {name: falco, namespace: falco-audit}
spec:
  type: DaemonSet
  podTemplateSpec:
    spec:
      nodeSelector:
        node-role.kubernetes.io/master: ""
      tolerations:
      - {key: node-role.kubernetes.io/master, operator: Exists, effect: NoSchedule}
      containers:
      - name: falco
        volumeMounts:
        - {name: decoy-ca, mountPath: /etc/decoy-ca, readOnly: true}
      - name: audit-forwarder
        image: <the decoy-operator image>
        args:
        - audit-forwarder
        - --file=/host/kube-apiserver/audit.log
        - --file=/host/openshift-apiserver/audit.log
        - --file=/host/oauth-apiserver/audit.log
        - --url=http://127.0.0.1:9765/k8s-audit
        - --state=/var/lib/decoy-audit-forwarder/positions.json
        securityContext:
          runAsUser: 0            # the logs are readable by root only
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities: {drop: ["ALL"]}
          seLinuxOptions: {type: spc_t}   # to read host log files
        volumeMounts:
        - {name: kube-apiserver, mountPath: /host/kube-apiserver, readOnly: true}
        - {name: openshift-apiserver, mountPath: /host/openshift-apiserver, readOnly: true}
        - {name: oauth-apiserver, mountPath: /host/oauth-apiserver, readOnly: true}
        - {name: forwarder-state, mountPath: /var/lib/decoy-audit-forwarder}
      volumes:
      - {name: decoy-ca, configMap: {name: decoy-ca}}
      - {name: kube-apiserver, hostPath: {path: /var/log/kube-apiserver}}
      - {name: openshift-apiserver, hostPath: {path: /var/log/openshift-apiserver}}
      - {name: oauth-apiserver, hostPath: {path: /var/log/oauth-apiserver}}
      - {name: forwarder-state, emptyDir: {}}
---
# Plugins only: this instance reads audit events, not system calls.
apiVersion: artifact.falcosecurity.dev/v1alpha1
kind: Config
metadata: {name: audit-only, namespace: falco-audit}
spec:
  priority: 1
  config:
    engine: {kind: nodriver}
---
apiVersion: artifact.falcosecurity.dev/v1alpha1
kind: Plugin
metadata: {name: k8saudit, namespace: falco-audit}
spec:
  ociArtifact:
    image: {repository: falcosecurity/plugins/plugin/k8saudit, tag: latest}
    registry: {name: ghcr.io}
  config:
    name: k8saudit
    openParams: "http://127.0.0.1:9765/k8s-audit"   # localhost only
---
apiVersion: artifact.falcosecurity.dev/v1alpha1
kind: Plugin
metadata: {name: json, namespace: falco-audit}
spec:
  ociArtifact:
    image: {repository: falcosecurity/plugins/plugin/json, tag: latest}
    registry: {name: ghcr.io}
  config: {name: json}
```

Then run the operator with `--falco-audit-namespace=falco-audit`.

The Falco pods need an SCC that allows host paths and `spc_t`, such as
`privileged`, which Falco uses anyway.

!!! note "Not yet verified on OpenShift"
    On kind, the forwarder ran on three control-plane nodes and detected
    decoy use written to a second audit log. On OpenShift, the paths,
    SCC and SELinux type haven't been run yet. The
    [detection self-test](heartbeat.md) shows at once whether every API
    server is covered.

## Checking it works

- **The [detection self-test](heartbeat.md)** sends a test request to
  every API server instance, OpenShift's included, and names any whose
  log isn't reaching Falco.
- **Forwarder logs.** Once a minute the forwarder logs how many events it
  forwarded from each file. *"k8saudit endpoint unreachable; holding
  position"* means Falco isn't accepting events. *"skipped audit events
  over the size limit"* means events over 256 KiB were dropped: only
  logged request bodies make events that large.

!!! note "Events over 256 KiB"
    The k8saudit plugin drops events larger than its `maxEventSize`
    (256 KiB by default) without a word, so the forwarder skips them
    itself and logs how many. Audit policies that log request bodies
    (OpenShift's `WriteRequestBodies` and `AllRequestBodies` profiles) can
    produce such events. To accept them, raise the plugin's
    `maxEventSize` and the forwarder's `--max-event-size` together, up to
    4 MiB. Falco then needs about 128 times `maxEventSize` more memory:
    the plugin keeps a buffer of 128 events of that size.

    With falco-operator 0.5.0 this isn't possible yet: it writes the
    number in the Plugin's `initConfig` as `4194304.0`, which the plugin
    refuses, and Falco doesn't start. Set it in Falco's own
    configuration (`init_config` in `falco.yaml`) instead, if you manage
    Falco another way.

## Flags

See [Command-line flags](../reference/flags.md#audit-forwarder-manager-audit-forwarder).

## Related

- [Falco integration](falco.md)
- [Detection self-test](heartbeat.md)
