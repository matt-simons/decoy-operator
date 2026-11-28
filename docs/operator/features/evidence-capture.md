# Evidence capture

When a decoy alert is traced to a pod, the operator can collect forensic
evidence from it and store it in an S3-compatible bucket:

- **every file the attacker added, changed or deleted** in the container's
  filesystem (dropped tools, edited configuration, shell history);
- its **emptyDir volumes**, where attackers often write;
- its **running processes**, and a copy of any executable that was
  **deleted from disk or run from memory**, as malware often is;
- its open **network connections**.

Each archive is hashed when it is captured. The hash is recorded in the
cluster and can't be changed afterwards, so you can show the evidence
wasn't altered.

```yaml
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: DecoyPolicy
spec:
  response:
    quarantine:
      enabled: true
    capture:
      enabled: true
      includeInferred: false  # default
```

Captures are taken by a **collector** that runs on every node. Nothing is
run inside the compromised container, and its own programs are never
trusted.

## Setting it up

### 1. Prepare a bucket

Use a bucket that only holds evidence, ideally in a separate account from
the cluster:

- **Object Lock** on, with a default retention period, so nobody can
  delete or overwrite evidence, including someone who has taken over the
  cluster.
- **Encryption with your own KMS key.** Archives contain whatever the pod
  could read, including its real Secrets.
- **Versioning** on (Object Lock requires it).

Give the collector **write-only** access. On AWS:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "s3:PutObject",
     "Resource": "arn:aws:s3:::<bucket>/*"},
    {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
     "Resource": "<KMS key ARN>"}
  ]
}
```

`kms:Decrypt` is needed because large archives are uploaded in parts; without
`s3:GetObject` it still can't read anything back. Responders get read
access through a separate role.

Any S3-compatible store works, including OpenShift Data Foundation and
other on-premises object stores.

### 2. Install the collector

Add the components to your install:

```yaml
# config/openshift/kustomization.yaml
components:
- ../monitoring
- ../collector
- ../collector-openshift   # OpenShift only
```

The collector runs in its own namespace, `decoy-collector`. Tell it where to
store archives:

```bash
oc -n decoy-collector create configmap decoy-evidence-store \
  --from-literal=S3_ENDPOINT=https://s3.eu-west-1.amazonaws.com \
  --from-literal=S3_BUCKET=<bucket> \
  --from-literal=S3_REGION=eu-west-1 \
  --from-literal=S3_SSE=kms \
  --from-literal=S3_KMS_KEY_ID=<KMS key ARN> \
  --from-literal=CLUSTER_NAME=<cluster>
```

Then give it credentials, in one of two ways:

- **A role** (recommended on OpenShift on AWS with STS). Annotate the
  `decoy-collector` service account with
  `eks.amazonaws.com/role-arn: <role ARN>` and restart the collector; its
  pods then get `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE`, which the
  collector uses. (Not yet tested.)
- **Keys:**

    ```bash
    oc -n decoy-collector create secret generic decoy-evidence-credentials \
      --from-literal=AWS_ACCESS_KEY_ID=<id> --from-literal=AWS_SECRET_ACCESS_KEY=<secret>
    ```

| Setting | Meaning |
|---|---|
| `S3_ENDPOINT` | `https://...`, required |
| `S3_BUCKET` | Required |
| `S3_REGION` | The bucket's region |
| `S3_PREFIX` | Key prefix |
| `S3_CA_FILE` | CA bundle for a private endpoint (mount it into the collector) |
| `S3_SSE` | `kms` (with `S3_KMS_KEY_ID`) or `s3`; empty uses the bucket's default |
| `S3_RETENTION_DAYS`, `S3_RETENTION_MODE` | Lock each archive for this long, `GOVERNANCE` or `COMPLIANCE`; empty uses the bucket's default |
| `CLUSTER_NAME` | Used in object keys |

The collector's size and time limits are flags: see
[Command-line flags](../reference/flags.md#evidence-collector-manager-collector).

### 3. Turn it on in a policy

Set `response.capture.enabled: true`, as above.

## What happens

When an alert is traced to a pod that qualifies (see [Guards](#guards)):

1. **The pod is isolated first**, if [quarantine](quarantine.md) is on.
2. **An `EvidenceCapture` is created** in `decoy-system`, and the
   incident's `response` names it: *"evidence capture requested:
   web-7d9-x2k-6f1c2d3e"*. There is one capture per pod, however many
   alerts it raises.
3. **The collector on the pod's node captures and uploads** the archive,
   and records its location and SHA-256.
4. **You're told.** An `EvidenceCaptured` Event is posted, and a
   notification goes to the [webhook and Slack](incidents.md)
   destinations, with the location and hash. A failure raises
   `EvidenceCaptureFailed`, a notification, and the
   `DecoyEvidenceCaptureFailed` alert.

```console
$ oc -n decoy-system get evidencecaptures -o wide
NAME                    POD           NAMESPACE   NODE       PHASE       LOCATION
web-7d9-x2k-6f1c2d3e    web-7d9-x2k   shop        worker-3   Succeeded   s3://evidence/prod-1/shop/web-7d9-x2k/web-7d9-x2k-6f1c2d3e-20261128T154459Z.tar.gz
```

## Getting the evidence

```bash
manager evidence get web-7d9-x2k-6f1c2d3e \
  --s3-endpoint https://s3.eu-west-1.amazonaws.com --s3-region eu-west-1
```

`manager` is the operator image's binary. This downloads the archive with
**your** credentials (from the usual
`AWS_*` variables) and checks it against the SHA-256 recorded in the
cluster. A mismatch fails, and no file is written.

To check by hand:

```bash
aws s3 cp s3://<bucket>/<key> evidence.tar.gz
sha256sum evidence.tar.gz
oc -n decoy-system get evidencecapture <name> -o jsonpath='{.status.sha256}'
```

### What's in an archive

| Path | Contents |
|---|---|
| `manifest.json` | Pod, node, rule, times; per container: processes (command line, executable, user, parent), every captured file with its SHA-256, deleted files, and anything that couldn't be captured |
| `<container>/rootfs/...` | Files the container added or changed, relative to its image |
| `<container>/volumes/<path>/...` | The container's writable emptyDir volumes |
| `<container>/exe/<pid>` | Executables deleted from disk or run from memory |
| `net/tcp`, `tcp6`, `udp`, `udp6`, `unix` | The pod's sockets, in `/proc/net` format |

Deleted files are listed in `manifest.json` (`deleted`): the archive can't
hold a deleted file, but its name shows what the attacker removed.

!!! warning "Handle archives as sensitive"
    They contain whatever the pod could read: its Secrets, tokens and
    data. Open them on an analysis machine, not in the cluster, and never
    run the executables they contain.

## Guards

Captures follow the same rules as [quarantine](quarantine.md#guards):
only pods with this policy's decoy mounted, checked on the live pod; exact
attribution unless `includeInferred: true`; never pods in platform
namespaces or on the host network; never a pod created after the alert.
A forged alert therefore can't make the operator copy an arbitrary
workload's files.

## Security of the collector

The collector reads other containers' processes and files, so it is the
most privileged part of decoy-operator. It is fenced in:

- **Its own namespace**, `decoy-collector`, at the privileged Pod Security
  level. `decoy-system` stays restricted.
- **Not a privileged container.** It runs as root with the host's process
  namespace and two capabilities (`SYS_PTRACE`, `DAC_READ_SEARCH`). It has
  no host network and no host paths. On OpenShift it uses its own SCC
  (`decoy-collector`), not `privileged`.
- **Almost no API access.** It can read `EvidenceCapture`s and write
  their status; it can't read pods, Secrets or anything else.
- **Bound to its node.** An admission policy rejects a collector's update
  to a capture on any other node, so a compromised node can't forge or
  spoil other nodes' evidence.
- **Results can't be changed.** Once a capture has finished, its location
  and hash can't be modified by anyone, cluster administrators included.
- **Write-only storage credentials**, held in its own namespace, out of
  the operator's reach.
- **Symlinks are never followed.** A link planted by the attacker is
  recorded as a link; it can't point the collector at the node's files.

## Limits

- **The pod must still be running** on its node when the collector gets
  to it, usually within seconds. With quarantine on, the pod is kept.
- **No memory capture.** Running processes are listed, and deleted
  executables copied, but process memory isn't dumped.
- **Overlay filesystems only.** CRI-O and containerd use overlay by
  default. Containers with another root filesystem are reported, not
  captured.
- **Only emptyDir volumes.** Persistent volumes are left to your storage's
  snapshots; host paths are never read.
- **Size limits.** By default 1 GiB of file content per capture and
  256 MiB per file. Larger files are cut short and marked in
  `manifest.json`; the capture's `truncated` is true.
- **Not yet verified on OpenShift.** The SCC, SELinux (`spc_t`) and CRI-O
  paths have only been tested on kind. See [Project status](../../status.md).

## Related

- [Automatic quarantine](quarantine.md): isolates the pod first.
- [Incidents and notifications](incidents.md): where results are sent.
- [API reference: EvidenceCapture](../reference/api.md#evidencecapture)
