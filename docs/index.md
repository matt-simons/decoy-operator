# decoy-operator { .visually-hidden }

![decoy-operator: decoys for OpenShift and Kubernetes that tell you, within seconds, which pod was compromised, and isolate it](assets/banner.svg)

The operator plants decoys: credentials, files and web paths that nothing
legitimate ever uses. Any use of one is an intruder. That makes decoys well
suited to AI-driven attack frameworks such as ARTEX, which harvest every
credential they find and try it at machine speed (see
[ARTEX TTPs and decoys](background/artex-ttps-and-decoys.md)).

## Choose your guide

<div class="grid cards" markdown>

-   :material-shield-account: **[Operator guide](operator/index.md)**

    ---

    For platform and security teams **running** decoy-operator: install
    it, use each feature, understand the security model, look up the API,
    flags, metrics and conditions, and troubleshoot.

    [:octicons-arrow-right-24: Install on OpenShift](operator/install.md)

-   :material-code-braces: **[Developer guide](developer/index.md)**

    ---

    For contributors **changing** decoy-operator: architecture and code
    layout, the local kind environment, the test suites, CI and releases,
    and these docs.

    [:octicons-arrow-right-24: Run it locally](developer/local-environment.md)

</div>

## How it works

![How it works: plant decoys, the attacker takes the bait, the use is seen in every audit log, traced to the pod, and answered with quarantine, evidence capture and a notification](assets/how-it-works.svg)

## An attack, second by second

![An attack, second by second: the attacker exploits a pod, reads the decoy and uses its token; decoy-operator alerts, traces, quarantines, captures evidence and notifies, all within seconds](assets/attack-timeline.svg)

## The pieces

```mermaid
flowchart LR
  subgraph cluster[OpenShift cluster]
    op[decoy-operator]
    subgraph app[Application namespace]
      sa[Decoy ServiceAccount<br/>and token baits]
      pod[Workload pod<br/>with decoy mounted]
      ing[Honey paths<br/>/.env /.git/config]
    end
    honey[Honey server<br/>decoy-honey]
    api[(kube-apiserver<br/>audit log)]
    falco[Falco<br/>k8saudit + json plugins]
  end
  sysdig[Sysdig Secure]
  notify[Webhook / Slack]

  op -- places --> sa
  op -- webhook mounts --> pod
  op -- creates --> ing
  ing --> honey
  pod -. intruder uses token .-> api
  api --> falco
  api --> sysdig
  op -- Rulesfile, Config --> falco
  op -- rules API --> sysdig
  falco -- alerts --> op
  sysdig -- runtime policy events --> op
  honey -- hits --> op
  op -- traces, records, quarantines --> pod
  op --> notify
```

1. **Place decoys**: credentials ([DecoyPolicy](operator/features/decoy-credentials.md)),
   mounts in workloads ([pod injection](operator/features/pod-injection.md)),
   and decoy web paths ([HoneyEndpoint](operator/features/honey-endpoints.md)).
2. **Write detection rules** for [Falco](operator/features/falco.md) and
   [Sysdig](operator/features/sysdig.md), kept current as decoys change.
3. **An intruder touches a decoy**: uses a stolen token, reads a planted
   file, or requests a decoy path.
4. **Respond.** The operator [traces the alert to a pod](operator/features/attribution.md),
   [records an incident and notifies](operator/features/incidents.md), and
   can [quarantine](operator/features/quarantine.md) the pod.
5. **Prove it still works.** A [heartbeat](operator/features/heartbeat.md)
   tests the whole chain continuously.

See [Project status](status.md) for what has been verified, and where.
