# ARTEX TTPs: what decoys and detections cover them

Source: FBI FLASH-20261113-001, *Threat Overview of ARTEX Autonomous
Penetration Testing Framework*, 13 November 2026, TLP:CLEAR
(<https://www.ic3.gov/CSA/2026/261113.pdf>). It cites reporting by Microsoft,
Google/Mandiant, CrowdStrike, Zscaler, Censys, Check Point, CERT-EU and
Akamai.

Environment assumed: OpenShift with Sysdig Secure (Falco rules), plus the
decoy operator in this repo (service-account and Secret decoys, file
decoys mounted into pods, falco-operator Rulesfiles, alert attribution to
pods).

## What the advisory says, in brief

- ARTEX is an open-source, multi-agent, LLM-driven intrusion framework
  written in Go. Agents turn natural-language goals into commands.
  - It uses external models; DeepSeek Flash models are the most common in
    attacker deployments. Claude, GPT, GLM, Grok and Kimi are also seen.
  - Some intrusions went from first targeting to privileged access in
    **under three hours**.
- The original repository was removed on 8 October 2026. Forks, mirrors and
  a commercial **ARTEX PRO** remain. There are more than 1,600 exposed
  consoles.
- Victims span finance, government, technology, defence, semiconductors,
  energy, healthcare, manufacturing, telecoms and legal. Campaigns include
  South Korean banks (personal data of about 67,000 people) and the
  ConnectWise Cloud Backup supply chain (sign-in attempts in more than 2,250
  downstream tenants).
- ARTEX goes after **peripheral systems**: partner and supplier portals,
  mobile backends, employee apps, sales-support systems, legacy services.
- Its traffic is "forensically noisy", but attacks move faster than
  defenders can coordinate. The advisory calls this a **compressed
  detection window**.
- Behaviour to look for (Information Requested, item 7):
  - compressed bursts of activity;
  - many failed attempts with small changes between them;
  - several sub-agents overwriting each other or sending duplicate requests.

What this means for decoys: alerts must be automatic, high-confidence and
immediate. A decoy alert has no false positives, so it is the signal that
can justify automated containment.

## ATT&CK techniques in the advisory

The table follows the advisory's phases. "Observed" is the advisory's own
wording, shortened. **Coverage** is what this repo does today; **Add** is
what would complement Falco/Sysdig.

### Initial recon

| Technique | Observed | Coverage | Add |
|---|---|---|---|
| T1595 Active Scanning | Fuzzed web directories (500+ requests), WHOIS mapping, vulnerability scanning | none | **Honey paths** on Routes (below) |
| T1580 Cloud Infrastructure Discovery | Mapped effective permissions of Azure credentials with sub-second capability checks, test blob writes and deletes, ARM dry-runs | none | Cloud decoys (Tracebit or Canarytokens). K8s analogue: **permission-probe burst rule** (below) |
| T1087.004 Account Discovery: Cloud Account | as above | none | Decoy cloud identities |
| T1069.003 Permission Groups Discovery: Cloud Groups | IAM permissions tested with DryRun flags | none | Alert on DryRun/validate calls by workload identities |
| T1526 Cloud Service Discovery | as above; queried `api.db-ip.com` for geolocation | none | Egress alert on geo-IP APIs from pods |

### Initial access

| Technique | Observed | Coverage | Add |
|---|---|---|---|
| T1190 Exploit Public-Facing Application | Unsigned SAML assertions, XXE, anonymous upload, SSRF, command injection, SSTI, SQLi, IDOR, auth bypass, missing API auth | file decoy alerts the moment the exploited pod reads them | Honey paths; WAF and rate limits (out of scope) |
| T1078 Valid Accounts | Stolen VPN configs, leaked credentials, weak admin passwords | decoy credentials alert when used | More credential formats (below) |
| T1133 External Remote Services | VPN | none | n/a |
| T1195 Supply Chain Compromise | Modified iOS app distribution via exposed cloud credentials | none | Decoy registry and CI credentials |
| T1199 Trusted Relationship | Cross-tenant trust, vendor B2B federation | none | n/a (identity provider) |
| T1606.002 Forge Web Credentials: SAML Tokens | Unsigned SAML | none | n/a |
| T1552.001 Unsecured Credentials: Credentials in Files | Hard-coded admin passwords in SPA JavaScript bundles | kubeconfig decoys mounted into pods | **Decoy credentials in the front-end bundle and on honey paths** |

### Foothold and persistence

| Technique | Observed | Coverage | Add |
|---|---|---|---|
| T1505.003 Web Shell | JSP and PHP shells, including through MySQL log poisoning | none | Falco or Sysdig: web server spawning a shell; new `.jsp`/`.php` in web roots; drift control |
| T1078.004 Valid Accounts: Cloud Accounts | Abused Kudu admin APIs | none | Decoy deployment credentials |
| T1098.001 Additional Cloud Credentials | Credentials added to existing OAuth apps | none | Audit alerts on credential additions; K8s analogue: new token Secrets for existing SAs |
| T1574.001 Hijack Execution Flow: DLL | Windows | n/a | Linux equivalent: `ld.so.preload` writes (Falco default rule) |
| T1036.005 Masquerading | RATs named like system binaries | none | Drift detection |
| T1105 Ingress Tool Transfer | WISP, vshell and AdaptixC2 RATs; Chisel, SoftEther | none | Drift control; egress default-deny |
| T1059 Command and Scripting Interpreter | | Falco default shell rules | n/a |
| also | Created SSH key pairs, allocated Elastic IPs, took over accounts with password resets | none | Decoy SSH key (below) |

### Privilege escalation

| Technique | Observed | Coverage | Add |
|---|---|---|---|
| T1134.001 Access Token Manipulation | Forged admin token with unrotated signing keys | none | n/a |
| T1098.003 Additional Cloud Roles | Launched compute with high-value IAM roles | none | Decoy IAM roles |
| T1552.005 Cloud Instance Metadata API | Queried cloud metadata through XXE | none | **Metadata-service rule**; block metadata access from pods |
| T1606 / T1606.002 Forge Web Credentials | `is_admin=true` accounts, forged tokens | none | n/a |
| T1190 | SQLi to dump DB credentials | none | **Decoy DB credentials** to a honeypot DB |
| T1558.003 Kerberoasting (printed as "T11558.003") | Service tickets, DCSync, resource-based constrained delegation | n/a (Active Directory) | Honey SPN account in AD |

### Internal recon

| Technique | Observed | Coverage | Add |
|---|---|---|---|
| T1518.001 Security Software Discovery | Inventoried EDR coverage to find unprotected hosts | none | Alert on reads of security tooling config (Falco/Sysdig namespaces) |
| T1555 Credentials from Password Stores | LAPS passwords | n/a | Fake LAPS entries (AD) |
| T1087.002 Domain Account Discovery | Enumerated more than 110,000 AD objects | n/a | AD honey accounts |
| T1552.006 Group Policy Preferences | | n/a | |
| T1059.001 PowerShell | Iterative enumeration scripts | n/a | |

### Lateral movement

T1550.003 Pass the Ticket, T1550.002 Pass the Hash, T1021.006 WinRM, and
T1557.001 LLMNR/NBT-NS poisoning and SMB relay. All are Windows and Active
Directory techniques, and endpoint protection blocked them. **Kubernetes
analogue:** a stolen service-account token used from another workload.
Decoy tokens cover this, and the operator traces the request to a pod.

### Collection and exfiltration prep

| Technique | Observed | Coverage | Add |
|---|---|---|---|
| T1555.006 Cloud Secrets Management Stores | | Secret-read rule (K8s Secrets only) | Decoy secrets in Vault, Key Vault or AWS Secrets Manager |
| T1530 Data from Cloud Storage | Mass blob reads | none | Canary objects or buckets |
| T1005 Data from Local System | | file decoys | |
| T1074.001 / .002 Data Staged | Created new 100 GB volumes for exfiltration | none | Audit rule: PVC creation by workload SAs |
| T1114.002 Remote Email Collection | Mailboxes on a compromised mail server | n/a | |
| T1059 | Interrogated backend SQL databases | none | Honeypot DB |
| also | Command output sent to rotating **webhook.site** endpoints; boot scripts on EC2 instances harvesting data | none | **Egress rule** (below) |

### Command and control

T1090 Proxy, T1090.003 Multi-hop Proxy (residential proxies, Tor, SOCKS),
T1572 Protocol Tunnelling (Chisel, SoftEther), and T1071.001 Web Protocols
(the BLOODALCHEMY backdoor). Covered by egress default-deny (OpenShift
`EgressFirewall`/`NetworkPolicy`) and Sysdig network rules. Decoys do not
help here.

### Network and behavioural indicators

- **Outbound calls to LLM APIs**: `api.anthropic.com`, `api.deepseek.com`,
  `open.bigmodel.cn`, `api.x.ai`, and the reseller `xcai[.]pro`. An ARTEX
  agent or a compromised workload running one calls these.
- High-frequency sequential enumeration against login and search
  endpoints.
- Structured personal data sent over HTTPS to unknown destinations.
- `.aspx` and `.jsp` files in unexpected web paths.
- The IP and domain IOCs are in the advisory. The FBI says to vet them
  before blocking, because cloud IPs get reassigned.

## What applies to this cluster

The advisory is mostly about cloud and Active Directory. It barely mentions
Kubernetes; "container orchestration logs" appear only in Information
Requested. The paths that do reach an OpenShift workload are:

1. **Exploited web application** (T1190), the most common entry. The
   attacker gets code execution in a pod. This is the case the file decoys
   and pod attribution cover.
2. **Credential harvesting in that pod** (T1552.001, T1552.005,
   T1555.006): files, environment variables, the service-account token,
   cloud metadata.
3. **Use of harvested credentials** (T1078/T1078.004, the "lateral
   movement" equivalent), carried out in bursts by parallel sub-agents.
4. **Tool transfer, C2 and exfiltration** (T1105, T1572, T1090,
   T1071.001, webhook.site).

## Decoys and tools to add, by priority

### P1: fits the operator now, high signal, low cost

1. **More credential formats in pods (T1552.001).** ARTEX goes after
   whatever it can read. The operator can already mount any decoy Secret:
   add recipes or presets for the following.
   - `~/.aws/credentials` holding Canarytokens or no-permission IAM keys.
     Detection: CloudTrail or Canarytokens; the operator records the
     incident.
   - `.env` with `DATABASE_URL=postgres://svc_backup:...@db-reporting:5432`
     pointing at a honeypot DB (P2).
   - `.docker/config.json` for a decoy registry account. Detection:
     registry auth logs.
   - `.git-credentials` or `.npmrc` with canary tokens. CanaryMesh
     generates GitHub and npm-style decoys.
   - An SSH private key (`id_ed25519`) for an SSH honeypot (P2).

   Each one is caught twice: Falco's file-read rule names the pod as soon
   as the file is read, and the issuer alerts when the credential is used.
2. **Permission-probe burst rule (T1580/T1069.003, Kubernetes analogue).**
   ARTEX checks permissions in under a second.
   - In Kubernetes this shows up as `selfsubjectrulesreviews` and
     `selfsubjectaccessreviews` from a workload's service account. We saw
     it ourselves: `kubectl auth can-i --list` creates a
     `selfsubjectrulesreview`.
   - Applications almost never do this. Add a k8saudit rule for any
     workload SA (not a known controller) creating a self-subject review,
     and for create-then-delete of objects within seconds.
3. **Cloud metadata access from pods (T1552.005).**
   - Detection: a Falco/Sysdig rule on connections to `169.254.169.254`
     and `fd00:ec2::254` from containers. Sysdig ships one; make sure it
     is enabled.
   - Prevention: on OpenShift, deny it with an `EgressFirewall`, or rely
     on the platform's block where it has one.
4. **Egress to LLM APIs and paste or webhook sites (advisory indicators;
   T1071.001, T1567).**
   - Alert, with the pod named, on DNS lookups or connections from pods to
     LLM API hosts, `webhook.site`, and geo-IP APIs (`api.db-ip.com`).
   - Exempt the few workloads that legitimately call an LLM.
5. **Honey paths on public Routes (T1595, T1190, T1552.001)** (now
   implemented as `honeyEndpoints`; see the README). These do
   the job the Nepenthes tarpit was meant to do, but better.
   - Paths such as `/.env`, `/.git/config`, `/actuator/env`,
     `/config.js.bak` and `/backup.sql` return believable content with
     canary credentials.
   - Hitting a path flags the scanner's IP. Using the credentials ties
     recon to later activity.
   - A decoy credential string in the SPA bundle copies exactly what
     ARTEX was reported to exploit.
   - This could be a new decoy kind in the operator: a small HTTP decoy
     Deployment plus a Route path, or Beelzebub's HTTP service.
6. **Automatic containment.** Attribution now names the pod, so the
   operator could optionally apply a deny-all `NetworkPolicy` to that pod
   and leave it running for forensics. A decoy alert has no false
   positives, which is the condition that makes automation safe. This
   answers the advisory's compressed detection window.

### P2: decoy services that the P1 credentials point to

7. **Honeypot database (T1190 SQLi to DB credentials, "interrogated
   backend SQL databases").** Use Beelzebub MySQL/Postgres, or a real
   Postgres with only a canary user and `log_connections`. A login with the
   decoy DSN is a high-confidence alert, and the client IP traces to a pod.
8. **SSH honeypot (persistence: "created SSH key pairs").** Beelzebub SSH
   accepting only the planted key.
9. **Decoy cloud secrets and identities (T1555.006, T1098.003,
   T1078.004).** Decoy entries in Vault, Key Vault or AWS Secrets Manager,
   and decoy IAM roles or service principals with tempting names; alert on
   read or assume. Tracebit automates this. Do it yourself with
   CloudTrail or Key Vault diagnostics.
10. **Kubernetes "break-glass" decoy identity.**
    - A service account named, for example, `cluster-admin-breakglass`,
      bound to an empty ClusterRole named the same.
    - It looks valuable to an agent listing RBAC but grants nothing, and
      its token is caught by the existing rule.
11. **Canary objects in object storage (T1530).** Canary files in buckets
    that workloads can reach, alerting on read through storage access logs.

### P3: specific to AI agents

12. **Breadcrumb chains.** Agents follow leads and share findings between
    sub-agents (the advisory notes sub-agents duplicating each other's
    requests). A decoy file can point to further decoys, for example a
    `README-ops.md` naming the decoy DB and break-glass account. One read
    becomes several independent tripwires. Each stage adds confidence and
    burns attacker time.
13. **Context decoys aimed at the model.** Tracebit's "context bomb"
    research claims agents complete fewer objectives when decoy documents
    are present. These are vendor claims; test them before relying on
    them. Text aimed at steering an attacking LLM is unreliable and
    should not replace detection.

### Already in place or out of scope

- Preventive controls the advisory and the Wiz Kubernetes reporting point
  to: restricted SCCs (no privileged or hostPath pods), short-lived
  credentials, secret scanning (gitleaks or trufflehog in CI, as the
  advisory recommends), egress default-deny, and Sysdig drift control
  against tool transfer (WISP, vshell, Chisel).
- Active Directory items (Kerberoasting, LAPS, DCSync, GPP) belong to AD
  deception, such as honey SPNs and fake LAPS entries, not this cluster.

## Gaps this repo should close

- **Source-IP attribution depends on the network.** On kind, pod traffic
  to the API server is translated to the node's address. The operator then
  infers the pod from decoy mounts on that node (`node-decoy-mount`).
  Check what OVN-Kubernetes on your OpenShift version does; if it keeps
  pod IPs, attribution is exact (`pod-ip`).
- **The file-read rule has not run on a syscall sensor in this project.**
  That rule names the pod with no inference at all, which makes it the
  most important signal to verify on a cluster with Sysdig.
- **The k8saudit `ka.sourceips` bug**: see
  [upstream/k8saudit-sourceips-bug.md](k8saudit-sourceips-bug.md).
