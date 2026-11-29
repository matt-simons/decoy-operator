#!/usr/bin/env bash
# End-to-end check on the kind cluster: plants decoys with the sample bait,
# plays the intruder (steal the kubeconfig the webhook mounted into a
# frontend pod, use it), and asserts that Falco raised the alerts.
set -euo pipefail
# Like grep -q, but reads all of its input: under pipefail, grep -q exiting
# at the first match makes the writer fail with SIGPIPE.
has() { grep "$@" >/dev/null; }
pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
# Falco runs on every control-plane node: read them all.
falco_logs() { kubectl -n falco-audit logs -l app.kubernetes.io/instance=falco -c falco --since=120s --tail=-1 --max-log-requests=10; }
# The newest incident of a rule, one field.
incident() { kubectl get clusterbait argocd-deployer -o jsonpath="{.status.incidents[?(@.rule==\"$1\")].$2}" | awk '{print $1}'; }
CONTAINER_TOOL=${CONTAINER_TOOL:-podman}

kubectl create ns team-payments --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl create ns shop --dry-run=client -o yaml | kubectl apply -f - >/dev/null
kubectl label ns shop environment=production --overwrite >/dev/null
# A fresh bait: no incidents left over from earlier runs. Its plants go
# first, or the bait waits for them.
kubectl delete clusterplant argocd-deployer --ignore-not-found --wait --timeout=120s >/dev/null
kubectl delete plants -A -l decoy.mattsimons.dev/cluster-plant=argocd-deployer --ignore-not-found --wait --timeout=120s >/dev/null
kubectl delete clusterbait argocd-deployer --ignore-not-found --wait --timeout=120s >/dev/null
kubectl apply -f config/samples/baits.yaml >/dev/null
# kind translates pod traffic to the API server to the node's IP, so
# attribution here is inferred (node-decoy-mount): allow quarantine and
# evidence capture on it.
kubectl patch clusterbait argocd-deployer --type=merge -p '{"spec":{"response":{"quarantine":{"includeInferred":true},"capture":{"enabled":true,"includeInferred":true}}}}' >/dev/null
# Remove pods quarantined by earlier runs, and the second workload.
kubectl -n shop delete deploy api --ignore-not-found --wait >/dev/null
kubectl -n shop delete pod -l decoy.mattsimons.dev/quarantined=true --ignore-not-found >/dev/null

echo "decoys"
kubectl wait clusterbait/argocd-deployer --for=condition=Ready --timeout=60s >/dev/null && pass "bait Ready" || fail "bait not Ready"
kubectl wait clusterplant/argocd-deployer --for=condition=Ready --timeout=60s >/dev/null && pass "planted in every selected namespace" || fail "ClusterPlant not Ready: $(kubectl get clusterplant argocd-deployer -o jsonpath='{.status.failedNamespaces}')"
kubectl wait clusterbait/argocd-deployer --for=condition=AlertsProgrammed --timeout=90s >/dev/null && pass "Falco loaded the rules (AlertsProgrammed)" || fail "AlertsProgrammed not true"
kubectl -n shop get secret argocd-deployer-kubeconfig >/dev/null && pass "shared copy in selected namespace" || fail "no shared copy"

echo "pod injection"
kubectl -n shop delete deploy web --ignore-not-found --wait >/dev/null
kubectl -n shop wait --for=delete pod -l app=web --timeout=90s >/dev/null 2>&1 || true
kubectl -n shop create deployment web --image=docker.io/curlimages/curl:8.11.1 -- sleep 3600 >/dev/null
kubectl -n shop patch deployment web --type=merge -p '{"spec":{"template":{"metadata":{"labels":{"tier":"frontend"}}}}}' >/dev/null
kubectl -n shop rollout status deploy/web --timeout=180s >/dev/null
kubectl -n shop wait --for=delete pod -l app=web,tier!=frontend --timeout=90s >/dev/null 2>&1 || true
pod=$(kubectl -n shop get pod -l app=web,tier=frontend --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
kubectl -n shop exec "$pod" -- grep -q "token:" /etc/argocd/kubeconfig && pass "decoy kubeconfig mounted into shop/$pod" || fail "decoy not mounted"
[ -z "$(kubectl -n shop get deploy web -o jsonpath='{.spec.template.spec.volumes}')" ] && pass "Deployment unchanged (no GitOps drift)" || fail "Deployment was modified"
own=$(kubectl -n shop get pod "$pod" -o jsonpath='{.spec.volumes[?(@.name=="argocd-config")].secret.secretName}')
[[ "$own" == argocd-deployer-kubeconfig-???????? ]] && pass "the pod has its own decoy token (Secret $own)" || fail "shared decoy mounted: '$own'"

echo "attacker activity in the pod"
marker="implant-$RANDOM$RANDOM"
# An implant in the container's filesystem, and a process whose executable
# is deleted after it starts (as malware often does).
kubectl -n shop exec "$pod" -- sh -c "echo $marker > \$HOME/.implant && cp /bin/busybox /tmp/sleep && (nohup /tmp/sleep 3600 >/dev/null 2>&1 &) && sleep 1 && rm /tmp/sleep" \
  && pass "implant written, deleted executable running" || fail "could not simulate the attacker"

echo "exploited pod uses the planted credential"
code=$(kubectl -n shop exec "$pod" -- sh -c 'T=$(sed -n "s/^ *token: //p" /etc/argocd/kubeconfig); curl -sk -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $T" https://kubernetes.default.svc/api/v1/namespaces/shop/secrets')
[ "$code" = 403 ] && pass "request refused (decoy has no permissions)" || fail "unexpected HTTP $code"

for _ in $(seq 30); do
  if falco_logs | has "Critical Decoy Kubernetes credential used (user=system:serviceaccount:shop:argocd-deployer"; then
    pass "Falco raised: Critical Decoy Kubernetes credential used"; break
  fi
  sleep 1
done || true
falco_logs | has "Critical Decoy Kubernetes credential used" || fail "no Falco alert within 30s"

CU="Decoy Kubernetes Credential Used"
for _ in $(seq 30); do
  [ "$(incident "$CU" leakedFrom)" = "shop/$pod" ] && break
  sleep 1
done
# kind translates pod traffic to the API server to the node's address, so
# the source IP alone may only point at a node; the token's own ID names
# the pod exactly.
[ "$(incident "$CU" leakedFrom)" = "shop/$pod" ] && pass "traced to shop/$pod by the token's ID (by source IP: $(incident "$CU" pod) $(incident "$CU" attribution))" \
  || fail "leakedFrom '$(incident "$CU" leakedFrom)', want shop/$pod"
kubectl -n shop get events --field-selector "involvedObject.name=$pod,reason=DecoyCredentialUsed" -o name | has . \
  && pass "Warning event DecoyCredentialUsed on the pod" || fail "no event on the pod"

echo "automatic quarantine"
for _ in $(seq 30); do
  [ "$(kubectl -n shop get pod "$pod" -o jsonpath='{.metadata.labels.decoy\.mattsimons\.dev/quarantined}')" = true ] && break
  sleep 1
done
[ "$(kubectl -n shop get pod "$pod" -o jsonpath='{.metadata.labels.decoy\.mattsimons\.dev/quarantined}')" = true ] \
  && pass "pod labelled quarantined: $(kubectl get clusterbait argocd-deployer -o jsonpath="{.status.incidents[?(@.rule==\"$CU\")].response}" | sed 's/ quarantined:.*//')" || fail "pod not quarantined"
[ -z "$(kubectl -n shop get pod "$pod" -o jsonpath='{.metadata.ownerReferences}')" ] && pass "pod released by its ReplicaSet" || fail "pod still owned by ReplicaSet"
[ "$(kubectl -n shop get pod "$pod" -o jsonpath='{.status.phase}')" = Running ] && pass "pod left running for forensics" || fail "pod not running"
kubectl -n shop rollout status deploy/web --timeout=90s >/dev/null && \
  [ -n "$(kubectl -n shop get pod -l app=web --field-selector=status.phase=Running -o name | grep -v "$pod")" ] \
  && pass "Deployment started a clean replacement" || fail "no replacement pod"
rc=0; kubectl -n shop exec "$pod" -- curl -sk -m 4 -o /dev/null https://kubernetes.default.svc/healthz || rc=$?
[ "$rc" = 28 ] && pass "egress blocked (pod cannot reach the API server)" || fail "egress not blocked (curl exit $rc)"
kubectl -n shop get events --field-selector "involvedObject.name=$pod,reason=DecoyQuarantined" -o name | has . \
  && pass "Warning event DecoyQuarantined on the pod" || fail "no quarantine event"

echo "evidence capture"
uid=$(kubectl -n shop get pod "$pod" -o jsonpath='{.metadata.uid}')
ec="$pod-${uid:0:8}"
for _ in $(seq 90); do
  phase=$(kubectl -n decoy-system get evidencecapture "$ec" -o jsonpath='{.status.phase}' 2>/dev/null || true)
  [ "$phase" = Succeeded ] || [ "$phase" = Failed ] && break
  sleep 1
done
[ "$phase" = Succeeded ] && pass "capture $ec: $(kubectl -n decoy-system get evidencecapture "$ec" -o jsonpath='{.status.location} ({.status.size} bytes, {.status.files} files)')" \
  || fail "capture $ec is '$phase': $(kubectl -n decoy-system get evidencecapture "$ec" -o jsonpath='{.status.message}' 2>&1)"
kubectl get clusterbait argocd-deployer -o jsonpath='{.status.incidents[*].response}' | has "evidence capture requested: $ec" \
  && pass "incident records the capture" || fail "incident response doesn't name the capture"
# Download with the responder's read-only identity; this verifies the SHA-256.
work=$(mktemp -d)
kubectl -n decoy-s3 port-forward svc/s3 18333:8333 >/dev/null 2>&1 &
pf=$!
sleep 2
AWS_ACCESS_KEY_ID=responder AWS_SECRET_ACCESS_KEY=responder-secret-key \
  bin/manager-static evidence get --s3-endpoint http://127.0.0.1:18333 -o "$work/ev.tar.gz" "$ec" 2>"$work/get.log" \
  && pass "archive downloaded, $(grep -o 'SHA-256 [0-9a-f]* verified' "$work/get.log" | cut -c1-24)... verified" || fail "download: $(cat "$work/get.log")"
tar -xzf "$work/ev.tar.gz" -C "$work" 2>/dev/null || true
# Archive layout: <container>/rootfs, <container>/exe/<pid>, manifest.json.
grep -rl "$marker" "$work"/*/rootfs >/dev/null 2>&1 \
  && pass "implant in the archive: $(grep -rl "$marker" "$work"/*/rootfs | sed "s|$work/||")" || fail "implant not captured"
ls "$work"/*/exe/* >/dev/null 2>&1 && has '"exe": "/tmp/sleep (deleted)"' "$work/manifest.json" \
  && pass "deleted executable recovered: $(ls "$work"/*/exe/* | head -1 | sed "s|$work/||")" || fail "deleted executable not captured"
AWS_ACCESS_KEY_ID=collector AWS_SECRET_ACCESS_KEY=collector-secret-key \
  bin/manager-static evidence get --s3-endpoint http://127.0.0.1:18333 -o "$work/denied.tar.gz" "$ec" >/dev/null 2>&1 \
  && fail "the collector's credentials can read evidence" || pass "the collector's credentials can't read evidence"
kill "$pf" 2>/dev/null || true
kubectl -n decoy-system get events --field-selector "involvedObject.name=$ec,reason=EvidenceCaptured" -o name | has . \
  && pass "Event EvidenceCaptured" || fail "no EvidenceCaptured event"
rm -r "$work"

echo "stolen token used outside the cluster"
kubectl -n shop delete deploy api --ignore-not-found --wait >/dev/null
kubectl -n shop create deployment api --image=docker.io/curlimages/curl:8.11.1 -- sleep 3600 >/dev/null
kubectl -n shop patch deployment api --type=merge -p '{"spec":{"template":{"metadata":{"labels":{"tier":"frontend"}}}}}' >/dev/null
kubectl -n shop rollout status deploy/api --timeout=180s >/dev/null
kubectl -n shop wait --for=delete pod -l app=api,tier!=frontend --timeout=90s >/dev/null 2>&1 || true
api=$(kubectl -n shop get pod -l app=api,tier=frontend --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
# Exfiltrate the token, then use it from this machine, through kind's load balancer.
T=$(kubectl -n shop exec "$api" -- sed -n 's/^ *token: //p' /etc/argocd/kubeconfig)
server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
code=$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $T" "$server/api/v1/namespaces/shop/pods")
[ "$code" = 403 ] && pass "stolen token used from outside the cluster (HTTP 403)" || fail "unexpected HTTP $code"
for _ in $(seq 40); do
  [ "$(kubectl -n shop get pod "$api" -o jsonpath='{.metadata.labels.decoy\.mattsimons\.dev/quarantined}')" = true ] && break
  sleep 1
done
for _ in $(seq 30); do
  leak=$(kubectl get clusterbait argocd-deployer -o jsonpath='{range .status.incidents[*]}{.attribution} {.leakedFrom}{"\n"}{end}' | grep "shop/$api" | head -1 || true)
  [ -n "$leak" ] && break
  sleep 1
done
[ "$leak" = "outside-cluster shop/$api" ] && pass "incident: used outside the cluster, leaked from shop/$api" || fail "incident: '$leak'"
[ "$(kubectl -n shop get pod "$api" -o jsonpath='{.metadata.labels.decoy\.mattsimons\.dev/quarantined}')" = true ] \
  && pass "the pod it was stolen from is quarantined" || fail "shop/$api not quarantined"
kubectl -n shop get events --field-selector "involvedObject.name=$api,reason=DecoyCredentialLeaked" -o name | has . \
  && pass "Warning event DecoyCredentialLeaked on shop/$api" || fail "no DecoyCredentialLeaked event"

echo "Secrets listed in a decoy namespace"
kubectl -n shop delete pod lister --ignore-not-found --wait >/dev/null
kubectl -n shop run lister --image=docker.io/curlimages/curl:8.11.1 --labels=tier=backend --command -- sleep 3600 >/dev/null
kubectl -n shop wait --for=condition=Ready pod/lister --timeout=90s >/dev/null
# With the pod's own identity: refused, but audited.
kubectl -n shop exec lister -- sh -c 'curl -sk -o /dev/null -H "Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)" https://kubernetes.default.svc/api/v1/namespaces/shop/secrets'
SL="Secrets Listed In Decoy Namespace"
for _ in $(seq 30); do
  [ "$(incident "$SL" user)" = "system:serviceaccount:shop:default" ] && break
  sleep 1
done
[ "$(incident "$SL" user)" = "system:serviceaccount:shop:default" ] && pass "Secret-list alert for system:serviceaccount:shop:default ($(incident "$SL" attribution))" \
  || fail "no Secret-list incident"
[ -z "$(incident "$SL" response)" ] && pass "nothing quarantined on an inferred guess" || fail "list response: $(incident "$SL" response)"
nodes=$(kubectl get clusterbait argocd-deployer -o jsonpath='{.status.incidents[*].user}' | tr ' ' '\n' | grep -c '^system:node:' || true)
[ "$nodes" = 0 ] && pass "no false alarms from kubelets mounting the decoys" || fail "$nodes incidents from kubelets"

echo "every audit log is watched"
# Stands in for OpenShift's openshift-apiserver log on one control-plane node.
proj="e2e-$RANDOM$RANDOM"
now=$(date -u +%Y-%m-%dT%H:%M:%S.000000Z)
event='{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"'$(cat /proc/sys/kernel/random/uuid)'","stage":"ResponseComplete","requestURI":"/apis/project.openshift.io/v1/projects/'$proj'","verb":"get","user":{"username":"system:serviceaccount:shop:argocd-deployer","groups":["system:serviceaccounts","system:authenticated"]},"sourceIPs":["198.51.100.7"],"userAgent":"oc/4.17","objectRef":{"resource":"projects","name":"'$proj'","apiGroup":"project.openshift.io","apiVersion":"v1"},"responseStatus":{"code":403},"requestReceivedTimestamp":"'$now'","stageTimestamp":"'$now'"}'
$CONTAINER_TOOL exec decoy-control-plane2 sh -c "echo '$event' >> /var/log/kubernetes/audit/openshift-apiserver.log"
for _ in $(seq 30); do
  kubectl get clusterbait argocd-deployer -o jsonpath='{.status.incidents[*].detail}' | has "$proj" && break
  sleep 1
done
kubectl get clusterbait argocd-deployer -o jsonpath='{.status.incidents[*].detail}' | has "$proj" \
  && pass "decoy use in a second audit log detected (get /apis/project.openshift.io/.../$proj)" || fail "event in openshift-apiserver.log not detected"

echo "heartbeat through every API server"
apis=$(kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[0]}' | wc -w)
for _ in $(seq 90); do
  msg=$(kubectl get clusterbait argocd-deployer -o jsonpath='{.status.conditions[?(@.type=="DetectionVerified")].message}')
  [[ "$msg" == *"through all $apis API servers"* ]] && break
  sleep 1
done
[[ "$msg" == *"through all $apis API servers"* ]] && pass "DetectionVerified through all $apis API servers" || fail "DetectionVerified: $msg"
# Take Falco off one control-plane node: its API server's log goes unwatched.
off=decoy-control-plane3
off_ip=$(kubectl get node $off -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')
kubectl label node $off decoy-e2e/no-falco=true --overwrite >/dev/null
for _ in $(seq 120); do
  msg=$(kubectl get clusterbait argocd-deployer -o jsonpath='{.status.conditions[?(@.type=="DetectionVerified")].status} {.status.conditions[?(@.type=="DetectionVerified")].message}')
  [[ "$msg" == False*"$off_ip"* ]] && break
  sleep 1
done
kubectl label node $off decoy-e2e/no-falco- >/dev/null
[[ "$msg" == False*"$off_ip"* ]] && pass "Falco removed from $off: DetectionVerified False, naming kube-apiserver $off_ip" || fail "DetectionVerified: $msg"
for _ in $(seq 240); do
  msg=$(kubectl get clusterbait argocd-deployer -o jsonpath='{.status.conditions[?(@.type=="DetectionVerified")].status}')
  [ "$msg" = True ] && break
  sleep 1
done
[ "$msg" = True ] && pass "Falco back on $off: DetectionVerified True again" || fail "DetectionVerified did not recover"

echo "honey paths"
kubectl -n shop get deploy shop-web >/dev/null 2>&1 || {
  kubectl -n shop create deployment shop-web --image=docker.io/library/nginx:1.29-alpine --port=80 >/dev/null
  kubectl -n shop expose deployment shop-web --port=80 >/dev/null
}
cat <<'YAML' | kubectl apply -f - >/dev/null
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: shop-web, namespace: shop}
spec:
  ingressClassName: nginx
  rules:
  - host: shop.example.com
    http:
      paths:
      - {path: /, pathType: Prefix, backend: {service: {name: shop-web, port: {number: 80}}}}
YAML
kubectl -n shop rollout status deploy/shop-web --timeout=120s >/dev/null
kubectl delete honeyendpoint shop-web --ignore-not-found --wait >/dev/null
kubectl apply -f hack/kind/honey-policy.yaml >/dev/null
kubectl wait honeyendpoint/shop-web --for=condition=Ready --timeout=60s >/dev/null && pass "HoneyEndpoint Ready" || fail "HoneyEndpoint not Ready"
kubectl -n scanner get pod scanner >/dev/null 2>&1 || {
  kubectl create ns scanner >/dev/null 2>&1 || true
  kubectl -n scanner run scanner --image=docker.io/curlimages/curl:8.11.1 --command -- sleep 3600 >/dev/null
}
kubectl -n scanner wait --for=condition=Ready pod/scanner --timeout=90s >/dev/null
scanner_ip=$(kubectl -n scanner get pod scanner -o jsonpath='{.status.podIP}')
scan() { kubectl -n scanner exec scanner -- curl -s -m 10 -A "Mozilla/5.0 (compatible; ArtEx/1.0)" -H "Host: shop.example.com" "http://ingress-nginx-controller.ingress-nginx.svc$1"; }
# Capture first: under pipefail, grep -q exiting early makes curl fail.
# The honey server polls its ConfigMap, which takes up to a minute to update.
for _ in $(seq 45); do body=$(scan /.env || true); [[ "$body" == *AWS_ACCESS_KEY_ID=AKIA* ]] && break; sleep 2; done
[[ "$body" == *AWS_ACCESS_KEY_ID=AKIA* ]] && pass "/.env served with canary credentials" || fail "/.env not served"
body=$(scan / || true); [[ "$body" == *"Welcome to nginx"* ]] && pass "/ still served by the real application" || fail "app broken"
for _ in $(seq 30); do
  got=$(kubectl get honeyendpoint shop-web -o jsonpath='{.status.incidents[0].pod} {.status.incidents[0].sourceIP}')
  [ "$got" = "scanner/scanner $scanner_ip" ] && break
  sleep 1
done
[ "$got" = "scanner/scanner $scanner_ip" ] && pass "hit recorded and traced to scanner/scanner ($scanner_ip)" || fail "incident: '$got'"
kubectl -n shop get events --field-selector involvedObject.name=static-content,reason=DecoyHoneyPathHit -o name | has . \
  && pass "Warning event DecoyHoneyPathHit on the Ingress" || fail "no event on the Ingress"
