#!/usr/bin/env bash
# End-to-end test on a real OpenShift cluster: what kind cannot show.
#
#   - service-ca issues the webhook, metrics and CA-bundle certificates
#   - the restricted-v2 SCC admits the operator and honey server
#   - OVN-Kubernetes: does a pod's API request keep the pod IP? This decides
#     whether attribution is exact (pod-ip) or inferred (node-decoy-mount).
#   - AdminNetworkPolicy quarantine actually isolates the pod
#   - the Ingress-to-Route conversion of honey paths, with edge TLS
#   - the detection pipeline (Falco or Sysdig) end to end, via the heartbeat
#
# Needs: oc logged in as cluster-admin on OpenShift 4.17+, IMG set to a pullable
# operator image, and a detection pipeline feeding the audit log to Falco
# (falco-operator with the audit forwarder on the control-plane nodes) or
# Sysdig.
# Creates the namespace decoy-e2e; removes it at the end (KEEP=1 to keep).
#
# This script has not been run yet: it was written without an OpenShift
# cluster. Expect to adjust it on its first run.
set -euo pipefail
: "${IMG:?set IMG to the operator image}"
NS=${NS:-decoy-e2e}
pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAILED=1; }
info() { printf '  \033[34mINFO\033[0m %s\n' "$*"; }
has() { grep "$@" >/dev/null; }
FAILED=0
wait_for() { # seconds, command...
  local t=$1; shift
  for _ in $(seq "$t"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1
}
cleanup() {
  [ "${KEEP:-0}" = 1 ] && return
  oc -n "$NS" delete plant decoy-e2e --ignore-not-found --wait=true >/dev/null 2>&1 || true
  oc delete clusterbait decoy-e2e --ignore-not-found --wait=true >/dev/null 2>&1 || true
  oc delete honeyendpoint decoy-e2e --ignore-not-found --wait=true >/dev/null 2>&1 || true
  oc delete ns "$NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "preflight"
ver=$(oc get clusterversion version -o jsonpath='{.status.desired.version}')
info "OpenShift $ver"
case "$ver" in 4.1[0-6].*|4.[0-9].*) fail "OpenShift 4.17+ is required (ValidatingAdmissionPolicy)"; exit 1;; esac
if oc get crd adminnetworkpolicies.policy.networking.k8s.io >/dev/null 2>&1; then
  pass "AdminNetworkPolicy API present: quarantine will use it"
else
  info "no AdminNetworkPolicy API: quarantine falls back to NetworkPolicy"
fi

echo "install"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"; cleanup' EXIT
cp -r config "$tmp/" && (cd "$tmp/config/openshift" && kubectl kustomize . | sed "s#image: decoy-operator:latest#image: $IMG#") > "$tmp/install.yaml"
oc apply --server-side -f "$tmp/install.yaml" >/dev/null
# This test's namespace may get decoys and honey endpoints.
oc -n decoy-system patch configmap decoy-allowed-identities --type=merge -p '{"data":{"allowedNamespaces":"'"$NS"'"}}' >/dev/null
oc -n decoy-system rollout status deploy/decoy-operator --timeout=300s >/dev/null && pass "operator running under restricted-v2" || fail "operator did not start"
oc -n decoy-honey rollout status deploy/decoy-honey --timeout=300s >/dev/null && pass "honey server running" || fail "honey server did not start"
scc=$(oc -n decoy-system get pod -l app.kubernetes.io/name=decoy-operator -o jsonpath='{.items[0].metadata.annotations.openshift\.io/scc}')
[ "$scc" = restricted-v2 ] && pass "operator SCC: restricted-v2" || fail "operator SCC: $scc"
oc -n decoy-system get secret decoy-operator-webhook-tls >/dev/null 2>&1 && pass "service-ca issued the webhook certificate" || fail "no webhook certificate"
[ -n "$(oc get mutatingwebhookconfiguration decoy-operator-pod-injector -o jsonpath='{.webhooks[0].clientConfig.caBundle}')" ] && pass "service-ca injected the webhook CA" || fail "webhook caBundle empty"
[ -n "$(oc -n decoy-honey get cm decoy-ca -o jsonpath='{.data.service-ca\.crt}')" ] && pass "service-ca injected the honey CA bundle" || fail "decoy-ca empty in decoy-honey"

echo "detection pipeline"
cat <<YAML | oc apply -f - >/dev/null
apiVersion: v1
kind: Namespace
metadata: {name: $NS, labels: {decoy-e2e: "true"}}
YAML
oc -n "$NS" create deployment web --image=registry.access.redhat.com/ubi9/httpd-24 --port=8080 --dry-run=client -o yaml | oc apply -f - >/dev/null
oc -n "$NS" patch deployment web --type=merge -p '{"spec":{"template":{"metadata":{"labels":{"tier":"frontend"}}}}}' >/dev/null
oc -n "$NS" expose deployment web --port=8080 >/dev/null 2>&1 || true
oc -n "$NS" create route edge web --service=web >/dev/null 2>&1 || true
HOST=$(oc -n "$NS" get route web -o jsonpath='{.spec.host}')
cat <<YAML | oc apply -f - >/dev/null
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: ClusterBait
metadata: {name: decoy-e2e}
spec:
  # No other ClusterBait may use this identity (the sample's does).
  kubernetesToken: {serviceAccount: {name: argocd-deployer}}
  conditions: [{namespaces: [$NS]}]
  response:
    quarantine: {enabled: true, detach: true, includeInferred: false}
---
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: Plant
metadata: {name: decoy-e2e, namespace: $NS}
spec:
  baitRef: {name: decoy-e2e}
  pod:
    selector: {matchLabels: {tier: frontend}}
    mountPath: /etc/argocd
    secretName: argocd-deployer-kubeconfig
    volumeName: argocd-config
---
apiVersion: decoy.mattsimons.dev/v1alpha1
kind: HoneyEndpoint
metadata: {name: decoy-e2e}
spec:
  namespace: $NS
  host: $HOST
  annotations: {route.openshift.io/termination: edge}
  paths:
  - {path: /.env, preset: dotenv}
  - {path: /.git/config, preset: git-config}
YAML
wait_for 120 sh -c "oc -n $NS get plant decoy-e2e -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}' | grep -x True" \
  && pass "decoys placed; decoy token authenticates (TokenReview)" || fail "ClusterBait not Ready: $(oc get clusterbait decoy-e2e -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}')"
if wait_for 600 sh -c "oc get clusterbait decoy-e2e -o jsonpath='{.status.conditions[?(@.type==\"DetectionVerified\")].status}' | grep -x True"; then
  pass "heartbeat: $(oc get clusterbait decoy-e2e -o jsonpath='{.status.conditions[?(@.type=="DetectionVerified")].message}')"
else
  fail "heartbeat not detected within 10 minutes: the audit feed, Falco/Sysdig or the receiver is not working: $(oc get clusterbait decoy-e2e -o jsonpath='{.status.conditions[?(@.type=="DetectionVerified")].message}')"
  echo "  the remaining alert tests need a working pipeline; stopping"; exit 1
fi

echo "exploited pod"
oc -n "$NS" rollout restart deploy/web >/dev/null; oc -n "$NS" rollout status deploy/web --timeout=180s >/dev/null
POD=$(oc -n "$NS" get pod -l app=web,tier=frontend --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
POD_IP=$(oc -n "$NS" get pod "$POD" -o jsonpath='{.status.podIP}')
oc -n "$NS" exec "$POD" -- grep -q "token:" /etc/argocd/kubeconfig && pass "decoy kubeconfig mounted into $POD" || fail "decoy not mounted"
oc -n "$NS" exec "$POD" -- sh -c 'T=$(sed -n "s/^ *token: //p" /etc/argocd/kubeconfig); curl -sk -o /dev/null -H "Authorization: Bearer $T" https://kubernetes.default.svc/api/v1/namespaces/'"$NS"'/secrets' || true
if wait_for 120 sh -c "oc get clusterbait decoy-e2e -o jsonpath='{.status.incidents[0].rule}' | grep -x 'Decoy Kubernetes Credential Used'"; then
  ATTR=$(oc get clusterbait decoy-e2e -o jsonpath='{.status.incidents[0].attribution}')
  SRC=$(oc get clusterbait decoy-e2e -o jsonpath='{.status.incidents[0].sourceIP}')
  TRACED=$(oc get clusterbait decoy-e2e -o jsonpath='{.status.incidents[0].pod}')
  pass "alert recorded: source $SRC, traced to $TRACED ($ATTR)"
  if [ "$SRC" = "$POD_IP" ]; then
    pass "OVN-Kubernetes keeps the pod IP: attribution is exact (pod-ip)"
  else
    info "the API server saw $SRC, not the pod IP $POD_IP: attribution is inferred; set includeInferred: true to quarantine"
  fi
  [ "$TRACED" = "$NS/$POD" ] && pass "traced to the exploited pod" || fail "traced to $TRACED, expected $NS/$POD"
else
  fail "no incident for the credential use"
fi
if [ "${ATTR:-}" = pod-ip ]; then
  if wait_for 60 sh -c "oc -n $NS get pod $POD -o jsonpath='{.metadata.labels.decoy\.mattsimons\.dev/quarantined}' | grep -x true"; then
    pass "pod quarantined: $(oc get clusterbait decoy-e2e -o jsonpath='{.status.incidents[0].response}')"
    rc=0; oc -n "$NS" exec "$POD" -- curl -sk -m 5 -o /dev/null https://kubernetes.default.svc/healthz || rc=$?
    [ "$rc" = 28 ] && pass "isolated: egress blocked" || fail "egress not blocked (curl exit $rc)"
    oc get adminnetworkpolicy decoy-quarantine >/dev/null 2>&1 && pass "isolated with AdminNetworkPolicy" || info "isolated with NetworkPolicy"
    oc get clusterbait decoy-e2e -o jsonpath='{.status.quarantinedPods[*].pod}' | has "$NS/$POD" && pass "reported in status.quarantinedPods" || fail "not in quarantinedPods"
  else
    fail "pod not quarantined"
  fi
fi

echo "honey paths through the OpenShift router"
oc -n "$NS" get routes -o jsonpath='{range .items[*]}{.spec.path}{" "}{end}' | has "/.env" && pass "Ingress converted to Routes: $(oc -n "$NS" get routes -o jsonpath='{range .items[*]}{.spec.path}{" "}{end}')" || fail "no Route for /.env"
for _ in $(seq 60); do body=$(curl -sk -m 10 "https://$HOST/.env" || true); [[ "$body" == *AWS_ACCESS_KEY_ID=AKIA* ]] && break; sleep 3; done
[[ "$body" == *AWS_ACCESS_KEY_ID=AKIA* ]] && pass "/.env served over HTTPS on the app's host" || fail "/.env not served"
body=$(curl -sk -m 10 "https://$HOST/" || true); [ -n "$body" ] && pass "/ still served by the application" || fail "application broken"
if wait_for 60 sh -c "oc get honeyendpoint decoy-e2e -o jsonpath='{.status.incidents[0].sourceIP}' | grep ."; then
  pass "hit recorded from $(oc get honeyendpoint decoy-e2e -o jsonpath='{.status.incidents[0].sourceIP}') (should be this machine's public IP, not a node or router IP)"
else
  fail "no honey incident"
fi

echo "monitoring"
oc -n decoy-system get servicemonitor decoy-operator >/dev/null 2>&1 && pass "ServiceMonitor installed" || fail "no ServiceMonitor"
THANOS=$(oc -n openshift-monitoring get route thanos-querier -o jsonpath='{.spec.host}' 2>/dev/null || true)
if [ -n "$THANOS" ]; then
  q=$(curl -sk -m 20 -H "Authorization: Bearer $(oc whoami -t)" "https://$THANOS/api/v1/query?query=max(decoy_detection_heartbeat_success)" || true)
  [[ "$q" == *'"1"'* ]] && pass "Prometheus scrapes the operator (heartbeat = 1)" || info "heartbeat metric not yet in Prometheus (user-workload monitoring enabled?): $q"
fi

[ "$FAILED" = 0 ] && echo "all checks passed" || { echo "some checks failed"; exit 1; }
