#!/usr/bin/env bash
# Bursts of synthetic Falco alerts at the receiver, from a pod in the
# cluster, over kept-alive connections like Falco's http_output with
# keep_alive. Fails on any error or timeout, or if accepted alerts go
# unrecorded.
#   1. one source, many requests (an agent hammering with a stolen token)
#   2. many sources (proxy rotation): every alert is new activity
# ROLLOUT=1 runs burst 1 for DURATION seconds and restarts the operator
# part-way through.
set -euo pipefail
pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
N1=${N1:-500} N2=${N2:-300} CONC=${CONC:-5} ROLLOUT=${ROLLOUT:-0} DURATION=${DURATION:-45}

kubectl -n scanner get pod scanner >/dev/null 2>&1 || {
  kubectl create ns scanner >/dev/null 2>&1 || true
  kubectl -n scanner run scanner --image=docker.io/curlimages/curl:8.11.1 --command -- sleep 3600 >/dev/null
}
kubectl -n scanner wait --for=condition=Ready pod/scanner --timeout=90s >/dev/null
TOKEN=$(kubectl -n decoy-system get secret decoy-alert-receiver-token -o jsonpath='{.data.token}' | base64 -d)
URL="https://decoy-operator-webhook.decoy-system.svc/falco/$TOKEN"
RUN=$RANDOM
alert() { # $1 = source IP
  printf '{"rule":"Decoy Kubernetes Credential Used","priority":"Critical","output":"x","output_fields":{"ka.user.name":"system:serviceaccount:shop:argocd-deployer","ka.verb":"get","ka.uri":"/api/v1/namespaces/shop/secrets","json.value[/sourceIPs/0]":"%s","ka.useragent":"load-%s"}}' "$1" "$RUN"
}

# One source: each worker sends batches of 200 over one connection.
same_source() { # $1 = alerts per worker (0 = until $2 seconds pass), $2 = seconds, $3 = source IP
  kubectl -n scanner exec scanner -- sh -c '
URL="'"$URL"'"; DATA='"'$(alert "$3")'"'
batch=200; [ '"$1"' -gt 0 ] && [ '"$1"' -lt $batch ] && batch='"$1"'
urls=$(for i in $(seq $batch); do printf "%s " "$URL"; done)
end=$(( $(date +%s) + '"$2"' ))
for w in $(seq '"$CONC"'); do ( sent=0
  while :; do
    if [ '"$1"' -gt 0 ]; then [ $sent -ge '"$1"' ] && break; else [ $(date +%s) -ge $end ] && break; fi
    curl -sk -m 30 -X POST -H "Content-Type: application/json" -d "$DATA" -w "%{http_code} %{time_total}\n" -o /dev/null $urls 2>/dev/null || true
    sent=$((sent+batch))
  done ) & done; wait'
}

# Many sources: one request per source, chained over one connection.
many_sources() { # $1 = number of sources
  kubectl -n scanner exec scanner -- sh -c '
URL="'"$URL"'"
per=$(( ('"$1"' + '"$CONC"' - 1) / '"$CONC"' ))
for w in $(seq 0 $(('"$CONC"' - 1))); do (
  set --
  for i in $(seq 1 $per); do n=$((w*per+i)); [ $n -le '"$1"' ] || break
    ip=$(printf "2001:db8:'"$RUN"'::%x" $n)
    set -- "$@" --next -sk -m 30 -o /dev/null -X POST -H "Content-Type: application/json" -w "%{http_code} %{time_total}\n" \
      -d "{\"rule\":\"Decoy Kubernetes Credential Used\",\"output_fields\":{\"ka.user.name\":\"system:serviceaccount:shop:argocd-deployer\",\"json.value[/sourceIPs/0]\":\"$ip\"}}" "$URL"
  done
  [ $# -gt 0 ] && { shift; curl "$@" 2>/dev/null || true; }
) & done; wait'
}

report() { # stdin: "code latency" lines; $1 = seconds. Prints summary; fails on non-2xx.
  awk -v secs="$1" '{c[$1]++; a[NR]=$2} END{
    n=asort(a); printf "  sent %d alerts in %ds (%.0f/s)", NR, secs, NR/(secs?secs:1)
    for (k in c) printf ", HTTP %s x%d", k, c[k]
    printf ", p50 %.3fs, p95 %.3fs, max %.3fs\n", a[int(n*0.5)], a[int(n*0.95)], a[n]}'
}

IP1="198.51.$((RUN % 250)).$((RUN % 199 + 1))"
if [ "$ROLLOUT" = 1 ]; then
  echo "burst 1: one source for ${DURATION}s, $CONC connections, operator restarted at +5s"
  ( sleep 5; kubectl -n decoy-system rollout restart deploy/decoy-operator >/dev/null ) &
  start=$(date +%s); out=$(same_source 0 "$DURATION" "$IP1"); secs=$(( $(date +%s) - start )); wait
  kubectl -n decoy-system rollout status deploy/decoy-operator --timeout=180s >/dev/null
else
  echo "burst 1: $N1 alerts from one source, $CONC connections"
  start=$(date +%s); out=$(same_source $(( N1 / CONC )) 0 "$IP1"); secs=$(( $(date +%s) - start ))
fi
echo "$out" | report "$secs"
accepted=$(echo "$out" | grep -c '^202 ' || true)
total=$(echo "$out" | grep -c . || true)
[ "$accepted" = "$total" ] && pass "all $total accepted, no errors or timeouts" || fail "$((total - accepted)) of $total not accepted"
sleep 5   # two flush intervals
sum=$(kubectl get clusterbait argocd-deployer -o json | python3 -c "
import json,sys; p=json.load(sys.stdin)
print(sum(i.get('count',1) for i in p['status'].get('incidents',[]) if i.get('sourceIP')=='$IP1'))")
[ "$sum" = "$accepted" ] && pass "all $accepted recorded as merged counts" || fail "recorded $sum of $accepted accepted"

echo "burst 2: $N2 alerts from $N2 different sources"
start=$(date +%s); out=$(many_sources "$N2"); secs=$(( $(date +%s) - start ))
echo "$out" | report "$secs"
accepted=$(echo "$out" | grep -c '^202 ' || true)
[ "$accepted" = "$N2" ] && pass "all $N2 accepted, no errors or timeouts" || fail "$((N2 - accepted)) of $N2 not accepted"
for _ in $(seq 60); do
  newest=$(kubectl get clusterbait argocd-deployer -o jsonpath='{.status.incidents[0].sourceIP}')
  case "$newest" in 2001:db8:$RUN::*) break;; esac; sleep 1
done
case "$newest" in 2001:db8:$RUN::*) pass "incidents recorded (status keeps the newest 20)";; *) fail "no incidents from burst 2";; esac

logs=$(kubectl -n decoy-system logs -l app.kubernetes.io/name=decoy-operator --since=10m --tail=-1)
echo "  dropped (queue full): $(grep -c 'alert queue full' <<<"$logs" || true), flush retries: $(grep -c 'recording incidents; will retry' <<<"$logs" || true)"
