#!/usr/bin/env bash
# kind has no OpenShift service-ca: make a self-signed serving certificate
# for the webhook Service and put its CA into the webhook configuration.
set -euo pipefail
dir=$(mktemp -d); trap 'rm -r "$dir"' EXIT
svc=decoy-operator-webhook.decoy-system.svc
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$svc" \
  -addext "subjectAltName=DNS:$svc,DNS:$svc.cluster.local" \
  -keyout "$dir/tls.key" -out "$dir/tls.crt" 2>/dev/null
kubectl -n decoy-system create secret tls decoy-operator-webhook-tls \
  --cert="$dir/tls.crt" --key="$dir/tls.key" --dry-run=client -o yaml | kubectl apply -f -
ca=$(base64 -w0 < "$dir/tls.crt")
# What OpenShift's service-ca would inject: the CA bundle for clients
# (honey server, Falco) verifying the operator.
for ns in decoy-honey falco-audit; do
  kubectl get ns "$ns" >/dev/null 2>&1 || continue
  kubectl -n "$ns" create configmap decoy-ca --from-file=service-ca.crt="$dir/tls.crt" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
done
kubectl patch mutatingwebhookconfiguration decoy-operator-pod-injector --type=json \
  -p "[{\"op\":\"add\",\"path\":\"/webhooks/0/clientConfig/caBundle\",\"value\":\"$ca\"}]"
