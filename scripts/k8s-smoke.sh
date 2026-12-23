#!/usr/bin/env bash
# Deploys Hostward to the current cluster, starts a Deployment that needs more
# CPU than its limit, and checks that the agent names that Deployment.
set -euo pipefail
cd "$(dirname "$0")/.."

token=$(openssl rand -hex 24)
kubectl create namespace hostward
kubectl -n hostward create secret generic hostward --from-literal=token="$token"
kubectl apply -f deploy/kubernetes.yaml
kubectl -n hostward rollout status statefulset/hostward-server --timeout=120s
kubectl -n hostward rollout status daemonset/hostward-agent --timeout=120s

kubectl create deployment busy-api --image=busybox:1.37 -- sh -c 'while :; do :; done'
kubectl set resources deployment busy-api --limits=cpu=100m
kubectl rollout status deployment/busy-api --timeout=120s

kubectl -n hostward port-forward service/hostward-server 8480 >/dev/null &
trap 'kill %1' EXIT

for _ in $(seq 60); do
  found=$(curl -sf -H "Authorization: Bearer $token" 'http://127.0.0.1:8480/v1/incidents' |
    jq -c '[.[]? | select(.kind == "cpu_throttled" and .service == "busy-api")][0] // empty' || true)
  if [ -n "$found" ]; then
    echo "found: $found"
    exit 0
  fi
  sleep 2
done
echo "no cpu_throttled incident for busy-api" >&2
curl -s -H "Authorization: Bearer $token" 'http://127.0.0.1:8480/v1/incidents' >&2 || true
kubectl -n hostward logs daemonset/hostward-agent --tail=50 >&2
exit 1
