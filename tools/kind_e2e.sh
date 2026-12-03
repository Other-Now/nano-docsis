#!/usr/bin/env bash
# CMTS + 4 cm_sim pods (1000 modems) on a kind cluster. Needs docker, kind, kubectl.
# Writes results/kind_e2e.json lines (one per node pod + the CMTS line).
set -euo pipefail
cd "$(dirname "$0")/.."
CLUSTER=${CLUSTER:-nd}
OUT=${OUT:-results/kind_e2e.jsonl}

docker build -f deploy/Dockerfile -t nano-docsis:dev .
kind get clusters | grep -qx "$CLUSTER" || kind create cluster --name "$CLUSTER" --wait 120s
kind load docker-image nano-docsis:dev --name "$CLUSTER"

kubectl delete job cm-nodes --ignore-not-found
kubectl apply -f deploy/k8s/cmts.yaml
kubectl rollout status deploy/cmts --timeout=120s
kubectl apply -f deploy/k8s/cm-nodes.yaml
kubectl wait --for=condition=complete job/cm-nodes --timeout=300s || {
  kubectl get pods -o wide; kubectl logs deploy/cmts --tail=50; exit 1; }

: > "$OUT"
for p in $(kubectl get pods -l job-name=cm-nodes -o name); do
  kubectl logs "$p" | tail -1 >> "$OUT"
done
# The CMTS logs the moment the 1000th REG-ACK arrives.
line=$(kubectl logs deploy/cmts | grep -m1 "modems registered" || true)
echo "{\"cmts_log\":\"$line\"}" >> "$OUT"
cat "$OUT"
