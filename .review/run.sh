#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run in a clean checkout of the candidate with Go and Docker on Linux amd64.
set -euo pipefail
[[ "$(uname -sm)" == "Linux x86_64" ]]
work=$(mktemp -d)
export LAB_NAME="talon-check-$$-${RANDOM}" KUBECONFIG="$work/kubeconfig"
here=$(cd "$(dirname "$0")" && pwd)
test -f actionners/kubernetes/evict/evict.go
curl --retry 3 -fsSL https://github.com/kubernetes-sigs/kind/releases/download/v0.29.0/kind-linux-amd64 -o "$work/kind"
curl --retry 3 -fsSL https://dl.k8s.io/release/v1.33.1/bin/linux/amd64/kubectl -o "$work/kubectl"
echo "c72eda46430f065fb45c5f70e7c957cc9209402ef309294821978677c8fb3284  $work/kind" | sha256sum -c -
echo "5de4e9f2266738fd112b721265a0c1cd7f4e5208b670f811861f699474a100a3  $work/kubectl" | sha256sum -c -
chmod +x "$work/kind" "$work/kubectl"
go build -o "$work/check" "$here/check.go"
image=kindest/node:v1.33.1@sha256:050072256b9a903bd914c0b2866828150cb229cea0efe5892e2b644d5dd3b34f
"$work/kind" create cluster --name "$LAB_NAME" --kubeconfig "$KUBECONFIG" --image "$image" --wait 100s
function cleanup(){
 "$work/kind" delete cluster --name "$LAB_NAME"
 rm -rf -- "$work"
}
trap cleanup EXIT
function kc(){ "$work/kubectl" --kubeconfig="$KUBECONFIG" --context="kind-$LAB_NAME" -n evict-check "$@"; }
pause=$(docker exec "$LAB_NAME-control-plane" crictl images -o json | jq -er '[.images[].repoTags[]? | select(startswith("registry.k8s.io/pause:"))][0]')
kc create namespace evict-check
kc create serviceaccount reviewer
kc create -f - <<'YAML'
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: evict
rules:
- apiGroups: [""]
  resources: ["pods"]
  verbs: ["get"]
- apiGroups: [""]
  resources: ["pods/eviction"]
  verbs: ["create"]
- apiGroups: ["policy"]
  resources: ["poddisruptionbudgets"]
  verbs: ["list"]
YAML
kc create rolebinding review --role=evict --serviceaccount=evict-check:reviewer
if kc auth can-i delete pods --as=system:serviceaccount:evict-check:reviewer; then exit 1; fi
kc create deployment web --image="$pause" --replicas=3
kc rollout status deployment/web --timeout=120s
target=$(kc get pods -l app=web -o jsonpath='{.items[0].metadata.name}')
uid=$(kc get pod "$target" -o jsonpath='{.metadata.uid}')
"$work/check" uncovered "$target"
kc create pdb web --selector=app=web --min-available=3
kc wait --for=jsonpath='{.status.currentHealthy}'=3 pdb/web --timeout=60s
kc get pdb web
test "$(kc get pdb web -o jsonpath='{.status.disruptionsAllowed}')" = 0
"$work/check" blocked "$target"
test "$(kc get pod "$target" -o jsonpath='{.metadata.uid}')" = "$uid"
test -z "$(kc get pod "$target" -o jsonpath='{.metadata.deletionTimestamp}')"
kc patch pdb web --type=merge -p '{"spec":{"minAvailable":2}}'
kc wait --for=jsonpath='{.status.disruptionsAllowed}'=1 pdb/web --timeout=60s
kc get pdb web
"$work/check" allowed "$target"
for attempt in {1..60}; do
 if kc get pods -l app=web -o json | jq -e --arg old "$uid" '
    (.items | length)==3 and
    all(.items[]; .metadata.uid != $old and .metadata.deletionTimestamp==null and
       any(.status.conditions[]?; .type=="Ready" and .status=="True"))' >/dev/null; then
  kc get pods -l app=web
  echo "PASS | uncovered: no write | protected: 429 with original UID intact | permitted: 201, original gone, 3 replacements/survivors Ready"
  exit 0
 fi
 sleep 1
done
echo "Timed out waiting for all three ready pods" >&2
exit 1
