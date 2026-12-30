#!/usr/bin/env bash
# Checks the demo namespace from inside the cluster. Works with either mesh, or none:
#   deploy/test/verify.sh          expects protection
#   deploy/test/verify.sh --open   expects no protection (baseline without a mesh)
set -euo pipefail
expect_open=${1:-}
failed=0
check() { # name, actual, expected regex
  if [[ $2 =~ ^($3)$ ]]; then echo "ok    $1: $2"; else echo "FAIL  $1: got $2, want $3"; failed=1; fi
}

# "client" is a normal in-mesh caller, "outsider" is not in the mesh, and "intruder" runs the
# real gateway binary in the mesh under a service account that no policy allows.
pod_ip=$(kubectl -n demo get pod -l app=agent -o jsonpath='{.items[0].status.podIP}')
image=$(kubectl -n demo get deploy gateway -o jsonpath='{.spec.template.spec.containers[?(@.name=="gateway")].image}')
cleanup() {
  kubectl delete ns mesh-test-outside --ignore-not-found >/dev/null
  kubectl -n demo delete pod,sa,svc -l purpose=mesh-test >/dev/null
}
trap cleanup EXIT
cleanup # left over from an interrupted run
sed "s|AGENT_POD_IP|$pod_ip|; s|GATEWAY_IMAGE|$image|" "$(dirname "$0")/clients.yaml" | kubectl apply -f - >/dev/null
kubectl -n demo wait --for=condition=Ready pod -l purpose=mesh-test --timeout=60s >/dev/null
kubectl -n mesh-test-outside wait --for=condition=Ready pod/outsider --timeout=60s >/dev/null

run() { kubectl -n "$1" exec "$2" -c curl -- curl -s -m 10 "${@:3}" || true; }
status() { run "$1" "$2" -o /dev/null -w '%{http_code}' "$3"; }

check "allowed caller" "$(status demo client http://gateway/v1/agents/a1)" 200
# One keep-alive client, so all requests go through one gateway pod and its single gRPC channel.
served=$(run demo client -H 'content-type: application/json' -d '{"taskId":"t"}' -w '\n' \
  $(for _ in $(seq 60); do echo http://gateway/v1/tasks:run; done) |
  grep -o '"served-by":"[^"]*"' | sort | uniq -c | awk '{print $1}' | xargs) || true # no match: let the check below report it
if [[ $expect_open ]]; then
  echo "info  60 requests per agent replica: $served"
  denied=200 plaintext=200
else
  check "60 requests reach all 3 replicas" "$(wc -w <<<"$served" | xargs) ($served)" '3 .*'
  denied='403|502|503' plaintext='000|403|502|503'
fi
check "wrong identity, via the service" "$(status demo client http://intruder/v1/agents/a1)" "$denied"
check "wrong identity, straight to a pod IP" "$(status demo client http://intruder-direct/v1/agents/a1)" "$denied"
check "plaintext from outside the mesh" "$(status mesh-test-outside outsider http://gateway.demo/v1/agents/a1)" "$plaintext"
exit $failed
