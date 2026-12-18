#!/usr/bin/env bash
# Install the Helm chart into the dev k3s cluster (podman compose --profile k8s) and test it
# for real: helm test, then an in-cluster check that signs in to the demo Vaults with
# Kubernetes auth as the chart's own service account, and an upgrade that must keep the
# generated session key.   make helm-test
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1091
source scan/versions.env
ENGINE=${CONTAINER_ENGINE:-podman}
K3S=lockstep-k3s-1
NS=lockstep-helm
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
k() { "$ENGINE" exec "$K3S" kubectl "$@"; }

log "Stack with k3s, and the current app image"
"$ENGINE" compose --profile k8s up --build -d >/dev/null 2>&1
"$ENGINE" compose --profile k8s run --rm k8s-vault >/dev/null   # (re)applies the Vault roles
until k get --raw /readyz >/dev/null 2>&1; do sleep 2; done
APP_IMAGE=$("$ENGINE" compose images app --format json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); d=d[0] if isinstance(d,list) else d; print(d.get('ID') or d.get('Id'))")
"$ENGINE" tag "$APP_IMAGE" localhost/lockstep:helm-test
"$ENGINE" save localhost/lockstep:helm-test | "$ENGINE" exec -i "$K3S" ctr -n k8s.io images import - >/dev/null

"$ENGINE" exec "$K3S" cat /k3s-out/kubeconfig.yaml | sed 's#https://127.0.0.1:6443#https://k3s:6443#' > "$WORK/kubeconfig"
helm() {
  "$ENGINE" run --rm --network lockstep_default -v "$WORK/kubeconfig:/kube/config:ro,Z" -e KUBECONFIG=/kube/config \
    -v "$PWD/charts:/charts:Z" -v "$PWD/dev/k8s/helm-values.yaml:/values.yaml:ro,Z" "$HELM_IMG" "$@"
}

log "helm upgrade --install (namespace $NS)"
helm upgrade --install lockstep /charts/lockstep -n "$NS" --create-namespace -f /values.yaml --wait --timeout 4m \
  | grep -E 'STATUS|REVISION'
k -n "$NS" rollout restart deploy/lockstep >/dev/null && k -n "$NS" rollout status deploy/lockstep --timeout=180s >/dev/null

log "helm test"
helm test lockstep -n "$NS" --logs | grep -E 'Phase|ok:'

log "In-cluster check (Kubernetes auth as $NS/lockstep, shared sessions, compare, allowlist)"
"$ENGINE" exec -i "$K3S" sh -c 'cat > /tmp/incluster_check.py' < dev/k8s/incluster_check.py
k -n "$NS" delete pod probe --ignore-not-found --now >/dev/null 2>&1 || true
"$ENGINE" exec "$K3S" sh -c "kubectl -n $NS run probe --image=localhost/lockstep:helm-test --image-pull-policy=Never \
  --restart=Never --rm -i --quiet --command -- python -c \"\$(cat /tmp/incluster_check.py)\""

log "Drift check: one run of the CronJob, signed in as $NS/lockstep-drift-check"
k -n "$NS" delete job drift-now --ignore-not-found >/dev/null
k -n "$NS" create job drift-now --from=cronjob/lockstep-drift-check >/dev/null
for _ in $(seq 1 60); do
  code=$(k -n "$NS" get pods -l job-name=drift-now -o jsonpath='{.items[0].status.containerStatuses[0].state.terminated.exitCode}' 2>/dev/null || true)
  [[ -n $code ]] && break; sleep 2
done
logs=$(k -n "$NS" logs job/drift-now)
echo "$logs" | grep -E '^(Left|Right):|secrets:|Waiver'
# 0 (no drift) or 1 (drift): it compared. 2 would mean it couldn't sign in or compare.
[[ $code == 0 || $code == 1 ]] || { echo "drift check exited ${code:-?}:"; echo "$logs" | tail -5; exit 1; }
grep -q "Waiver for nothing/\* matches nothing now" <<<"$logs" || { echo "waivers weren't read"; exit 1; }
echo "drift check ran (exit $code)"
k -n "$NS" delete job drift-now >/dev/null

log "Configuration drift: one run of its CronJob, signed in as $NS/lockstep-config-drift"
"$ENGINE" exec -i "$K3S" sh -c "cat > /tmp/a.json" <<'STATE'
{"format_version": "1.0", "values": {"root_module": {"resources": [
  {"address": "vault_mount.app", "mode": "managed", "type": "vault_mount", "provider_name": "registry.opentofu.org/hashicorp/vault",
   "values": {"path": "app-config", "type": "kv"}},
  {"address": "vault_policy.gone", "mode": "managed", "type": "vault_policy", "provider_name": "registry.opentofu.org/hashicorp/vault",
   "values": {"name": "never-there", "policy": "path \"x\" { capabilities = [\"read\"] }"}}]}}}
STATE
k -n "$NS" delete configmap vault-state --ignore-not-found >/dev/null
k -n "$NS" create configmap vault-state --from-file=a.json=/tmp/a.json >/dev/null
k -n "$NS" delete job config-now --ignore-not-found >/dev/null
k -n "$NS" create job config-now --from=cronjob/lockstep-config-drift >/dev/null
for c in config policies; do
  code=
  for _ in $(seq 1 60); do
    code=$(k -n "$NS" get pods -l job-name=config-now \
      -o jsonpath="{.items[0].status.containerStatuses[?(@.name==\"$c\")].state.terminated.exitCode}" 2>/dev/null || true)
    [[ -n $code ]] && break; sleep 2
  done
  logs=$(k -n "$NS" logs job/config-now -c "$c")
  echo "$logs" | tail -8
  # the demo Vault has plenty the state doesn't: 1 (drift). 2 would mean it couldn't sign in or compare.
  [[ $code == 1 ]] || { echo "config drift ($c) exited ${code:-?}"; exit 1; }
  grep -q "matches nothing now" <<<"$logs" || { echo "waivers weren't read"; exit 1; }
  grep -q "Missing right" <<<"$logs" && { echo "the documented policy isn't enough"; exit 1; }
  echo "$c check ran (exit $code)"
done
k -n "$NS" delete job config-now >/dev/null

log "/metrics"
"$ENGINE" exec "$K3S" sh -c "kubectl -n $NS run metrics-probe --image=localhost/lockstep:helm-test --image-pull-policy=Never \
  --restart=Never --rm -i --quiet --command -- python -c \"import urllib.request; t=urllib.request.urlopen('http://lockstep/metrics').read().decode(); assert 'lockstep_http_requests_total' in t, t[:300]; print('metrics served')\""

log "Upgrade keeps the generated session key"
before=$(k -n "$NS" get secret lockstep-session -o jsonpath='{.data.session-key}')
helm upgrade lockstep /charts/lockstep -n "$NS" -f /values.yaml --set replicaCount=3 --wait --timeout 4m | grep REVISION
after=$(k -n "$NS" get secret lockstep-session -o jsonpath='{.data.session-key}')
[[ "$before" == "$after" ]] || { echo "session key changed on upgrade"; exit 1; }
echo "session key kept"
helm upgrade lockstep /charts/lockstep -n "$NS" -f /values.yaml --wait --timeout 4m >/dev/null   # back to 2 replicas

echo; echo "HELM TEST: PASS   (remove with: podman exec $K3S kubectl delete namespace $NS)"
