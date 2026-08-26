#!/usr/bin/env bash
# Acceptance test for the hardening.
#
# Same rule as Projects 2 and 3: assert the OBSERVABLE PROPERTY, not the
# configuration meant to produce it. In this project that rule earned its place
# three separate times, each in the same shape:
#
#   * a NetworkPolicy allowing the node range that could never match, because
#     Calico sources host-to-pod traffic from a tunnel address in the pod CIDR
#   * a static pod's mirror pod read immediately after a restart, reporting the
#     command line of the process being replaced
#   * an encryption config that was correct, verified by a probe that used a
#     tool the cluster does not have installed
#
# None of those were visible in any manifest. Every check below therefore opens
# a socket, reads a running process, or asks the API server to make a decision.
#
# Exits non-zero on any failure.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_inventory

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

PASS=0; FAIL=0; SKIP=0
pass() { PASS=$(( PASS + 1 )); printf '\033[1;32m  PASS\033[0m %s\n' "$*"; }
fail() { FAIL=$(( FAIL + 1 )); printf '\033[1;31m  FAIL\033[0m %s\n' "$*"; }
skip() { SKIP=$(( SKIP + 1 )); printf '\033[1;33m  SKIP\033[0m %s\n' "$*"; }
section() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }

check() {
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}

OUTDIR="${REPO_ROOT}/docs/security"

# ---------------------------------------------------------------------------
section "Control plane flags (read from the running processes)"

api_cmd="$(kubectl -n kube-system get pod "kube-apiserver-${CP1_NAME}" \
  -o jsonpath='{.spec.containers[0].command}' 2>/dev/null || true)"

for flag in "--profiling=false" \
            "--kubelet-certificate-authority=/etc/kubernetes/pki/ca.crt" \
            "--service-account-extend-token-expiration=false" \
            "--encryption-provider-config="; do
  if [[ "$api_cmd" == *"$flag"* ]]; then
    pass "kube-apiserver has ${flag}"
  else
    fail "kube-apiserver is NOT running with ${flag}"
  fi
done

for comp in kube-controller-manager kube-scheduler; do
  cmd="$(kubectl -n kube-system get pod "${comp}-${CP1_NAME}" \
    -o jsonpath='{.spec.containers[0].command}' 2>/dev/null || true)"
  [[ "$cmd" == *"--profiling=false"* ]] \
    && pass "${comp} has --profiling=false" \
    || fail "${comp} is NOT running with --profiling=false"
done

owner="$(remote "$CP1_PUBLIC" 'stat -c %U:%G /var/lib/etcd' 2>/dev/null || echo unknown)"
[[ "$owner" == "etcd:etcd" ]] \
  && pass "/var/lib/etcd owned by etcd:etcd" \
  || fail "/var/lib/etcd owned by ${owner}, expected etcd:etcd"

# The flag that could silently break logs and exec. Nothing in any status field
# reports this; it only shows up when someone tries to read a log.
probe_pod="$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o name 2>/dev/null | head -1 | cut -d/ -f2 || true)"
if [[ -n "$probe_pod" ]]; then
  check "kubectl logs still works with certificate verification enabled" \
    kubectl -n kube-system logs "$probe_pod" --tail=1
else
  skip "no CoreDNS pod to probe kubectl logs against"
fi

# ---------------------------------------------------------------------------
section "Kubelet configuration (read from each kubelet's effective config)"

for i in "${!NODE_NAME[@]}"; do
  name="${NODE_NAME[$i]}"; host="${NODE_PUBLIC[$i]}"

  # configz is the kubelet reporting what it is actually running with, which is
  # a different claim from what is written in its config file.
  eff="$(kubectl get --raw "/api/v1/nodes/${name}/proxy/configz" 2>/dev/null | python3 -c '
import json, sys
try: k = json.load(sys.stdin)["kubeletconfig"]
except Exception: print("unreadable unreadable"); raise SystemExit
print("%s %s" % (k.get("seccompDefault"), k.get("podPidsLimit")))' 2>/dev/null || echo "unreadable unreadable")"
  read -r eff_seccomp eff_pids <<<"$eff"

  if [[ "$eff_seccomp" == "unreadable" ]]; then
    fail "${name}: could not read the kubelet's effective config"
  else
    [[ "$eff_seccomp" == "True" || "$eff_seccomp" == "true" ]] \
      && pass "${name}: seccompDefault=true" \
      || fail "${name}: seccompDefault=${eff_seccomp}"
    [[ -n "$eff_pids" && "$eff_pids" != "None" && "$eff_pids" -gt 0 ]] \
      && pass "${name}: podPidsLimit=${eff_pids}" \
      || fail "${name}: podPidsLimit not set (${eff_pids})"
  fi

  modes="$(remote "$host" '
    for f in /var/lib/kubelet/config.yaml /usr/lib/systemd/system/kubelet.service; do
      [ -f "$f" ] && stat -c "%a" "$f" || echo missing
    done | tr "\n" " "' 2>/dev/null || echo "error")"
  if [[ "$modes" == *"600 600"* ]]; then
    pass "${name}: kubelet config and unit file are mode 600"
  else
    fail "${name}: kubelet file modes are '${modes}', expected 600 600"
  fi
done

# ---------------------------------------------------------------------------
section "Secrets encrypted at rest (measured on disk, not in config)"

CANARY_NS=default
CANARY_NAME="verify-canary-$$"
CANARY_VALUE="canary-$(head -c 12 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 16)"

cleanup_canary() { kubectl -n "$CANARY_NS" delete secret "$CANARY_NAME" >/dev/null 2>&1 || true; }
trap cleanup_canary EXIT

if kubectl -n "$CANARY_NS" create secret generic "$CANARY_NAME" \
     --from-literal=canary="$CANARY_VALUE" >/dev/null 2>&1; then
  sleep 3
  probe="$(remote "$CP1_PUBLIC" "
    plain=\$(grep -rc -- '${CANARY_VALUE}' /var/lib/etcd 2>/dev/null | awk -F: '{s+=\$2} END {print s+0}')
    marker=\$(grep -rc -- 'k8s:enc:' /var/lib/etcd 2>/dev/null | awk -F: '{s+=\$2} END {print s+0}')
    echo \"\${plain} \${marker}\"
  " 2>/dev/null || echo "ERR ERR")"
  read -r plain_hits marker_hits <<<"$probe"

  if [[ "$plain_hits" == "ERR" ]]; then
    fail "could not search /var/lib/etcd to verify encryption"
  elif [[ "$plain_hits" == "0" && "${marker_hits:-0}" != "0" ]]; then
    pass "a freshly written Secret is not readable in etcd (${marker_hits} encrypted entries)"
  elif [[ "$plain_hits" != "0" ]]; then
    fail "SECRET PLAINTEXT IS READABLE IN etcd (${plain_hits} matches). Encryption is not in effect."
  else
    fail "no encryption marker found in etcd; encryption is probably not active"
  fi
else
  fail "could not create the canary Secret"
fi

# ---------------------------------------------------------------------------
section "Network isolation (measured with real connections)"

POLICY_NS=(reader headlamp cnpg-system cert-manager monitoring)
for ns in "${POLICY_NS[@]}"; do
  n="$(kubectl -n "$ns" get networkpolicy --no-headers 2>/dev/null | wc -l || echo 0)"
  (( n > 0 )) \
    && pass "${ns}: ${n} NetworkPolicies" \
    || fail "${ns}: no NetworkPolicies"

  # A default-deny that selects nothing is the failure this catches.
  if kubectl -n "$ns" get networkpolicy default-deny -o json 2>/dev/null | python3 -c '
import json, sys
s = json.load(sys.stdin)["spec"]
sel = s.get("podSelector", {})
types = set(s.get("policyTypes", []))
sys.exit(0 if sel == {} and {"Ingress", "Egress"} <= types else 1)'; then
    pass "${ns}: default-deny covers all pods, both directions"
  else
    fail "${ns}: default-deny does not select every pod in both directions"
  fi
done

PROBE_POD="verify-netpol-probe"
probe_conn() {
  local host="$1" port="$2" out
  kubectl -n default delete pod "$PROBE_POD" --ignore-not-found --wait=true >/dev/null 2>&1
  kubectl -n default run "$PROBE_POD" --image=busybox:1.37 --restart=Never --quiet \
    --overrides='{"spec":{"containers":[{"name":"probe","image":"busybox:1.37","command":["sh","-c","nc -z -w 5 '"$host"' '"$port"' && echo REACHABLE || echo BLOCKED"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}}}]}}' \
    >/dev/null 2>&1 || { echo "PROBE-FAILED"; return; }
  kubectl -n default wait --for=jsonpath='{.status.phase}'=Succeeded "pod/${PROBE_POD}" --timeout=60s >/dev/null 2>&1 || true
  out="$(kubectl -n default logs "$PROBE_POD" 2>/dev/null | tr -d '[:space:]')"
  kubectl -n default delete pod "$PROBE_POD" --ignore-not-found --wait=false >/dev/null 2>&1
  echo "${out:-NO-OUTPUT}"
}

for target in "the database|reader-db-rw.reader.svc.cluster.local|5432" \
              "Grafana|kps-grafana.monitoring.svc.cluster.local|80" \
              "Headlamp|headlamp.headlamp.svc.cluster.local|80"; do
  IFS='|' read -r label host port <<<"$target"
  result="$(probe_conn "$host" "$port")"
  [[ "$result" == "BLOCKED" ]] \
    && pass "${label} is unreachable from an unrelated pod" \
    || fail "${label} is ${result} from an unrelated pod, expected BLOCKED"
done

# The other half: what must still work. A policy set that blocks everything is
# not a success.
for target in "the application|miniflux|reader|80" \
              "Grafana|kps-grafana|monitoring|80"; do
  IFS='|' read -r label svc ns port <<<"$target"
  ip="$(kubectl -n "$ns" get svc "$svc" -o jsonpath='{.spec.clusterIP}' 2>/dev/null || true)"
  if [[ -n "$ip" && "$ip" != "None" ]]; then
    if remote "$CP1_PUBLIC" "timeout 6 bash -c 'exec 3<>/dev/tcp/${ip}/${port}'" >/dev/null 2>&1; then
      pass "${label} is still reachable from the control plane (SSH tunnel works)"
    else
      fail "${label} is NOT reachable from the control plane; the tunnel is broken"
    fi
  else
    fail "no ClusterIP for ${ns}/${svc}"
  fi
done

check "the application is still healthy behind its policies" \
  kubectl -n "$APP_NAMESPACE" wait --for=condition=Available deploy/miniflux --timeout=30s

db_ready="$(kubectl -n "$APP_NAMESPACE" get cluster.postgresql.cnpg.io reader-db \
  -o jsonpath='{.status.readyInstances}/{.status.instances}' 2>/dev/null || echo "?/?")"
[[ "$db_ready" == "2/2" ]] \
  && pass "PostgreSQL ${db_ready}: replication survives the policies" \
  || fail "PostgreSQL ${db_ready}, expected 2/2"

# ---------------------------------------------------------------------------
section "Pod Security Standards"

pss_counts="$(kubectl get ns -o json | python3 -c '
import json, sys
from collections import Counter
c = Counter()
for n in json.load(sys.stdin)["items"]:
    l = n["metadata"].get("labels", {})
    c[l.get("pod-security.kubernetes.io/enforce", "none")] += 1
    if l.get("pod-security.kubernetes.io/audit") == "restricted":
        c["audited"] += 1
print("%d %d %d" % (c.get("restricted", 0), c.get("baseline", 0), c.get("audited", 0)))')"
read -r n_restricted n_baseline n_audited <<<"$pss_counts"

(( n_restricted >= 8 )) \
  && pass "${n_restricted} namespaces enforce restricted" \
  || fail "only ${n_restricted} namespaces enforce restricted"

(( n_audited >= 12 )) \
  && pass "${n_audited} namespaces carry audit=restricted, so gaps stay visible" \
  || fail "only ${n_audited} namespaces are audited at restricted"

# Enforcement is a decision the API server makes, so ask it to make one.
if kubectl -n "$APP_NAMESPACE" run pss-verify --image=busybox:1.37 --restart=Never --quiet \
     --overrides='{"spec":{"containers":[{"name":"pss-verify","image":"busybox:1.37","command":["true"],"securityContext":{"privileged":true}}]}}' \
     >/dev/null 2>&1; then
  kubectl -n "$APP_NAMESPACE" delete pod pss-verify --ignore-not-found --wait=false >/dev/null 2>&1
  fail "a privileged pod was ACCEPTED in ${APP_NAMESPACE}; admission is not enforcing"
else
  pass "a privileged pod is rejected in ${APP_NAMESPACE}"
fi

# ---------------------------------------------------------------------------
section "CIS benchmark"

for f in kube-bench-before-master.txt kube-bench-before-node.txt \
         kube-bench-after-master.txt kube-bench-after-node.txt kube-bench-diff.md; do
  [[ -s "${OUTDIR}/${f}" ]] && pass "report present: ${f}" || fail "missing ${OUTDIR}/${f}"
done

if [[ -s "${OUTDIR}/kube-bench-diff.md" ]]; then
  if grep -q 'UNEXPLAINED' "${OUTDIR}/kube-bench-diff.md"; then
    fail "kube-bench-diff.md contains failures with no documented reason"
  else
    pass "every remaining CIS failure has a documented reason"
  fi
fi

for target in master node; do
  bf="${OUTDIR}/kube-bench-before-${target}.txt"
  af="${OUTDIR}/kube-bench-after-${target}.txt"
  if [[ -s "$bf" && -s "$af" ]]; then
    b="$(grep -cE '^\[FAIL\]' "$bf" || true)"
    a="$(grep -cE '^\[FAIL\]' "$af" || true)"
    (( a < b )) \
      && pass "${target}: CIS failures ${b} -> ${a}" \
      || fail "${target}: CIS failures ${b} -> ${a}, expected fewer"
  fi
done

# ---------------------------------------------------------------------------
section "Nothing was broken along the way"

not_ready="$(kubectl get nodes --no-headers 2>/dev/null | awk '$2!="Ready"' | wc -l || echo 99)"
(( not_ready == 0 )) && pass "all nodes Ready" || fail "${not_ready} node(s) not Ready"

unhealthy="$(kubectl get pods -A -o json 2>/dev/null | python3 -c '
import json, sys
bad = []
for p in json.load(sys.stdin).get("items", []):
    st = p.get("status", {})
    if st.get("phase") in ("Succeeded",):
        continue
    name = "%s/%s" % (p["metadata"]["namespace"], p["metadata"]["name"])
    if st.get("phase") != "Running":
        bad.append("%s=%s" % (name, st.get("phase"))); continue
    for c in st.get("containerStatuses") or []:
        w = (c.get("state", {}).get("waiting") or {}).get("reason")
        if w in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError"):
            bad.append("%s=%s" % (name, w))
print(",".join(sorted(set(bad))[:6]))' 2>/dev/null || true)"
[[ -z "$unhealthy" ]] \
  && pass "no pod is crash-looping or stuck" \
  || fail "unhealthy pods: ${unhealthy}"

if kubectl -n monitoring get svc kps-kube-prometheus-stack-prometheus >/dev/null 2>&1; then
  PF_PORT="${PF_PORT:-19099}"
  kubectl -n monitoring port-forward svc/kps-kube-prometheus-stack-prometheus "${PF_PORT}:9090" >/dev/null 2>&1 &
  PF_PID=$!
  trap 'kill $PF_PID 2>/dev/null || true; cleanup_canary' EXIT
  for _ in $(seq 1 20); do
    curl -fsS --max-time 2 "http://127.0.0.1:${PF_PORT}/-/ready" >/dev/null 2>&1 && break
    sleep 0.5
  done
  down="$(curl -fsS --max-time 10 "http://127.0.0.1:${PF_PORT}/api/v1/query?query=up%3D%3D0" 2>/dev/null \
    | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["data"]["result"]))' 2>/dev/null || echo -1)"
  if [[ "$down" == "0" ]]; then
    pass "every Prometheus target is up: the policies did not sever any scrape"
  elif [[ "$down" == "-1" ]]; then
    fail "could not query Prometheus"
  else
    fail "${down} Prometheus target(s) DOWN after hardening"
  fi
  kill $PF_PID 2>/dev/null || true
else
  skip "no Prometheus found; scrape health not checked"
fi

# ---------------------------------------------------------------------------
section "Secret hygiene"

for f in kubeconfig inventory.env; do
  if [[ -f "${REPO_ROOT}/${f}" ]]; then
    if git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
      git -C "$REPO_ROOT" ls-files --error-unmatch "$f" >/dev/null 2>&1 \
        && fail "${f} is TRACKED BY GIT" \
        || pass "${f} is not tracked by git"
    else
      skip "${f}: not a git repository yet"
    fi
  fi
done

# The encryption key is the worst thing that could be committed here: it
# decrypts every Secret in any etcd backup taken while it was in use.
if git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  if git -C "$REPO_ROOT" ls-files | grep -qi 'encryption-config'; then
    fail "AN ENCRYPTION CONFIG IS TRACKED BY GIT. Rotate the key immediately."
  else
    pass "no encryption config is tracked by git"
  fi
  if git -C "$REPO_ROOT" ls-files | grep -q '^backups/'; then
    fail "backups/ is tracked by git"
  else
    pass "backups/ is not tracked by git"
  fi
fi

# ---------------------------------------------------------------------------
printf '\n\033[1m Result\033[0m\n'
printf '   %d passed, %d failed, %d skipped\n\n' "$PASS" "$FAIL" "$SKIP"

if (( FAIL > 0 )); then
  printf ' Not all claims hold. Each failure above names what to look at.\n\n'
  exit 1
fi
printf ' Every claim this project makes holds against the running cluster.\n\n'
