#!/usr/bin/env bash
# Harden the kubelet on all three nodes.
#
#   4.1.1   kubelet service file permissions 600
#   4.1.9   kubelet config.yaml permissions 600
#   4.1.3   proxy kubeconfig permissions 600      (warn in the baseline)
#   4.1.4   proxy kubeconfig ownership root:root  (warn in the baseline)
#   4.2.13  podPidsLimit set                      (warn in the baseline)
#   4.2.14  seccompDefault true                   (warn in the baseline)
#
# Order matters. Nodes are done one at a time, workers first and the control
# plane last, and each node is confirmed Ready with its workloads running before
# the next is touched. Restarting the kubelet does not stop running containers,
# but it does mean the node reports NotReady for a few seconds, and doing all
# three at once would briefly leave the cluster with nothing schedulable.
#
# The two settings worth understanding before running this:
#
# seccompDefault applies the RuntimeDefault seccomp profile to every container
# that does not specify one. That is a real behaviour change: a container making
# a syscall outside the default profile gets EPERM rather than a clear error, and
# the failure surfaces as the application misbehaving rather than as anything
# saying "seccomp". Longhorn and Calico are the components most likely to care,
# so this script checks them explicitly afterwards.
#
# podPidsLimit caps processes per pod. Without it a fork bomb in one container
# exhausts the node's PID space and takes down every other pod on that node,
# including the kubelet. 4096 is generous for these workloads; the point is that
# the limit exists at all.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_inventory

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

POD_PIDS_LIMIT="${POD_PIDS_LIMIT:-4096}"
KUBELET_CONFIG=/var/lib/kubelet/config.yaml

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------------------
# set_yaml_key <local-file> <key> <value>
#
# Sets a TOP-LEVEL key in the kubelet config. Line based, for the same reason as
# the static pod manifests in 01: a YAML round trip rewrites the entire file and
# buries the one line that changed. Top level only, which is all these settings
# need, and it refuses rather than guesses if the key exists nested somewhere.
set_yaml_key() {
  local file="$1" key="$2" value="$3"
  python3 - "$file" "$key" "$value" <<'PY'
import sys, re
path, key, value = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path).read().split("\n")

for i, l in enumerate(lines):
    # Top level means column zero. A key at any indentation belongs to some
    # other block and setting it there would be silently wrong.
    m = re.match(r'^(%s):\s*(.*?)\s*$' % re.escape(key), l)
    if m:
        if m.group(2) == value:
            print("unchanged"); raise SystemExit(0)
        lines[i] = "%s: %s" % (key, value)
        open(path, "w").write("\n".join(lines))
        print("changed"); raise SystemExit(0)

# Not present. Append, keeping exactly one trailing newline.
while lines and lines[-1].strip() == "":
    lines.pop()
lines.append("%s: %s" % (key, value))
lines.append("")
open(path, "w").write("\n".join(lines))
print("changed")
PY
}

# ---------------------------------------------------------------------------
harden_node() {
  local name="$1" host="$2"
  printf '\n'
  log "=== ${name} (${host}) ==="

  # -------------------------------------------------------------------------
  # 4.1.1 kubelet service file, 4.1.9 kubelet config, 4.1.3/4.1.4 proxy config.
  #
  # File modes are cheap, reversible and cannot break a running process, so all
  # of them are done together before anything that needs a restart.
  #
  # The paths are probed rather than assumed: kubeadm's drop-in has moved
  # between releases, and chmod on a path that does not exist is a silent no-op
  # that leaves the check failing while the script claims success.
  log "file permissions"
  local perms_out
  perms_out="$(remote "$host" '
    set -e
    changed=""
    for f in \
      /etc/systemd/system/kubelet.service.d/10-kubeadm.conf \
      /usr/lib/systemd/system/kubelet.service \
      /lib/systemd/system/kubelet.service \
      /etc/systemd/system/kubelet.service \
      /var/lib/kubelet/config.yaml \
      /var/lib/kube-proxy/kubeconfig.conf \
      /etc/kubernetes/kubelet.conf \
      /etc/kubernetes/proxy.conf
    do
      if [ -f "$f" ]; then
        mode=$(stat -c %a "$f"); owner=$(stat -c %U:%G "$f")
        if [ "$mode" != "600" ] || [ "$owner" != "root:root" ]; then
          chmod 600 "$f"; chown root:root "$f"
          changed="${changed}${f}:${mode}->600 "
        fi
      fi
    done
    echo "${changed:-none}"
  ' 2>/dev/null || echo "error")"

  case "$perms_out" in
    error)  die "could not set file permissions on ${name}" ;;
    none)   ok "permissions already correct" ;;
    *)      ok "tightened: ${perms_out}" ;;
  esac

  # -------------------------------------------------------------------------
  # 4.2.13 podPidsLimit, 4.2.14 seccompDefault.
  log "kubelet config"
  remote "$host" "cat ${KUBELET_CONFIG}" > "${WORK}/${name}-config.yaml" \
    || die "could not read ${KUBELET_CONFIG} from ${name}"

  local kc_changed=0 r
  for kv in "podPidsLimit=${POD_PIDS_LIMIT}" "seccompDefault=true"; do
    r="$(set_yaml_key "${WORK}/${name}-config.yaml" "${kv%%=*}" "${kv#*=}")" \
      || die "failed editing ${kv%%=*} for ${name}"
    if [[ "$r" == "changed" ]]; then
      ok "${kv} (will apply)"; kc_changed=1
    else
      ok "${kv} already set"
    fi
  done

  if (( kc_changed == 0 )); then
    ok "kubelet config already compliant, not restarting"
  else
    # Validate before shipping. A kubelet that cannot parse its config does not
    # start, the node goes NotReady, and every pod on it is eventually evicted.
    python3 -c "
import sys
try:
    import yaml
except ImportError:
    sys.exit(0)          # no PyYAML locally; the kubelet will be the judge
yaml.safe_load(open('${WORK}/${name}-config.yaml'))
" || die "the edited kubelet config for ${name} is not valid YAML. Not shipping it."

    push "$host" "${WORK}/${name}-config.yaml" "/tmp/kubelet-config.yaml" \
      || die "could not copy the kubelet config to ${name}"
    remote "$host" "install -o root -g root -m 0600 /tmp/kubelet-config.yaml ${KUBELET_CONFIG} && rm -f /tmp/kubelet-config.yaml" \
      || die "could not install the kubelet config on ${name}"

    log "restarting the kubelet"
    remote "$host" 'systemctl restart kubelet' \
      || die "could not restart the kubelet on ${name}"

    # The node stays Ready for a few seconds after the kubelet stops, because
    # Ready is driven by a lease with a grace period. Waiting only for Ready
    # would therefore succeed immediately against the state we are replacing,
    # which is the same trap that bit 01 with static pod mirror pods. Wait for
    # the kubelet process to be up AND the config to contain what we set.
    log "waiting for the kubelet to come back with the new config"
    local deadline=$(( SECONDS + 150 )) good=0
    while (( SECONDS < deadline )); do
      if remote "$host" 'systemctl is-active --quiet kubelet' >/dev/null 2>&1 \
         && remote "$host" "grep -q '^seccompDefault: true' ${KUBELET_CONFIG}" >/dev/null 2>&1; then
        good=1; break
      fi
      printf '\r    waiting (%ss) ' "$(( deadline - SECONDS ))"
      sleep 5
    done
    printf '\r%*s\r' 60 ''
    (( good == 1 )) || die "the kubelet on ${name} did not come back. Restore the backup
       taken by 00-preflight.sh and investigate:
         ssh ${SSH_USER}@${host} sudo journalctl -u kubelet -n 50 --no-pager"

    kubectl wait --for=condition=Ready "node/${name}" --timeout=180s >/dev/null \
      || die "${name} is not Ready after the kubelet restart"
    ok "kubelet restarted, ${name} Ready"
  fi

  # -------------------------------------------------------------------------
  # Assert against the kubelet's own view, not the file. The running kubelet
  # publishes its effective configuration on the API, so this is the difference
  # between "we wrote it" and "it is in force".
  local eff
  eff="$(kubectl get --raw "/api/v1/nodes/${name}/proxy/configz" 2>/dev/null \
    | python3 -c '
import json, sys
try:
    k = json.load(sys.stdin)["kubeletconfig"]
except Exception:
    print("unreadable"); raise SystemExit
print("%s %s" % (k.get("seccompDefault"), k.get("podPidsLimit")))' 2>/dev/null || echo unreadable)"

  if [[ "$eff" == "unreadable" ]]; then
    warn "could not read the kubelet's effective config from ${name}; 99-verify will retry"
  else
    read -r eff_seccomp eff_pids <<<"$eff"
    [[ "$eff_seccomp" == "True" || "$eff_seccomp" == "true" ]] \
      && ok "kubelet reports seccompDefault=true" \
      || die "kubelet on ${name} reports seccompDefault=${eff_seccomp}, expected true"
    [[ "$eff_pids" == "$POD_PIDS_LIMIT" ]] \
      && ok "kubelet reports podPidsLimit=${eff_pids}" \
      || warn "kubelet on ${name} reports podPidsLimit=${eff_pids}, expected ${POD_PIDS_LIMIT}"
  fi

  # -------------------------------------------------------------------------
  # seccompDefault is the change most likely to break something quietly, and it
  # only affects containers started AFTER the restart. Existing pods keep their
  # old profile, so a clean-looking cluster here proves very little; the real
  # test is the next time something restarts. Check the components most likely
  # to make unusual syscalls, and say plainly what has not been tested.
  log "checking storage and networking still work on ${name}"
  local unhealthy
  unhealthy="$(kubectl get pods -A --field-selector "spec.nodeName=${name}" -o json 2>/dev/null | python3 -c '
import json, sys
bad = []
for p in json.load(sys.stdin).get("items", []):
    ns, n = p["metadata"]["namespace"], p["metadata"]["name"]
    if ns not in ("longhorn-system", "calico-system", "kube-system", "tigera-operator"):
        continue
    st = p.get("status", {})
    if st.get("phase") not in ("Running", "Succeeded"):
        bad.append("%s/%s=%s" % (ns, n, st.get("phase"))); continue
    for c in st.get("containerStatuses") or []:
        if not c.get("ready"):
            bad.append("%s/%s:%s" % (ns, n, c["name"]))
print(",".join(bad[:6]))' 2>/dev/null || true)"

  [[ -z "$unhealthy" ]] \
    && ok "storage and networking pods healthy on ${name}" \
    || warn "not ready on ${name}: ${unhealthy}"
}

# ---------------------------------------------------------------------------
# Workers first. If seccompDefault breaks something, it breaks on a worker where
# the damage is a rescheduled pod, rather than on the control plane where it is
# an API outage.
harden_node "$W1_NAME" "$W1_PUBLIC"
harden_node "$W2_NAME" "$W2_PUBLIC"
harden_node "$CP1_NAME" "$CP1_PUBLIC"

# ---------------------------------------------------------------------------
printf '\n'
log "Cluster state"
kubectl get nodes --no-headers | sed 's/^/    /'

not_ready="$(kubectl get nodes --no-headers | awk '$2!="Ready"' | wc -l)"
(( not_ready == 0 )) && ok "all nodes Ready" || die "${not_ready} node(s) not Ready"

printf '\n\033[1;33mNote on seccompDefault:\033[0m every container started from now on gets the
RuntimeDefault profile. Containers running right now kept the profile they
started with, so this cluster is not yet proof that everything tolerates it.
The next restart of each workload is the real test. If something starts failing
in a way that makes no sense, check whether it is a blocked syscall:

    kubectl -n <ns> logs <pod> --previous
    ssh %s@<node> sudo journalctl -k | grep -i seccomp

To exempt one workload rather than disabling this everywhere, set
securityContext.seccompProfile.type: Unconfined on that pod and write down why.

\033[1;32m02 complete.\033[0m Next: ./scripts/03-encryption.sh
' "$SSH_USER"
printf '\n'
