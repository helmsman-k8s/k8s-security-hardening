#!/usr/bin/env bash
# Fix the six control plane failures from the CIS baseline.
#
#   1.1.12  etcd data directory ownership is etcd:etcd
#   1.2.5   apiserver --kubelet-certificate-authority
#   1.2.15  apiserver --profiling=false
#   1.2.30  apiserver --service-account-extend-token-expiration=false
#   1.3.2   controller-manager --profiling=false
#   1.4.1   scheduler --profiling=false
#
# How this works, and why not with a YAML parser:
#
# Static pod manifests are edited line by line rather than loaded, mutated and
# re-serialised. A round trip through a YAML library rewrites the whole file:
# key order changes, comments vanish, quoting style shifts. The diff then covers
# the entire manifest and the one line that actually changed is invisible in it,
# which is exactly the wrong property for a file whose corruption costs you the
# cluster. It also avoids depending on PyYAML being installed on a control plane
# node, which is not a safe assumption.
#
# Each component is changed and verified BEFORE the next is touched. The kubelet
# notices a manifest change within seconds and restarts that component, so doing
# all three at once means three things bouncing with no way to attribute a
# failure. The API server in particular becomes unavailable for 20 to 40 seconds
# and kubectl will visibly fail during that window. That is expected.
#
# Everything here is idempotent: a flag already at the right value is left
# alone and the file is not rewritten, so a second run makes no changes and
# restarts nothing.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_inventory

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

MANIFEST_DIR=/etc/kubernetes/manifests
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------------------
# set_flag <local-file> <--flag> <value>
#
# Rewrites or inserts a single `- --flag=value` line in the container's command
# list. Prints "changed" or "unchanged" so the caller knows whether a restart is
# coming.
#
# The insert position matters: the flag has to land inside the command list of
# the container, which begins at the line `- kube-apiserver` (or whichever
# binary) and continues while lines are more deeply indented. Appending at the
# end of the file would be valid YAML and complete nonsense.
set_flag() {
  local file="$1" flag="$2" value="$3"
  python3 - "$file" "$flag" "$value" <<'PY'
import sys, re

path, flag, value = sys.argv[1], sys.argv[2], sys.argv[3]
want = "%s=%s" % (flag, value)

with open(path) as fh:
    lines = fh.read().split("\n")

# Find the command list: the line naming the binary, e.g. "    - kube-apiserver"
cmd_idx = None
for i, l in enumerate(lines):
    if re.match(r'^(\s*)- (kube-apiserver|kube-controller-manager|kube-scheduler|etcd)\s*$', l):
        cmd_idx = i
        break
if cmd_idx is None:
    print("error: could not find the command list", file=sys.stderr)
    raise SystemExit(2)

indent = re.match(r'^(\s*)-', lines[cmd_idx]).group(1)

# Existing occurrence of this flag anywhere in the command list.
for i in range(cmd_idx + 1, len(lines)):
    l = lines[i]
    if l.strip() and not l.startswith(indent):
        break                                   # left the command list
    m = re.match(r'^\s*- (%s)=(.*)$' % re.escape(flag), l)
    if m:
        if m.group(2) == value:
            print("unchanged")
            raise SystemExit(0)
        lines[i] = "%s- %s" % (indent, want)
        with open(path, "w") as fh:
            fh.write("\n".join(lines))
        print("changed")
        raise SystemExit(0)
    # A bare flag with no value, e.g. "- --profiling", would also need replacing.
    if re.match(r'^\s*- %s\s*$' % re.escape(flag), l):
        lines[i] = "%s- %s" % (indent, want)
        with open(path, "w") as fh:
            fh.write("\n".join(lines))
        print("changed")
        raise SystemExit(0)

# Not present: insert immediately after the binary name, which is always inside
# the command list regardless of how the rest of it is ordered.
lines.insert(cmd_idx + 1, "%s- %s" % (indent, want))
with open(path, "w") as fh:
    fh.write("\n".join(lines))
print("changed")
PY
}

# push_manifest <local-file> <basename>
#
# scp cannot write to /etc/kubernetes/manifests as an unprivileged user, so the
# file lands in /tmp and is moved with sudo. The move is atomic within the same
# filesystem, which matters: the kubelet polls this directory and reading a
# half-written manifest makes it delete the pod and not recreate it.
push_manifest() {
  local src="$1" base="$2"
  push "$CP1_PUBLIC" "$src" "/tmp/${base}" \
    || die "could not copy ${base} to ${CP1_NAME}"
  remote "$CP1_PUBLIC" "install -o root -g root -m 0600 /tmp/${base} ${MANIFEST_DIR}/${base} && rm -f /tmp/${base}" \
    || die "could not install ${base} on ${CP1_NAME}"
}

# wait_api -- block until the API server answers again
wait_api() {
  local deadline=$(( SECONDS + 180 ))
  sleep 5                                   # let the kubelet notice and stop it
  while (( SECONDS < deadline )); do
    if kubectl get --raw /healthz >/dev/null 2>&1; then
      sleep 3                               # settle, avoid a racy first read
      return 0
    fi
    printf '\r    API server unavailable, waiting (%ss) ' "$(( deadline - SECONDS ))"
    sleep 3
  done
  printf '\n'
  return 1
}

# assert_arg <pod-prefix> <expected-substring>
#
# Reads the RUNNING pod's command, not the file on disk. A manifest that was
# written correctly and a component that actually started with the flag are
# different claims, and only the second one matters.
assert_arg() {
  local prefix="$1" needle="$2" pod
  # `|| true` because grep -m1 closes the pipe early, kubectl takes SIGPIPE and
  # exits 141, and pipefail turns that into a failed assignment. See the longer
  # note on the probe_pod line below.
  pod="$(kubectl -n kube-system get pods -o name 2>/dev/null | grep -m1 "${prefix}" | cut -d/ -f2 || true)"
  [[ -n "$pod" ]] || return 1
  kubectl -n kube-system get pod "$pod" -o json 2>/dev/null \
    | python3 -c "
import json, sys
d = json.load(sys.stdin)
cmd = ' '.join(d['spec']['containers'][0].get('command', []))
sys.exit(0 if '''${needle}''' in cmd else 1)"
}

# ---------------------------------------------------------------------------
# 1.1.12  etcd data directory ownership
#
# kubeadm creates /var/lib/etcd as root:root and runs etcd as root, so this is
# defence against a future change rather than a live hole. The etcd system user
# does not exist on a kubeadm node, so it has to be created first; chowning to a
# name that does not resolve fails, and chowning to a numeric id nothing owns is
# worse than leaving it alone.
log "1.1.12  etcd data directory ownership"

if remote "$CP1_PUBLIC" 'id etcd' >/dev/null 2>&1; then
  ok "etcd user already exists"
else
  remote "$CP1_PUBLIC" 'useradd --system --no-create-home --shell /usr/sbin/nologin etcd' \
    && ok "created the etcd system user" \
    || die "could not create the etcd user"
fi

current_owner="$(remote "$CP1_PUBLIC" 'stat -c %U:%G /var/lib/etcd' 2>/dev/null || echo "unknown")"
if [[ "$current_owner" == "etcd:etcd" ]]; then
  ok "/var/lib/etcd already owned by etcd:etcd"
else
  log "changing /var/lib/etcd from ${current_owner} to etcd:etcd"
  remote "$CP1_PUBLIC" 'chown -R etcd:etcd /var/lib/etcd' \
    || die "could not chown /var/lib/etcd"
  ok "/var/lib/etcd now etcd:etcd"
fi

# etcd runs as root in the static pod, so it can still read a directory owned by
# etcd:etcd. Confirm rather than assume: a broken etcd is a broken cluster.
log "confirming etcd is still healthy"
sleep 5
if kubectl get --raw /healthz >/dev/null 2>&1; then
  ok "API server still answering, so etcd is still serving"
else
  die "the API server stopped answering after the etcd chown. Restore ownership:
       ssh ${SSH_USER}@${CP1_PUBLIC} sudo chown -R root:root /var/lib/etcd"
fi

# ---------------------------------------------------------------------------
# kube-apiserver: three flags, one restart.
#
# 1.2.5  --kubelet-certificate-authority
#   Makes the API server verify the kubelet's serving certificate instead of
#   trusting whatever it is presented. Without it, anything that can occupy a
#   node's address can impersonate the kubelet for `kubectl logs` and `exec`.
#
#   This only works because Project 1 enabled serverTLSBootstrap, so these
#   kubelets hold CA-signed serving certificates. On a default kubeadm cluster
#   the kubelets serve self-signed certificates, this flag breaks logs and exec
#   entirely, and that is precisely why most clusters fail the check.
#
# 1.2.15  --profiling=false
#   /debug/pprof is unauthenticated-adjacent and leaks timing and memory layout.
#   Nothing here profiles the API server in production.
#
# 1.2.30  --service-account-extend-token-expiration=false
#   The extension exists so tokens issued to workloads that predate bound
#   service account tokens keep working for a year. Leaving it on means a leaked
#   token stays valid far longer than the one hour it claims.
log "kube-apiserver: 1.2.5, 1.2.15, 1.2.30"

remote "$CP1_PUBLIC" "cat ${MANIFEST_DIR}/kube-apiserver.yaml" > "${WORK}/kube-apiserver.yaml" \
  || die "could not read kube-apiserver.yaml"

api_changed=0
for spec in \
  "--kubelet-certificate-authority=/etc/kubernetes/pki/ca.crt" \
  "--profiling=false" \
  "--service-account-extend-token-expiration=false"
do
  flag="${spec%%=*}"; value="${spec#*=}"
  result="$(set_flag "${WORK}/kube-apiserver.yaml" "$flag" "$value")" \
    || die "failed editing ${flag}"
  if [[ "$result" == "changed" ]]; then
    ok "${flag}=${value} (will apply)"
    api_changed=1
  else
    ok "${flag}=${value} already set"
  fi
done

if (( api_changed == 1 )); then
  # The CA file has to exist before the API server is told to use it, or it
  # refuses to start and the cluster has no API at all.
  remote "$CP1_PUBLIC" 'test -f /etc/kubernetes/pki/ca.crt' \
    || die "/etc/kubernetes/pki/ca.crt not found on ${CP1_NAME}; not applying
       --kubelet-certificate-authority, which would prevent the API server from
       starting."

  log "applying and restarting kube-apiserver (expect kubectl to fail briefly)"
  push_manifest "${WORK}/kube-apiserver.yaml" kube-apiserver.yaml

  wait_api || die "the API server did not come back within 3 minutes.
       Restore the backup taken by 00-preflight.sh:
         scp backups/<timestamp>/kube-apiserver.yaml ${SSH_USER}@${CP1_PUBLIC}:/tmp/
         ssh ${SSH_USER}@${CP1_PUBLIC} sudo install -m0600 /tmp/kube-apiserver.yaml ${MANIFEST_DIR}/
       Then check what it objected to:
         ssh ${SSH_USER}@${CP1_PUBLIC} sudo crictl logs \$(sudo crictl ps -a --name kube-apiserver -q | head -1)"
  ok "API server back"
else
  ok "kube-apiserver already compliant, not restarting it"
fi

for needle in "--kubelet-certificate-authority=/etc/kubernetes/pki/ca.crt" \
              "--profiling=false" \
              "--service-account-extend-token-expiration=false"; do
  assert_arg kube-apiserver "$needle" \
    && ok "running API server has ${needle}" \
    || die "the API server restarted but is NOT running with ${needle}"
done

# The flag that could have broken something. `kubectl logs` goes through the API
# server to the kubelet over TLS, so if certificate verification is misconfigured
# this is where it shows up, not in any status field.
log "checking kubectl logs still works (this is what 1.2.5 could break)"
# The `|| true` is load-bearing. `head -1` exits after the first line and closes
# the pipe; kubectl then gets SIGPIPE and exits 141. lib.sh sets pipefail, so the
# pipeline reports 141, the assignment fails, and set -e kills the script with no
# output at all. The first version of this line had no `|| true` and the script
# died silently right here, immediately after successfully restarting the API
# server, which looks exactly like the API server restart having killed it.
probe_pod="$(kubectl -n kube-system get pods -l k8s-app=kube-dns -o name 2>/dev/null | head -1 | cut -d/ -f2 || true)"
if [[ -n "$probe_pod" ]]; then
  if kubectl -n kube-system logs "$probe_pod" --tail=1 >/dev/null 2>&1; then
    ok "kubectl logs works against ${probe_pod}"
  else
    warn "kubectl logs FAILED after enabling --kubelet-certificate-authority."
    warn "This means the kubelets are not serving CA-signed certificates, so the"
    warn "API server cannot verify them. Check for pending CSRs:"
    warn "  kubectl get csr | grep -i pending"
    warn "and that serverTLSBootstrap is true in /var/lib/kubelet/config.yaml."
    die "refusing to continue with a cluster where logs and exec are broken"
  fi
else
  warn "no CoreDNS pod found to probe; verify kubectl logs by hand"
fi

# ---------------------------------------------------------------------------
# kube-controller-manager 1.3.2 and kube-scheduler 1.4.1: --profiling=false.
#
# Both are far less risky than the API server. Neither serves cluster traffic,
# and a failure to restart means leader election stalls rather than the cluster
# disappearing. They are still done one at a time, for the same reason.
for comp in kube-controller-manager kube-scheduler; do
  case "$comp" in
    kube-controller-manager) check="1.3.2" ;;
    kube-scheduler)          check="1.4.1" ;;
  esac
  log "${comp}: ${check}"

  remote "$CP1_PUBLIC" "cat ${MANIFEST_DIR}/${comp}.yaml" > "${WORK}/${comp}.yaml" \
    || die "could not read ${comp}.yaml"

  result="$(set_flag "${WORK}/${comp}.yaml" "--profiling" "false")" \
    || die "failed editing ${comp}"

  if [[ "$result" == "changed" ]]; then
    log "applying and restarting ${comp}"
    push_manifest "${WORK}/${comp}.yaml" "${comp}.yaml"

    # Wait for the pod to be running WITH THE NEW FLAG, not merely to be ready.
    #
    # A static pod's mirror pod keeps the same name across restarts, so
    # "kube-controller-manager-k8s-cp1 is Running and ready" is already true the
    # instant the manifest is written and stays true for the few seconds before
    # the kubelet notices the file changed. Waiting on readiness therefore
    # returns immediately, against the very pod being replaced, and the
    # assertion that follows reads the old command line and fails.
    #
    # The condition that cannot be satisfied by the old pod is the flag itself.
    deadline=$(( SECONDS + 150 )); healthy=0
    while (( SECONDS < deadline )); do
      if assert_arg "$comp" "--profiling=false" \
         && kubectl -n kube-system get pod "${comp}-${CP1_NAME}" -o json 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
cs = d.get("status", {}).get("containerStatuses") or []
sys.exit(0 if d["status"].get("phase") == "Running" and cs and all(c.get("ready") for c in cs) else 1)'; then
        healthy=1; break
      fi
      printf '\r    waiting for %s to restart with the new flag (%ss) ' "$comp" "$(( deadline - SECONDS ))"
      sleep 3
    done
    printf '\r%*s\r' 70 ''
    (( healthy == 1 )) || die "${comp} did not come back with --profiling=false within 150s.
       Restore from backups/ and check why it would not start:
       ssh ${SSH_USER}@${CP1_PUBLIC} sudo crictl logs \$(sudo crictl ps -a --name ${comp} -q | head -1)"
    ok "${comp} restarted and ready with the new flag"
  else
    ok "${comp} already has --profiling=false"
  fi

  assert_arg "$comp" "--profiling=false" \
    && ok "running ${comp} has --profiling=false" \
    || die "${comp} is not running with --profiling=false"
done

# ---------------------------------------------------------------------------
log "Confirming the cluster is still whole"

sleep 5
kubectl get nodes --no-headers | sed 's/^/    /'
not_ready="$(kubectl get nodes --no-headers | awk '$2!="Ready"' | wc -l)"
(( not_ready == 0 )) && ok "all nodes Ready" || die "${not_ready} node(s) not Ready after hardening"

for c in etcd kube-apiserver kube-controller-manager kube-scheduler; do
  kubectl -n kube-system get pod "${c}-${CP1_NAME}" >/dev/null 2>&1 \
    && ok "${c} present" \
    || warn "${c}-${CP1_NAME} not found"
done

printf '\n\033[1;32m01 complete.\033[0m Six CIS control plane checks addressed.\n'
printf 'Next: ./scripts/02-kubelet.sh\n\n'
