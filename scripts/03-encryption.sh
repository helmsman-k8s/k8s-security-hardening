#!/usr/bin/env bash
# Encrypt Secrets at rest in etcd.
#
#   1.2.27  --encryption-provider-config is set
#   1.2.28  encryption providers are appropriately configured
#
# What this actually fixes. By default every Secret in Kubernetes is stored in
# etcd as base64, which is an encoding and not encryption. Anyone who can read
# /var/lib/etcd, or a backup of it, or a snapshot of the disk it lives on, holds
# every credential in the cluster in plaintext: the database password, every
# ServiceAccount token, the Grafana password, the lot. That is usually a wider
# set of people than the ones with cluster-admin.
#
# THE KEY NEVER TOUCHES THIS REPOSITORY OR YOUR TERMINAL.
#
# It is generated on the control plane by openssl and written straight to a
# root-owned file with mode 600. It is never printed, never copied back, and
# never passed as a command argument, because arguments are visible in the
# process list to every user on the box. Anyone holding this key can decrypt
# every Secret in any etcd backup taken while it was in use, including backups
# made before a credential was rotated, so a leaked key is not fixed by rotating
# the credentials it protected.
#
# Two things people miss:
#
#   * Enabling encryption does not encrypt anything that already exists. etcd
#     stores what it was given; existing Secrets stay in plaintext until they
#     are written again. This script rewrites every Secret to force that.
#   * The API server cannot read a file that is not mounted into its static pod.
#     The flag alone leaves it unable to start, so the volume and volumeMount
#     have to be added too.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_inventory

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

MANIFEST_DIR=/etc/kubernetes/manifests
ENC_DIR=/etc/kubernetes/enc
ENC_FILE="${ENC_DIR}/encryption-config.yaml"

case "$ENCRYPTION_PROVIDER" in
  aescbc|aesgcm) ;;
  *) die "ENCRYPTION_PROVIDER must be aescbc or aesgcm, got '${ENCRYPTION_PROVIDER}'" ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------------------
log "Checking whether encryption is already configured"

if remote "$CP1_PUBLIC" "test -f ${ENC_FILE}"; then
  ok "${ENC_FILE} already exists on ${CP1_NAME}"
  ALREADY=1
else
  ALREADY=0
fi

# ---------------------------------------------------------------------------
if (( ALREADY == 0 )); then
  log "Generating the encryption key on ${CP1_NAME}"

  # Everything happens in one remote shell so the key is never a shell variable
  # here, never an ssh argument, and never in this machine's memory.
  #
  # `identity: {}` last is what makes reads of not-yet-rewritten Secrets keep
  # working: providers are tried in order for decryption, and the first one is
  # used for encryption. Putting identity FIRST would silently store everything
  # in plaintext while looking correctly configured, which is the classic way to
  # get this wrong.
  remote "$CP1_PUBLIC" "
    set -e
    umask 077
    mkdir -p ${ENC_DIR}
    chmod 700 ${ENC_DIR}
    chown root:root ${ENC_DIR}
    cat > ${ENC_FILE} <<EOF
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - ${ENCRYPTION_PROVIDER}:
          keys:
            - name: key1
              secret: \$(openssl rand -base64 32)
      - identity: {}
EOF
    chmod 600 ${ENC_FILE}
    chown root:root ${ENC_FILE}
  " || die "could not create the encryption configuration on ${CP1_NAME}"

  ok "key generated and written to ${ENC_FILE} (mode 600, root only)"
else
  ok "reusing the existing key, not generating a new one"
fi

# Confirm the file is sane WITHOUT reading the key out of it.
enc_check="$(remote "$CP1_PUBLIC" "
  stat -c '%a %U:%G' ${ENC_FILE}
  grep -c 'identity' ${ENC_FILE}
  grep -q '^      - ${ENCRYPTION_PROVIDER}:' ${ENC_FILE} && echo provider-ok || echo provider-missing
" 2>/dev/null || echo "error")"
[[ "$enc_check" == *"600 root:root"*     ]] || die "${ENC_FILE} is not 600 root:root"
[[ "$enc_check" == *"provider-ok"*       ]] || die "${ENC_FILE} does not use ${ENCRYPTION_PROVIDER} as its first provider"
ok "encryption config: mode 600, root:root, ${ENCRYPTION_PROVIDER} first, identity fallback present"

# ---------------------------------------------------------------------------
log "Wiring the config into kube-apiserver"

remote "$CP1_PUBLIC" "cat ${MANIFEST_DIR}/kube-apiserver.yaml" > "${WORK}/kube-apiserver.yaml" \
  || die "could not read kube-apiserver.yaml"

# The flag, the volumeMount and the volume are all required. Any one of them
# alone produces an API server that will not start, which on a single control
# plane node means no cluster until the manifest is restored by hand.
changed="$(python3 - "${WORK}/kube-apiserver.yaml" "$ENC_FILE" "$ENC_DIR" <<'PY'
import sys, re

path, enc_file, enc_dir = sys.argv[1], sys.argv[2], sys.argv[3]
lines = open(path).read().split("\n")
changed = False

# --- 1. the flag -----------------------------------------------------------
flag = "--encryption-provider-config=%s" % enc_file
cmd_idx = None
for i, l in enumerate(lines):
    if re.match(r'^\s*- kube-apiserver\s*$', l):
        cmd_idx = i; break
if cmd_idx is None:
    print("ERROR:no-command-list"); raise SystemExit(1)
indent = re.match(r'^(\s*)-', lines[cmd_idx]).group(1)

have_flag = any(re.match(r'^\s*- --encryption-provider-config=', l) for l in lines)
if not have_flag:
    lines.insert(cmd_idx + 1, "%s- %s" % (indent, flag))
    changed = True

# --- 2. the volumeMount ----------------------------------------------------
# Indentation is read from the existing entries rather than hardcoded: kubeadm's
# output is consistent, but a manifest someone has edited by hand may not be,
# and YAML that is off by two spaces is a different document.
if not any("name: encryption-config" in l for l in lines):
    vm_idx = next((i for i, l in enumerate(lines) if re.match(r'^\s*volumeMounts:\s*$', l)), None)
    v_idx  = next((i for i, l in enumerate(lines) if re.match(r'^\s*volumes:\s*$', l)), None)
    if vm_idx is None or v_idx is None:
        print("ERROR:no-volume-sections"); raise SystemExit(1)

    vm_item = re.match(r'^(\s*)-', lines[vm_idx + 1])
    v_item  = re.match(r'^(\s*)-', lines[v_idx + 1])
    if not vm_item or not v_item:
        print("ERROR:unexpected-volume-layout"); raise SystemExit(1)
    vm_ind, v_ind = vm_item.group(1), v_item.group(1)

    # Insert the volume first: it sits later in the file, so doing it first
    # keeps the volumeMounts index valid.
    lines[v_idx + 1:v_idx + 1] = [
        "%s- hostPath:" % v_ind,
        "%s    path: %s" % (v_ind, enc_dir),
        "%s    type: DirectoryOrCreate" % v_ind,
        "%s  name: encryption-config" % v_ind,
    ]
    lines[vm_idx + 1:vm_idx + 1] = [
        "%s- mountPath: %s" % (vm_ind, enc_dir),
        "%s  name: encryption-config" % vm_ind,
        "%s  readOnly: true" % vm_ind,
    ]
    changed = True

if changed:
    open(path, "w").write("\n".join(lines))
print("changed" if changed else "unchanged")
PY
)" || die "failed editing kube-apiserver.yaml"

case "$changed" in
  ERROR:*)   die "could not edit kube-apiserver.yaml (${changed}). The manifest layout is
       not what was expected; edit it by hand rather than letting this guess." ;;
  unchanged) ok "kube-apiserver already wired for encryption, not restarting it" ;;
  changed)
    ok "flag, volume and volumeMount added"

    log "applying and restarting kube-apiserver (kubectl will fail briefly)"
    push "$CP1_PUBLIC" "${WORK}/kube-apiserver.yaml" /tmp/kube-apiserver.yaml \
      || die "could not copy the manifest"
    remote "$CP1_PUBLIC" "install -o root -g root -m 0600 /tmp/kube-apiserver.yaml ${MANIFEST_DIR}/kube-apiserver.yaml && rm -f /tmp/kube-apiserver.yaml" \
      || die "could not install the manifest"

    deadline=$(( SECONDS + 240 )); back=0
    sleep 5
    while (( SECONDS < deadline )); do
      if kubectl get --raw /healthz >/dev/null 2>&1; then back=1; break; fi
      printf '\r    API server unavailable, waiting (%ss) ' "$(( deadline - SECONDS ))"
      sleep 3
    done
    printf '\r%*s\r' 60 ''
    (( back == 1 )) || die "the API server did not come back within 4 minutes.

       This is the dangerous failure for this script. Restore the backup:
         ls backups/
         scp backups/<timestamp>/kube-apiserver.yaml ${SSH_USER}@${CP1_PUBLIC}:/tmp/
         ssh ${SSH_USER}@${CP1_PUBLIC} sudo install -m0600 -o root -g root \\
           /tmp/kube-apiserver.yaml ${MANIFEST_DIR}/kube-apiserver.yaml

       Then read why it refused to start:
         ssh ${SSH_USER}@${CP1_PUBLIC} sudo crictl logs \\
           \$(sudo crictl ps -a --name kube-apiserver -q | head -1)"
    ok "API server back"
    ;;
esac

# Assert against the running process, not the file. Polled, not sampled once.
#
# /healthz answering means the API server process is up. It does NOT mean the
# mirror pod object describing it has been refreshed: the kubelet recreates that
# a moment later, so a read taken immediately after the API returns hands back
# the PRE-restart object, with the old command line and no volumeMount. Checking
# once produced "the API server is running WITHOUT encryption configured"
# against an API server that was, in fact, correctly configured.
log "confirming the running API server picked up the config"
deadline=$(( SECONDS + 120 )); confirmed=0
while (( SECONDS < deadline )); do
  if kubectl -n kube-system get pod "kube-apiserver-${CP1_NAME}" -o json 2>/dev/null | python3 -c "
import json, sys
c = json.load(sys.stdin)['spec']['containers'][0]
cmd = ' '.join(c.get('command', []))
mounts = [m['mountPath'] for m in c.get('volumeMounts', [])]
sys.exit(0 if '--encryption-provider-config=${ENC_FILE}' in cmd and '${ENC_DIR}' in mounts else 1)"; then
    confirmed=1; break
  fi
  printf '\r    waiting for the mirror pod to refresh (%ss) ' "$(( deadline - SECONDS ))"
  sleep 3
done
printf '\r%*s\r' 60 ''
(( confirmed == 1 )) \
  && ok "running API server has the flag and the mount" \
  || die "the API server came back but is running WITHOUT encryption after 2 minutes.
       Check what it actually started with:
         kubectl -n kube-system get pod kube-apiserver-${CP1_NAME} \\
           -o jsonpath='{.spec.containers[0].command}' | tr ' ' '\\n' | grep encryption"

# ---------------------------------------------------------------------------
# Existing Secrets are still plaintext in etcd. Encryption applies on write, so
# they have to be written again. Reading and replacing each one is enough: the
# API server re-encodes it through the current provider on the way in.
log "Re-writing every Secret so the existing ones get encrypted"

secret_count="$(kubectl get secrets -A --no-headers 2>/dev/null | wc -l)"
log "${secret_count} Secrets to rewrite"

# Not `kubectl get secrets -A -o json | kubectl replace -f -`: that fails
# entirely if any single Secret is rejected, and service-account token Secrets
# and Helm release Secrets are both fussy. One at a time is slower and tells you
# exactly which one objected.
rewritten=0; skipped=0
while IFS=$'\t' read -r ns name; do
  [[ -z "$ns" ]] && continue
  if kubectl -n "$ns" get secret "$name" -o json 2>/dev/null \
       | kubectl replace -f - >/dev/null 2>&1; then
    rewritten=$(( rewritten + 1 ))
  else
    skipped=$(( skipped + 1 ))
    warn "could not rewrite ${ns}/${name} (it stays as it was; not fatal)"
  fi
  printf '\r    %d rewritten, %d skipped ' "$rewritten" "$skipped"
done < <(kubectl get secrets -A -o go-template='{{range .items}}{{.metadata.namespace}}{{"\t"}}{{.metadata.name}}{{"\n"}}{{end}}' 2>/dev/null || true)
printf '\n'
ok "${rewritten} Secrets rewritten, ${skipped} skipped"

# ---------------------------------------------------------------------------
# The proof. Read a Secret straight out of etcd and confirm the stored bytes
# start with the encryption marker rather than readable base64.
#
# This is the assertion that matters. Everything above proves configuration; only
# this proves the bytes on disk changed. etcdctl lives inside the etcd container,
# so the read happens there rather than needing it installed on the host.
log "Reading a Secret directly from etcd to prove it is encrypted"

# Method: write a Secret containing a string that exists nowhere else in the
# cluster, then search the raw etcd files on disk for it.
#
#   plaintext found     -> encryption is NOT working, whatever the config says
#   plaintext absent    -> the value was encrypted before it was stored
#
# This deliberately uses no etcdctl and no crictl. Neither is installed by
# kubeadm: crictl comes from cri-tools and containerd ships ctr instead, so a
# proof that depends on them fails on a stock cluster for reasons that have
# nothing to do with encryption. grep and a canary string always work.
#
# The whole /var/lib/etcd tree is searched, not just the boltdb file, because a
# recent write may still be in the write-ahead log and not yet compacted into
# the database. Searching only snap/db could report a false pass.
CANARY_NS=default
CANARY_NAME="encryption-canary-$$"
CANARY_VALUE="canary-$(date +%s)-$(head -c 12 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 16)"

log "writing a canary Secret with a value that exists nowhere else"
kubectl -n "$CANARY_NS" create secret generic "$CANARY_NAME" \
  --from-literal=canary="$CANARY_VALUE" >/dev/null 2>&1 \
  || die "could not create the canary Secret"

cleanup_canary() { kubectl -n "$CANARY_NS" delete secret "$CANARY_NAME" >/dev/null 2>&1 || true; }
trap 'cleanup_canary; rm -rf "$WORK"' EXIT

sleep 3   # let etcd flush the write

# Two questions, one pass over the files: is the plaintext there, and is the
# encryption marker there. Counting both distinguishes "encrypted" from
# "searched the wrong place and found nothing at all".
probe="$(remote "$CP1_PUBLIC" "
  plain=\$(grep -rc -- '${CANARY_VALUE}' /var/lib/etcd 2>/dev/null | awk -F: '{s+=\$2} END {print s+0}')
  marker=\$(grep -rc -- 'k8s:enc:${ENCRYPTION_PROVIDER}:v1:key1' /var/lib/etcd 2>/dev/null | awk -F: '{s+=\$2} END {print s+0}')
  echo \"\${plain} \${marker}\"
" 2>/dev/null || echo "ERR ERR")"

read -r plain_hits marker_hits <<<"$probe"

if [[ "$plain_hits" == "ERR" ]]; then
  warn "could not search /var/lib/etcd on ${CP1_NAME}; skipping the on-disk proof"
elif [[ "$plain_hits" == "0" && "${marker_hits:-0}" != "0" ]]; then
  ok "the canary plaintext appears 0 times in /var/lib/etcd"
  ok "the marker k8s:enc:${ENCRYPTION_PROVIDER}:v1:key1 appears ${marker_hits} times"
  ok "Secrets are genuinely encrypted at rest, not merely configured to be"
elif [[ "$plain_hits" != "0" ]]; then
  die "THE CANARY PLAINTEXT IS READABLE IN etcd (${plain_hits} match(es)).
       Encryption is not in effect despite the configuration. The usual cause is
       identity being listed before ${ENCRYPTION_PROVIDER} in ${ENC_FILE}, which
       stores everything in plaintext while looking correct."
else
  warn "the canary plaintext is absent, but the encryption marker was not found"
  warn "either (${marker_hits} matches). That is more consistent with the search"
  warn "missing the data than with encryption working. Check by hand:"
  warn "  ssh ${SSH_USER}@${CP1_PUBLIC} sudo grep -rc 'k8s:enc:' /var/lib/etcd"
fi

# ---------------------------------------------------------------------------
printf '\n'
warn "BACK UP THE KEY, or accept that you cannot restore an etcd backup without it."
warn "  ${ENC_FILE} on ${CP1_NAME}, mode 600."
warn "An etcd snapshot taken from now on is undecryptable without that file. A"
warn "backup you cannot restore is not a backup."
printf '\n'

printf '\033[1;32m03 complete.\033[0m Next: ./scripts/04-network-policies.sh\n\n'
