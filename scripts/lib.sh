#!/usr/bin/env bash
# Shared helpers sourced by every script in this directory.
#
# Ported from Projects 1 and 3. The SSH-tunnel access pattern and
# wait_for_object are reused verbatim: the cluster still has 6443 closed to the
# internet, and operators still create objects asynchronously.
#
# Project 3's GitOps, ACME and CloudNativePG variables are removed rather than
# carried across. An inventory that declares values nothing reads is an
# inventory people stop trusting, and the first time one drifts out of sync it
# is a bug that takes an hour to find.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export REPO_ROOT

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ok\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !!\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

load_inventory() {
  local f="${REPO_ROOT}/inventory.env"
  [[ -f "$f" ]] || die "inventory.env not found. Copy inventory.env.example and edit it."
  # shellcheck disable=SC1090
  source "$f"

  local required=(
    CP1_PUBLIC W1_PUBLIC W2_PUBLIC
    CP1_WG
    CP1_NAME W1_NAME W2_NAME
    APP_NAMESPACE
    POD_CIDR
  )

  API_ACCESS="${API_ACCESS:-tunnel}"
  LOCAL_API_PORT="${LOCAL_API_PORT:-6443}"
  case "$API_ACCESS" in
    tunnel) ;;
    direct) required+=(ADMIN_IP) ;;
    *) die "API_ACCESS must be 'tunnel' or 'direct', got '${API_ACCESS}'" ;;
  esac

  local v
  for v in "${required[@]}"; do
    [[ -n "${!v:-}" ]] || die "inventory.env is missing required variable: $v"
    [[ "${!v}" != *CHANGEME* ]] || die "inventory.env still has a CHANGEME placeholder in: $v"
  done

  # Login account. An exported SSH_USER from the environment wins over the
  # inventory, so `SSH_USER=root ./scripts/00-preflight.sh` works against a
  # fresh provider image that has not been through docs/bootstrap-access.md yet.
  SSH_USER="${SSH_USER:-root}"

  # Identity file. These scripts connect to raw IP addresses, not to the Host
  # aliases in your ~/.ssh/config, so any IdentityFile declared against an alias
  # there does not apply. Naming the key here makes the repo self-contained and
  # independent of the operator's personal SSH configuration.
  if [[ -n "${SSH_KEY:-}" ]]; then
    local key="${SSH_KEY/#\~/$HOME}"
    [[ -f "$key" ]] || die "SSH_KEY points at '${key}', which does not exist."
    SSH_OPTS+=(-i "$key" -o IdentitiesOnly=yes)
  fi

  # Convenience arrays: index 0 = control plane, 1..n = workers.
  #
  # No NODE_WG here. Project 1 needed every node's overlay address because it
  # was building the mesh; this repo only ever needs CP1_WG, as the far end of
  # the API tunnel. Node access is over public SSH. Carrying W1_WG/W2_WG would
  # mean two inventories to keep in sync for values nothing reads.
  NODE_PUBLIC=("$CP1_PUBLIC" "$W1_PUBLIC" "$W2_PUBLIC")
  NODE_NAME=("$CP1_NAME" "$W1_NAME" "$W2_NAME")
  # Arrays do not survive `export` in bash. Every script sources this file, so
  # they are in scope regardless; only the scalars are worth exporting.
  export SSH_USER API_ACCESS LOCAL_API_PORT
}

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)

# Set from inventory.env by load_inventory(). Direct root login is disabled on
# these hosts, so we connect as an unprivileged account and escalate per command
# with sudo, which keeps an audit trail of who ran what.
SSH_USER="${SSH_USER:-}"

# remote <host> <command...>  -- run a command on a node over SSH
#
# -n redirects ssh's stdin from /dev/null. Without it ssh reads and forwards the
# caller's stdin, so a `remote` call inside a `while read` loop swallows every
# remaining line of the loop's input and the loop silently runs exactly once.
# That is not a hang or an error -- it looks like a clean pass over one item.
# Use remote_script when the remote command genuinely needs stdin.
# sudo replaces PATH with its own secure_path, which on Ubuntu does not include
# /usr/local/bin. Kubernetes-adjacent tooling installs there by default, so a
# command that works interactively fails through `remote` with "command not
# found" and no hint as to why. Prepending the usual locations costs nothing and
# removes a class of confusing failure.
REMOTE_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/bin"

remote() {
  local host="$1"; shift
  if [[ "$SSH_USER" == "root" ]]; then
    ssh -n "${SSH_OPTS[@]}" "${SSH_USER}@${host}" "PATH=${REMOTE_PATH} $*"
  else
    # sudo -n makes sudo fail loudly instead of hanging on a password prompt
    # that has no TTY to read from. ssh -n is the separate concern above.
    ssh -n "${SSH_OPTS[@]}" "${SSH_USER}@${host}" "sudo -n bash -c $(printf '%q' "PATH=${REMOTE_PATH}; $*")"
  fi
}

# remote_script <host> <local-script-path> [args...] -- pipe a script to a node
remote_script() {
  local host="$1" script="$2"; shift 2
  local pre=""
  [[ "$SSH_USER" != "root" ]] && pre="sudo -n "
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${host}" "${pre}bash -s -- $*" < "$script"
}

# push <host> <local> <remote> -- copy a file to a node
push() {
  local host="$1" src="$2" dst="$3"
  scp "${SSH_OPTS[@]}" -q "$src" "${SSH_USER}@${host}:${dst}"
}

# ---------------------------------------------------------------------------
# API server access
#
# API_ACCESS=tunnel (default): port 6443 is closed to the internet entirely and
#   kubectl reaches the API through an SSH port-forward to the overlay address.
#   Nothing to allow-list, so a workstation behind CGNAT -- where the egress
#   address changes between connections -- works without any firewall churn.
#
# API_ACCESS=direct: 6443 is open to ADMIN_IP only. Simpler, but requires a
#   stable source address.
# ---------------------------------------------------------------------------

TUNNEL_SOCK="${HOME}/.ssh/cm-k8s-api.sock"

api_tunnel_up() {
  ssh -S "$TUNNEL_SOCK" -O check "${SSH_USER}@${CP1_PUBLIC}" >/dev/null 2>&1
}

api_tunnel_start() {
  api_tunnel_up && return 0

  # A stale socket from a killed ssh blocks a new master.
  [[ -S "$TUNNEL_SOCK" ]] && rm -f "$TUNNEL_SOCK"

  if command -v ss >/dev/null && ss -ltn "sport = :${LOCAL_API_PORT}" 2>/dev/null | grep -q LISTEN; then
    die "local port ${LOCAL_API_PORT} is already in use. Set LOCAL_API_PORT in inventory.env."
  fi

  # ServerAliveInterval keeps the master alive across an idle stretch or a NAT
  # rebind -- without it a long `helm --wait` can outlive the tunnel and the
  # next kubectl fails with "TLS handshake timeout" or "connection refused".
  # ExitOnForwardFailure makes a port that failed to bind an error rather than a
  # tunnel that silently forwards nothing.
  ssh "${SSH_OPTS[@]}" -M -S "$TUNNEL_SOCK" -fNT \
    -o ServerAliveInterval=15 \
    -o ServerAliveCountMax=4 \
    -o ExitOnForwardFailure=yes \
    -L "127.0.0.1:${LOCAL_API_PORT}:${CP1_WG}:6443" \
    "${SSH_USER}@${CP1_PUBLIC}" \
    || die "could not open the API tunnel to ${CP1_PUBLIC}"

  local attempt=0
  while (( attempt < 20 )); do
    api_tunnel_up && return 0
    sleep 0.5
    attempt=$(( attempt + 1 ))
  done
  die "API tunnel did not come up"
}

api_tunnel_stop() {
  api_tunnel_up || return 0
  ssh -S "$TUNNEL_SOCK" -O exit "${SSH_USER}@${CP1_PUBLIC}" >/dev/null 2>&1 || true
}

# Point the kubeconfig at whichever endpoint the current mode uses. The API
# server certificate carries both 127.0.0.1 and the public IP as SANs, so TLS
# verification succeeds either way.
api_fix_kubeconfig() {
  local kc="${REPO_ROOT}/kubeconfig" want
  [[ -f "$kc" ]] || return 0

  if [[ "${API_ACCESS}" == "tunnel" ]]; then
    want="https://127.0.0.1:${LOCAL_API_PORT}"
  else
    want="https://${CP1_PUBLIC}:6443"
  fi

  local have
  have="$(grep -oE 'server: https://[^[:space:]]+' "$kc" | head -1 | cut -d' ' -f2)"
  if [[ "$have" != "$want" ]]; then
    sed -i.bak -E "s|server: https://[^[:space:]]+|server: ${want}|" "$kc"
    rm -f "${kc}.bak"
    ok "kubeconfig now points at ${want}"
  fi
}

# Call this before any script uses kubectl.
ensure_api_access() {
  if [[ "${API_ACCESS}" == "tunnel" ]]; then
    api_tunnel_start
    ok "API tunnel open: 127.0.0.1:${LOCAL_API_PORT} -> ${CP1_WG}:6443 via ${CP1_PUBLIC}"
  fi
  api_fix_kubeconfig

  # Prove the API actually answers before the caller starts issuing kubectl.
  # A reachable-looking tunnel in front of a dead API produces a pile of
  # confusing per-manifest validation errors instead of one clear failure.
  # 04 calls this purely to write the kubeconfig and may run before kubectl is
  # installed locally, so the probe is skipped rather than fatal in that case.
  command -v kubectl >/dev/null || return 0

  local attempt=0
  while (( attempt < 12 )); do
    if kubectl --kubeconfig "${REPO_ROOT}/kubeconfig" \
         version --request-timeout=5s >/dev/null 2>&1; then
      return 0
    fi
    sleep 5
    attempt=$(( attempt + 1 ))
  done
  die "the API server is not answering through ${API_ACCESS}. Check: ssh ${SSH_USER}@${CP1_PUBLIC} kubectl get nodes"
}

# wait_for_object <timeout-seconds> <kubectl-args...>
#
# `kubectl wait` fails immediately with NotFound if the object does not exist
# yet -- it waits for a condition, never for creation. Anything created
# asynchronously by an operator therefore needs this first, or the script races
# the controller that is about to create it.
wait_for_object() {
  local timeout="$1"; shift
  local waited=0
  until kubectl get "$@" >/dev/null 2>&1; do
    (( waited >= timeout )) && return 1
    sleep 3
    waited=$(( waited + 3 ))
  done
  return 0
}

# default_storageclass -- print the name of the default StorageClass, or nothing.
#
# Parsed as JSON, never grepped. `kubectl -o json` pretty-prints, so the
# annotation appears as
#     "storageclass.kubernetes.io/is-default-class": "true"
# with a space after the colon, and a pattern written as
#     is-default-class":"true"
# can never match. That mistake fails CLOSED here -- it reports "no default
# StorageClass" on a cluster that has one -- but the same class of bug fails OPEN
# just as easily, which is why this lives in one place with one implementation.
default_storageclass() {
  kubectl get storageclass -o json 2>/dev/null | python3 -c '
import json, sys
try:
    items = json.load(sys.stdin)["items"]
except Exception:
    raise SystemExit(0)
for i in items:
    ann = i["metadata"].get("annotations") or {}
    if ann.get("storageclass.kubernetes.io/is-default-class") == "true":
        print(i["metadata"]["name"])
        break
'
}

# require_default_storageclass <why-it-matters>
require_default_storageclass() {
  local sc
  sc="$(default_storageclass)"
  [[ -n "$sc" ]] || die "no default StorageClass. ${1:-}
       Run ./scripts/02-longhorn.sh first, then ./scripts/03-verify-storage.sh."
  ok "default StorageClass: ${sc}"
}

# b64 <file> -- single-line base64, portable between GNU and BSD coreutils
b64() {
  if base64 --help 2>&1 | grep -q -- '-w'; then
    base64 -w0 < "$1"
  else
    base64 < "$1" | tr -d '\n'
  fi
}
