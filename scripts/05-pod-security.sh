#!/usr/bin/env bash
# Enforce Pod Security Standards across the cluster, at the highest level each
# namespace can actually support.
#
#   ./scripts/05-pod-security.sh            audit what would happen, change nothing
#   ./scripts/05-pod-security.sh --apply    apply the labels
#
# The method, which is the interesting part:
#
# The API server can be asked what a label WOULD do without doing it. A server
# side dry run of setting enforce=restricted returns a warning listing every
# existing pod that violates the policy. So instead of guessing which namespaces
# can take which level, reading charts, or finding out by watching pods fail to
# start at 3am, this asks the cluster and believes the answer.
#
# Each namespace gets the strictest level it passes:
#
#   restricted  no privilege escalation, all capabilities dropped, non-root,
#               seccomp RuntimeDefault, no host namespaces, no hostPath
#   baseline    blocks the obviously dangerous: privileged containers, host
#               namespaces, hostPath volumes, most capabilities
#   none        recorded as an exception with the reason, not quietly skipped
#
# THE TIMING TRAP, which is the thing to understand before running this:
#
# Pod Security Standards are enforced at ADMISSION. Labelling a namespace does
# not affect pods that are already running. A non-compliant workload keeps
# running happily and fails only the next time something tries to create it: a
# node reboot, an eviction, a rollout, a scale up. That can be days later, and
# the failure appears as a Deployment with zero pods and no obvious cause, with
# the real reason buried on the ReplicaSet.
#
# That is exactly what happened with Headlamp in Project 3. This script exists
# so it happens deliberately, with the answer known in advance, rather than as a
# surprise.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_inventory

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1

# Namespaces this script will not touch, with the reason recorded rather than
# silently skipped. An honest exceptions list is worth more than a claim of
# total coverage that falls apart under one question.
declare -A EXEMPT=(
  [kube-system]="control plane static pods and kube-proxy require host namespaces and privileged execution; enforcing here risks the cluster itself"
  [kube-public]="empty, world readable by design"
  [kube-node-lease]="holds only Lease objects, never runs a pod"
)

PSS_PREFIX="pod-security.kubernetes.io"

# ---------------------------------------------------------------------------
# would_pass <namespace> <level> -- server side dry run, no mutation
#
# Returns 0 if every existing pod in the namespace satisfies the level. On
# failure it prints the API server's warning, which names the offending pods and
# the exact fields at fault.
# Stores the raw warning in LAST_VIOLATIONS rather than printing it. Printing
# from inside an `if` condition sends the text straight past the caller to the
# terminal, which buried the summary table under a wall of API server warnings.
LAST_VIOLATIONS=""
would_pass() {
  local ns="$1" level="$2" out
  # Warnings arrive on stderr. --overwrite so an existing label does not make
  # this fail for the wrong reason.
  out="$(kubectl label namespace "$ns" \
          "${PSS_PREFIX}/enforce=${level}" \
          --overwrite --dry-run=server 2>&1 >/dev/null || true)"
  LAST_VIOLATIONS="$out"
  grep -qi 'violate' <<<"$out" && return 1
  return 0
}

# Summarise a warning into the distinct reasons, so the output is readable
# rather than a wall of repeated text for every pod in a DaemonSet.
summarise_violations() {
  python3 -c '
import sys, re
text = sys.stdin.read()
reasons = set()
for token in ("privileged", "allowPrivilegeEscalation", "unrestricted capabilities",
              "restricted volume types", "runAsNonRoot", "seccompProfile",
              "hostPath", "hostNetwork", "hostPID", "hostIPC", "hostPort",
              "runAsUser", "procMount", "seLinuxOptions", "sysctls",
              "non-default capabilities"):
    if token in text:
        reasons.add(token)
print(", ".join(sorted(reasons)) if reasons else "unspecified")'
}

# ---------------------------------------------------------------------------
if (( APPLY == 0 )); then
  log "AUDIT MODE. Nothing will be changed. Re-run with --apply to act."
else
  log "APPLY MODE. Namespace labels will be set."
fi

printf '\n'
printf '    %-24s %-12s %s\n' "NAMESPACE" "LEVEL" "NOTES"
printf '    %-24s %-12s %s\n' "------------------------" "------------" "-----"

declare -a RESTRICTED=() BASELINE=() UNENFORCED=() SKIPPED=()
declare -A DETAIL=()

while read -r ns; do
  [[ -z "$ns" ]] && continue

  if [[ -n "${EXEMPT[$ns]:-}" ]]; then
    printf '    %-24s %-12s %s\n' "$ns" "exempt" "${EXEMPT[$ns]:0:60}"
    SKIPPED+=("$ns")
    continue
  fi

  if would_pass "$ns" restricted; then
    level=restricted; note="all pods already compliant"
    RESTRICTED+=("$ns")
  else
    why_restricted="$(summarise_violations <<<"$LAST_VIOLATIONS")"
    if would_pass "$ns" baseline; then
      level=baseline; note="restricted blocked by: ${why_restricted}"
      BASELINE+=("$ns")
    else
      why_baseline="$(summarise_violations <<<"$LAST_VIOLATIONS")"
      level=none; note="baseline blocked by: ${why_baseline}"
      UNENFORCED+=("$ns")
      # Keep the full text so the summary can name the specific pods, which is
      # what someone actually needs to fix it.
      DETAIL[$ns]="$(printf '%s' "$LAST_VIOLATIONS" | grep -oE '^Warning: [^:]+:' | sed 's/^Warning: //; s/:$//' | paste -sd'; ' -)"
    fi
  fi

  printf '    %-24s %-12s %s\n' "$ns" "$level" "${note:0:64}"

  if (( APPLY == 1 )); then
    # audit and warn are always set to restricted, whatever is enforced.
    #
    # This is the part people skip, and it is most of the value. audit writes a
    # line to the API server audit log for every pod that would fail; warn puts
    # a message in front of whoever ran kubectl. Together they mean a namespace
    # stuck at baseline still tells you, continuously, exactly what stands
    # between it and restricted. Without them the gap is invisible and never
    # closes.
    kubectl label namespace "$ns" \
      "${PSS_PREFIX}/audit=restricted" \
      "${PSS_PREFIX}/warn=restricted" \
      --overwrite >/dev/null 2>&1 || warn "could not set audit/warn labels on ${ns}"

    if [[ "$level" == "none" ]]; then
      # Remove any stale enforce label rather than leaving a level that was set
      # by hand earlier and no longer reflects reality.
      kubectl label namespace "$ns" "${PSS_PREFIX}/enforce-" >/dev/null 2>&1 || true
    else
      kubectl label namespace "$ns" "${PSS_PREFIX}/enforce=${level}" \
        --overwrite >/dev/null 2>&1 || warn "could not set enforce=${level} on ${ns}"
    fi
  fi
done < <(kubectl get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)

# ---------------------------------------------------------------------------
printf '\n'
log "Summary"
printf '    restricted:  %s\n' "${#RESTRICTED[@]}"
printf '    baseline:    %s\n' "${#BASELINE[@]}"
printf '    unenforced:  %s\n' "${#UNENFORCED[@]}"
printf '    exempt:      %s\n' "${#SKIPPED[@]}"

if (( ${#UNENFORCED[@]} > 0 )); then
  printf '\n'
  warn "Namespaces running without an enforced Pod Security Standard:"
  for ns in "${UNENFORCED[@]}"; do
    warn "  ${ns}"
    [[ -n "${DETAIL[$ns]:-}" ]] && warn "      ${DETAIL[$ns]:0:100}"
  done
  warn ""
  warn "These are almost always storage and networking components that genuinely"
  warn "need host access. They still carry audit and warn labels, so their"
  warn "violations are recorded rather than invisible. Each one belongs in"
  warn "docs/security-tradeoffs.md with the reason, not left unexplained."
fi

if (( APPLY == 0 )); then
  printf '\n\033[1;33mNothing was changed.\033[0m Re-run with --apply once the table above looks right.\n\n'
  exit 0
fi

# ---------------------------------------------------------------------------
# Prove enforcement is real. A label that is present and not being acted on
# looks identical to one that works, and this whole project is about not
# accepting that.
log "Verifying enforcement actually rejects a non-compliant pod"

TEST_NS=""
for ns in "${RESTRICTED[@]}"; do TEST_NS="$ns"; break; done

if [[ -z "$TEST_NS" ]]; then
  warn "no namespace ended up at restricted, so there is nothing to test against"
else
  log "attempting a privileged pod in ${TEST_NS}, which must be REJECTED"
  if kubectl -n "$TEST_NS" run pss-probe \
       --image=busybox:1.37 --restart=Never --quiet \
       --overrides='{"spec":{"containers":[{"name":"pss-probe","image":"busybox:1.37","command":["true"],"securityContext":{"privileged":true}}]}}' \
       >/dev/null 2>&1; then
    kubectl -n "$TEST_NS" delete pod pss-probe --ignore-not-found --wait=false >/dev/null 2>&1
    die "a PRIVILEGED pod was accepted in ${TEST_NS} despite enforce=restricted.
       Pod Security admission is not working. Check the labels really landed:
         kubectl get ns ${TEST_NS} --show-labels"
  else
    ok "privileged pod rejected in ${TEST_NS}, admission is enforcing"
  fi

  log "attempting a compliant pod in ${TEST_NS}, which must be ACCEPTED"
  if kubectl -n "$TEST_NS" run pss-probe-ok \
       --image=busybox:1.37 --restart=Never --quiet \
       --overrides='{"spec":{"containers":[{"name":"pss-probe-ok","image":"busybox:1.37","command":["true"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}}}]}}' \
       >/dev/null 2>&1; then
    ok "compliant pod accepted, so the policy is not simply blocking everything"
    kubectl -n "$TEST_NS" delete pod pss-probe-ok --ignore-not-found --wait=false >/dev/null 2>&1
  else
    warn "a COMPLIANT pod was also rejected in ${TEST_NS}. The policy may be"
    warn "stricter than intended, or something else is refusing the pod."
  fi
fi

# ---------------------------------------------------------------------------
printf '\n'
warn "Existing pods were not affected. Every non-compliant workload still running"
warn "will fail the NEXT time it is scheduled: a reboot, an eviction, a rollout."
warn "To find them before that happens, watch for warnings on any write, or read"
warn "the audit log for annotations containing pod-security.kubernetes.io/audit"
printf '\n'

printf '\033[1;32m05 complete.\033[0m Next: ./scripts/06-kube-bench-after.sh\n\n'
