#!/usr/bin/env bash
# Reboot the worker nodes one at a time without taking the workloads down.
#
#   ./scripts/tools/rolling-reboot.sh              both workers, in order
#   ./scripts/tools/rolling-reboot.sh k8s-w1       just one
#   ./scripts/tools/rolling-reboot.sh --check      report what needs rebooting
#
# Why this exists as a script rather than two ssh commands:
#
# On a two-worker cluster every workload with two replicas has exactly one on
# each node, so rebooting a worker takes a service to a single replica with no
# spare. Doing both at once takes it to zero. The whole value is in the order
# and in the waiting, and "wait for the cluster to settle" is exactly the step
# a human skips at 11pm.
#
# The control plane is deliberately NOT included. A single-node control plane
# means rebooting it is an API outage no amount of ordering avoids, and it
# should be a decision someone makes deliberately rather than something a loop
# does on their behalf.

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"
load_inventory

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

DRAIN_TIMEOUT="${DRAIN_TIMEOUT:-300s}"
SETTLE_TIMEOUT="${SETTLE_TIMEOUT:-420}"

# ---------------------------------------------------------------------------
# If the drain needs Longhorn's protective policy relaxed, this holds the value
# to put back. It is restored on EXIT rather than when the function returns,
# because die() calls exit and a RETURN trap never fires for that. Getting this
# wrong would leave the cluster permanently on a weaker setting, and nobody
# would notice until a drain that should have been refused went ahead.
RESTORE_DRAIN_POLICY=""

restore_drain_policy() {
  [[ -z "$RESTORE_DRAIN_POLICY" ]] && return 0
  local want="$RESTORE_DRAIN_POLICY"
  RESTORE_DRAIN_POLICY=""
  if kubectl -n longhorn-system patch setting node-drain-policy \
       --type merge -p "{\"value\":\"${want}\"}" >/dev/null 2>&1; then
    ok "restored node-drain-policy=${want}"
  else
    warn "FAILED to restore node-drain-policy to ${want}. Longhorn is currently less"
    warn "protective than it should be. Put it back by hand:"
    warn "  kubectl -n longhorn-system patch setting node-drain-policy \\"
    warn "    --type merge -p '{\"value\":\"${want}\"}'"
  fi
}
trap restore_drain_policy EXIT

# ---------------------------------------------------------------------------
# Map node name to the address to SSH to. The kubeconfig knows node names; the
# inventory knows how to reach them. Nothing else joins the two.
host_for() {
  local n="$1" i
  for i in "${!NODE_NAME[@]}"; do
    [[ "${NODE_NAME[$i]}" == "$n" ]] && { echo "${NODE_PUBLIC[$i]}"; return 0; }
  done
  return 1
}

needs_reboot() {
  local host="$1"
  remote "$host" 'test -f /var/run/reboot-required' >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
if [[ "${1:-}" == "--check" ]]; then
  log "Reboot status"
  for i in "${!NODE_NAME[@]}"; do
    name="${NODE_NAME[$i]}"; host="${NODE_PUBLIC[$i]}"
    running="$(remote "$host" 'uname -r' 2>/dev/null || echo unknown)"
    if needs_reboot "$host"; then
      pkgs="$(remote "$host" 'cat /var/run/reboot-required.pkgs 2>/dev/null | tr "\n" " "' 2>/dev/null || true)"
      warn "${name}: REBOOT PENDING (running ${running}) ${pkgs:+for: ${pkgs}}"
    else
      ok "${name}: no reboot needed (running ${running})"
    fi
  done
  exit 0
fi

# Which workers to do. The control plane is excluded even if named explicitly,
# for the reason in the header.
TARGETS=()
if [[ -n "${1:-}" ]]; then
  [[ "$1" == "$CP1_NAME" ]] && die "refusing to reboot the control plane from this script.
       It is a single node, so rebooting it is an API outage. If that is what you
       want, do it by hand and know the cluster is unmanaged until it returns."
  TARGETS=("$1")
else
  TARGETS=("$W1_NAME" "$W2_NAME")
fi

# ---------------------------------------------------------------------------
# Refuse to start from a degraded cluster. Draining a node while something is
# already broken is how a small problem becomes an outage.
log "Pre-flight"

not_ready="$(kubectl get nodes --no-headers | awk '$2!="Ready"' | wc -l)"
(( not_ready == 0 )) || die "${not_ready} node(s) are already not Ready. Fix that first."
ok "all nodes Ready"

# Longhorn is the component most likely to make a drain unsafe: a volume whose
# only healthy replica lives on the node being drained will go offline, and
# Longhorn cannot rebuild what it cannot read.
if kubectl get crd volumes.longhorn.io >/dev/null 2>&1; then
  # Only ATTACHED volumes can be judged. Longhorn reports robustness for a
  # volume it is currently serving; a detached one has no replicas running to
  # assess, so it reads "unknown" forever and that is normal, not a fault.
  #
  # The first version of this check treated anything other than "healthy" as
  # dangerous and refused to drain a cluster whose every live volume was fine.
  # The four it objected to were detached and Released: leftovers from a deleted
  # PVC that reclaimPolicy Retain deliberately kept.
  lh_report="$(kubectl -n longhorn-system get volumes.longhorn.io -o json 2>/dev/null | python3 -c '
import json, sys
bad, idle = [], []
try: items = json.load(sys.stdin).get("items", [])
except Exception: items = []
for v in items:
    st = v.get("status", {})
    name = v["metadata"]["name"]
    state = st.get("state", "unknown")
    rob = st.get("robustness", "unknown")
    if state == "attached":
        if rob != "healthy":
            bad.append("%s=%s" % (name, rob))
    else:
        gi = int(v.get("spec", {}).get("size", 0)) / (1024**3)
        idle.append("%s (%.0fGi)" % (name, gi))
print(json.dumps({"bad": bad, "idle": idle}))')"

  lh_bad="$(echo "$lh_report" | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin)["bad"]))')"
  lh_idle="$(echo "$lh_report" | python3 -c 'import json,sys; d=json.load(sys.stdin)["idle"]; print(len(d))')"

  if [[ -n "$lh_bad" ]]; then
    warn "attached Longhorn volumes not healthy: ${lh_bad}"
    if [[ "${SKIP_STORAGE_CHECK:-0}" == "1" ]]; then
      warn "SKIP_STORAGE_CHECK=1, continuing anyway."
      warn "The data on those volumes may not survive this reboot. That is a fine"
      warn "trade for metrics history in a test cluster and a bad one for anything"
      warn "you would miss."
    else
      die "a drain now could take a volume offline entirely. Either wait for the
       rebuild:
         kubectl -n longhorn-system get volumes.longhorn.io
       or, if the data on those volumes is disposable, override:
         SKIP_STORAGE_CHECK=1 $0 <node>"
    fi
    # Deliberately no "all healthy" line below in this branch: a check that was
    # overridden should not print the same reassurance as a check that passed.
  else
    ok "every attached Longhorn volume is healthy"
  fi

  if (( lh_idle > 0 )); then
    warn "${lh_idle} detached Longhorn volume(s). Detached volumes are unaffected by"
    warn "a drain, but if their PV shows Released they are orphaned storage that"
    warn "nothing will ever reclaim on its own:"
    warn "  kubectl get pv | awk '\$5==\"Released\"'"
  fi
fi

# The database is the other one. Draining the node holding the primary triggers
# a failover, which is fine and worth demonstrating, but only if the replica is
# actually caught up and ready to take over.
if kubectl get crd clusters.postgresql.cnpg.io >/dev/null 2>&1; then
  pg_ready="$(kubectl -n "$APP_NAMESPACE" get cluster.postgresql.cnpg.io -o json 2>/dev/null | python3 -c '
import json, sys
try: items = json.load(sys.stdin).get("items", [])
except Exception: items = []
out = []
for c in items:
    st = c.get("status", {})
    out.append("%s: %s/%s instances ready, primary=%s" % (
        c["metadata"]["name"], st.get("readyInstances", 0),
        st.get("instances", 0), st.get("currentPrimary", "?")))
print("; ".join(out))')"
  [[ -n "$pg_ready" ]] && ok "PostgreSQL: ${pg_ready}"

  behind="$(kubectl -n "$APP_NAMESPACE" get cluster.postgresql.cnpg.io -o json 2>/dev/null | python3 -c '
import json, sys
try: items = json.load(sys.stdin).get("items", [])
except Exception: items = []
for c in items:
    st = c.get("status", {})
    if st.get("readyInstances", 0) < st.get("instances", 0):
        print("yes")')"
  [[ -z "$behind" ]] || die "a PostgreSQL replica is not ready. Draining now risks a
       failover with nothing healthy to fail over to."
fi

# ---------------------------------------------------------------------------
settle() {
  # Wait for every pod to be Running/Succeeded and every container ready.
  # `kubectl wait --for=condition=Ready pod --all` is not enough: it does not
  # notice pods that have not been created yet, so it returns instantly on a
  # cluster mid-reschedule.
  local deadline=$(( SECONDS + SETTLE_TIMEOUT ))
  local pending
  while (( SECONDS < deadline )); do
    pending="$(kubectl get pods -A -o json 2>/dev/null | python3 -c '
import json, sys
n = 0
try: items = json.load(sys.stdin)["items"]
except Exception: raise SystemExit(1)
for p in items:
    st = p.get("status", {})
    if st.get("phase") in ("Succeeded",):
        continue
    if st.get("phase") != "Running":
        n += 1; continue
    cs = st.get("containerStatuses") or []
    if not cs or not all(c.get("ready") for c in cs):
        n += 1
print(n)' 2>/dev/null || echo 999)"
    if [[ "$pending" == "0" ]]; then
      ok "all pods ready"
      return 0
    fi
    printf '\r    waiting for %s pod(s) to become ready (%ss left) ' \
      "$pending" "$(( deadline - SECONDS ))"
    sleep 10
  done
  printf '\n'
  warn "cluster did not fully settle within ${SETTLE_TIMEOUT}s. Still not ready:"
  kubectl get pods -A --no-headers 2>/dev/null \
    | awk '$4!="Running" && $4!="Completed" {print "      " $0}' | head -10
  return 1
}

reboot_node() {
  local name="$1" host
  host="$(host_for "$name")" || die "no address in inventory.env for node ${name}"

  printf '\n'
  log "=== ${name} (${host}) ==="

  if ! needs_reboot "$host"; then
    ok "${name} does not need a reboot, skipping"
    return 0
  fi

  local before_kernel
  before_kernel="$(remote "$host" 'uname -r' 2>/dev/null || echo unknown)"
  log "running kernel ${before_kernel}"

  log "cordoning ${name}"
  kubectl cordon "$name" >/dev/null || die "could not cordon ${name}"

  # ---------------------------------------------------------------------
  # Move the PostgreSQL primary off this node BEFORE draining.
  #
  # CloudNativePG puts a PodDisruptionBudget on the primary with minAvailable 1,
  # so `kubectl drain` cannot evict it: allowed disruptions is 0 by definition
  # while it is the only primary. The postgres pod therefore stays, its volume
  # stays attached, its Longhorn replica never stops, and Longhorn's
  # instance-manager PDB blocks too. The drain then fails complaining about
  # instance-manager, which is the symptom two layers down from the cause and
  # sends you looking at storage when the problem is the database.
  #
  # A planned switchover is what you would do before maintenance anyway: it
  # promotes the replica in a controlled way, with the old primary shutting down
  # cleanly, instead of letting a timeout force an election.
  if kubectl get crd clusters.postgresql.cnpg.io >/dev/null 2>&1; then
    local cl primary primary_node replica
    while read -r cl; do
      [[ -z "$cl" ]] && continue
      primary="$(kubectl -n "$APP_NAMESPACE" get cluster.postgresql.cnpg.io "$cl" \
        -o jsonpath='{.status.currentPrimary}' 2>/dev/null || true)"
      [[ -z "$primary" ]] && continue
      primary_node="$(kubectl -n "$APP_NAMESPACE" get pod "$primary" \
        -o jsonpath='{.spec.nodeName}' 2>/dev/null || true)"
      [[ "$primary_node" != "$name" ]] && continue

      # Pick a ready instance that is NOT on this node to promote to.
      replica="$(kubectl -n "$APP_NAMESPACE" get pods -l "cnpg.io/cluster=${cl}" -o json 2>/dev/null | python3 -c "
import json, sys
node = '${name}'; primary = '${primary}'
for p in json.load(sys.stdin).get('items', []):
    n = p['metadata']['name']
    if n == primary or p['spec'].get('nodeName') == node:
        continue
    st = p.get('status', {})
    cs = st.get('containerStatuses') or []
    if st.get('phase') == 'Running' and cs and all(c.get('ready') for c in cs):
        print(n); break" 2>/dev/null || true)"

      if [[ -z "$replica" ]]; then
        kubectl uncordon "$name" >/dev/null 2>&1 || true
        die "the PostgreSQL primary for ${cl} is on ${name} and there is no ready
       instance elsewhere to promote. Draining now would take the database down.
       Uncordoned ${name} and stopped."
      fi

      log "PostgreSQL primary ${primary} is on ${name}; switching over to ${replica}"
      kubectl -n "$APP_NAMESPACE" patch cluster.postgresql.cnpg.io "$cl" \
        --subresource status --type merge \
        -p "{\"status\":{\"targetPrimary\":\"${replica}\"}}" >/dev/null \
        || die "could not request a switchover for ${cl}"

      local sw_deadline=$(( SECONDS + 180 )) now_primary=""
      while (( SECONDS < sw_deadline )); do
        now_primary="$(kubectl -n "$APP_NAMESPACE" get cluster.postgresql.cnpg.io "$cl" \
          -o jsonpath='{.status.currentPrimary}' 2>/dev/null || true)"
        [[ "$now_primary" == "$replica" ]] && break
        printf '\r    waiting for promotion (%ss left) ' "$(( sw_deadline - SECONDS ))"
        sleep 5
      done
      printf '\n'
      [[ "$now_primary" == "$replica" ]] \
        && ok "primary is now ${now_primary}" \
        || { kubectl uncordon "$name" >/dev/null 2>&1 || true
             die "switchover did not complete; primary is still ${now_primary:-unknown}.
       Uncordoned ${name} and stopped rather than draining the primary's node."; }

      # The promotion is not finished when the label flips: the old primary has
      # to shut down and rejoin as a replica, and the cluster is briefly not
      # fully ready. Draining into that window is how you end up with one
      # instance and no spare.
      log "waiting for ${cl} to be fully ready again"
      local rd_deadline=$(( SECONDS + 240 ))
      while (( SECONDS < rd_deadline )); do
        if kubectl -n "$APP_NAMESPACE" get cluster.postgresql.cnpg.io "$cl" -o json 2>/dev/null | python3 -c '
import json, sys
s = json.load(sys.stdin).get("status", {})
sys.exit(0 if s.get("readyInstances", 0) == s.get("instances", -1) else 1)'; then
          ok "${cl} healthy after switchover"
          break
        fi
        sleep 5
      done
    done < <(kubectl -n "$APP_NAMESPACE" get cluster.postgresql.cnpg.io \
               -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)
  fi

  # --ignore-daemonsets because DaemonSet pods are not evictable and are meant
  #   to die with the node.
  # --delete-emptydir-data because several components here use emptyDir for
  #   scratch; without it the drain refuses and it is not obvious why.
  # --force for pods with no controller. There should be none, and if there are
  #   they are not coming back on their own, which is worth knowing.
  # ---------------------------------------------------------------------
  # Longhorn's drain policy, which is the thing that actually decides whether
  # this node can be drained at all.
  #
  # Default is block-if-contains-last-replica: Longhorn puts a PodDisruptionBudget
  # on the instance-manager pod and refuses eviction while this node holds the
  # only replica of any volume. That is correct and protective, and on a cluster
  # with single-replica volumes it means the node can NEVER be drained, no
  # matter what order things are stopped in. The symptom is a drain that retries
  # "Cannot evict pod as it would violate the pod's disruption budget" forever
  # against instance-manager, while every workload pod has already gone.
  #
  # This cluster has single-replica volumes on purpose: the PostgreSQL data and
  # WAL volumes use the longhorn-single StorageClass, because PostgreSQL already
  # replicates itself and stacking Longhorn under it stores four copies of every
  # byte for no extra durability.
  #
  # allow-if-replica-is-stopped is the setting built for exactly this: permit
  # the drain once the replica is no longer running, which is true as soon as
  # the workload pod has been evicted and the volume detached. The data stays on
  # this node's disk and the volume reattaches when the node returns.
  #
  # The residual risk, stated plainly: while this node is down, the data on its
  # single-replica volumes has no second copy. For the PostgreSQL volumes that
  # is acceptable because the other instance holds a complete copy of the
  # database and CNPG can re-clone. It would NOT be acceptable for a
  # single-replica volume holding data that exists nowhere else.
  if kubectl -n longhorn-system get setting node-drain-policy >/dev/null 2>&1; then
    local policy single
    policy="$(kubectl -n longhorn-system get setting node-drain-policy -o jsonpath='{.value}' 2>/dev/null || true)"

    # Replica placement lives on the Replica CRs, not the Volume. The Volume's
    # ownerID is which Longhorn manager owns the object and says nothing about
    # where the data is; currentNodeID is where it is ATTACHED, which is also a
    # different question. Asking the wrong one gives a confident wrong answer.
    single="$(kubectl -n longhorn-system get replicas.longhorn.io,volumes.longhorn.io -o json 2>/dev/null | python3 -c "
import json, sys
node = '${name}'
try: items = json.load(sys.stdin).get('items', [])
except Exception: items = []

single_vols, on_node = set(), set()
for it in items:
    kind = it.get('kind', '')
    spec = it.get('spec', {}) or {}
    if kind == 'Volume':
        if int(spec.get('numberOfReplicas', 0)) == 1:
            single_vols.add(it['metadata']['name'])
    elif kind == 'Replica':
        if spec.get('nodeID') == node:
            on_node.add(spec.get('volumeName'))
print(len(single_vols & on_node))" 2>/dev/null || echo 0)"

    if [[ "$policy" == "block-if-contains-last-replica" ]] && (( single > 0 )); then
      warn "${single} single-replica Longhorn volume(s) have their ONLY replica on ${name}."
      warn "With node-drain-policy=block-if-contains-last-replica this drain cannot"
      warn "succeed: Longhorn refuses to evict instance-manager indefinitely, and no"
      warn "ordering of operations changes that."
      log "temporarily setting node-drain-policy=allow-if-replica-is-stopped"
      kubectl -n longhorn-system patch setting node-drain-policy \
        --type merge -p '{"value":"allow-if-replica-is-stopped"}' >/dev/null \
        || die "could not change the Longhorn drain policy"
      RESTORE_DRAIN_POLICY="$policy"
      ok "policy changed, will restore to ${policy} when this script exits"
    else
      ok "Longhorn drain policy: ${policy:-unset}"
    fi
  fi

  log "draining (timeout ${DRAIN_TIMEOUT})"
  if ! kubectl drain "$name" \
        --ignore-daemonsets \
        --delete-emptydir-data \
        --force \
        --timeout="$DRAIN_TIMEOUT"; then
    warn "drain did not complete cleanly"
    warn "The usual cause is a PodDisruptionBudget that cannot be satisfied:"
    warn "  kubectl get pdb -A"
    warn "On a two-worker cluster a PDB of minAvailable: 2 can never allow a"
    warn "drain, because evicting either replica breaks it."
    kubectl uncordon "$name" >/dev/null 2>&1 || true
    die "uncordoned ${name} and stopped. Nothing was rebooted."
  fi
  ok "drained"

  log "rebooting"
  # The connection dies with the machine, so a non-zero exit here is expected
  # and means it worked. `systemd-run` detaches the reboot so sshd closing does
  # not cancel it.
  remote "$host" 'systemd-run --on-active=2 --timer-property=AccuracySec=100ms /sbin/reboot' \
    >/dev/null 2>&1 || true

  # Wait for it to actually go away first. Skipping this is the classic error:
  # the node is still Ready for a few seconds after the reboot is issued, so a
  # naive "wait for Ready" returns immediately and declares success.
  log "waiting for ${name} to go down"
  local down=0 deadline=$(( SECONDS + 120 ))
  while (( SECONDS < deadline )); do
    if ! remote "$host" 'true' >/dev/null 2>&1; then down=1; break; fi
    sleep 3
  done
  (( down == 1 )) && ok "${name} is down" || warn "${name} never became unreachable; it may not have rebooted"

  log "waiting for ${name} to come back"
  deadline=$(( SECONDS + 420 ))
  local back=0
  while (( SECONDS < deadline )); do
    if remote "$host" 'true' >/dev/null 2>&1; then back=1; break; fi
    printf '\r    still down (%ss left) ' "$(( deadline - SECONDS ))"
    sleep 5
  done
  printf '\n'
  (( back == 1 )) || die "${name} did not come back within 7 minutes. Check the provider console."

  local after_kernel
  after_kernel="$(remote "$host" 'uname -r' 2>/dev/null || echo unknown)"
  if [[ "$after_kernel" != "$before_kernel" ]]; then
    ok "kernel ${before_kernel} -> ${after_kernel}"
  else
    warn "kernel unchanged (${after_kernel}); the pending reboot may have been for something else"
  fi

  log "waiting for the kubelet to report Ready"
  kubectl wait --for=condition=Ready "node/${name}" --timeout=300s >/dev/null \
    || die "${name} is back but the kubelet is not Ready. Check: ssh, then
       systemctl status kubelet"
  ok "${name} Ready"

  log "uncordoning"
  kubectl uncordon "$name" >/dev/null || die "could not uncordon ${name}"
  ok "uncordoned"

  log "waiting for the cluster to settle before touching the next node"
  settle || die "cluster did not settle after rebooting ${name}. Stopping here
       rather than draining the other worker on top of it."
}

# ---------------------------------------------------------------------------
for n in "${TARGETS[@]}"; do
  reboot_node "$n"
done

printf '\n'
log "Final state"
kubectl get nodes -o wide | sed 's/^/    /'

for i in "${!NODE_NAME[@]}"; do
  name="${NODE_NAME[$i]}"; host="${NODE_PUBLIC[$i]}"
  if needs_reboot "$host"; then
    warn "${name} still reports a pending reboot"
  else
    ok "${name}: up to date, no reboot pending"
  fi
done

printf '\n\033[1;32mRolling reboot complete.\033[0m\n\n'
