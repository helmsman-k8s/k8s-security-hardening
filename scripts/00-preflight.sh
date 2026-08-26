#!/usr/bin/env bash
# Verify the cluster is in a fit state to be hardened, and that the evidence
# this project depends on already exists.
#
# Two things make this preflight different from the earlier ones.
#
# The first is that hardening is DESTRUCTIVE in a way installing software is
# not. Editing a static pod manifest restarts a control plane component. Setting
# seccompDefault changes the syscall filter of every pod on the node. Applying a
# default-deny NetworkPolicy severs every connection nobody thought to allow.
# None of that is reversible by deleting a Helm release, so this script refuses
# to start against a cluster that is already unhealthy: hardening a broken
# cluster produces a broken cluster and a false explanation for why.
#
# The second is the baseline. The "before" kube-bench report was captured on an
# untouched cluster and CANNOT be recreated now. If it is missing, the entire
# before/after argument of this project is gone, and no amount of hardening
# brings it back.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_inventory

# ---------------------------------------------------------------------------
log "Checking local tooling"
missing=""
for t in ssh scp kubectl helm git curl python3 openssl base64; do
  command -v "$t" >/dev/null || missing+="${t} "
done
[[ -z "$missing" ]] || die "missing local tools: ${missing}"
ok "ssh/kubectl/helm/git/curl/python3/openssl/base64 present"

# ---------------------------------------------------------------------------
if [[ ! -f "${REPO_ROOT}/kubeconfig" ]]; then
  log "No kubeconfig here yet, fetching from ${CP1_NAME}"
  remote "$CP1_PUBLIC" 'cat /etc/kubernetes/admin.conf' > "${REPO_ROOT}/kubeconfig" \
    || die "could not fetch the kubeconfig from ${CP1_PUBLIC}"
  chmod 600 "${REPO_ROOT}/kubeconfig" 2>/dev/null || true
  ok "kubeconfig fetched"
fi

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

# ---------------------------------------------------------------------------
log "Cluster health"
kubectl get nodes -o wide | sed 's/^/    /'

node_count="$(kubectl get nodes --no-headers | wc -l)"
ready="$(kubectl get nodes --no-headers | awk '$2=="Ready"' | wc -l)"
(( ready == node_count && node_count >= 3 )) \
  && ok "${ready}/${node_count} nodes Ready" \
  || die "only ${ready} of ${node_count} nodes are Ready.
       Hardening an unhealthy cluster produces an unhealthy cluster and a wrong
       explanation for why. Fix the cluster first."

# Refuse to start with anything CURRENTLY broken. After this script runs, every
# subsequent failure should be attributable to something this project did, and
# a pod that was already crash-looping destroys that property.
#
# The measurement that matters is RECENCY, not the total. restartCount is
# cumulative for the life of the pod and never decreases, so on a cluster that
# has been up for a month it reports history rather than health. The first
# version of this check failed on restartCount > 20 and refused to run against
# a perfectly healthy cluster whose worst offender had last restarted 22 days
# earlier, during an unrelated debugging session.
#
# So: a container that died within RESTART_WINDOW_H is a live problem. A large
# lifetime count whose last death was days ago is a scar, and worth printing but
# not worth blocking on.
RESTART_WINDOW_H="${RESTART_WINDOW_H:-6}"

pod_report="$(kubectl get pods -A -o json | RESTART_WINDOW_H="$RESTART_WINDOW_H" python3 -c '
import json, sys, os, datetime

window = float(os.environ["RESTART_WINDOW_H"])
now = datetime.datetime.now(datetime.timezone.utc)
live, scars = [], []

for p in json.load(sys.stdin)["items"]:
    st = p.get("status", {})
    phase = st.get("phase")
    if phase == "Succeeded":
        continue
    name = "%s/%s" % (p["metadata"]["namespace"], p["metadata"]["name"])

    if phase not in ("Running", "Pending"):
        live.append("%s=%s" % (name, phase)); continue

    for c in st.get("containerStatuses", []) or []:
        # Currently stuck: unambiguous, regardless of when it started.
        w = (c.get("state", {}).get("waiting") or {}).get("reason")
        if w in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull",
                 "CreateContainerConfigError", "InvalidImageName"):
            live.append("%s=%s" % (name, w)); continue

        rc = c.get("restartCount", 0)
        if rc == 0:
            continue
        term = (c.get("lastState", {}).get("terminated") or {})
        fin = term.get("finishedAt")
        if not fin:
            continue
        try:
            age_h = (now - datetime.datetime.fromisoformat(fin.replace("Z", "+00:00"))).total_seconds() / 3600.0
        except Exception:
            continue
        if age_h <= window:
            live.append("%s=died %.1fh ago (%s, %d total)" % (name, age_h, term.get("reason", "?"), rc))
        elif rc >= 10:
            scars.append("%s=%d restarts, last %.0fh ago" % (name, rc, age_h))

print(json.dumps({"live": sorted(set(live))[:8], "scars": sorted(set(scars))[:6]}))')"

live_issues="$(echo "$pod_report" | python3 -c 'import json,sys; print("; ".join(json.load(sys.stdin)["live"]))')"
scar_issues="$(echo "$pod_report" | python3 -c 'import json,sys; print("; ".join(json.load(sys.stdin)["scars"]))')"

if [[ -n "$live_issues" ]]; then
  warn "pods that are unhealthy RIGHT NOW: ${live_issues}"
  warn "These will be blamed on the hardening. Fix or delete them first."
  die "refusing to harden a cluster with active failures"
fi
ok "nothing has restarted in the last ${RESTART_WINDOW_H}h and nothing is stuck"

if [[ -n "$scar_issues" ]]; then
  warn "old restarts, not blocking: ${scar_issues}"
  warn "Worth a glance: if several unrelated pods share a last-restart time, that"
  warn "was a node-level event (reboot, kernel upgrade, kubelet restart) rather"
  warn "than a fault in each workload."
fi

# ---------------------------------------------------------------------------
log "Checking what Projects 1 to 3 left behind"

check_crd() {
  kubectl get crd "$1" >/dev/null 2>&1 && ok "$2" || die "$2 -- missing CRD $1. ${3}"
}

check_crd servicemonitors.monitoring.coreos.com "Prometheus operator CRDs present" \
  "Project 2 provides them; the hardening emits metrics nobody would see without it."
check_crd applications.argoproj.io "Argo CD CRDs present" \
  "Project 3 provides them; some policies target Argo CD's egress to GitHub."

kubectl get ns "$APP_NAMESPACE" >/dev/null 2>&1 \
  && ok "application namespace '${APP_NAMESPACE}' exists" \
  || die "namespace '${APP_NAMESPACE}' not found. The isolation tests need a real
       application and a real database to prove anything about."

# ---------------------------------------------------------------------------
# The CNI has to actually enforce NetworkPolicy. This is the single assumption
# on which half this project rests, and it fails silently: the API server
# accepts a NetworkPolicy whatever the CNI is, stores it, and reports it back.
# With a CNI that ignores them, every policy in manifests/network-policies/
# would apply cleanly and block nothing at all.
log "Checking the CNI enforces NetworkPolicy"

cni=""
kubectl -n kube-system get daemonset calico-node >/dev/null 2>&1 && cni="calico"
[[ -z "$cni" ]] && kubectl -n calico-system get daemonset calico-node >/dev/null 2>&1 && cni="calico"
[[ -z "$cni" ]] && kubectl -n kube-system get daemonset cilium >/dev/null 2>&1 && cni="cilium"

case "$cni" in
  calico|cilium)
    ok "${cni} detected, which enforces NetworkPolicy"
    ;;
  *)
    warn "could not identify the CNI. NetworkPolicy objects are accepted by the"
    warn "API server regardless of whether anything enforces them, so a policy"
    warn "that blocks nothing looks identical to one that works."
    warn "04-verify-isolation.sh tests real traffic and will catch this, but"
    warn "expect it to fail rather than the policies to be wrong."
    ;;
esac

# Calico's own policy CRDs coexisting with Kubernetes NetworkPolicy is fine, but
# an existing GlobalNetworkPolicy could already be allowing or denying traffic
# and would confuse the before/after evidence.
if kubectl get crd globalnetworkpolicies.crd.projectcalico.org >/dev/null 2>&1; then
  gnp="$(kubectl get globalnetworkpolicies.crd.projectcalico.org --no-headers 2>/dev/null | wc -l)"
  (( gnp == 0 )) \
    && ok "no pre-existing Calico GlobalNetworkPolicies" \
    || warn "${gnp} Calico GlobalNetworkPolicies already exist and apply cluster-wide.
       They will interact with the policies this project adds. Review with:
         kubectl get globalnetworkpolicies.crd.projectcalico.org"
fi

existing_np="$(kubectl get networkpolicy -A --no-headers 2>/dev/null | wc -l)"
(( existing_np == 0 )) \
  && ok "no NetworkPolicies exist yet, so the cluster is currently fully open" \
  || warn "${existing_np} NetworkPolicies already exist. This project assumes it is
       starting from an open cluster; review them before continuing."

# ---------------------------------------------------------------------------
log "Checking the CIS baseline exists"

BASELINE_DIR="${REPO_ROOT}/docs/security"
missing_baseline=0
for f in kube-bench-before-master.txt kube-bench-before-node.txt; do
  if [[ -s "${BASELINE_DIR}/${f}" ]]; then
    ok "baseline present: ${f}"
  else
    warn "MISSING: ${BASELINE_DIR}/${f}"
    missing_baseline=1
  fi
done

if (( missing_baseline == 1 )); then
  die "the 'before' report is missing and cannot be recreated: this cluster is no
       longer unhardened. Copy it from k8s-cluster-bootstrap/docs/security/, or
       if it was never captured, the honest options are to present this project
       without a before/after comparison or to rebuild a cluster to measure one."
fi

# The baseline was captured against a specific benchmark revision and a specific
# Kubernetes version. Comparing across either makes the diff meaningless, so
# surface both now rather than discovering the mismatch at the end.
base_kb="$(grep -m1 '^# kube-bench:' "${BASELINE_DIR}/kube-bench-before-master.txt" | awk '{print $3}')"
base_k8s="$(grep -m1 '^# kubernetes:' "${BASELINE_DIR}/kube-bench-before-master.txt" | awk '{print $3}')"
base_when="$(grep -m1 '^# generated:' "${BASELINE_DIR}/kube-bench-before-master.txt" | awk '{print $3}')"

now_k8s="$(kubectl version -o json 2>/dev/null \
  | python3 -c 'import json,sys; v=json.load(sys.stdin)["serverVersion"]; print(v["gitVersion"].lstrip("v"))')"

ok "baseline taken ${base_when} with kube-bench ${base_kb} against Kubernetes ${base_k8s}"

[[ "$KUBE_BENCH_VERSION" == "$base_kb" ]] \
  && ok "KUBE_BENCH_VERSION matches the baseline (${base_kb})" \
  || die "inventory.env sets KUBE_BENCH_VERSION=${KUBE_BENCH_VERSION} but the baseline
       used ${base_kb}. Different revisions define different checks, so the diff
       would compare two benchmarks rather than two states of one cluster."

if [[ "$now_k8s" == "$base_k8s" ]]; then
  ok "Kubernetes version unchanged since the baseline (${now_k8s})"
else
  warn "Kubernetes was ${base_k8s} at baseline and is ${now_k8s} now."
  warn "Some check results will differ because of the upgrade rather than the"
  warn "hardening. Say so in the write-up instead of claiming the credit."
fi

# ---------------------------------------------------------------------------
# What is about to be restarted. Nothing here is a surprise afterwards.
log "What the hardening will disturb"

cat <<'EOM'
    01-control-plane.sh   restarts kube-apiserver, kube-controller-manager and
                          kube-scheduler, one at a time. The API is briefly
                          unavailable each time; kubectl will blip.

    02-kubelet.sh         restarts the kubelet on all three nodes. Running pods
                          keep running. seccompDefault=true changes the syscall
                          filter applied to every container started afterwards.

    03-encryption.sh      restarts kube-apiserver and rewrites every Secret in
                          the cluster so it is stored encrypted.

    04-network-policies.sh  applies default-deny. Anything not explicitly
                          allowed stops working, which is the point, and is
                          also how an unnoticed dependency is discovered.

    05-pod-security.sh    labels namespaces. Running pods are unaffected;
                          non-compliant pods fail to start on their NEXT
                          restart, which can be days later.
EOM

# The last line above is the one that catches people. A namespace labelled
# enforce=restricted with a non-compliant Deployment looks completely fine until
# something evicts a pod, and then it never comes back.
warn "Read that last one twice. Pod Security Standards are enforced at admission,"
warn "so a non-compliant workload keeps running and fails only when rescheduled."

# ---------------------------------------------------------------------------
log "Backing up what will be edited"

BACKUP_DIR="${REPO_ROOT}/backups/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"

for f in kube-apiserver kube-controller-manager kube-scheduler etcd; do
  if remote "$CP1_PUBLIC" "test -f /etc/kubernetes/manifests/${f}.yaml"; then
    remote "$CP1_PUBLIC" "cat /etc/kubernetes/manifests/${f}.yaml" > "${BACKUP_DIR}/${f}.yaml" \
      && ok "backed up ${f}.yaml"
  else
    warn "no static pod manifest for ${f} on ${CP1_NAME}"
  fi
done

for i in "${!NODE_PUBLIC[@]}"; do
  host="${NODE_PUBLIC[$i]}"; name="${NODE_NAME[$i]}"
  remote "$host" 'cat /var/lib/kubelet/config.yaml' > "${BACKUP_DIR}/kubelet-config-${name}.yaml" 2>/dev/null \
    && ok "backed up kubelet config from ${name}" \
    || warn "could not back up the kubelet config from ${name}"
done

ok "backups in ${BACKUP_DIR}"
warn "These are the rollback. docs/runbook.md explains how to use them, and it is"
warn "worth reading BEFORE running 01, not while the API server is down."

printf '\n\033[1;32mPreflight passed.\033[0m Next: ./scripts/01-control-plane.sh\n\n'
