#!/usr/bin/env bash
# Apply default-deny NetworkPolicies, one namespace at a time, and prove the
# difference by measuring the same connection before and after.
#
#   ./scripts/04-network-policies.sh reader     one namespace (default)
#   ./scripts/04-network-policies.sh --list     what is available to apply
#
# The measurement is the point. A NetworkPolicy that selects nothing is created
# without complaint, reports no error, and blocks nothing; a policy that selects
# too much silently severs a dependency nobody remembered. Neither is visible in
# the YAML or in `kubectl get networkpolicy`, so this script opens a real socket
# from a real pod, before and after, and reports both results.
#
# Order matters here more than anywhere else in this project. Applying to every
# namespace at once and then discovering something broke leaves you with a
# cluster-wide outage and no way to tell which policy caused it.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_inventory

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

POLICY_DIR="${REPO_ROOT}/manifests/network-policies"
PROBE_NS="${PROBE_NS:-default}"
PROBE_POD="netpol-probe"
# busybox has nc and starts in about a second. Pinned, because a moving tag in a
# test is a test that changes underneath you.
PROBE_IMAGE="${PROBE_IMAGE:-busybox:1.37}"

if [[ "${1:-}" == "--list" ]]; then
  log "Available policy sets"
  for f in "${POLICY_DIR}"/*.yaml; do
    [[ -e "$f" ]] || continue
    n="$(basename "$f" .yaml)"
    applied="$(kubectl -n "$n" get networkpolicy --no-headers 2>/dev/null | wc -l)"
    printf '    %-20s %s policies currently in the namespace\n' "$n" "$applied"
  done
  exit 0
fi

TARGET_NS="${1:-reader}"
POLICY_FILE="${POLICY_DIR}/${TARGET_NS}.yaml"
[[ -f "$POLICY_FILE" ]] || die "no policy file for '${TARGET_NS}'. Available:
$(ls "${POLICY_DIR}"/*.yaml 2>/dev/null | xargs -n1 basename 2>/dev/null | sed 's/^/       /' || echo '       none')"

# ---------------------------------------------------------------------------
# probe <description> <host> <port> -- returns 0 if the connection succeeds
#
# Run from PROBE_NS, which deliberately has NO policies of its own. That keeps
# the experiment clean: any change in the result comes from the policies applied
# to the TARGET namespace, not from restrictions on the prober.
probe() {
  local host="$1" port="$2"
  kubectl -n "$PROBE_NS" delete pod "$PROBE_POD" --ignore-not-found --wait=true >/dev/null 2>&1

  # -w 5 so a DROP (which never answers) fails in five seconds rather than
  # hanging until the kubelet gives up. A REJECT would fail instantly; Calico
  # drops, so the timeout is the signal.
  kubectl -n "$PROBE_NS" run "$PROBE_POD" \
    --image="$PROBE_IMAGE" --restart=Never --quiet \
    --overrides='{"spec":{"containers":[{"name":"probe","image":"'"$PROBE_IMAGE"'","command":["sh","-c","nc -z -w 5 '"$host"' '"$port"' && echo REACHABLE || echo BLOCKED"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}}}]}}' \
    >/dev/null 2>&1 || { echo "PROBE-FAILED"; return 2; }

  kubectl -n "$PROBE_NS" wait --for=jsonpath='{.status.phase}'=Succeeded \
    "pod/${PROBE_POD}" --timeout=60s >/dev/null 2>&1 || true

  local out
  out="$(kubectl -n "$PROBE_NS" logs "$PROBE_POD" 2>/dev/null | tr -d '[:space:]')"
  kubectl -n "$PROBE_NS" delete pod "$PROBE_POD" --ignore-not-found --wait=false >/dev/null 2>&1
  echo "${out:-NO-OUTPUT}"
}

# Every pod in the namespace, whatever it is. The generic check for namespaces
# where this script knows nothing about the workload.
ns_healthy() {
  kubectl -n "$TARGET_NS" get pods -o json 2>/dev/null | python3 -c '
import json, sys
items = [p for p in json.load(sys.stdin).get("items", [])
         if p["status"].get("phase") != "Succeeded"]
if not items:
    print("no pods"); sys.exit(0)
ready = [p for p in items
         if p["status"].get("phase") == "Running"
         and all(c.get("ready") for c in (p["status"].get("containerStatuses") or []))]
print("%d/%d" % (len(ready), len(items)))
sys.exit(0 if len(ready) == len(items) else 1)'
}

# app_healthy -- does the application still work end to end?
#
# Miniflux's readiness probe queries the database, so a Ready pod is proof the
# app-to-database path survived. That is stronger evidence than any probe pod,
# because it is the real client using the real credentials over the real path.
app_healthy() {
  kubectl -n "$TARGET_NS" get pods -l app.kubernetes.io/name=miniflux -o json 2>/dev/null | python3 -c '
import json, sys
items = json.load(sys.stdin).get("items", [])
if not items: sys.exit(1)
ready = [p for p in items
         if p["status"].get("phase") == "Running"
         and all(c.get("ready") for c in (p["status"].get("containerStatuses") or []))]
print("%d/%d" % (len(ready), len(items)))
sys.exit(0 if ready and len(ready) == len(items) else 1)'
}

db_healthy() {
  kubectl -n "$TARGET_NS" get cluster.postgresql.cnpg.io -o json 2>/dev/null | python3 -c '
import json, sys
items = json.load(sys.stdin).get("items", [])
if not items: sys.exit(1)
for c in items:
    s = c.get("status", {})
    print("%s/%s" % (s.get("readyInstances", 0), s.get("instances", 0)))
    sys.exit(0 if s.get("readyInstances") == s.get("instances") else 1)'
}

# ---------------------------------------------------------------------------
log "Target namespace: ${TARGET_NS}"
log "Probing from ${PROBE_NS}, which has no policies of its own"

# What to probe, per namespace. The first entry is the one that MUST become
# unreachable; the second is a secondary check. Ports here are SERVICE ports,
# because the probe connects through a Service like any other client would.
case "$TARGET_NS" in
  reader)
    PROBE1_NAME="the database";   PROBE1_HOST="reader-db-rw.${TARGET_NS}.svc.cluster.local"; PROBE1_PORT=5432
    PROBE2_NAME="the application"; PROBE2_HOST="miniflux.${TARGET_NS}.svc.cluster.local";     PROBE2_PORT=80
    # The database is deliberately NOT reachable from the node network: nothing
    # publishes it and the tunnel has no entry for it. The node-to-pod path that
    # must keep working here is the application, reached by the gateway and the
    # tunnel alike.
    TUNNEL_NAME="the application"; TUNNEL_SVC="miniflux"; TUNNEL_PORT=80
    ;;
  monitoring)
    PROBE1_NAME="Grafana";    PROBE1_HOST="kps-grafana.${TARGET_NS}.svc.cluster.local";                   PROBE1_PORT=80
    PROBE2_NAME="Prometheus"; PROBE2_HOST="kps-kube-prometheus-stack-prometheus.${TARGET_NS}.svc.cluster.local"; PROBE2_PORT=9090
    TUNNEL_NAME="Grafana"; TUNNEL_SVC="kps-grafana"; TUNNEL_PORT=80
    ;;
  headlamp)
    PROBE1_NAME="Headlamp"; PROBE1_HOST="headlamp.${TARGET_NS}.svc.cluster.local"; PROBE1_PORT=80
    PROBE2_NAME=""; PROBE2_HOST=""; PROBE2_PORT=""
    TUNNEL_NAME="Headlamp"; TUNNEL_SVC="headlamp"; TUNNEL_PORT=80
    ;;
  cnpg-system)
    PROBE1_NAME="the CNPG webhook"; PROBE1_HOST="cnpg-webhook-service.${TARGET_NS}.svc.cluster.local"; PROBE1_PORT=443
    PROBE2_NAME=""; PROBE2_HOST=""; PROBE2_PORT=""
    # Not a UI, but the same node-to-pod path: the API SERVER calls this webhook
    # from the host network. If it breaks, every write to a Cluster object times
    # out while the database carries on working.
    TUNNEL_NAME="the CNPG webhook"; TUNNEL_SVC="cnpg-webhook-service"; TUNNEL_PORT=443
    ;;
  cert-manager)
    PROBE1_NAME="the cert-manager webhook"; PROBE1_HOST="cert-manager-webhook.${TARGET_NS}.svc.cluster.local"; PROBE1_PORT=443
    PROBE2_NAME="cert-manager metrics";     PROBE2_HOST="cert-manager.${TARGET_NS}.svc.cluster.local";         PROBE2_PORT=9402
    TUNNEL_NAME="the cert-manager webhook"; TUNNEL_SVC="cert-manager-webhook"; TUNNEL_PORT=443
    ;;
  *)
    warn "no probe targets defined for ${TARGET_NS}; applying without before/after measurement"
    PROBE1_NAME=""; PROBE1_HOST=""; PROBE2_NAME=""; PROBE2_HOST=""
    TUNNEL_NAME=""; TUNNEL_SVC=""; TUNNEL_PORT=""
    ;;
esac

existing="$(kubectl -n "$TARGET_NS" get networkpolicy --no-headers 2>/dev/null | wc -l)"
if (( existing > 0 )); then
  warn "${TARGET_NS} already has ${existing} NetworkPolicies."
  warn "The 'before' measurement will reflect those, not an open cluster."
fi

# ---------------------------------------------------------------------------
log "BEFORE: what can an unrelated pod reach?"
before1=""; before2=""
if [[ -n "$PROBE1_HOST" ]]; then
  before1="$(probe "$PROBE1_HOST" "$PROBE1_PORT")"
  case "$before1" in
    REACHABLE) warn "${PROBE1_NAME}: REACHABLE from any pod in the cluster" ;;
    BLOCKED)   ok   "${PROBE1_NAME}: already blocked" ;;
    *)         warn "${PROBE1_NAME}: probe inconclusive (${before1})" ;;
  esac
fi
if [[ -n "$PROBE2_HOST" ]]; then
  before2="$(probe "$PROBE2_HOST" "$PROBE2_PORT")"
  ok "${PROBE2_NAME}: ${before2} from ${PROBE_NS}"
fi

log "BEFORE: workload health in ${TARGET_NS}"
ok "pods ready: $(ns_healthy || echo 'NOT ALL READY')"
if [[ "$TARGET_NS" == "reader" ]]; then
  ok "miniflux pods ready: $(app_healthy || echo 'NOT ALL READY')"
  ok "postgres instances ready: $(db_healthy || echo 'NOT ALL READY')"
fi

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Expand @NODE_PEERS@ into the addresses a node ACTUALLY uses to reach a pod.
#
# This was wrong the first time and the failure was invisible from the YAML.
# The obvious answer is the node's own address, 10.10.0.x, and that is what the
# policies said. But Calico with VXLAN gives every node a tunnel address taken
# from the POD CIDR, and host-to-pod traffic crossing nodes is sourced from
# that, not from the node IP:
#
#     k8s-cp1   node 10.10.0.1   vxlan tunnel 10.244.71.64
#     k8s-w1    node 10.10.0.2   vxlan tunnel 10.244.228.64
#     k8s-w2    node 10.10.0.3   vxlan tunnel 10.244.46.0
#
# So an ingress rule allowing only 10.10.0.0/24 rejects the SSH tunnel, the
# kubelet's probes and the API server's webhook calls, while looking exactly
# like a rule that permits them.
#
# Discovered rather than hardcoded: these addresses are assigned by Calico and
# change if a node is rebuilt, and a stale /32 in a committed manifest is a
# policy that silently stops matching one day.
log "Discovering the addresses nodes use to reach pods"

node_peers="$(kubectl get nodes -o json | python3 -c '
import json, sys
out = []
for n in json.load(sys.stdin)["items"]:
    ann = n["metadata"].get("annotations", {})
    for k in ("projectcalico.org/IPv4VXLANTunnelAddr",
              "projectcalico.org/IPv4IPIPTunnelAddr",
              "projectcalico.org/IPv4WireguardInterfaceAddr"):
        v = ann.get(k)
        if v:
            out.append(v)
print("\n".join(sorted(set(out))))')"

[[ -n "$node_peers" ]] || warn "no Calico tunnel addresses found; falling back to node IPs only"

rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT

python3 - "$POLICY_FILE" "$rendered" <<PYEOF
import sys
src, dst = sys.argv[1], sys.argv[2]
peers = """${node_peers}""".split()

lines = []
for line in open(src).read().split("\n"):
    stripped = line.strip()
    if stripped == "# @NODE_PEERS@":
        indent = line[:len(line) - len(line.lstrip())]
        # The node network itself, for same-node traffic and hostNetwork pods.
        lines.append("%s- ipBlock:" % indent)
        lines.append("%s    cidr: 10.10.0.0/24" % indent)
        for p in peers:
            lines.append("%s- ipBlock:" % indent)
            lines.append("%s    cidr: %s/32" % (indent, p))
        continue
    lines.append(line)
open(dst, "w").write("\n".join(lines))
PYEOF

peer_count="$(echo "$node_peers" | grep -c . || echo 0)"
ok "node peers: 10.10.0.0/24 plus ${peer_count} Calico tunnel address(es)"
echo "$node_peers" | sed 's/^/      /'

log "Applying $(basename "$POLICY_FILE")"

kubectl apply -f "$rendered" >/dev/null \
  || die "could not apply ${POLICY_FILE}"

applied="$(kubectl -n "$TARGET_NS" get networkpolicy --no-headers 2>/dev/null | wc -l)"
ok "${applied} NetworkPolicies now in ${TARGET_NS}"
kubectl -n "$TARGET_NS" get networkpolicy --no-headers 2>/dev/null | awk '{print "      " $1}'

# Calico programs the dataplane within a second or two, but there is no status
# field that says so. Give it a moment rather than measuring the gap.
log "waiting for the dataplane to converge"
sleep 10

# ---------------------------------------------------------------------------
log "AFTER: the same probes"

if [[ -n "$PROBE1_HOST" ]]; then
  after1="$(probe "$PROBE1_HOST" "$PROBE1_PORT")"
  case "$after1" in
    BLOCKED)
      ok "${PROBE1_NAME}: no longer reachable from ${PROBE_NS}"
      [[ "$before1" == "REACHABLE" ]] \
        && ok "REACHABLE -> BLOCKED: the policy changed something real" \
        || warn "it was not reachable before either, so this proves less than it looks"
      ;;
    REACHABLE)
      warn "${PROBE1_NAME}: STILL reachable from ${PROBE_NS}."
      warn "Either the policies do not select those pods, or the CNI is not"
      warn "enforcing NetworkPolicy. Check what the policy actually selects:"
      warn "  kubectl -n ${TARGET_NS} get networkpolicy -o yaml | grep -A4 podSelector"
      warn "  kubectl -n ${TARGET_NS} get pods --show-labels"
      ;;
    *) warn "${PROBE1_NAME}: probe inconclusive (${after1})" ;;
  esac
fi

if [[ -n "$PROBE2_HOST" ]]; then
  after2="$(probe "$PROBE2_HOST" "$PROBE2_PORT")"
  [[ "$after2" == "BLOCKED" ]] \
    && ok "${PROBE2_NAME}: no longer reachable from an arbitrary pod either" \
    || warn "${PROBE2_NAME}: still reachable from ${PROBE_NS} (${after2})"
fi

# ---------------------------------------------------------------------------
# The half that matters more. Blocking traffic is easy; blocking only the
# traffic you meant to is the hard part, and the failure mode is an application
# that looks fine for a few minutes and then does not.
log "AFTER: is everything that should still work, still working?"

sleep 10

if out="$(ns_healthy)"; then
  ok "all pods in ${TARGET_NS} ready: ${out}"
else
  warn "not all pods in ${TARGET_NS} are ready: ${out:-unknown}"
  warn "Give probes a moment; if it persists the policy is blocking something."
fi

# The tunnel is how every UI in this cluster is reached, and a default-deny
# ingress that forgets the node range kills all of them at once. Check from the
# control plane itself, which is where the tunnel terminates. Uses bash's
# /dev/tcp rather than nc, which is not installed on these nodes.
if [[ -n "${TUNNEL_SVC:-}" ]]; then
  svc_ip="$(kubectl -n "$TARGET_NS" get svc "$TUNNEL_SVC" -o jsonpath='{.spec.clusterIP}' 2>/dev/null || true)"
  if [[ -n "$svc_ip" && "$svc_ip" != "None" ]]; then
    if remote "$CP1_PUBLIC" "timeout 6 bash -c 'exec 3<>/dev/tcp/${svc_ip}/${TUNNEL_PORT}'" >/dev/null 2>&1; then
      ok "${TUNNEL_NAME} still reachable from the control plane (tunnel and webhooks work)"
    else
      warn "${TUNNEL_NAME} is NOT reachable from the control plane."
      warn "Node-to-pod traffic is broken. Two things to check, in order:"
      warn "  1. the ingress rule must allow the Calico TUNNEL addresses, not just"
      warn "     the node IPs. With VXLAN the source is drawn from the pod CIDR."
      warn "  2. the port must be the CONTAINER port, not the Service port."
    fi
  else
    warn "no ClusterIP found for service ${TUNNEL_SVC} in ${TARGET_NS}"
  fi
fi

if [[ "$TARGET_NS" != "reader" ]]; then
  printf '\n\033[1;32m04 complete for %s.\033[0m\n\n' "$TARGET_NS"
  exit 0
fi

if out="$(app_healthy)"; then
  ok "miniflux pods ready: ${out} (so app to database still works)"
else
  warn "miniflux is NOT fully ready after applying policies."
  warn "Its readiness probe queries the database, so the likely cause is that"
  warn "the app-to-database allow does not match. Check:"
  warn "  kubectl -n ${TARGET_NS} logs -l app.kubernetes.io/name=miniflux --tail=20"
  die "rolling back is: kubectl delete -f ${POLICY_FILE}"
fi

if out="$(db_healthy)"; then
  ok "postgres instances ready: ${out} (so replication still works)"
else
  warn "the PostgreSQL cluster is not fully ready."
  warn "The usual cause is the replica being unable to reach the primary on 5432,"
  warn "or the instances being unable to reach the API server. Both are allowed"
  warn "explicitly in ${POLICY_FILE}; check they match:"
  warn "  kubectl -n ${TARGET_NS} get cluster reader-db -o yaml | tail -30"
  die "rolling back is: kubectl delete -f ${POLICY_FILE}"
fi

# DNS is the allow whose absence is least obvious, so test it directly from
# inside the namespace rather than inferring it from the app being up.
log "checking DNS still resolves from inside ${TARGET_NS}"
dns_pod="$(kubectl -n "$TARGET_NS" get pods -l app.kubernetes.io/name=miniflux \
  -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
if [[ -n "$dns_pod" ]]; then
  if kubectl -n "$TARGET_NS" exec "$dns_pod" -- \
       sh -c 'getent hosts kubernetes.default.svc.cluster.local >/dev/null 2>&1' 2>/dev/null; then
    ok "DNS resolves from inside the namespace"
  else
    warn "DNS did NOT resolve from ${dns_pod}. If the app is still healthy this may"
    warn "be a missing shell in the image rather than a policy problem, but check"
    warn "allow-dns-egress selects kube-dns correctly."
  fi
fi

# Prometheus is the other thing quietly severable: scraping stops, the target
# goes stale, and nothing alerts for the length of the alert's `for` clause.
log "checking Prometheus can still scrape ${TARGET_NS}"
warn "not asserted here: 99-verify.sh queries Prometheus for up{namespace=\"${TARGET_NS}\"}"
warn "and will fail if the scrape allow does not match. Give it two scrape"
warn "intervals before trusting the result."

printf '\n\033[1;32m04 complete for %s.\033[0m\n' "$TARGET_NS"
printf 'Apply the next namespace, or continue with ./scripts/05-pod-security.sh\n\n'
