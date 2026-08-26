#!/usr/bin/env bash
# Re-run the CIS benchmark and produce the before/after comparison.
#
#   ./scripts/06-kube-bench-after.sh
#
# The comparison is the deliverable. A score on its own says little: most of the
# checks that pass were passing before anyone touched the cluster, and a handful
# will still fail afterwards for reasons that are correct. What is worth showing
# is which specific checks changed state, and an honest account of the ones that
# did not.
#
# A note on where this runs. kube-bench needs privileged execution, host
# namespaces and hostPath mounts to read the control plane's files, so it cannot
# run in any namespace this project has just labelled. It gets a dedicated
# namespace labelled privileged, used for the length of the scan and deleted
# afterwards. That is a real exception and it is written down rather than
# quietly relying on `default` still being open, which it no longer is: script
# 05 saw to that. The tool that measures the hardening is itself constrained by
# the hardening, which is a good sign.

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
load_inventory

ensure_api_access
export KUBECONFIG="${REPO_ROOT}/kubeconfig"

OUTDIR="${REPO_ROOT}/docs/security"
mkdir -p "$OUTDIR"

BENCH_NS=kube-bench
BASE="https://raw.githubusercontent.com/aquasecurity/kube-bench/main"

for f in kube-bench-before-master.txt kube-bench-before-node.txt; do
  [[ -s "${OUTDIR}/${f}" ]] || die "missing baseline ${OUTDIR}/${f}.
       Without it there is nothing to compare against and this script has no purpose."
done

base_kb="$(grep -m1 '^# kube-bench:' "${OUTDIR}/kube-bench-before-master.txt" | awk '{print $3}')"
[[ "$KUBE_BENCH_VERSION" == "$base_kb" ]] \
  || die "the baseline used kube-bench ${base_kb} but inventory.env pins ${KUBE_BENCH_VERSION}.
       Different revisions define different checks, so the diff would compare two
       benchmarks rather than two states of one cluster."

# ---------------------------------------------------------------------------
log "Preparing a namespace kube-bench is allowed to run in"

# privileged, explicitly. Without this label the Job is admitted, the pod is
# rejected, and the symptom is a Job that never produces a pod: the same silent
# failure Headlamp had in Project 3.
kubectl create namespace "$BENCH_NS" >/dev/null 2>&1 || true
kubectl label namespace "$BENCH_NS" \
  pod-security.kubernetes.io/enforce=privileged \
  pod-security.kubernetes.io/audit=privileged \
  pod-security.kubernetes.io/warn=privileged \
  --overwrite >/dev/null || die "could not label ${BENCH_NS}"
ok "namespace ${BENCH_NS} labelled privileged for the duration of the scan"

cleanup() {
  kubectl delete namespace "$BENCH_NS" --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
run_target() {
  local target="$1" manifest="$2" outfile="$3"
  local job="kube-bench-${target}"

  log "running the ${target} benchmark"

  local rendered; rendered="$(mktemp)"
  curl -fsSL "${BASE}/${manifest}" 2>/dev/null \
    | sed "s|aquasec/kube-bench:latest|aquasec/kube-bench:${KUBE_BENCH_VERSION}|" \
    | sed "s|^  name: kube-bench.*|  name: ${job}|" \
    > "$rendered" \
    || { rm -f "$rendered"; die "could not fetch ${manifest} from ${BASE}"; }

  [[ -s "$rendered" ]] || { rm -f "$rendered"; die "${manifest} downloaded empty"; }

  kubectl -n "$BENCH_NS" delete job "$job" --ignore-not-found --wait=true >/dev/null 2>&1
  kubectl -n "$BENCH_NS" apply -f "$rendered" >/dev/null \
    || { rm -f "$rendered"; die "could not create the ${target} Job"; }
  rm -f "$rendered"

  # Wait for the pod to EXIST before waiting for it to finish. A Job whose pod
  # is rejected at admission never creates one, and `wait --for=condition=complete`
  # against it simply times out with no explanation.
  local deadline=$(( SECONDS + 90 )) pod=""
  while (( SECONDS < deadline )); do
    pod="$(kubectl -n "$BENCH_NS" get pods -l "job-name=${job}" \
             -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
    [[ -n "$pod" ]] && break
    sleep 3
  done

  if [[ -z "$pod" ]]; then
    warn "the ${target} Job never produced a pod. Why:"
    kubectl -n "$BENCH_NS" describe job "$job" 2>/dev/null | grep -iA3 'events\|warning' | head -12
    return 1
  fi

  kubectl -n "$BENCH_NS" wait --for=condition=complete "job/${job}" --timeout=300s >/dev/null 2>&1 \
    || warn "the ${target} Job did not report complete; collecting whatever it logged"

  {
    echo "# label:       after"
    echo "# kube-bench:  ${KUBE_BENCH_VERSION}"
    echo "# kubernetes:  $(kubectl version -o json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"].lstrip("v"))')"
    echo "# generated:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "# node:        $(kubectl -n "$BENCH_NS" get pod "$pod" -o jsonpath='{.spec.nodeName}' 2>/dev/null)"
    echo
    kubectl -n "$BENCH_NS" logs "$pod" 2>/dev/null
  } > "$outfile"

  local passed failed warned
  passed="$(grep -cE '^\[PASS\]' "$outfile" || true)"
  failed="$(grep -cE '^\[FAIL\]' "$outfile" || true)"
  warned="$(grep -cE '^\[WARN\]' "$outfile" || true)"
  ok "${target}: ${passed} PASS, ${failed} FAIL, ${warned} WARN  ->  $(basename "$outfile")"

  kubectl -n "$BENCH_NS" delete job "$job" --ignore-not-found --wait=false >/dev/null 2>&1
}

run_target master job-master.yaml "${OUTDIR}/kube-bench-after-master.txt" || true
run_target node   job-node.yaml   "${OUTDIR}/kube-bench-after-node.txt"   || true

# ---------------------------------------------------------------------------
log "Building the before/after comparison"

python3 - "$OUTDIR" <<'PY'
import os, re, sys

outdir = sys.argv[1]
LINE = re.compile(r'^\[(PASS|FAIL|WARN|INFO)\]\s+(\d+(?:\.\d+)*)\s+(.*)$')

# Known exceptions: checks deliberately left failing, with the reason and which
# project made the decision. Kept in a file rather than inline so the reasoning
# lives next to the reports it explains.
EXCEPTIONS = {}
exc_path = os.path.join(outdir, "exceptions.tsv")
if os.path.exists(exc_path):
    for line in open(exc_path, encoding="utf-8"):
        if line.startswith("#") or not line.strip():
            continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) >= 3:
            EXCEPTIONS[parts[0].strip()] = (parts[1].strip(), parts[2].strip())

def parse(path):
    checks = {}
    if not os.path.exists(path):
        return checks
    for line in open(path, encoding="utf-8", errors="replace"):
        m = LINE.match(line.strip())
        if m:
            state, cid, desc = m.groups()
            checks[cid] = (state, desc.strip())
    return checks

rows, totals = [], {}
for target in ("master", "node"):
    before = parse(os.path.join(outdir, "kube-bench-before-%s.txt" % target))
    after  = parse(os.path.join(outdir, "kube-bench-after-%s.txt" % target))
    if not after:
        continue
    for cid in sorted(set(before) | set(after), key=lambda c: [int(x) for x in c.split(".")]):
        b = before.get(cid, ("absent", ""))
        a = after.get(cid, ("absent", ""))
        if b[0] != a[0]:
            rows.append((target, cid, b[0], a[0], a[1] or b[1]))
    totals[target] = {
        "before": {s: sum(1 for v in before.values() if v[0] == s) for s in ("PASS", "FAIL", "WARN")},
        "after":  {s: sum(1 for v in after.values()  if v[0] == s) for s in ("PASS", "FAIL", "WARN")},
    }

lines = []
lines.append("# CIS Kubernetes Benchmark: before and after hardening\n")
lines.append("Generated by `scripts/06-kube-bench-after.sh`. The `before` reports were")
lines.append("captured on the untouched cluster and cannot be recreated.\n")

lines.append("## Totals\n")
lines.append("| Target | | PASS | FAIL | WARN |")
lines.append("|---|---|---:|---:|---:|")
for target, t in totals.items():
    lines.append("| %s | before | %d | %d | %d |" % (target, t["before"]["PASS"], t["before"]["FAIL"], t["before"]["WARN"]))
    lines.append("| %s | after  | %d | %d | %d |" % (target, t["after"]["PASS"],  t["after"]["FAIL"],  t["after"]["WARN"]))

improved = [r for r in rows if r[2] in ("FAIL", "WARN") and r[3] == "PASS"]
regressed = [r for r in rows if r[2] == "PASS" and r[3] in ("FAIL", "WARN")]
other = [r for r in rows if r not in improved and r not in regressed]

lines.append("\n## Checks that now pass\n")
if improved:
    lines.append("| Target | Check | Before | After | Description |")
    lines.append("|---|---|---|---|---|")
    for t, cid, b, a, d in improved:
        lines.append("| %s | %s | %s | %s | %s |" % (t, cid, b, a, d[:80]))
else:
    lines.append("None.")

if regressed:
    lines.append("\n## Checks that no longer pass\n")
    explained = [r for r in regressed if r[1] in EXCEPTIONS]
    unexplained = [r for r in regressed if r[1] not in EXCEPTIONS]
    if explained:
        lines.append("These changed state between the baseline and now, but NOT because of this")
        lines.append("project. The baseline predates them and each was a deliberate decision made")
        lines.append("elsewhere in the series.\n")
        lines.append("| Target | Check | Before | After | Decided in | Description |")
        lines.append("|---|---|---|---|---|---|")
        for t, cid, b, a, d in explained:
            proj = EXCEPTIONS[cid][0]
            lines.append("| %s | %s | %s | %s | %s | %s |" % (t, cid, b, a, proj, d[:60]))
    if unexplained:
        lines.append("\n**Unexplained, and therefore a genuine regression to investigate:**\n")
        lines.append("| Target | Check | Before | After | Description |")
        lines.append("|---|---|---|---|---|")
        for t, cid, b, a, d in unexplained:
            lines.append("| %s | %s | %s | %s | %s |" % (t, cid, b, a, d[:80]))

if other:
    lines.append("\n## Other changes\n")
    lines.append("| Target | Check | Before | After | Description |")
    lines.append("|---|---|---|---|---|")
    for t, cid, b, a, d in other:
        lines.append("| %s | %s | %s | %s | %s |" % (t, cid, b, a, d[:80]))

# Still failing, with room for the reason. An exceptions list with honest
# justifications is worth more than a perfect score nobody believes.
lines.append("\n## Still failing, and why\n")
for target in ("master", "node"):
    after = parse(os.path.join(outdir, "kube-bench-after-%s.txt" % target))
    fails = [(c, v[1]) for c, v in after.items() if v[0] == "FAIL"]
    if not fails:
        continue
    lines.append("\n### %s\n" % target)
    lines.append("| Check | Description | Reason not addressed |")
    lines.append("|---|---|---|")
    for cid, desc in sorted(fails, key=lambda x: [int(n) for n in x[0].split(".")]):
        if cid in EXCEPTIONS:
            proj, reason = EXCEPTIONS[cid]
            lines.append("| %s | %s | %s |" % (cid, desc[:60], reason))
        else:
            lines.append("| %s | %s | **UNEXPLAINED, needs a reason in exceptions.tsv** |" % (cid, desc[:60]))

path = os.path.join(outdir, "kube-bench-diff.md")
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

unexplained_fails = sum(
    1 for target in ("master", "node")
    for cid, v in parse(os.path.join(outdir, "kube-bench-after-%s.txt" % target)).items()
    if v[0] == "FAIL" and cid not in EXCEPTIONS)
print("changed:   %d" % len(rows))
print("unexplained failures: %d" % unexplained_fails)
print("improved:  %d" % len(improved))
print("regressed: %d" % len(regressed))
print("written:   %s" % path)
PY

printf '\n'
if grep -q 'UNEXPLAINED' "${OUTDIR}/kube-bench-diff.md" 2>/dev/null; then
  warn "kube-bench-diff.md contains checks marked UNEXPLAINED."
  warn "Add each to docs/security/exceptions.tsv with a real reason. A check left"
  warn "failing WITH a stated reason is a considered decision; one left failing"
  warn "silently is an oversight, and a reader cannot tell them apart."
else
  ok "every remaining failure has a documented reason in exceptions.tsv"
fi

printf '\n\033[1;32m06 complete.\033[0m Next: ./scripts/99-verify.sh\n\n'
