# Kubernetes Security Hardening: CIS, Network Policy, Pod Security

Hardening a running bare-metal Kubernetes cluster, measured before and after
with the CIS Kubernetes Benchmark, with every claim tested against live traffic
rather than read back from a manifest.

This is Project 4 of a four-part series, applied to the cluster built by
[k8s-cluster-bootstrap](https://github.com/helmsman-k8s/k8s-cluster-bootstrap),
observed by
[k8s-observability](https://github.com/helmsman-k8s/k8s-observability) and
delivered to by
[k8s-gitops-delivery](https://github.com/helmsman-k8s/k8s-gitops-delivery):
three Ubuntu 26.04 nodes with public IPs only, joined by a WireGuard overlay,
API server closed to the internet.

---

## The result

| CIS target | Before | After |
|---|---|---|
| Control plane | 43 PASS / 6 FAIL / 11 WARN | **49 PASS / 2 FAIL / 9 WARN** |
| Worker nodes | 17 PASS / 2 FAIL / 6 WARN | **21 PASS / 0 FAIL / 4 WARN** |

Twelve checks moved to PASS. Both remaining failures are documented decisions
made in Project 2, not oversights, and
[docs/security/kube-bench-diff.md](docs/security/kube-bench-diff.md) says so
with the reasoning attached.

Beyond the benchmark:

- **Secrets are encrypted at rest**, proven by writing a Secret with a unique
  value and finding zero occurrences of it in `/var/lib/etcd`
- **Five namespaces are default-deny**, with the database provably unreachable
  from any other pod while the application and replication keep working
- **Nine namespaces enforce the restricted Pod Security Standard**, proven by
  the API server rejecting a privileged pod
- **Every Prometheus target is still up**, so none of it was achieved by
  quietly breaking observability

`./scripts/99-verify.sh` asserts all of it: 49 checks, no failures.

---

## The question this answers

Projects 1 to 3 asked *can you build it, watch it, deploy to it*. This one asks
**can you make it defensible**, which is mostly a question about honesty.

Any hardening guide will get the CIS score up. Three things separate this:

**Every claim is measured, not configured.** Three times in this project a
change was correct in intent and wrong in fact, in ways no manifest review would
catch:

- A NetworkPolicy allowing the node range `10.10.0.0/24` for the SSH tunnel and
  the kubelet. Correct-looking, and it matched nothing: Calico with VXLAN
  sources host-to-pod traffic from a tunnel address drawn from the **pod** CIDR.
  Every UI would have gone dark, and it would have looked like the tunnel broke.
- A static pod restarted successfully, then read back immediately, reporting the
  command line of the process being replaced. The mirror pod is a report about
  the thing, published on its own schedule, not the thing itself.
- An encryption setup that was correct all along, reported as broken by a probe
  that used `crictl`, which kubeadm does not install.

So `99-verify.sh` opens sockets, reads running process arguments, greps etcd's
files, and asks the API server to make an admission decision. Configuration is
never accepted as evidence.

**What was not hardened is listed, with reasons.** Six namespaces run without an
enforced Pod Security Standard and five have no NetworkPolicies, because CNI,
storage and the gateway genuinely need host access. Those are in
[docs/security-tradeoffs.md](docs/security-tradeoffs.md) with the specific
blocker for each. A stated exception is a decision; a silent one is an
oversight, and a reader cannot tell them apart without the note.

**Nothing was disabled to make the numbers look better.** The two CIS checks
still failing could be made to pass in a minute by moving the controller-manager
and scheduler back to loopback. That would take four Prometheus targets
permanently DOWN and make `KubeControllerManagerDown` fire forever. The
benchmark score would improve and the cluster would be less observable, which is
not the same as more secure.

---

## What this demonstrates

| Capability | Where to look |
|---|---|
| CIS benchmark, measured before and after | `docs/security/kube-bench-diff.md` |
| Control plane flag hardening without losing the cluster | `scripts/01-control-plane.sh` |
| Kubelet hardening, including seccomp by default | `scripts/02-kubelet.sh` |
| etcd encryption at rest, proven on disk | `scripts/03-encryption.sh` |
| Default-deny networking with a real before/after test | `scripts/04-network-policies.sh` |
| Pod Security Standards chosen by asking the API server | `scripts/05-pod-security.sh` |
| Rolling node reboots with drain, failover and storage checks | `scripts/tools/rolling-reboot.sh` |
| Reasoning about what could not be hardened | [docs/security-tradeoffs.md](docs/security-tradeoffs.md) |

---

## Layout

```
scripts/
  00-preflight.sh          refuse to harden an unhealthy cluster; back up what changes
  01-control-plane.sh      six CIS failures, one component at a time
  02-kubelet.sh            file modes, podPidsLimit, seccompDefault, node by node
  03-encryption.sh         EncryptionConfiguration, rewrite Secrets, prove it on disk
  04-network-policies.sh   apply per namespace, measuring the same socket before and after
  05-pod-security.sh       audit first, then enforce the strictest level each namespace passes
  06-kube-bench-after.sh   re-scan and generate the diff
  99-verify.sh             assert every claim against the running cluster
  tools/rolling-reboot.sh  patch nodes without an outage

manifests/network-policies/   one file per namespace, node peers templated at apply time
docs/security/                before and after reports, the diff, and the exceptions list
```

---

## Running it

```bash
cp inventory.env.example inventory.env
$EDITOR inventory.env

./scripts/00-preflight.sh
./scripts/01-control-plane.sh
./scripts/02-kubelet.sh
./scripts/03-encryption.sh

./scripts/04-network-policies.sh reader
./scripts/04-network-policies.sh headlamp
./scripts/04-network-policies.sh cnpg-system
./scripts/04-network-policies.sh cert-manager
./scripts/04-network-policies.sh monitoring

./scripts/05-pod-security.sh              # audit, changes nothing
./scripts/05-pod-security.sh --apply

./scripts/06-kube-bench-after.sh
./scripts/99-verify.sh
```

Order matters and the scripts are deliberately not a single run-everything
entry point. Each step restarts something or severs something, and applying them
all at once means a broken cluster with no way to attribute the break.

NetworkPolicies are applied one namespace at a time for the same reason. Each
run measures a connection before and after, so a policy that blocks nothing and
a policy that blocks too much are both caught immediately rather than at 3am.

---

## Things that were wrong first

The debugging is the part worth reading.

**A preflight that refused to run, and was itself wrong.** The first health
check blocked on `restartCount > 20`. That counter is cumulative for the life of
a pod, so on a cluster up for a month it measures history, not health. It
refused a perfectly healthy cluster whose worst offender had last restarted 22
days earlier. Fixed to measure recency: a container that died in the last six
hours is a problem, a large lifetime count whose last death was days ago is a
scar.

**Draining a node was impossible, twice, for two different correct reasons.**
Longhorn refuses to evict its instance-manager while a node holds the last
replica of any volume, and Project 3's single-replica database volumes make that
permanent. CloudNativePG refuses to evict its only primary. The second causes
the first: the postgres pod stays, its volume stays attached, its replica never
stops, and the drain fails complaining about *storage* when the cause is the
*database* two layers up.

**A NetworkPolicy that was correct and matched nothing.** Described above. The
fix discovers the Calico tunnel addresses at apply time rather than hardcoding
them, since they change if a node is rebuilt.

**A silent exit immediately after restarting the API server.** A diagnostic
using `kubectl ... | head -1` took SIGPIPE, `pipefail` turned that into a failed
assignment, and `set -e` killed the script with no message. It looked exactly
like the API server restart had broken something.

**`sudo` cannot see `/usr/local/bin`.** Its `secure_path` excludes it, so any
command run through the SSH helper failed with "command not found" for reasons
unrelated to the command. Fixed in `lib.sh` rather than per call site.

More in [docs/troubleshooting.md](docs/troubleshooting.md).

---

## Documentation

- [docs/architecture.md](docs/architecture.md) what was changed and why
- [docs/security-tradeoffs.md](docs/security-tradeoffs.md) what was not hardened, and why not
- [docs/runbook.md](docs/runbook.md) day-two operations, including rollback
- [docs/troubleshooting.md](docs/troubleshooting.md) failures seen and their causes
- [docs/security/kube-bench-diff.md](docs/security/kube-bench-diff.md) the benchmark comparison

## The series

1. [k8s-cluster-bootstrap](https://github.com/helmsman-k8s/k8s-cluster-bootstrap) can you build a cluster?
2. [k8s-observability](https://github.com/helmsman-k8s/k8s-observability) can you tell whether it is healthy?
3. [k8s-gitops-delivery](https://github.com/helmsman-k8s/k8s-gitops-delivery) can you deploy to it safely?
4. **k8s-security-hardening** can you make it defensible?
