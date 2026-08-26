# Architecture

What was changed, and the reasoning behind the choices that were not obvious.

---

## The shape of it

```
  CONTROL PLANE (k8s-cp1)
  +--------------------------------------------------------------+
  |  kube-apiserver                                              |
  |    --profiling=false                     1.2.15              |
  |    --kubelet-certificate-authority       1.2.5               |
  |    --service-account-extend-token-       1.2.30              |
  |        expiration=false                                      |
  |    --encryption-provider-config          1.2.27, 1.2.28      |
  |        |                                                     |
  |        +--> /etc/kubernetes/enc/encryption-config.yaml       |
  |             aescbc first, identity fallback, mode 600        |
  |                                                              |
  |  kube-controller-manager --profiling=false        1.3.2      |
  |  kube-scheduler          --profiling=false        1.4.1      |
  |  etcd  /var/lib/etcd owned etcd:etcd              1.1.12     |
  +--------------------------------------------------------------+

  EVERY NODE
  +--------------------------------------------------------------+
  |  kubelet                                                     |
  |    seccompDefault: true          4.2.14                      |
  |    podPidsLimit: 4096            4.2.13                      |
  |    config.yaml and unit file mode 600    4.1.1, 4.1.9        |
  +--------------------------------------------------------------+

  ADMISSION                          NETWORK
  +---------------------------+      +-------------------------------+
  | Pod Security Standards    |      | NetworkPolicy, default-deny   |
  |   9 ns enforce restricted |      |   reader        6 policies    |
  |   6 ns audit+warn only    |      |   headlamp      4             |
  |   3 ns exempt             |      |   cnpg-system   4             |
  |                           |      |   cert-manager  4             |
  | every ns audits at        |      |   monitoring    4             |
  | restricted regardless     |      |   5 ns excluded, documented   |
  +---------------------------+      +-------------------------------+
```

---

## Decisions

### Everything is applied one component at a time

Not one run-everything script. Each step restarts a control plane component,
restarts a kubelet, or severs network paths, and the API server in particular
becomes unavailable for 20 to 40 seconds each time it is touched.

Applying all of it at once and then finding something broken leaves a cluster
with several simultaneous changes and no way to attribute the break. Every
script therefore changes one thing, waits for a condition the previous state
cannot satisfy, verifies, and only then moves on.

The same reasoning drives NetworkPolicies being applied per namespace with a
before/after connection test each time.

### Static pod manifests are edited line by line

A round trip through a YAML library rewrites the entire file: key order changes,
comments vanish, quoting shifts. The diff then covers the whole manifest and the
one line that actually changed is invisible in it, which is exactly the wrong
property for a file whose corruption costs you the cluster.

It also avoids depending on PyYAML being installed on a control plane node,
which is not a safe assumption.

The edits are idempotent: a flag already at the right value leaves the file
untouched, so a second run restarts nothing.

### The encryption key never leaves the control plane

`openssl` generates it inside a single remote shell that writes it straight to a
root-owned file with mode 600. It is never a variable on the workstation, never
an SSH argument (arguments are visible in the process list to every user on the
box), and never printed.

`identity: {}` is listed **last**. Providers are tried in order for decryption
and the first is used for encryption, so putting `identity` first would store
everything in plaintext while looking correctly configured. That is the classic
way to get this wrong, and the reason the verification greps etcd rather than
reading the config.

Enabling encryption does not encrypt what already exists: etcd stores what it
was given. Script 03 rewrites every Secret to force it, one at a time rather
than `get -o json | replace -f -`, so a single fussy Secret does not fail the
whole batch silently.

### Pod Security levels are chosen by asking, not guessing

`kubectl label ... --dry-run=server` returns a warning listing every existing
pod that would violate a level, and changes nothing. So script 05 asks the API
server which level each namespace can take, rather than reading chart
documentation or finding out by watching pods fail to start days later.

Each namespace gets the strictest level it passes. Nothing landed at `baseline`:
namespaces either run entirely compliant workloads or contain one component that
needs host access, and Pod Security applies per namespace, so a single
privileged DaemonSet takes the whole namespace to nothing.

**`audit` and `warn` are set to `restricted` everywhere regardless of what is
enforced.** This is most of the value and the part usually skipped. A namespace
stuck without enforcement still reports, continuously, exactly what stands
between it and `restricted`. Without those labels the gap is invisible and never
closes.

### NetworkPolicy allows are written against measured behaviour

Three properties of this cluster make the obvious rules wrong:

**Calico VXLAN rewrites the source.** Host-to-pod traffic across nodes is
sourced from a tunnel address drawn from the pod CIDR, not the node IP. Rules
allowing the node range alone match nothing. Script 04 discovers the tunnel
addresses at apply time and expands them into the policy.

**kube-proxy rewrites the destination before policy evaluation.** So ports must
be container ports, not Service ports, and a rule naming a Service matches
nothing.

**Envoy Gateway runs in the host network.** Its packets carry no pod identity,
so it cannot be distinguished from anything else on the node network. The
resulting allow is broader than it should be, and that is stated in
[security-tradeoffs.md](security-tradeoffs.md) rather than papered over.

Both directions must be written. The CNPG operator reaching the database needs
egress in `cnpg-system` **and** ingress in `reader`; writing only one is a
frequent and confusing mistake, because the direction that is allowed makes it
look partly working.

### The database is not reachable from the node network

`reader`'s policies allow node peers on 8000, for the kubelet's probes, and
nothing on 5432. So PostgreSQL is reachable from the application, from its own
replica, from the operator, and from Prometheus's exporter port. Not from the
tunnel, not from the gateway, not from any other pod.

The verification script asserts the database is BLOCKED from the control plane,
which is the desired result rather than a failure. An earlier version of that
check treated it as a failure, which is worth noting: a test that does not know
what it wants will happily report the right answer as wrong.

### Rolling reboots are a script, not two ssh commands

On two workers, every workload with two replicas has exactly one on each node.
Rebooting one takes a service to a single replica with no spare; doing both at
once takes it to zero. The whole value is in the order and the waiting, and
"wait for the cluster to settle" is the step a human skips at 11pm.

The script refuses to start if a Longhorn volume is degraded or a PostgreSQL
replica is behind, performs a planned database switchover before draining the
primary's node, and relaxes Longhorn's drain policy only for as long as needed,
restoring it on exit including on failure.

The control plane is deliberately excluded. It is a single node, so rebooting it
is an API outage no ordering avoids, and that should be a decision someone makes
rather than something a loop does on their behalf.

---

## What each script leaves behind

| Script | Persistent change |
|---|---|
| `01-control-plane.sh` | four static pod manifests, an `etcd` system user, `/var/lib/etcd` ownership |
| `02-kubelet.sh` | `/var/lib/kubelet/config.yaml` and file modes on all three nodes |
| `03-encryption.sh` | `/etc/kubernetes/enc/`, a flag and mount on the API server, every Secret rewritten |
| `04-network-policies.sh` | 22 NetworkPolicy objects across five namespaces |
| `05-pod-security.sh` | labels on every namespace |
| `06-kube-bench-after.sh` | reports in `docs/security/`; its namespace is deleted |

`00-preflight.sh` copies the static pod manifests and kubelet configs to
`backups/<timestamp>/` before any of it. That directory is gitignored and is the
rollback.

---

## What Project 4 does not do

Listed in [security-tradeoffs.md](security-tradeoffs.md) with reasoning: no
runtime threat detection, no image signing or provenance admission, no
vulnerability scanning, no secret rotation, and nothing reads the audit logs it
generates.

The single most valuable next step is moving `node-exporter` out of the
`monitoring` namespace, which would let the namespace holding Grafana enforce a
Pod Security Standard at all.
