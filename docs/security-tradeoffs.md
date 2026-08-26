# What was not hardened, and why

The value of this document is that it exists. A hardening project that reports
only its wins is asking to be taken on trust; one that names its gaps, with the
specific blocker for each, can be checked.

Everything below is a decision, not an oversight. Where there is a fix that was
not taken, the fix is named.

---

## 1. Two CIS checks left failing

**1.3.7 and 1.4.2: `--bind-address` should be `127.0.0.1`** on
kube-controller-manager and kube-scheduler.

Both bind to `10.10.0.1`, the WireGuard overlay address, because Project 2
needed Prometheus to scrape them. Prometheus runs as a pod, and nothing in the
pod network can reach a loopback address on a node, so on `127.0.0.1` both
targets sit permanently DOWN, `KubeControllerManagerDown` and
`KubeSchedulerDown` fire continuously, and several stock Grafana dashboards
render empty.

`0.0.0.0` is the fix in most tutorials and is wrong here: every node's only
interface carries a public IP, so it would publish the scheduler's and
controller-manager's ports to the internet with the host firewall as the sole
barrier.

The overlay address satisfies the intent of the check, which is that these ports
not be reachable from outside the cluster. The benchmark tests the letter.

Making these pass is a one-line change that would improve the score and reduce
the cluster's observability. That trade was declined.

---

## 2. Six namespaces with no enforced Pod Security Standard

Determined by asking the API server, not by assumption: script 05 does a
server-side dry run and records what would break.

| Namespace | Blocked from `baseline` by |
|---|---|
| `calico-system` | hostPath, hostPort, privileged |
| `longhorn-system` | hostPath, non-default capabilities, privileged |
| `tigera-operator` | hostPath |
| `logging` | hostPath |
| `envoy-gateway-system` | hostPort |
| `monitoring` | hostPath, hostPort |

The first four are genuine: a CNI plugin has to manipulate the host's network
namespace, a storage driver has to mount host devices, and a log collector has
to read `/var/log`. There is no version of these components that does not need
that access, and running them at `baseline` is not possible in principle.

All six still carry `audit=restricted` and `warn=restricted`, so their
violations are recorded in the audit log and surfaced on every write. The gap is
visible rather than forgotten.

### `monitoring` is the one worth fixing

It is in that table for a reason that is not inherent. Grafana fails only
`restricted`; it would pass `baseline` comfortably. What drags the whole
namespace down is `node-exporter`, which needs host namespaces, hostPath and
hostPort by its nature.

Pod Security Standards apply per **namespace**. One DaemonSet that must be
privileged means every workload beside it is unconstrained. So Grafana, a web
application holding a complete map of the cluster, runs with no pod-level
policy because a metrics agent shares its namespace.

**The fix is to move node-exporter into its own namespace.** That would let
`monitoring` enforce `baseline` immediately, and `restricted` after Grafana's
chart values are adjusted. It was not done here because it means diverging from
the kube-prometheus-stack chart's layout, which is a change to Project 2 rather
than to this one.

---

## 3. Five namespaces with no NetworkPolicies

`kube-system`, `calico-system`, `tigera-operator`, `longhorn-system`,
`envoy-gateway-system`.

These carry traffic that NetworkPolicy expresses badly or not at all:
node-to-node overlay traffic, CNI control traffic that exists below the layer
policies operate at, storage replication between instance managers, and a
gateway that runs in the host network so its packets do not carry pod
identities.

Locking them down on a live cluster risks losing the cluster, and the failure
mode is losing the CNI, which takes the API server's route to every pod with it.

Applying policy here is a real gap. Doing it properly needs a maintenance window
and a way back in that does not depend on the cluster network, which for these
nodes means the provider's console.

---

## 4. NetworkPolicy cannot distinguish host-network workloads

The application's ingress rule permits **anything on the node network** to reach
it on 8080, not only Envoy Gateway.

Envoy runs with `hostNetwork: true`, chosen in Project 1 because there is no
load balancer in front of these nodes and no MetalLB. Its packets therefore
arrive carrying a node address, and a `podSelector` or `namespaceSelector` for
`envoy-gateway-system` can never match them. An `ipBlock` over the node range is
the only expressible allow.

The same is true of the SSH tunnel, the kubelet's probes, and the API server's
webhook calls. They are indistinguishable from each other and from anything else
that gets onto the node network.

Narrowing this needs the gateway to stop using `hostNetwork`, which needs a load
balancer, which needs either a cloud provider or MetalLB, which needs a spare
address range these nodes do not have.

---

## 5. cert-manager can reach any host on the internet over HTTPS

Its egress rule permits `0.0.0.0/0` on 443, because ACME endpoints sit behind
CDNs whose addresses change and cannot be pinned by IP.

A compromised cert-manager could use that path to exfiltrate anything it can
read. The narrower alternative is an egress proxy with an allowlist, which is
more machinery than this cluster justifies.

Cluster ranges are excluded from the rule, so it cannot be used to reach another
namespace, the node network or the API server.

---

## 6. Prometheus can reach everything, by design

`monitoring` has egress to every namespace. That is not a policy failure; a
metrics system that cannot reach its targets is not a metrics system.

What the policy does achieve is worth stating precisely, because it is smaller
than it looks: **`monitoring` has no route off the cluster.** There is no rule
permitting `0.0.0.0/0`, so a compromised Grafana can read every metric in the
cluster and ship them nowhere.

If Alertmanager later needs to notify Slack or email, that requires an explicit
egress rule for it alone: a deliberate decision to open one exfiltration path,
made visibly, rather than a blanket allow.

---

## 7. The encryption key is a single point of failure

`/etc/kubernetes/enc/encryption-config.yaml` on the control plane, mode 600.

Anyone holding it can decrypt every Secret in any etcd backup taken while it was
in use, including backups predating a credential rotation. A leaked key is not
fixed by rotating the credentials it protected.

There is no key rotation configured and no envelope encryption with an external
KMS. On a production cluster the key would live in a KMS and the API server
would use a KMS provider, so the key material never sits on the node at all.
That needs a KMS, which this cluster does not have.

**An etcd backup taken from now on is undecryptable without that file.** A
backup you cannot restore is not a backup.

---

## 8. seccompDefault is not yet proven

`seccompDefault: true` applies the RuntimeDefault profile to every container
started **after** the kubelet restarted. Containers already running kept the
profile they started with.

So a green cluster today is evidence the kubelets accepted the setting, not that
every workload tolerates it. The real test is the next restart of each workload,
and a syscall blocked by seccomp surfaces as the application misbehaving rather
than as anything mentioning seccomp.

Several workloads have restarted since, without incident. That is encouraging
rather than conclusive.

---

## 9. What this project does not cover at all

- **Runtime threat detection.** No Falco or equivalent. Nothing here notices a
  container behaving anomalously after it starts; the controls are all at
  admission or in the network.
- **Image provenance.** No signing, no admission policy rejecting unsigned
  images. Every chart is pinned to an exact version and every image to a tag,
  which is reproducibility rather than authenticity.
- **Vulnerability scanning.** No Trivy operator. Nothing reports a known CVE in
  a running image.
- **Secret rotation.** Credentials generated in Projects 2 and 3 have not been
  rotated since.
- **Audit log review.** Project 1 configured audit logging and this project
  raised what it captures via PSS audit annotations. Nothing reads or ships
  those logs; they sit on the control plane's disk.
