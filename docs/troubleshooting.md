# Troubleshooting

Failures hit while building this, with the diagnosis that worked.

One theme runs through most of them, and it is worth stating once because it
explains four separate bugs:

> **The object you are reading is not the thing you changed.**

A static pod's mirror pod, a Deployment's ReplicaSet, a node's Ready condition,
a Prometheus target's last value: each is a *report* about the real thing,
published on its own schedule. Read one immediately after making a change and it
describes the state before it. Every fix took the same form: wait for a
condition the old state **cannot** satisfy, rather than sampling once.

---

## A NetworkPolicy that is correct and matches nothing

**Seen:** after applying default-deny to `headlamp`, the dashboard became
unreachable from the SSH tunnel. The policy explicitly allowed `10.10.0.0/24`,
the node network, which is where the tunnel comes from.

**Cause:** Calico with VXLAN assigns every node a tunnel address drawn from the
**pod** CIDR, and host-to-pod traffic crossing nodes is sourced from that:

```
k8s-cp1   node 10.10.0.1   vxlan tunnel 10.244.71.64
k8s-w1    node 10.10.0.2   vxlan tunnel 10.244.228.64
k8s-w2    node 10.10.0.3   vxlan tunnel 10.244.46.0
```

So the rule permitted an address the traffic never carries.

**Find them:**

```bash
kubectl get nodes -o custom-columns='NAME:.metadata.name,VXLAN:.metadata.annotations.projectcalico\.org/IPv4VXLANTunnelAddr'
```

**Fix:** `04-network-policies.sh` discovers these at apply time and expands a
`@NODE_PEERS@` placeholder into one `ipBlock` per address plus the node range.
Discovered rather than hardcoded, because they change if a node is rebuilt and a
stale `/32` is a policy that silently stops matching one day.

**Why no review would have caught it:** nothing in `kubectl get networkpolicy`,
`describe`, or the YAML mentions where traffic actually comes from.

---

## Ports in a NetworkPolicy must be CONTAINER ports

A rule naming port 80 for Headlamp matches nothing: kube-proxy rewrites the
destination before the policy is evaluated, so the packet arriving at the pod is
addressed to 4466.

```bash
kubectl -n <ns> get pods -o json | python3 -c '
import json,sys
for p in json.load(sys.stdin)["items"]:
    for c in p["spec"]["containers"]:
        print(p["metadata"]["name"], c["name"], [x.get("containerPort") for x in c.get("ports",[])])'
```

The same applies to `podSelector` in an egress rule: it selects pods, so a rule
naming a Service matches nothing.

---

## A component restarts successfully and reports the old configuration

**Seen:** `kube-controller-manager restarted and ready`, immediately followed by
`is not running with --profiling=false`, against a manifest that definitely had
the flag.

**Cause:** a static pod's mirror pod keeps the **same name** across restarts. So
"`kube-controller-manager-k8s-cp1` is Running and ready" was already true the
instant the manifest was written, and stayed true for the seconds before the
kubelet noticed the file changed. The readiness wait returned immediately,
against the pod being replaced.

**Fix:** wait for the flag itself, which the old pod cannot satisfy:

```bash
until kubectl -n kube-system get pod kube-apiserver-k8s-cp1 \
        -o jsonpath='{.spec.containers[0].command}' | grep -q -- '--the-flag'; do
  sleep 3
done
```

The same shape appeared with the API server: `/healthz` answering means the
process is up, but the mirror pod object describing it is refreshed a moment
later.

---

## A script exits silently right after something important

**Seen:** the script printed `API server back` and then stopped. No error, no
non-zero visible. It looked exactly like the API server restart had killed it.

**Cause:**

```bash
pod="$(kubectl get pods -o name | head -1 | cut -d/ -f2)"
```

`head -1` closes the pipe after the first line, `kubectl` takes SIGPIPE and
exits 141, `pipefail` makes the pipeline report 141, the assignment fails, and
`set -e` exits with no output.

**Fix:** `|| true` on any command substitution ending in `head`, `grep -m1`, or
anything else that closes the pipe early.

Note this only bites in a bare assignment. The same pattern inside
`if ... ; then` or `cmd && x || y` is safe, because errexit is suppressed there,
which is why two identical-looking lines behaved differently.

---

## command not found, for a command that exists

**Seen:** `crictl: command not found` over SSH, on a node where crictl was in
`$PATH` interactively.

**Two causes, both real:**

1. `sudo` replaces `PATH` with its own `secure_path`, which on Ubuntu excludes
   `/usr/local/bin`. Fixed in `lib.sh` by setting an explicit PATH in `remote`.
2. `crictl` genuinely was not installed. It comes from cri-tools, not from
   Kubernetes or containerd; kubeadm never installs it. containerd ships `ctr`.

The second is worth remembering when writing anything that inspects containers
on a kubeadm node: assume `crictl` is absent.

---

## Draining a node is impossible, for two correct reasons at once

**Seen:** `kubectl drain` retried forever with
`Cannot evict pod as it would violate the pod's disruption budget` against
`instance-manager-...` in `longhorn-system`.

**Cause, layer one:** Longhorn's `node-drain-policy` defaults to
`block-if-contains-last-replica`. The PostgreSQL data and WAL volumes use the
`longhorn-single` StorageClass with `numberOfReplicas: 1`, deliberately, because
PostgreSQL already replicates itself. So the node holds the only replica and the
drain can never succeed, regardless of ordering.

**Cause, layer two, which causes layer one:** CloudNativePG puts a
PodDisruptionBudget on the **primary** with `minAvailable: 1`. Allowed
disruptions is 0 by definition while it is the only primary. The postgres pod
therefore cannot be evicted, its volume stays attached, its Longhorn replica
never stops, and `allow-if-replica-is-stopped` never applies.

**So the drain fails complaining about storage when the cause is the database
two layers up.** Anyone reading only the error message spends the evening in
Longhorn's documentation.

**Fix:** `tools/rolling-reboot.sh` performs a planned CNPG switchover first,
then temporarily relaxes the Longhorn drain policy, restoring it on exit
including on failure.

```bash
kubectl get pdb -A                       # allowed disruptions 0 is the tell
kubectl -n reader get cluster reader-db -o jsonpath='{.status.currentPrimary}'
kubectl -n longhorn-system get setting node-drain-policy -o jsonpath='{.value}'
```

---

## A health check that blocks a healthy cluster

**Seen:** the preflight refused to run: seven pods with 26 to 96 restarts.

**Cause:** `restartCount` is cumulative for the life of a pod and never
decreases. On a cluster up for 28 days it measures history. The worst offender
had last restarted 22 days earlier, during unrelated debugging.

**The tell:** seven unrelated pods in seven namespaces all last died at the same
moment, 77 hours earlier. Independent workloads do not fail in unison; that is a
node-level event, in this case a kernel upgrade.

```bash
kubectl get pods -A -o json | python3 -c '
import json,sys,datetime
now=datetime.datetime.now(datetime.timezone.utc)
for p in json.load(sys.stdin)["items"]:
    for c in p.get("status",{}).get("containerStatuses",[]) or []:
        t=(c.get("lastState",{}).get("terminated") or {})
        if c.get("restartCount",0)>=5 and t.get("finishedAt"):
            age=(now-datetime.datetime.fromisoformat(t["finishedAt"].replace("Z","+00:00"))).total_seconds()/3600
            print("%-40s %3d restarts, last %.1fh ago, %s" % (
                p["metadata"]["name"][:40], c["restartCount"], age, t.get("reason")))'
```

**Fix:** block on recency, not the total. A container that died in the last six
hours is a live problem; a large lifetime count whose last death was days ago is
a scar worth printing and not worth blocking on.

---

## Longhorn volumes reporting robustness `unknown`

Not a fault. Longhorn reports robustness for volumes it is currently serving; a
**detached** volume has no running replicas to assess and reads `unknown`
forever.

The first version of the drain safety check treated anything other than
`healthy` as dangerous and refused to drain a cluster whose every attached
volume was fine. The four it objected to were detached and `Released`:
leftovers from a deleted PVC that `reclaimPolicy: Retain` had deliberately kept.

```bash
kubectl -n longhorn-system get volumes.longhorn.io \
  -o custom-columns=NAME:.metadata.name,STATE:.status.state,ROBUST:.status.robustness
kubectl get pv | awk '$5=="Released"'      # orphaned storage nothing will reclaim
```

---

## A Deployment with zero pods and nothing in `kubectl get pods`

Pod Security Standards reject at **admission**, so no pod object is ever
created. `kubectl get pods` shows nothing at all, not a Pending pod. The reason
lives on the ReplicaSet:

```bash
kubectl -n <ns> describe rs | grep -i forbidden
```

Check the **ages** in `kubectl get rs`. `describe rs` with no name concatenates
every ReplicaSet including retired ones, so grepping across it surfaces old
failures as though they were current.

To find out in advance what a label would break, ask the API server:

```bash
kubectl label ns <name> pod-security.kubernetes.io/enforce=restricted \
  --overwrite --dry-run=server
```

That returns a warning naming every violating pod and the exact fields at fault,
and changes nothing.

---

## Something breaks in a way that makes no sense, after seccompDefault

`seccompDefault: true` gives every container started afterwards the
RuntimeDefault profile. A blocked syscall returns EPERM, which surfaces as the
application misbehaving rather than as anything mentioning seccomp.

```bash
kubectl -n <ns> logs <pod> --previous
ssh <node> sudo journalctl -k | grep -i seccomp
```

To exempt one workload rather than disabling it cluster-wide, set
`securityContext.seccompProfile.type: Unconfined` on that pod, and write down
why.

---

## General approach

Ask the system what it observes, not what it was configured to do:

```bash
# what a process is actually running with
kubectl -n kube-system get pod <static-pod> -o jsonpath='{.spec.containers[0].command}'

# what a kubelet is actually running with
kubectl get --raw /api/v1/nodes/<node>/proxy/configz

# whether a connection actually works
kubectl run probe --rm -it --image=busybox:1.37 --restart=Never -- nc -z -w 5 <host> <port>

# whether the API server will actually allow something
kubectl auth can-i <verb> <resource> --as=system:serviceaccount:<ns>:<sa>
kubectl label ns <ns> <label> --dry-run=server

# whether bytes on disk actually changed
ssh <cp> sudo grep -rc 'k8s:enc:' /var/lib/etcd
```

Every one of those answered a question that a manifest would have answered
wrongly.
