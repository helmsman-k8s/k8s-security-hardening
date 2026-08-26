# Runbook

Every command assumes `export KUBECONFIG=$PWD/kubeconfig` from the repository
root. The scripts set it themselves; interactive commands do not inherit it.

---

## Rollback

Read this before running anything in this repository, not while the API server
is down.

`00-preflight.sh` copies the static pod manifests and every kubelet config to
`backups/<timestamp>/` before anything changes. That directory is gitignored.

### The API server will not start

The most serious failure here, because on a single control plane node it means
no cluster at all. kubectl will report connection refused.

```bash
ls backups/
scp backups/<timestamp>/kube-apiserver.yaml helmsman@<cp1>:/tmp/
ssh helmsman@<cp1> sudo install -m0600 -o root -g root \
  /tmp/kube-apiserver.yaml /etc/kubernetes/manifests/kube-apiserver.yaml
```

The kubelet notices within seconds and restarts it. Then find out what it
objected to. `crictl` is not installed on these nodes; containerd ships `ctr`:

```bash
ssh helmsman@<cp1> 'sudo journalctl -u kubelet -n 80 --no-pager | grep -i apiserver'
ssh helmsman@<cp1> 'sudo ctr -n k8s.io containers ls | grep apiserver'
```

Note the backups from a given timestamp reflect the cluster **at that moment**.
Restoring the pre-Project-4 copy also removes the flags script 01 added; re-run
`01-control-plane.sh` afterwards.

### The controller-manager or scheduler will not start

Less serious: leader election stalls rather than the cluster disappearing. Same
procedure, different file.

### A kubelet will not start

The node goes NotReady and its pods are eventually evicted to the other worker.

```bash
scp backups/<timestamp>/kubelet-config-<node>.yaml helmsman@<node>:/tmp/
ssh helmsman@<node> 'sudo install -m0600 -o root -g root \
  /tmp/kubelet-config-<node>.yaml /var/lib/kubelet/config.yaml && sudo systemctl restart kubelet'
ssh helmsman@<node> 'sudo journalctl -u kubelet -n 50 --no-pager'
```

### NetworkPolicies broke something

Per namespace, immediately reversible:

```bash
kubectl delete -f manifests/network-policies/<namespace>.yaml
```

The application keeps running throughout; only its connectivity changes.

### Pod Security is blocking a workload

Remember it blocks at admission, so this only manifests when something is
rescheduled. To relax one namespace:

```bash
kubectl label ns <name> pod-security.kubernetes.io/enforce- --overwrite
```

Prefer fixing the workload. Project 3's Headlamp needed a `securityContext`
added to its Helm values, which is the right shape of fix; relaxing the
namespace would have left a hole to rediscover later.

### Turning encryption off

Rarely the right answer, and note that **Secrets already written encrypted stay
readable** as long as the key is present, because `identity` remains in the
provider list for decryption. Removing the config entirely makes every encrypted
Secret unreadable.

To stop encrypting new writes while keeping old ones readable, put `identity`
first in `/etc/kubernetes/enc/encryption-config.yaml`, then rewrite the Secrets.

---

## Day-two operations

### Patching nodes

```bash
./scripts/tools/rolling-reboot.sh --check     # what needs a reboot
./scripts/tools/rolling-reboot.sh             # both workers, one at a time
./scripts/tools/rolling-reboot.sh k8s-w1      # just one
```

Handles the CNPG switchover and the Longhorn drain policy. Refuses to start if a
volume is degraded or a database replica is behind.

The control plane is excluded deliberately. To reboot it, accept that the API is
unavailable until it returns, and do it by hand.

If a drain stalls on `instance-manager`, the cause is usually the database, not
storage. See [troubleshooting.md](troubleshooting.md).

### Adding a namespace

```bash
kubectl create namespace <name>

# what Pod Security level can it take?
kubectl label ns <name> pod-security.kubernetes.io/enforce=restricted \
  --overwrite --dry-run=server

./scripts/05-pod-security.sh              # audit
./scripts/05-pod-security.sh --apply
```

For NetworkPolicies, copy an existing file in `manifests/network-policies/`, use
`# @NODE_PEERS@` wherever the node network needs to be allowed, add probe
targets to the `case` block in `04-network-policies.sh`, then apply and let it
measure the before and after.

### Rotating the encryption key

Add a new key **above** the current one, so it is used for encryption while the
old one still decrypts:

```yaml
providers:
  - aescbc:
      keys:
        - name: key2
          secret: <new>
        - name: key1
          secret: <old>
  - identity: {}
```

Restart the API server, rewrite every Secret, then remove `key1` and restart
again. Removing the old key before rewriting makes every Secret still encrypted
under it permanently unreadable.

### Checking what Pod Security would block

The audit labels mean violations are recorded continuously:

```bash
ssh helmsman@<cp1> "sudo grep -h 'pod-security.kubernetes.io/audit' \
  /var/log/kubernetes/audit/audit.log | tail -20"
```

`warn` puts the same information in front of anyone running kubectl.

---

## Verification

```bash
./scripts/99-verify.sh
```

49 checks: control plane flags read from running processes, kubelet settings
read from each kubelet's effective config, a canary Secret grepped out of etcd,
real sockets from a throwaway pod and from the control plane, an admission
decision on a privileged pod, and the CIS reports.

### Re-running the benchmark

```bash
./scripts/06-kube-bench-after.sh
```

Overwrites the after-reports and regenerates
`docs/security/kube-bench-diff.md`. The before-reports are never touched: they
were captured on an untouched cluster and cannot be recreated.

If a check starts failing that was passing, add it to
`docs/security/exceptions.tsv` with a real reason, or fix it. The diff marks
anything without an entry as **UNEXPLAINED**, and `99-verify.sh` fails on that.

---

## When something is wrong

Ask the system what it observes rather than reading the manifest that was meant
to produce it:

```bash
# what a control plane component is actually running with
kubectl -n kube-system get pod kube-apiserver-k8s-cp1 \
  -o jsonpath='{.spec.containers[0].command}' | tr ',' '\n' | grep -- --

# what a kubelet is actually running with
kubectl get --raw /api/v1/nodes/k8s-w1/proxy/configz | python3 -m json.tool | head -40

# whether a connection actually works
kubectl run probe --rm -it --image=busybox:1.37 --restart=Never \
  --overrides='{"spec":{"containers":[{"name":"probe","image":"busybox:1.37","command":["nc","-z","-w","5","<host>","<port>"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"runAsNonRoot":true,"runAsUser":65534,"seccompProfile":{"type":"RuntimeDefault"}}}]}}'

# whether Secrets are really encrypted
ssh helmsman@<cp1> "sudo grep -rc 'k8s:enc:' /var/lib/etcd"
```

The probe pod needs that securityContext because `default` now enforces
`restricted`. A bare `kubectl run busybox` is rejected, which is the policy
working.

---

## Complete re-run

The scripts are idempotent. Against an already-hardened cluster they report
everything as already set and restart nothing.

```bash
./scripts/00-preflight.sh
./scripts/01-control-plane.sh
./scripts/02-kubelet.sh
./scripts/03-encryption.sh
for ns in reader headlamp cnpg-system cert-manager monitoring; do
  ./scripts/04-network-policies.sh "$ns"
done
./scripts/05-pod-security.sh --apply
./scripts/06-kube-bench-after.sh
./scripts/99-verify.sh
```

One caveat on 03: it reuses the existing key if
`/etc/kubernetes/enc/encryption-config.yaml` is present. On a rebuilt control
plane with an old etcd, a **new** key would make every existing Secret
unreadable. Restore the key file alongside the etcd data, or accept that
Secrets must be recreated.
