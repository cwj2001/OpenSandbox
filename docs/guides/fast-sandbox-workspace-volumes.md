---
title: Fast Sandbox Workspace Volumes
description: Configure and use retained Kubernetes PVC subdirectory volumes in native Firecracker Fast Sandbox templates via Actions v2.
---

# Fast Sandbox Workspace Volumes

Workspace volumes allow a native Firecracker sandbox created from a Fast Sandbox template to mount pre-existing subdirectories of Kubernetes PersistentVolumeClaims (PVCs) at launch without baking tenant data into golden images or passing storage backend credentials into the microVM. The capability is opt-in per `SandboxPool`, reuses the existing `Volume` and `PVC` API models, and never creates or deletes PVCs.

## Architecture Overview

Workspace mounts combine four components across the control plane and Firecracker data plane without adding new `CreateSandboxRequest` fields or CRD schemas:

```mermaid
flowchart LR
  SDK["Python SDK / REST"] --> Server["OpenSandbox Server (PVC admission + Ready Pod check)"]
  Server --> Fastlet["Fastlet Actions v2 (SET_BINDING + sandbox.runtime-ready)"]
  Fastlet --> Publisher["workspace-publisher sidecar (openat2 + per-slot NFSv4.1 + iptables)"]
  Publisher --> Guest["Guest execd workspace-init (vsock 4050 mount gate)"]
  Guest --> Workload["Sandbox workload process"]
```

1. **Admission (`opensandbox-server`)**: On `POST /v1/sandboxes` with `templateId` and `volumes`, the server validates that every entry is an existing `pvc` mount with a non-empty canonical relative `subPath`, a safe non-overlapping `mountPath` strictly beneath `/workspace/` or `/mnt/`, and an explicit `readOnly` cap. It verifies that the target `SandboxPool` declares the `workspace` Actions v2 handler and inspects actual Ready Fastlet Pods (cached per `(namespace, pool_uid, fastlet_revision, source_revision)`) to confirm every requested PVC claim is mounted with a compatible read/write cap before emitting a `workspace` `ActionBinding`.
2. **Owner-scoped native attachment (`fastlet`)**: In a strict Actions v2 domain, Fastlet negotiates `HandlerStatus.NativeAttachment`, registers the workspace plan on `SET_BINDING`, and delivers owner-fenced `NativeAttachment` metadata (`netnsPath`, `netnsInode`, `guestIp`, `vsockUdsPath`, `vsockUdsDev`, `vsockUdsInode`, `vsockCid`) strictly on `LIFECYCLE_HOOK(sandbox.runtime-ready)`.
3. **Scoped host publishing (`workspace-publisher`)**: The Pod-local sidecar resolves each requested directory with whole-path `openat2` and `name_to_handle_at` identity pinning, rejects nested submounts and conflicting RO/RW overlaps, exports only the authorized subdirectories over an isolated per-slot kernel NFSv4.1 server behind atomic custom-chain `iptables` (`OSB-WS-IN`/`OSB-WS-OUT`), and persists per-owner state in a Pod-scoped journal.
4. **Guest mount gate (`execd workspace-init`)**: Inside the microVM, `execd workspace-init` listens on Firecracker guest vsock port `4050`, verifies `expectedBootId`, mounts the authorized NFSv4.1 exports under `/workspace/...` or `/mnt/...`, and launches the configured workload command only after every mount succeeds.

## Prerequisites

- **Dedicated strict Actions v2 domain**: Deploy a clean Fast Sandbox domain configured with `actionsApiVersion: sandbox.fast.io/actions/v2` in `runtimeEnvironments`. This setting applies to the controller's runtime domain, not an individual Pool; do not flip a live Actions v1 domain in place.
- **FastPath caller authentication**: Enable verified TLS and `TokenRequest` caller authentication as described in [Fast Sandbox System Authentication](/guides/fast-sandbox-system-auth).
- **Linux Firecracker nodes and compatible images**: Nodes must satisfy the [Firecracker host requirements](/architecture/fast-sandbox/firecracker#host-and-node-requirements) plus kernel NFSv4.1 server support (`nfsd`) and netfilter/`iptables` modules. Deploy matching builds of `opensandbox-server`, `fsb-fastlet` (with `NativeAttachment`), `workspace-publisher`, and an `execd` image that includes the `workspace-init` subcommand.
- **Pre-provisioned filesystem PVC**: Create the backing PVC (for example `project-store`) in the Pool's `resourceNamespace` (default `opensandbox-dataplane`) together with the subdirectories you intend to mount. Ensure the target workload's Linux UID/GID has appropriate directory and file permissions; `readOnly: false` does not override filesystem permissions.
- **Egress CA seed Secret (required by the example manifest)**: The standalone example manifest unconditionally enables transparent MITM (`OPENSANDBOX_EGRESS_MITMPROXY_TRANSPARENT: "true"`) and mounts the required `Secret/workspace-egress-ca` (`tls.crt` and `tls.key`) in `opensandbox-dataplane`. Create `Secret/workspace-egress-ca` (or update `secretName`) before applying the manifest to avoid `FailedMount`, and bake only its public certificate into templates as described in [Credential Vault](/guides/credential-vault); if you do not use transparent MITM, disable `OPENSANDBOX_EGRESS_MITMPROXY_TRANSPARENT` and remove the `mitm-ca-seed` volume and mount.

::: warning Privileged sidecar trust boundary
`workspace-publisher` runs with `privileged: true` to enter per-VM network namespaces, start isolated kernel NFSv4.1 exports, and manage slot firewall chains. Restrict `SandboxPool` and Pod mutations as well as `pods/exec`, `pods/portforward`, and `pods/attach` to trusted operators: any identity with `pods/portforward` on Fastlet Pods can reach `127.0.0.1:18082` without `pods/exec` or Pod mutation, and Pod loopback is not an isolation boundary between sidecars in the same Pod.
:::

## Template Setup

Wrap the workload entrypoint in `execd workspace-init` when building a template intended for workspace mounts so the guest workload never starts before its PVC mounts are active:

```python
from opensandbox.models.templates import CreateTemplateRequest

template_request = CreateTemplateRequest(
    image="python:3.12-slim",
    publish="s3://sandbox-images/publish",
    entrypoint=["/opt/opensandbox/execd", "workspace-init", "--", "tail", "-f", "/dev/null"],
    resource_limits={"cpu": "1", "memory": "512Mi"},
)
```

`execd workspace-init` acts as the single-process mount gate and child supervisor: it delays launching the workload until `workspace-publisher` completes the `apply` RPC on vsock port `4050`, tracks child custody so lost-reply `apply` retries never double-launch the workload, and reclaims mounts during retirement. Ordinary templates that do not use workspace volumes continue to run standard `execd` without changes, and active tenant PVC mounts are never captured into golden template artifacts.

## SandboxPool Configuration

The Helm charts do not install workspace Pools automatically. Start from the standalone example manifest [manifests/examples/fast-sandbox-workspace-pool.yaml](https://github.com/opensandbox-group/OpenSandbox/blob/main/manifests/examples/fast-sandbox-workspace-pool.yaml), replace the placeholder image tags with your operator-built images, and adjust the PVC claims for your cluster:

- **`actionHandlers`**: Declare the `workspace` HTTP handler on `targetHTTPPort: 18082` subscribed to `hooks: [sandbox.runtime-ready]` alongside the `egress` handler.
- **Allowed sources (`storage.opensandbox.io/sources`)**: List each claim, explicit `readOnly` cap, and optional Pod-level `subPath` in `spec.fastletTemplate.metadata.annotations['storage.opensandbox.io/sources']`, projected into `workspace-publisher` via `downwardAPI` at `/etc/opensandbox/workspaces/sources.json`. Each entry must match a PVC mounted at `/pvc/<claimName>` on `workspace-publisher`.
- **Shared runtime and netns mounts**: Mount `/var/lib/fast-sandbox/firecracker` (`readOnly: true`, matching `--runtime-root`) and `/run/netns` (`mountPropagation: HostToContainer`, `readOnly: true`, matching `--netns-root`) into `workspace-publisher`. `HostToContainer` (`:rslave`) is required so per-VM netns bind mounts created after Pod startup are visible inside the sidecar.
- **Subtree scoping and `mountPropagation`**: To limit a Pool to an existing PVC subtree (such as `team-a`), set both `"subPath":"team-a"` in `storage.opensandbox.io/sources` and `subPath: team-a` on the `workspace-publisher` `volumeMount`. Kubernetes forbids combining `subPath` with `mountPropagation: HostToContainer` on the same `volumeMount`, and `workspace-publisher` enforces kernel-atomic nested-submount rejection at runtime.
- **Publisher journal (`--state`)**: Mount `/var/lib/opensandbox/workspace` on a Pod-scoped `emptyDir` (`tmpfs` or node-local disk) or a local persistent volume. NFS and FUSE backing filesystems are rejected for the journal directory.
- **Health and readiness probes**: Probe `GET /healthz` for liveness and `GET /_fastlet/v2/actions/status` for readiness over `127.0.0.1:18082` using `exec` (Kubelet `httpGet` targets the Pod IP instead of loopback). `/_fastlet/v2/actions/status` returns `503` while startup revocation cutoffs are pending and `200` with `sourceRevision` once ready.

Apply the Pool and wait for a Ready Fastlet Pod on the current `fastletRevision`:

```bash
kubectl apply -f manifests/examples/fast-sandbox-workspace-pool.yaml
kubectl -n opensandbox-dataplane get sandboxpool workspace-firecracker -o jsonpath='{.status.fastletRevision}{"\n"}'
kubectl -n opensandbox-dataplane get pods -l fast-sandbox.io/pool=workspace-firecracker -o custom-columns='POD:.metadata.name,REVISION:.metadata.annotations.fast-sandbox\.io/pod-template-hash,READY:.status.containerStatuses[*].ready'
```

## Python SDK Usage

Pass existing `Volume` and `PVC` models to `Sandbox.create_from_template` (async) or `SandboxSync.create_from_template` (sync). Set `create_if_not_exists=False` and leave `delete_on_sandbox_termination=False` on every PVC. Each `sub_path` is relative to the publisher Pod's PVC mount root (not necessarily the PVC root if the Pool mounts a subtree). Omitting `volumes` or passing `volumes=[]` omits the `volumes` field from the wire request.

::: code-group

```python [Async (Sandbox)]
from datetime import timedelta
from opensandbox import Sandbox
from opensandbox.config import ConnectionConfig
from opensandbox.models.sandboxes import PVC, Volume

shared_pvc = PVC(
    claim_name="project-store",
    create_if_not_exists=False,
    delete_on_sandbox_termination=False,
)

sandbox = await Sandbox.create_from_template(
    "tpl_your_workspace_template",
    timeout=timedelta(minutes=15),
    extensions={"poolRef": "workspace-firecracker"},
    volumes=[
        Volume(
            name="reference",
            pvc=shared_pvc,
            sub_path="datasets/reference",
            mount_path="/workspace/reference-data",
            read_only=True,
        ),
        Volume(
            name="output",
            pvc=shared_pvc,
            sub_path="runs/output",
            mount_path="/mnt/deliverables",
            read_only=False,
        ),
    ],
    connection_config=ConnectionConfig(domain="127.0.0.1:18080", api_key="your-api-key"),
)
try:
    result = await sandbox.commands.run("ls -la /workspace/reference-data /mnt/deliverables")
    print(result.logs.stdout[0].text)
finally:
    await sandbox.destroy()
```

```python [Sync (SandboxSync)]
from datetime import timedelta
from opensandbox import SandboxSync
from opensandbox.config import ConnectionConfigSync
from opensandbox.models.sandboxes import PVC, Volume

shared_pvc = PVC(
    claim_name="project-store",
    create_if_not_exists=False,
    delete_on_sandbox_termination=False,
)

sandbox = SandboxSync.create_from_template(
    "tpl_your_workspace_template",
    timeout=timedelta(minutes=15),
    extensions={"poolRef": "workspace-firecracker"},
    volumes=[
        Volume(
            name="output",
            pvc=shared_pvc,
            sub_path="runs/output",
            mount_path="/mnt/deliverables",
            read_only=False,
        ),
    ],
    connection_config=ConnectionConfigSync(domain="127.0.0.1:18080", api_key="your-api-key"),
)
try:
    result = sandbox.commands.run("ls -la /mnt/deliverables")
    print(result.logs.stdout[0].text)
finally:
    sandbox.destroy()
```

:::

### Admission Rules and HTTP Status Codes

| Condition | HTTP Status | Behavior |
|---|---|---|
| Unsupported backend (`host`/`ossfs`), missing/invalid `subPath`, invalid/overlapping `mountPath` (must be strictly below `/workspace/` or `/mnt/`), >32 mounts, duplicate `name`, `createIfNotExists=true`, `deleteOnSandboxTermination=true`, PVC provisioning hints, unconfigured PVC claim, RW request against a RO Pool source, conflicting RO/RW overlapping `subPath` on the same claim, or `idlePolicy` auto-pause at create time | `400 Bad Request` | Rejected before allocation; fix the volume specification, `idlePolicy`, or Pool source configuration. |
| Pause, resume, or snapshot (`create_snapshot`) on a sandbox created with workspace volumes | `409 Conflict` | Live workspace mounts cannot be checkpointed or paused. |
| Pool capacity exhausted | `429 Too Many Requests` | Retry later or scale the `SandboxPool`. |
| Valid workspace Pool/handler/Pod transiently not Ready (such as during rollout or startup cutoff recovery) | `503 Service Unavailable` | Rejected before allocation; retry once a current-revision Fastlet Pod is Ready. |

## Operational Limits and Failure Semantics

### Pause, Resume, and Snapshots (`409`)

Sandboxes created with workspace volumes do not support `pause`, `resume`, or `create_snapshot` (each returns HTTP `409 Conflict`), and `idlePolicy` auto-pause is rejected at create time (`400 Bad Request`). Persist application output inside the mounted PVC subdirectory and recreate a fresh sandbox from the template when resuming work.

### Egress `all` Mode Boundary

In a strict Actions v2 workspace domain, configure the `egress` sidecar with `OPENSANDBOX_EGRESS_ACTIONS_API_VERSION=sandbox.fast.io/actions/v2` and explicit `OPENSANDBOX_EGRESS_FSB_INTERCEPTION_MODE=all`. First-stage `credential-bound` interception guarantees currently cover Actions v1 only (see [Interception mode](/architecture/fast-sandbox/networking#interception-mode)). Keep `credential-bound` workloads in a separate Actions v1 domain until Actions v2 coverage is validated for your deployment.

### JuiceFS and FUSE `user.*` Extended Attributes

Guest access uses host-side kernel NFSv4.1 exports. On JuiceFS/FUSE-backed PVCs, reading or writing `user.*` extended attributes across NFSv4.1/4.2 returns `EOPNOTSUPP`, even though the same guest kernel supports `user.*` xattrs against local `ext4`. Do not rely on `user.*` xattr passthrough on JuiceFS/FUSE PVCs with this transport, and validate workload-specific POSIX locking, ownership, and latency behavior against your target CSI driver before production rollout. Uncommitted writes are not guaranteed across node power loss.

### Cutoff Retirement and Quarantined Slots

- **Normal deletion**: When you delete a workspace sandbox while the host export is healthy, `workspace-publisher` keeps the export live while `execd workspace-init` terminates the workload and open file holders and performs clean `umount2`, returning `state: "retired"`.
- **Host-fenced cutoff (`retire-cutoff`)**: If the backing directory identity changes while mounted (for example, same-name directory replacement) or the host transport must be revoked, `workspace-publisher` latches an irrevocable host cutoff (`ModeRevoke`) first — installing the fence firewall and tearing down the export so no in-flight `serve` can re-expose the directory — and only after host cutoff is confirmed sends `retire-cutoff` to the guest.
- **Honest quarantine semantics**: On `retire-cutoff`, `execd workspace-init` kills the guest workload immediately and attempts bounded clean `umount2` without writing unguarded `/sys/fs/nfs/<dev>/shutdown` toggles. If clean unmount succeeds, the guest returns `retired`; if the mount stays blocked on the cut-off host NFS, the guest persists and returns `state: "quarantined"` (`cutoffRetirement: true`, `error: ""`).
- **Drain and rollback hygiene**: Never treat a client-side HTTP `404` after `DELETE`, a timeout, or host cutoff alone as proof that a slot is safe to reuse. To modify Pool sources or roll back, stop new admissions, delete active sandboxes, confirm owner retirement, and then update or delete the `SandboxPool` without clearing publisher journals, removing finalizers, or deleting the retained PVC.
