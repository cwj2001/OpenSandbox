---
title: Shared PVC Subdirectory Mounts for Fast Sandbox (Firecracker)
authors:
  - "@cwj2001"
creation-date: 2026-12-14
last-updated: 2026-12-17
status: draft
---

# OSEP-0039: Shared PVC Subdirectory Mounts for Fast Sandbox (Firecracker)

<!-- toc -->
- [Summary](#summary)
- [Motivation](#motivation)
  - [Goals](#goals)
  - [Non-Goals](#non-goals)
- [Requirements](#requirements)
- [Proposal](#proposal)
  - [Lifecycle](#lifecycle)
  - [Failure behavior](#failure-behavior)
  - [Notes/Constraints/Caveats](#notesconstraintscaveats)
  - [Risks and Mitigations](#risks-and-mitigations)
- [Design Details](#design-details)
  - [1. Public API, SDKs, and CLI](#1-public-api-sdks-and-cli)
  - [2. Pool policy and wire limits](#2-pool-policy-and-wire-limits)
  - [3. Fast Sandbox extension (`fast-sandbox`)](#3-fast-sandbox-extension-fast-sandbox)
  - [4. Volume sidecar (`components/volumed`)](#4-volume-sidecar-componentsvolumed)
  - [5. Guest mount coordination (`components/execd`)](#5-guest-mount-coordination-componentsexecd)
  - [6. Server validation (`server/`)](#6-server-validation-server)
- [Test Plan](#test-plan)
- [Drawbacks](#drawbacks)
- [Alternatives](#alternatives)
- [Infrastructure Needed](#infrastructure-needed)
- [Upgrade & Migration Strategy](#upgrade--migration-strategy)
<!-- /toc -->

## Summary

Fast Sandbox ([OSEP-0007](0007-fast-sandbox-runtime-support.md)) cannot mount an existing PVC directory inside a Firecracker microVM. This prevents several sandboxes from sharing a dataset or exchanging live files with ordinary Kubernetes pods as standard Kubernetes mode allows ([OSEP-0003](0003-volume-and-volumebinding-support.md)). In an opt-in Firecracker `SandboxPool`, a Pod-local `volumed` sidecar exports approved JuiceFS PVC subdirectories over per-slot NFSv4.1, and `execd` mounts them before starting the workload.

## Motivation

In standard Kubernetes mode, sandboxes already share existing RWX PVCs (such as JuiceFS) using `pvc.claimName`, `subPath`, `mountPath`, and `readOnly`. Teams moving those workloads to Fast Sandbox run into three cases that need direct access to an existing directory tree:

- Reusing populated RWX PVC directories without converting or copying data into per-VM `.img` block files.
- Running several Firecracker microVMs against the same PVC (reading a shared read-only dataset while writing to isolated per-sandbox `subPath` directories), with ordinary Kubernetes pods and external jobs seeing the same live directory tree. Firecracker does not provide `virtio-fs`.
- Handing a workspace directory from one sandbox to a replacement sandbox after operator-confirmed termination ([#3197](https://github.com/opensandbox-group/OpenSandbox/issues/3197)).

The JuiceFS `virtio-blk` prototype in [#3593](https://github.com/opensandbox-group/OpenSandbox/pull/3593) tests `ext4` images, disk hotplug, and checkpoint restore (and [PR #3594](https://github.com/opensandbox-group/OpenSandbox/pull/3594) proposes a corresponding block-volume OSEP). It does not expose an existing PVC directory tree to both microVMs and ordinary Kubernetes pods. That is the use case addressed here. Both approaches should coexist behind explicit `SandboxPool` and template capabilities, with no implicit backend selection or fallback.

### Goals

- Mount existing, pool-authorized RWX JuiceFS PVC subdirectories at sandbox creation through `CreateSandboxRequest.volumes`.
- Avoid VMM identity-capture overhead and new launch failure modes on sandboxes that do not use volumes.
- Keep `egress` policy activation ahead of user code and verify guest initialization before reporting aggregate `Ready`.
- Let host storage teardown finish even when a Firecracker VM is dead or unresponsive, so deletion does not stall or leak pool slots.
- Keep the public API, all five Sandbox SDKs (Python, JavaScript, Go, Kotlin, and C#), and the `osb` CLI backward compatible, with no new CRDs and no `sandboxtemplate-builder` source changes.

### Non-Goals

- Block-image provisioning, disk hotplug, or a unified block/filesystem storage layer. Block volumes stay on the `virtio-blk` track ([#2941](https://github.com/opensandbox-group/OpenSandbox/issues/2941), [#3593](https://github.com/opensandbox-group/OpenSandbox/pull/3593), [#3594](https://github.com/opensandbox-group/OpenSandbox/pull/3594)).
- Untrusted multi-tenant node sharing. Experimental v1 assumes dedicated Firecracker nodes in a dedicated Actions v2 domain.
- Arbitrary CSI drivers or re-exporting NFS-backed PVCs through kernel `nfsd`. v1 qualifies a pinned JuiceFS CSI version for ordinary file and directory I/O; kernel NFS re-export is deferred because of Linux lock and delegation limits.
- Cross-sandbox workspace allocation, locking, or a new public retirement-status API. As in [OSEP-0003](0003-volume-and-volumebinding-support.md), callers assign distinct writable `subPath`s, and sequential handoff is operator-coordinated in v1.
- Short-lived supervised template entrypoints. `execd` currently exits when a non-retired supervised entrypoint terminates, so v1 requires a long-lived entrypoint.
- Authenticated `/internal/init` (`--init-auth` / `EXECD_INIT_AUTH=1`) retry across token rotation. Following [OSEP-0035](0035-near-end-runtime-init-for-fast-sandbox.md), experimental v1 leaves `EXECD_INIT_AUTH` disabled on Fast Sandbox (external `/internal/init` is already blocked at Ingress).
- Live attach/detach, runtime volume updates, `Pause`/`Resume`, auto-idle pause (including wake-only `idlePolicy`), snapshots, restore, and credential-bound Vault/TLS interception. These inherit the current strict Actions v2 limits ([OSEP-0022](0022-multi-sandbox-egress-control-plane.md), [OSEP-0023](0023-credential-bound-tls-interception.md)).
- Reclaiming RFC 8881 `fcntl` locks across sidecar restarts, or automatically reclaiming pool capacity while host FUSE is frozen (`SIGSTOP`, without `ENOTCONN`).

## Requirements

- [OSEP-0035](0035-near-end-runtime-init-for-fast-sandbox.md) server-side `runtime-init` binding and endpoint-token derivation (currently `status: implementing`) must be available as a prerequisite.
- Volume-enabled pools must run in a dedicated Actions v2 management domain (`actionsApiVersion` is configured in the `fast-sandbox-runtime-environments` ConfigMap in the controller's runtime-environment namespace, `opensandbox-system` in Helm defaults, not per pool). Egress in that domain must run with `OPENSANDBOX_EGRESS_ACTIONS_API_VERSION=sandbox.fast.io/actions/v2` and `OPENSANDBOX_EGRESS_FSB_INTERCEPTION_MODE=all`.
- Dedicated Firecracker nodes need Linux `>= 5.12` (for `openat2(2)`, `STATX_MNT_ID`, and `mount_setattr(2)` used by `volumed`, or a verified vendor backport/fallback), `nfsd`/`fuse`/`tun`/`overlay` support, and a qualified JuiceFS CSI driver version with file-handle (`name_to_handle_at`) support.
- Fastlet's `/run/netns` mount must use `Bidirectional` propagation. In v1, `volumed` must mount `/run/netns` and each PVC root with `HostToContainer` propagation, without `volumeMounts[].subPath` or `subPathExpr`.
- Dedicated volume-enabled domains must provide a guest kernel with built-in NFSv4.1 client support and `virtio_vsock` (the native builder boots with `nomodules`).
- Deployments outside the dedicated Actions v2 domain must see no behavioral change.

## Proposal

A volume-enabled `SandboxPool` runs a `volumed` sidecar alongside Fastlet and `egress`, declaring the `egress`, `runtime-init`, and `volume` handlers (`volume` subscribes to both `sandbox.runtime-ready` and `sandbox.data-plane-ready`). For every volume-enabled sandbox, `opensandbox-server` emits `spec.actionBindings` in the fixed order `[egress, runtime-init, volume]`.

### Lifecycle

1. On `sandbox.runtime-ready`, Fastlet resolves and verifies `attachment.native` against the running Firecracker process and sends it to `volume` (the only request carrying `attachment.native`). `volumed` starts a per-slot NFSv4.1 server inside the sandbox's network namespace and asks `execd` over `AF_VSOCK:4050` (`apply`) to mount the requested directories. The guest does not start the workload yet. In parallel, Infra Components become ready and Fastlet publishes the local sandbox-proxy route.
2. Once both `sandbox.runtime-ready` hooks and local route publication finish, Fastlet runs `sandbox.data-plane-ready`. `egress` activates its configured policy; `runtime-init` calls `POST /internal/init` with `entrypointPolicy: "restart"` and `preserveRuntimeState: false`; finally `volume` (without `attachment.native`) calls `execd` `observe` over its recorded vsock endpoint to confirm that the guest completed initialization. This catches the recovery window where Fastlet adopts a running VM (`Recovered == true`) without replaying `runtime-init`, while allowing an already-committed guest to recover without restarting its workload.
3. Deletion must remove the volume binding before removing egress enforcement. Fastlet preserves this ordering independently of the pool's `actionHandlers` declaration order (following reverse `actionBindings` order).

```mermaid
sequenceDiagram
    participant C as SDK / CLI
    participant S as OpenSandbox Server
    participant FP as FastPath / Controller
    participant FL as Fastlet (Actions v2)
    participant EG as egress (:18080)
    participant RI as runtime-init (exec)
    participant VD as volumed (:18083)
    participant EX as Guest execd (:44772 / vsock:4050)

    C->>S: POST /v1/sandboxes (templateId, timeout, volumes)
    S->>S: Validate pool policy, template qualification, 16 KiB cap
    S->>FP: CreateSandbox (actionBindings=[egress, runtime-init, volume])
    FP->>FL: CreateSandbox
    FL->>FL: Check native-handler demand before reserving sandbox
    FL->>FL: Start VM and record VMM identity if native attachment is needed
    FL->>EG: SET_BINDING (post-launch)
    FL->>RI: Register local exec binding
    FL->>VD: SET_BINDING (verify sourceRevision and host sources, journal)
    FL->>EG: LIFECYCLE_HOOK (sandbox.runtime-ready)
    FL->>VD: LIFECYCLE_HOOK (sandbox.runtime-ready + verified attachment.native)
    VD->>VD: Persist sessionId, start per-slot NFSv4.1 server and exact-IP iptables
    VD->>EX: vsock:4050 apply (sandboxId, sessionId, mounts)
    EX-->>VD: volumeReady=true (workload held)
    Note over FL,EG: In parallel: Infra ready and local sandbox-proxy route published
    FL->>EG: LIFECYCLE_HOOK (sandbox.data-plane-ready, policy active)
    FL->>RI: LIFECYCLE_HOOK (sandbox.data-plane-ready, POST /internal/init restart)
    RI->>EX: POST http://SLOT_IP:44772/internal/init
    EX-->>RI: 200 OK (RuntimeBinding applied and entrypoint launched)
    FL->>VD: LIFECYCLE_HOOK (sandbox.data-plane-ready)
    VD->>EX: vsock:4050 observe (confirm sandboxId, sessionId, runtimeInitReady)
    EX-->>VD: Committed snapshot OK
    FL-->>FP: Aggregate ActionReady, ResolveEndpoint enabled
    FP-->>S: Running (Ready)
    S-->>C: 202 Accepted (Running)
```

### Failure behavior

| Failure | Readiness | Reclamation |
|---|---|---|
| Volume binding fails while data plane is still `Pending`/`Publishing` | Sandbox stays `Pending` while Fastlet retries | Converges automatically if transient |
| Volume binding fails after data plane settles | Server maps sandbox to `Failed` while Fastlet keeps retrying | The Go SDK attempts deletion immediately on `Failed`; Python, JavaScript, Kotlin, and C# poll `execd` health until recovery or `readyTimeout`, then attempt deletion on timeout; raw HTTP callers delete explicitly or wait for TTL |
| Guest unreachable or hung during deletion | Withdrawn | After a `<= 2s` guest unmount attempt, `volumed` runs host cutoff and returns `200 OK` once host cutoff succeeds; Fastlet kills the VMM |
| Host FUSE frozen (`SIGSTOP`) during deletion | `volumed` reports `ready: false` (`200 OK`) on `/_fastlet/v2/actions/status` and `503` on `/healthz`; Fastlet blocks new admissions and withdraws fresh `ResolveEndpoint` on existing volume sandboxes on that Pod | Wait for FUSE recovery or operator drain until host cutoff is confirmed; `/_fastlet/v2/owners/{sandboxUID}` stays up |
| Fastlet restarts before guest commits `/internal/init` | `observe` fails closed (`Ready = false`) | Explicit `DELETE` or Sandbox TTL |

### Notes/Constraints/Caveats

- **SDK failure handling.** The Go SDK polls `GET /sandboxes/{id}` and attempts deletion immediately when it observes `Failed`. Python, JavaScript, Kotlin, and C# instead poll `execd` health until recovery or `readyTimeout` expires, and then attempt deletion on timeout. This proposal preserves those existing SDK behaviors.
- **Workspace handoff.** Neither HTTP `204` on delete nor a subsequent `404` guarantees that guest processes or host mounts have exited ([specs/sandbox-lifecycle.yml](../specs/sandbox-lifecycle.yml), `DELETE /sandboxes/{sandboxId}`), and `Sandbox` CR finalization alone does not prove cleanup when the owning Fastlet Pod is missing or replaced. Workspace reuse in v1 requires operator confirmation that the previous VM has exited and its host exports have been removed. Host cutoff prevents further guest access, but does not guarantee that unflushed guest writes reached persistent storage (particularly after the `2s` quarantine fallback). Applications that need a durable handoff must flush their writes before requesting deletion.
- **Endpoint tokens and `/internal/init` auth.** Following [OSEP-0035](0035-near-end-runtime-init-for-fast-sandbox.md), `runtime-init` binds `accessTokenHash` and persists `accessTokenVerifier` for endpoint token derivation, while `EXECD_INIT_AUTH` stays at its default `false` on Fast Sandbox (external access to `:44772/internal/init` is blocked at Ingress). Replaying `/internal/init` with `--init-auth` after token rotation is out of scope for v1.
- **Cross-VM filesystem watches.** Consistent with [OSEP-0036](0036-filesystem-watch-api.md), inotify-based watch streams inside a microVM do not report writes made by another microVM or Kubernetes pod through the shared NFSv4.1 mount.

### Risks and Mitigations

| Risk | Mitigation |
|---|---|
| Host kernel `nfsd` parses untrusted guest RPC traffic, and `volumed` sees shared node paths (`/var/lib/fast-sandbox/firecracker`, `/run/netns`) | Restrict v1 to opt-in dedicated Firecracker nodes in a dedicated Actions v2 domain; isolate `nfsd` inside the per-sandbox netns with exact-guest-IP iptables; run `volumed` with `privileged: false`, `SYS_ADMIN`/`NET_ADMIN`, `RuntimeDefault` seccomp, `:ro` runtime state mount, and `O_PATH`/`fstat` dev-inode pinning. |
| Fastlet skips `ActionHandler.exec` when `Recovered == true`, leaving a deferred guest uninitialized | `volume`'s `sandbox.data-plane-ready` hook queries `execd` `observe` and fails closed if `runtimeInitReady` is false; paired with a `fast-sandbox` fix so TTL renewals cannot mark failed hooks as applied. |
| A dead VM or hung guest stalls `REMOVE_BINDING` and leaks pool slots | `execd` runs a single `<= 2s` best-effort unmount on `retire-clean`. On timeout, error, or unreachable vsock, `volumed` immediately runs host cutoff (`iptables DROP`, `rpc.nfsd 0`, `exportfs -f`, durable `retired` tombstone) and returns `200 OK` once host cutoff succeeds, letting Fastlet kill the VMM. |
| Frozen host FUSE exhausts probe goroutines or breaks owner read-back | Source probes on `SET_BINDING` are capped at 16 active and 64 queued (returning `503` backpressure without triggering `CutoffPending`). `CutoffPending` is entered only on unconfirmed host teardown during `REMOVE_BINDING`, and `GET /_fastlet/v2/owners/{sandboxUID}` stays up while `/_fastlet/v2/actions/status` reports `ready: false`. |

## Design Details

### 1. Public API, SDKs, and CLI

Volume-enabled Firecracker sandboxes reuse the existing `CreateSandboxRequest.volumes` schema without adding new request fields:

```json
{
  "templateId": "tpl-juicefs-agent-v1",
  "timeout": 3600,
  "extensions": { "poolRef": "juicefs-firecracker-pool" },
  "volumes": [
    {
      "name": "dataset",
      "pvc": { "claimName": "project-store", "createIfNotExists": false },
      "subPath": "shared-ro",
      "mountPath": "/mnt/dataset",
      "readOnly": true
    },
    {
      "name": "workspace",
      "pvc": { "claimName": "project-store", "createIfNotExists": false },
      "subPath": "workspaces/task-42",
      "mountPath": "/workspace/task-42",
      "readOnly": false
    }
  ]
}
```

Accepted subset for volume-enabled Firecracker templates:

| Field | v1 rule |
|---|---|
| `name` | Required, unique per request, `<= 63` chars (validated in `server/`, omitted from `ActionBinding.input`). |
| Backend | Existing PVC only (`host` and `ossfs` rejected). `pvc.createIfNotExists` must be explicit `false`; `deleteOnSandboxTermination` must be `false` or omitted; provisioning hints are rejected. |
| `pvc.claimName` | Valid DNS label (`<= 253` chars), listed in the pool's `opensandbox.io/volume-sources` annotation. |
| `subPath` | Non-empty canonical PVC-root-relative path (`<= 255` UTF-8 bytes per component, `<= 4095` bytes total; rejects `..`, control chars, `"`, `\`, `U+2028`, `U+2029`). When the pool source entry sets `subPath`, the requested `subPath` must equal or stay under that prefix. |
| `mountPath` | Canonical absolute path strictly under `/mnt/` or `/workspace/` (bare `/mnt` and `/workspace` are rejected; paths must be `/mnt/<child>` or `/workspace/<child>`, `<= 255` UTF-8 bytes per component, `<= 4095` bytes total, same forbidden-character rules). |
| `readOnly` | Defaults to `false`, capped by the pool source entry (`readOnly: true` source rejects `readOnly: false`). |
| Limits | `1..16` mounts per sandbox (`"volumes": []` is treated as omitted: allowed on ordinary templates, rejected on volume-gated templates); no overlapping `mountPath`s; no conflicting RO/RW mounts on overlapping `subPath`s of the same claim; create-time immutable. |

Both [specs/sandbox-lifecycle.yml](../specs/sandbox-lifecycle.yml) and `server/opensandbox_server/api/schema.py` are updated to allow `volumes` in template mode, including with `extensions.poolRef` when `templateId` is set (`extensions.poolRef` without `templateId` continues to target `BatchSandbox` pool mode and continues rejecting `volumes`). Affected generated OpenAPI clients are refreshed, adding the missing `503` branch in Python's generated `post_sandboxes.py`. All five Sandbox SDKs (Python, JavaScript, Go, Kotlin, and C#) add template-mode `volumes` pass-through, preserving Go's `Volume.ReadOnly bool` and `PVC.CreateIfNotExists *bool` fields. The `osb` CLI removes template-mode conflict checks on `--volumes-file` and `--file` and forwards parsed volumes into `SandboxSync.create_from_template(...)`.

### 2. Pool policy and wire limits

A volume-enabled `SandboxPool` lists authorized PVCs in `spec.fastletTemplate.metadata.annotations['opensandbox.io/volume-sources']`:

```json
[{"claimName":"project-store","readOnly":false}]
```

An entry may also include an optional `"subPath"` prefix (for example, `"tenant-a"`) to restrict mounts to that subtree. Each `claimName` must be unique within `opensandbox.io/volume-sources` (duplicate claims are rejected). v1 requires `volumed` to mount each PVC root at `/pvc/<claimName>` with `HostToContainer` propagation, without `volumeMounts[].subPath` or `subPathExpr`, so CSI FUSE mount recovery propagates cleanly and subtree confinement stays uniform. Request `volumes[].subPath` and `ActionBinding.input.mounts[].subPath` stay PVC-root-relative, matching standard Kubernetes mode. When a pool source entry specifies `subPath`, `server/` checks that each requested `subPath` stays within that prefix, and `volumed` enforces the same containment under `/pvc/<claimName>` using `openat2(RESOLVE_IN_ROOT)` (opening the source prefix root first, then either using that directory directly on an exact prefix match or opening the relative remainder within it).

Both `server/` and `volumed` compute `sourceRevision = "sha256:" + hex(SHA-256(exact raw UTF-8 annotation bytes))`. `volumed` reads the exact bytes through a Downward API file (`/etc/opensandbox/volumed/sources.json`) without trimming or newline rewriting, and both sides validate the JSON independently. Using raw annotation bytes avoids cross-language JSON canonicalization drift.

The volume `ActionBinding.input` carries compact UTF-8 JSON (`{"sandboxId":"...","sourceRevision":"sha256:...","mounts":[{"claimName":"...","subPath":"...","mountPath":"...","readOnly":false}]}`) and is limited to `16` mounts and `16,384` bytes of serialized UTF-8 JSON. Protocol identifiers (`sandboxId <= 128`, `sessionId <= 256`, `gateway <= 45`) are restricted to `[A-Za-z0-9._:-]`, and paths reject `"`, `\`, control characters, `U+2028`, and `U+2029`. The guest vsock protocol accepts newline-delimited JSON frames up to `64 KiB` (`volumed` encodes with `SetEscapeHTML(false)` and accepts HTTP Action bodies up to `256 KiB`):

```json
{"op":"apply","sandboxId":"<id>","sessionId":"<id>","gateway":"<ip>","mounts":[{"exportPath":"/srv/00","mountPath":"/mnt/dataset","readOnly":true,"options":"vers=4.1,proto=tcp,port=2049,timeo=50,retrans=2,hard,noresvport,ro"}]}
```

Shared boundary tests across `server/`, `volumed`, and `execd` verify that every accepted binding fits the guest frame, including entries with a non-empty pool `source.subPath`.

### 3. Fast Sandbox extension (`fast-sandbox`)

Three changes are needed in `fast-sandbox` relative to the source pin in [manifests/third-party/fast-sandbox.commit](../manifests/third-party/fast-sandbox.commit):

- Fix failed-hook accounting in Fastlet's Action Manager so a later `SET_BINDING` (such as TTL renewal) never marks a previously failed subscribed hook as applied.
- Persist guest network slot updates before mutating in-memory slot state in Fastlet's Network Manager.
- Add hook-only, demand-scoped `NativeAttachment`:
  - Add `HandlerStatus.NativeAttachment bool`, fixed for the lifetime of an `instanceId` (live capability flips fail closed). Add `Attachment.Native` carrying `{netnsPath, vsockUdsPath, vsockUdsDev, vsockUdsInode, guestCID, guestIP, vmmProcessId}`, supporting both default `172.30.0.3` and configured link-local guest IPs. Fastlet attaches `Attachment.Native` only on `LIFECYCLE_HOOK(sandbox.runtime-ready)`.
  - Determine whether native attachment metadata is required atomically against Action Manager capabilities before reserving a sandbox. Unknown or unavailable capabilities on a requested handler return a retryable admission error. Persist that requirement with the runtime configuration (defaulting legacy records to `false`) and record `VMMProcessID` only when the VM enters `Running` for sandboxes that require it, with no backfill on pre-upgrade VMs. Existing sandboxes and bindings that do not require native attachments retain their current launch behavior.
  - Support long jailer vsock paths (including default 108-byte `guest-control.sock` paths) during identity capture and vsock resolution, and gate native-handler readiness on host Linux capability preflight (`openat2`, procfs identity, `nsfs`).
  - Keep native-attachment demand and the bound native handler immutable across reconciliation, rejecting live add, remove, or swap attempts while still allowing TTL-only generation updates. On deletion, retire bindings in reverse `actionBindings` order independently of the pool's `actionHandlers` map-list order.

### 4. Volume sidecar (`components/volumed`)

`volumed` listens on a configurable Pod-loopback address (defaulting to `127.0.0.1:18083`, outside `egress`'s `18080`–`18082` range), requires `OPENSANDBOX_VOLUMED_ACTIONS_API_VERSION=sandbox.fast.io/actions/v2` at startup, and exposes the three Actions v2 endpoints plus `/healthz`:

| Operation | Endpoint | Summary |
|---|---|---|
| Readiness | `GET /_fastlet/v2/actions/status` | Bodyless GET. Always returns HTTP `200` with `{"apiVersion":"sandbox.fast.io/actions/v2","ready":true\|false,"instanceId":"<id>","ownerStatus":true,"nativeAttachment":true}` (matching `egress` Actions v2), setting `ready: false` during `CutoffPending` or journal fault. |
| Health | `GET /healthz` | Returns `200` when healthy and `503` during `CutoffPending` or journal fault. Probed via a built-in `volumed healthcheck` subcommand against `127.0.0.1:18083/healthz`. |
| Actions | `POST /_fastlet/v2/actions` | JSON POST validating `apiVersion == "sandbox.fast.io/actions/v2"` and `mode == "legacy"`. Handles `SET_BINDING`, `LIFECYCLE_HOOK`, and `REMOVE_BINDING`. |
| Owner read-back | `GET /_fastlet/v2/owners/{sandboxUID}` | Internal Fastlet read-back carrying `X-Sandbox-Uid` and `X-Fast-Sandbox-Owner` (raw base64url JSON of the 7-field `Owner`). Returns `200` with `state` in `absent`, `current`, `retired` and the matching 7-field `owner`. Stays available even while `ready: false` or `/healthz` returns `503`. |

**Owner state and hooks.** `volumed` follows [OSEP-0022](0022-multi-sandbox-egress-control-plane.md) strict owner semantics. It validates the 7-field owner (`sandboxUid`, `fastletPodUid`, `runtimeInstanceId`, `instanceGeneration`, `assignmentAttempt`, `routeGeneration`, `attachmentId`), persists `active` before dispatch and `retiring` before teardown, and rejects mismatched owners as well as non-removal operations on retiring or retired owners. Replaying `REMOVE_BINDING` for an already-retired matching owner returns idempotent `200 OK`; `retired` is written only after host cutoff succeeds.

- On `SET_BINDING`, `volumed` verifies `plan.sandboxId == request.sandbox.name`, checks `sourceRevision` against its projected `sources.json`, runs bounded host source probes (16 active, 64 queued, returning `503` on overflow), and journals the binding.
- On `sandbox.runtime-ready`, `volumed` persists a fresh `sessionId` before the first guest RPC (reusing it on replay) and starts a per-slot kernel `nfsd` NFSv4.1 server on TCP 2049 with `root_squash` and `insecure` (for `noresvport`). Slot-local iptables rules steer guest TCP/2049 traffic to that server and permit return replies for the verified `guestIP` without altering ordinary gateway traffic, after which `volumed` sends `apply` over vsock. Because `root_squash` maps guest root to the export's anonymous UID/GID (`65534` by default), writable `subPath` directories on the PVC must be writable by that mapped UID/GID (or the sandbox workload must run as a non-root user matching directory permissions).
- On `sandbox.data-plane-ready`, `volumed` calls guest `observe` on the recorded vsock endpoint and returns `200 OK` only if `sessionId`, `sandboxId`, `volumeReady`, `runtimeInitReady`, and `entrypointStarted` all match.

**Mount isolation and restart recovery.** Each active slot worker runs inside its own isolated mount namespace and the sandbox's network namespace, holding private `/srv/00`–`/srv/15` bind mounts, private NFS export-management state, and a per-netns kernel `nfsd` instance, so concurrent slots never share mount trees or export tables. The Pod-scoped `emptyDir` journal (`Version = 1`) survives `volumed` container restarts and preserves `(owner, plan, sessionId, slot routing)`. On restart, `volumed` reconstructs each slot's exports from the journal, retaining the same export paths and filesystem IDs. Recovery must preserve ordinary file I/O through existing guest file descriptors on the qualified kernel and JuiceFS configuration (`fcntl` locks are not reclaimed). The CSI recovery test verifies this before the configuration is supported. If recovery cannot be established, the binding remains unready.

**Teardown and fault handling.** Host cutoff (`iptables DROP`, `rpc.nfsd 0`, `exportfs -f`, mount cleanup, durable `retired` tombstone) is decoupled from guest reachability: once host cutoff succeeds, `REMOVE_BINDING` returns `200 OK` whether the guest reported `clean`, `quarantined`, or `unreachable`. An `absent` owner receiving `REMOVE_BINDING` still gets a durable `retired` tombstone. If host teardown cannot finish within the caller's synchronous window (such as frozen host FUSE), `volumed` records `CutoffPending` (reported as `current` on owner read-back), returns `503` on `REMOVE_BINDING` (and `ready: false` on status / `503` on `/healthz`), and lets a background reconciler clear `CutoffPending` once teardown finishes. Journal write failures latch an in-memory fault (`ready: false` on status, `503` on `/healthz`, refusing to report `retired` on owner read-back) until sidecar restart and clean journal recovery or Pod replacement with verified node cleanup.

**Deployment posture.** `volumed` runs with `privileged: false`, `runAsUser: 0`, `seccompProfile: RuntimeDefault`, `capabilities: drop [ALL], add [SYS_ADMIN, NET_ADMIN]`, `/var/lib/fast-sandbox/firecracker` mounted `:ro`, and no host files written outside its Pod-scoped `emptyDir`. Because `CAP_SYS_ADMIN` and `CAP_NET_ADMIN` are required, it is treated as privileged infrastructure on dedicated nodes.

### 5. Guest mount coordination (`components/execd`)

Volume coordination lives in `components/execd/pkg/volume` and stays disabled unless `--volume-vsock-port=4050` / `EXECD_VOLUME_VSOCK_PORT=4050` is set. No changes to `fsb-sandboxtemplate-builder` source code are needed; template builds enable the gate through build environment variables and the domain's qualified guest kernel. `EXECD_VOLUME_VSOCK_PORT` is added to `execd`'s reserved-environment blacklist (`execdConfigEnvBlacklist`, `bootstrapStripEnv`, `/internal/init` env validation, and OSEP-0035's `create_mapping.py` reserved-env check) so it is neither leaked into user processes nor accepted via `/internal/init`.

On `apply`, `execd` mounts the shares and binds its `volumeGate` to `(expectedSandboxId: plan.sandboxId, sessionId)` rather than trusting a Golden Image kernel `boot_id`, treating exact replays as idempotent. When `POST /internal/init` arrives on a volume-gated `execd`, `RuntimeInitManager` rejects `preserveRuntimeState == true`, verifies `volumeGate.IsReady()` and `req.SandboxID == expectedSandboxId`, requires `entrypointPolicy == "restart"` with a non-empty supervised entrypoint, and records `(sandboxId, sessionId, initPayloadDigest, entrypointStarted=true)` after `LaunchEntrypoint` succeeds. Identical retries return `200 OK` without restarting the workload; a different payload for an already-committed session is rejected with `409 Conflict` and never relaunches the entrypoint. `observe` returns a single atomic snapshot of volume and init state.

On `retire-clean`, `execd` stops accepting new work and `/internal/init`, then runs a single `<= 2s` deadline-bounded cleanup. Within that shared budget it stops periodic hooks, closes active filesystem watch streams ([OSEP-0036](0036-filesystem-watch-api.md)), calls `Ctrl.Reset()` to terminate `/command`, `/code`, `/session`, `/pty`, and Jupyter workloads, retires the supervised entrypoint first with shortened grace (so entrypoint exit does not terminate `execd`), then runs deadline-bounded `StopUserProcesses(false)` (signaling remaining owned child process groups, never PID-1 `kill(-1)`), shuts down any initialized `IsolatedRunner` under the same deadline, and attempts ordinary `umount2` with a `/proc/self/mountinfo` check. If every step completes within `2s`, it replies `retired` (`clean`); if anything blocks or times out, it immediately replies `quarantined` so `volumed`'s host cutoff and Fastlet's VMM kill finish teardown.

### 6. Server validation (`server/`)

`opensandbox-server` validates volume requests using its existing `PoolCRReader` cache without adding Kubernetes Pod LIST/WATCH RBAC or a separate Ready-Pod cache. `PoolSnapshot` (`cr_reader.py`) is extended to project handler hook subscriptions, `spec.fastletTemplate.metadata.annotations['opensandbox.io/volume-sources']`, the `volumed` container's `volumeMounts`, and the corresponding PVC volume sources alongside `action_handlers`. The server checks that the pool declares the `egress`, `runtime-init`, and `volume` handlers with required subscriptions, verifies unique `claimName` entries and matching PVC root mounts (`HostToContainer`, no `volumeMounts[].subPath` or `subPathExpr`), and emits ordered `spec.actionBindings: [egress, runtime-init, volume]`. If a rolling update routes a create to an older Fastlet Pod, `volumed` rejects the mismatched `sourceRevision` against its own Downward API `sources.json`.

Operators build volume-enabled templates in native format with a deferred, long-lived supervised entrypoint (`execd_run_as_init = true`, `EXECD_RUNTIME_INIT=1`, `EXECD_VOLUME_VSOCK_PORT=4050`, and no `readiness.probe` so `entrypointPrewarmed` remains `false`). Volume-enabled domains supply a guest kernel with built-in NFSv4.1 and `virtio_vsock` either by deploying that `vmlinux.bin` on their dedicated nodes or via a server-side kernel filename setting in `template_service.py`. Because `sandboxtemplate-builder`'s TCP `:44772` probe does not check guest mount support, admin/CI qualification writes a controlled `SandboxTemplate` CR annotation `opensandbox.io/volume-gate-digest: "<artifactDigest>"` on unique, single-publication native references. `template_service.py` extends `_on_template_event` (handling annotation-only watch updates in addition to phase and `manifestRef` transitions) and adds additive `ALTER TABLE` migrations (`artifact_digest`, `volume_gate_digest`) in both SQLite and PostgreSQL template repositories, syncing both fields across history-enabled and history-disabled create-resolution paths. Both digests must be present, valid, and equal for the current successful build alongside `format == "native"` and no `readiness.probe`; missing qualification, annotation removal, rebuild, or reference changes invalidate admission until requalification. Volumes on ordinary templates and volume-gated templates without a volume binding are both rejected before create.

For volume-enabled sandboxes, `server/` rejects create-time `lifecycle.idlePolicy` (including wake-only) with `400`. `Pause`, `Resume`, and `CreateSnapshot` (both Full and RootfsOnly) return `409 Conflict` whenever the sandbox's already-fetched `actionBindings` include `volume` (preserving OpenAPI compliance on `POST /sandboxes/{sandboxId}/pause`, which does not define `400`, with no extra Kubernetes lookups on non-volume preflight).

## Test Plan

| Area | Cases |
|---|---|
| `fast-sandbox` unit & race | Standalone failed-hook accounting and network slot save-before-publish regressions; atomic native-demand admission and persisted runtime config (including legacy records); hook-only `NativeAttachment` delivery; reverse `actionBindings` retirement with reordered `actionHandlers` declarations; 108-byte jailer vsock path resolution; Linux capability preflight. |
| `execd` & `volumed` unit / contract | Shared JSON wire fixtures (`SetEscapeHTML(false)`), `16`-mount and `16 KiB` boundary tests including non-empty pool `source.subPath` and exact source-prefix matches, `EXECD_VOLUME_VSOCK_PORT` env-blacklist and `/internal/init` rejection, committed-session payload conflict (`409`), `<= 2s` retirement covering `Ctrl.Reset()`, entrypoint retirement before `StopUserProcesses(false)` (verifying entrypoint exit does not prevent `retire-clean` from replying), and bounded `IsolatedRunner` shutdown plus quarantine fallback, per-slot mount-namespace and export-state isolation, non-removal rejection on `retiring`/`retired` owners, `200` `ready: false` on status vs `503` on `/healthz`, dead-VM `REMOVE_BINDING` decoupling, 7-field owner read-back while `ready: false`, idempotent `REMOVE_BINDING` replay, and rendered pool manifest parser parity. |
| Server, OpenAPI & 5 SDKs | `PoolSnapshot` projection (hook subscriptions, annotation, PVC root `volumeMounts`, unique `claimName`); SQLite and PostgreSQL additive migrations, annotation-only watch updates, and fail-closed non-empty `volume_gate_digest == artifact_digest` plus `readiness.probe` rejection across both create-resolution paths; `specs/sandbox-lifecycle.yml` and `schema.py` validation (template-mode `volumes`, `templateId` + `poolRef` allowed, `BatchSandbox` `poolRef` without `templateId` still rejected, bare `/workspace` and `/mnt` rejected, `volumes: []` handling, `409` on `Pause`/`Resume`/`CreateSnapshot`); Python generated `503` handling; template-mode `volumes` pass-through across Python, JavaScript, Go, Kotlin, and C#, plus `osb` CLI `--volumes-file`/`--file`; transient volume-hook recovery (`Pending` -> `Running`) and post-convergence `ACTION_STATE_FAILED` verifying Go fail-fast delete attempt vs Python/JS/Kotlin/C# health-poll timeout delete attempt. |
| Real Kubernetes + JuiceFS CSI feasibility | Two Firecracker microVMs launched from one Golden Template sharing an existing seeded RWX JuiceFS PVC (`shared-ro` RO + distinct writable `subPath` workspaces under `root_squash`), with an ordinary Kubernetes Pod directly reading the seeded data and live VM writes from the same PVC. |
| Recovery & storage failures (CSI) | Live `volumed` restart proving continued writes and `fsync` through the original open guest file descriptor while a second slot keeps operating; JuiceFS CSI mount-Pod kill (`ENOTCONN` same-slot reclaim); `SIGSTOP` frozen FUSE (Pod-wide admission block, unrelated healthy-PVC readiness loss, post-recovery replay without duplicate init); dead-VMM `kill -9` retirement; Fastlet recovery vs interrupted-init recovery. |
| Lifecycle & load (CSI) | Qualified `format="native"` template with default `172.30.0.3` guest routing to slot-local `nfsd`, active `/command`/`/pty` holder teardown, watch-stream teardown, and isolated-session teardown; entrypoint-exit-before-restart fail-closed check; TTL renewal failed-hook guard; Downward API raw-byte parity; Pod-replacement node-level kernel cleanup; sustained create/delete load. |

## Drawbacks

- Host kernel `nfsd` parses guest-facing NFSv4.1 XDR/RPC inside the host kernel, so v1 is limited to dedicated Firecracker nodes.
- `volumed` needs `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`, and read access to node runtime/netns paths.
- Frozen host FUSE blocks new strict admissions and fresh endpoint resolution for all volume-bound sandboxes on the affected Fastlet Pod until FUSE recovers.
- Volume-enabled pools give up `Pause`/`Resume`, auto-idle pause, snapshots, and credential-bound Vault under current Actions v2 limits.
- Adds `components/volumed` as a new Go component for the project to build, release, and maintain.

## Alternatives

- **`virtio-blk` block-image volumes ([#2941](https://github.com/opensandbox-group/OpenSandbox/issues/2941), [#3593](https://github.com/opensandbox-group/OpenSandbox/pull/3593), [#3594](https://github.com/opensandbox-group/OpenSandbox/pull/3594)).** Complementary to this proposal: well suited to `RWO`/`ROX` `ext4` block images, disk hotplug, and checkpoint `Pause`/`Resume`, but does not expose an existing populated RWX PVC directory tree to both Firecracker microVMs and ordinary Kubernetes pods without `.img` conversion.
- **Wait for Dragonball `virtio-fs`.** Firecracker does not support `virtio-fs`, and there is no committed timeline for Dragonball `virtio-fs`.
- **Userspace NFSv4.1 server (`nfs-ganesha` or pure Go).** Higher per-slot overhead and no mature pure-Go NFSv4.1 server today. Keeping `volumed`'s data-plane slot driver behind an internal interface leaves room to swap in a userspace server later without changing Fastlet or `execd` protocols.
- **`SCM_RIGHTS` UDS descriptor passing in v1.** Avoids mounting shared runtime directories into `volumed`, at the cost of a new non-HTTP transport in Fastlet. Worth revisiting in a separate FSEP if dedicated-node path mounts are not acceptable.
- **Standalone `execd volume-init` wrapper.** Conflicts with `sandboxtemplate-builder`'s generated PID-1 guest init script and would duplicate the startup ordering and replay handling already owned by `RuntimeInitManager`.

## Infrastructure Needed

`volumed` needs component ownership (`CODEOWNERS`), container image publishing under [OSEP-0016](0016-unified-umbrella-release-governance.md) or an experimental track, and Go unit/race CI. End-to-end testing requires dedicated KVM nodes and a qualified JuiceFS CSI deployment.

## Upgrade & Migration Strategy

This feature is strictly opt-in. Existing Actions v1 pools and deployments outside the dedicated Actions v2 domain are unaffected.

1. **Upgrade control-plane prerequisites.** Roll out `fast-sandbox` with native attachment support, `opensandbox-server` with [OSEP-0035](0035-near-end-runtime-init-for-fast-sandbox.md), additive template-table migrations, and volume admission, plus updated `execd` and `volumed` images.
2. **Deploy a dedicated experimental pool.** Provision dedicated Linux `>= 5.12` Firecracker nodes in an Actions v2 management domain (`egress` with `OPENSANDBOX_EGRESS_FSB_INTERCEPTION_MODE=all`), deploy a `SandboxPool` with `volumed` (default `127.0.0.1:18083`), `opensandbox.io/volume-sources`, and matching `HostToContainer` PVC root mounts (no `volumeMounts[].subPath`).
3. **Qualify templates and enable volume admission.** Build `format="native"` templates with a verified NFSv4.1 + `virtio_vsock` guest kernel, `EXECD_VOLUME_VSOCK_PORT=4050`, and no `readiness.probe`; annotate qualified `SandboxTemplate` CRs with `opensandbox.io/volume-gate-digest`; confirm writable-directory permissions under `root_squash`; and upgrade the five Sandbox SDKs and `osb` CLI.

**Rollback and pool drain.** `fast-sandbox` disallows removing existing `actionHandlers` during an in-place `SandboxPool` update, and `fast-sandbox-runtime-environments` must not be downgraded from v2 to v1 while v2 pools or sandboxes exist in that domain. To roll back or retire a volume-enabled pool (for example, after repeated frozen-FUSE incidents or an `nfsd` advisory):

1. Stop routing new volume admissions to the pool in `opensandbox-server`.
2. Keep compatible `volumed` and Actions v2 components running while active sandboxes drain; confirm per-slot retirement (`GET /_fastlet/v2/owners/{sandboxUID}` returning `retired` from inside the Fastlet Pod, or node-level inspection if Pod replacement discarded the journal), VMM exit, and export cleanup for every sandbox.
3. Delete the drained `SandboxPool` resource (and retire the dedicated v2 domain separately if unused) and wait for its Fastlet Pods to terminate.
4. Confirm remaining node resources (netns cleanup, zero stray `volumed` processes or exports) and clean CSI unmount, leaving all backing retained PVCs untouched.
