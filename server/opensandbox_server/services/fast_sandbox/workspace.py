# Copyright 2026 The OpenSandbox Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Fast Sandbox PVC subdirectory workspace admission and wire serialization."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from enum import Enum, auto
from posixpath import normpath
from typing import NamedTuple

from kubernetes.client import V1ConfigMap, V1ObjectMeta, V1Pod

from opensandbox_server.api.schema import CreateSandboxRequest
from opensandbox_server.services.validators import DNS_SUBDOMAIN_RE

WORKSPACE = "workspace"
_SOURCES_ANN = "storage.opensandbox.io/sources"
_FATAL_REASONS = frozenset(
    {"RuntimeProfileInvalid", "ResourceProfileInvalid", "RuntimeUnsupported"}
)
_CLAIM_RE = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?")
_HEX64_RE = re.compile(r"[a-f0-9]{64}")
_RT_REV_RE = re.compile(r"sha256:[a-f0-9]{64}")
_BAD_PATH_RE = re.compile(r"[\\\ufffd\ud800-\udfff]")


class WorkspaceServing(Enum):
    PENDING = auto()


class WorkspaceMount(NamedTuple):
    claim: str
    subPath: str
    mountPath: str
    readOnly: bool


class WorkspaceSource(NamedTuple):
    sub_path: str
    read_only: bool


class WorkspaceSources(NamedTuple):
    revision: str
    by_claim: dict[str, WorkspaceSource]


class PendingWorkspaceSources(NamedTuple):
    declared: WorkspaceSources | None = None


WorkspaceAdmission = WorkspaceSources | PendingWorkspaceSources | None


def has_workspace(cr_spec: dict) -> bool:
    """Return True if a Sandbox CR spec carries the workspace action binding."""
    bindings = cr_spec.get("actionBindings") or ()
    return any(isinstance(b, dict) and b.get("handler") == WORKSPACE for b in bindings)


def valid_workspace_pool_ref(namespace: str, pool_ref: str) -> bool:
    if len(pool_ref) > 63 or len(namespace) > 63 or "." in namespace:
        return False
    return bool(DNS_SUBDOMAIN_RE.fullmatch(pool_ref) and DNS_SUBDOMAIN_RE.fullmatch(namespace))


def compute_source_revision(by_claim: dict[str, WorkspaceSource]) -> str:
    """Canonical SHA-256 hex digest matching workspace-publisher (O2)."""
    items = [
        {"claim": c, "readOnly": s.read_only, **({"subPath": s.sub_path} if s.sub_path else {})}
        for c, s in sorted(by_claim.items())
    ]
    raw = json.dumps(items, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def trusted_workspace_sources(pool: dict) -> WorkspaceSources | None:
    """Validate SandboxPool workspace handler and PVC source declarations."""
    meta, spec = pool.get("metadata") or {}, pool.get("spec") or {}
    tmpl = spec.get("fastletTemplate")
    if not isinstance(tmpl, dict) or not isinstance(tmpl.get("metadata"), dict):
        return None
    ann = tmpl["metadata"].get("annotations")
    raw = ann.get(_SOURCES_ANN) if isinstance(ann, dict) else None
    if pool.get("apiVersion") != "sandbox.fast.io/v1alpha2" or pool.get("kind") != "SandboxPool":
        return None
    uid, rv = meta.get("uid"), meta.get("resourceVersion")
    if not (isinstance(uid, str) and uid and isinstance(rv, str) and rv):
        return None
    if spec.get("runtime") != "firecracker" or not isinstance(spec.get("sandboxResources"), dict):
        return None
    pod_spec, by_claim = tmpl.get("spec"), _parse_sources(raw) if isinstance(raw, str) else None
    if not isinstance(pod_spec, dict) or by_claim is None:
        return None
    if not _publisher_has_sources(pod_spec, by_claim):
        return None
    handlers = spec.get("actionHandlers")
    if not isinstance(handlers, list):
        return None
    by_name: dict[str, dict] = {}
    for h in handlers:
        name = h.get("name") if isinstance(h, dict) else None
        if not isinstance(name, str) or not name or name in by_name:
            return None
        by_name[name] = h
    pub = by_name.get(WORKSPACE) or {}
    port = pub.get("targetHTTPPort")
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    if pub.get("exec") is not None or pub.get("hooks") != ["sandbox.runtime-ready"]:
        return None
    return WorkspaceSources(compute_source_revision(by_claim), by_claim)


def serving_workspace_revisions(pool: dict) -> tuple[str, str] | WorkspaceServing | None:
    """Return ``(fastletRevision, runtimeRevision)``, PENDING, or None if invalid."""
    meta = pool["metadata"]
    status = {} if pool.get("status") is None else pool.get("status")
    gen = meta.get("generation")
    if not isinstance(status, dict) or meta.get("deletionTimestamp") is not None:
        return None
    if type(gen) is not int or gen < 1:
        return None
    pod_rev, rt_rev = status.get("fastletRevision"), status.get("runtimeRevision")
    initial = "fastletRevision" not in status and "runtimeRevision" not in status
    if not initial:
        if not (isinstance(pod_rev, str) and _HEX64_RE.fullmatch(pod_rev)):
            return None
        if not (isinstance(rt_rev, str) and _RT_REV_RE.fullmatch(rt_rev)):
            return None
    conditions = [] if status.get("conditions") is None else status.get("conditions")
    if not isinstance(conditions, list):
        return None
    infra_seen, pending = False, initial
    for cond in conditions:
        if not isinstance(cond, dict):
            return None
        kind = cond.get("type")
        if kind not in ("InfraReady", "RegistryReady", "RuntimeReady"):
            continue
        obs, state = cond.get("observedGeneration"), cond.get("status")
        if type(obs) is not int or not 1 <= obs <= gen or state not in ("True", "False", "Unknown"):
            return None
        fatal = kind in ("InfraReady", "RegistryReady") or cond.get("reason") in _FATAL_REASONS
        if obs == gen and state == "False" and fatal:
            return None
        if obs < gen or state != "True":
            pending = True
        if kind == "InfraReady":
            infra_seen = True
    if pending:
        return WorkspaceServing.PENDING
    if not infra_seen or not isinstance(pod_rev, str) or not isinstance(rt_rev, str):
        return None
    return pod_rev, rt_rev


def verify_ready_workspace_pods(
    pods: list[V1Pod],
    pool: dict,
    pod_revision: str,
    runtime_revision: str,
    sources: WorkspaceSources,
) -> str | WorkspaceServing | None:
    """Verify every Ready Fastlet Pod mounts the Pool's PVCs and runtime plan."""
    pool_name, plan_name, stale_ready = pool["metadata"]["name"], None, False
    for pod in pods:
        meta, status = pod.metadata, pod.status
        if meta is None:
            return None
        labels, ann = meta.labels or {}, meta.annotations or {}
        if status is None or status.phase != "Running":
            continue
        if not any(c.type == "Ready" and c.status == "True" for c in status.conditions or ()):
            continue
        if meta.deletion_timestamp is not None or ann.get("fast-sandbox.io/draining") == "true":
            continue
        rev = ann.get("fast-sandbox.io/pod-template-hash")
        if labels.get("fast-sandbox.io/pool") != pool_name:
            return None
        if labels.get("app") != "sandbox-fastlet" or not meta.uid or not _pool_controls(meta, pool):
            return None
        if not (isinstance(rev, str) and _HEX64_RE.fullmatch(rev)):
            return None
        if rev != pod_revision:
            stale_ready = True
            continue
        name = _mounted_runtime_plan_name(pod)
        if not status.pod_ip or labels.get("fast-sandbox.io/runtime") != "firecracker":
            return None
        if ann.get("fast-sandbox.io/runtime-plan-revision") != runtime_revision:
            return None
        if _parse_sources(ann.get(_SOURCES_ANN)) != sources.by_claim or not name:
            return None
        if (plan_name is not None and name != plan_name) or not _publisher_has_sources(
            pod.spec, sources.by_claim
        ):
            return None
        plan_name = name
    return WorkspaceServing.PENDING if stale_ready or plan_name is None else plan_name


def is_strict_workspace_runtime_plan(
    config_map: V1ConfigMap, pool: dict, plan_name: str, runtime_revision: str
) -> bool:
    """Confirm the immutable runtime-plan ConfigMap enables Actions v2 Firecracker."""
    meta = config_map.metadata
    if meta is None or not _pool_controls(meta, pool) or meta.name != plan_name:
        return False
    if meta.deletion_timestamp is not None or config_map.immutable is not True:
        return False
    if (meta.annotations or {}).get("fast-sandbox.io/runtime-revision") != runtime_revision:
        return False
    plan = _strict_json((config_map.data or {}).get("plan.json"))
    profile = plan.get("profile") if isinstance(plan, dict) else None
    if not isinstance(plan, dict) or not isinstance(profile, dict):
        return False
    if plan.get("version") != "v1" or plan.get("revision") != runtime_revision:
        return False
    if plan.get("actionsApiVersion") != "sandbox.fast.io/actions/v2":
        return False
    return profile.get("name") == "firecracker" and profile.get("driver") == "firecracker"


def validate_workspace_volumes(request: CreateSandboxRequest) -> list[WorkspaceMount]:
    """Validate static PVC subdirectory volume rules before Pool/Pod lookups."""
    volumes = request.volumes
    if not volumes:
        return []
    idle = request.lifecycle.idle_policy if request.lifecycle is not None else None
    if idle is not None and idle.idle_timeout_seconds is not None:
        raise ValueError("lifecycle.idlePolicy cannot pause sandboxes with workspace volumes")
    if len(volumes) > 32:
        raise ValueError("at most 32 workspace volumes are allowed")
    names: set[str] = set()
    mounts: list[WorkspaceMount] = []
    for vol in volumes:
        pvc, sub, target = vol.pvc, vol.sub_path, vol.mount_path
        if pvc is None or vol.host is not None or vol.ossfs is not None:
            raise ValueError("only retained PVC workspace volumes are supported")
        if pvc.create_if_not_exists or "create_if_not_exists" not in pvc.model_fields_set:
            raise ValueError("workspace PVCs require createIfNotExists: false")
        if pvc.delete_on_sandbox_termination:
            raise ValueError("workspace PVCs require deleteOnSandboxTermination: false")
        if any(h is not None for h in (pvc.storage, pvc.storage_class, pvc.access_modes)):
            raise ValueError("workspace PVCs do not accept provisioning hints")
        if not _valid_claim(pvc.claim_name):
            raise ValueError("workspace PVC claimName must be a valid DNS label")
        if "read_only" not in vol.model_fields_set or type(vol.read_only) is not bool:
            raise ValueError("workspace volumes require an explicit boolean readOnly")
        if vol.name in names:
            raise ValueError("duplicate workspace volume name")
        if sub is None or not _canonical_relative_path(sub):
            raise ValueError("workspace subPath must be a non-empty canonical relative path")
        if not target.startswith(("/mnt/", "/workspace/")) or not _canonical_relative_path(
            target[1:], max_bytes=4094
        ):
            raise ValueError("workspace mountPath must be strictly below /mnt or /workspace")
        if any(_overlaps(target, p.mountPath) for p in mounts):
            raise ValueError("duplicate or overlapping workspace mountPath")
        sub_low = sub.lower()
        if any(
            p.claim == pvc.claim_name
            and p.readOnly != vol.read_only
            and (_overlaps(p.subPath, sub) or _overlaps(p.subPath.lower(), sub_low))
            for p in mounts
        ):
            raise ValueError("workspace volumes contain conflicting source access")
        names.add(vol.name)
        mounts.append(WorkspaceMount(pvc.claim_name, sub, target, vol.read_only))
    return mounts


def workspace_input(
    request: CreateSandboxRequest, sources: WorkspaceAdmission
) -> str | WorkspaceServing | None:
    """Validate mounts against Pool/Pod PVC facts and serialize ActionBinding input."""
    mounts = validate_workspace_volumes(request)
    if not mounts:
        return None
    if sources is None:
        raise ValueError("volumes require a Firecracker SandboxPool with Ready workspace Fastlets")
    declared = sources.declared if isinstance(sources, PendingWorkspaceSources) else sources
    for m in mounts:
        if declared is None:
            break
        src = declared.by_claim.get(m.claim)
        if src is None:
            raise ValueError(f"workspace PVC {m.claim!r} is not mounted on the SandboxPool")
        if src.read_only and not m.readOnly:
            raise ValueError(f"workspace PVC {m.claim!r} is mounted read-only on the SandboxPool")
    if isinstance(sources, PendingWorkspaceSources):
        return WorkspaceServing.PENDING
    payload = {"sourceRevision": sources.revision, "mounts": [m._asdict() for m in mounts]}
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def _field(obj: object, name: str, wire: str | None = None):
    return obj.get(wire or name) if isinstance(obj, dict) else getattr(obj, name, None)


def _unique_named(items: object, name: str):
    if not isinstance(items, list):
        return None
    matches = [item for item in items if _field(item, "name") == name]
    return matches[0] if len(matches) == 1 else None


def _unique_volume_source(volumes: object, name: str, attr: str, wire: str):
    vol = _unique_named(volumes, name)
    if vol is None:
        return None
    if isinstance(vol, dict):
        return vol[wire] if vol.keys() == {"name", wire} else None
    amap = getattr(vol, "attribute_map", None)
    if isinstance(amap, dict) and any(
        k not in ("name", attr) and getattr(vol, k, None) is not None for k in amap
    ):
        return None
    return getattr(vol, attr, None)


def _unshadowed_mount(mounts: object, path: str):
    if not isinstance(mounts, list):
        return None
    match = None
    for m in mounts:
        mp = _field(m, "mount_path", "mountPath")
        if not isinstance(mp, str) or not mp:
            return None
        phys = normpath("/" + mp.lstrip("/"))
        if phys == "/" or _overlaps(path, phys):
            if mp != path or match is not None:
                return None
            match = m
    return match


def _publisher_has_sources(spec: object, sources: dict[str, WorkspaceSource]) -> bool:
    f = _field
    pub = _unique_named(f(spec, "containers"), "workspace-publisher")
    mounts, volumes = f(pub, "volume_mounts", "volumeMounts"), f(spec, "volumes")
    downward = _unique_volume_source(volumes, "workspace-sources", "downward_api", "downwardAPI")
    items = f(downward, "items")
    if not isinstance(items, list) or len(items) != 1:
        return False
    item, m = items[0], _unshadowed_mount(mounts, "/etc/opensandbox/workspaces")
    ref, rfr = f(item, "field_ref", "fieldRef"), f(item, "resource_field_ref", "resourceFieldRef")
    if f(item, "path") != "sources.json" or rfr is not None:
        return False
    if f(ref, "api_version", "apiVersion") not in (None, "v1"):
        return False
    if f(ref, "field_path", "fieldPath") != f"metadata.annotations['{_SOURCES_ANN}']":
        return False
    if m is None or _unique_named(mounts, "workspace-sources") is not m:
        return False
    if f(m, "read_only", "readOnly") is not True or f(m, "sub_path", "subPath") not in (None, ""):
        return False
    if f(m, "sub_path_expr", "subPathExpr") not in (None, ""):
        return False
    for claim, src in sources.items():
        mount = _unshadowed_mount(mounts, f"/pvc/{claim}")
        name, sub = f(mount, "name"), f(mount, "sub_path", "subPath")
        if not isinstance(name, str) or not name or ("" if sub is None else sub) != src.sub_path:
            return False
        if f(mount, "sub_path_expr", "subPathExpr") not in (None, ""):
            return False
        pvc = _unique_volume_source(
            volumes, name, "persistent_volume_claim", "persistentVolumeClaim"
        )
        m_ro, p_ro = f(mount, "read_only", "readOnly"), f(pvc, "read_only", "readOnly")
        if not (m_ro is None or type(m_ro) is bool) or not (p_ro is None or type(p_ro) is bool):
            return False
        if (
            f(pvc, "claim_name", "claimName") != claim
            or (m_ro is True or p_ro is True) != src.read_only
        ):
            return False
    return True


def _mounted_runtime_plan_name(pod: V1Pod) -> str | None:
    if pod.spec is None or not pod.spec.containers:
        return None
    first = pod.spec.containers[0]
    if first.name != "fastlet" or _unique_named(pod.spec.containers, "fastlet") is not first:
        return None
    m = _unshadowed_mount(first.volume_mounts, "/etc/fast-sandbox/runtime")
    if m is None or m.name != "runtime-plan" or m.read_only is not True:
        return None
    if m.sub_path or m.sub_path_expr:
        return None
    cm = _unique_volume_source(pod.spec.volumes, "runtime-plan", "config_map", "configMap")
    return cm.name if cm is not None and not cm.optional and not cm.items else None


def _pool_controls(meta: V1ObjectMeta, pool: dict) -> bool:
    ident = pool["metadata"]
    if meta.namespace != ident["namespace"]:
        return False
    want = (True, pool["apiVersion"], pool["kind"], ident["name"], ident["uid"])
    return any(
        (o.controller, o.api_version, o.kind, o.name, o.uid) == want
        for o in meta.owner_references or ()
    )


def _valid_claim(claim: object) -> bool:
    return isinstance(claim, str) and len(claim) <= 253 and bool(_CLAIM_RE.fullmatch(claim))


def _overlaps(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def _canonical_relative_path(value: str, max_bytes: int = 4095) -> bool:
    if not value or len(value.encode("utf-8", errors="surrogatepass")) > max_bytes:
        return False
    if _BAD_PATH_RE.search(value) or any(unicodedata.category(ch) == "Cc" for ch in value):
        return False
    return all(part not in ("", ".", "..") for part in value.split("/"))


def _strict_json(raw: object) -> object:
    if not isinstance(raw, str):
        return None
    try:
        return json.loads(raw, object_pairs_hook=_unique_dict)
    except (ValueError, RecursionError):
        return None


def _unique_dict(pairs: list[tuple[str, object]]) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate key")
    return out


def _parse_sources(annotation: object) -> dict[str, WorkspaceSource] | None:
    raw_sources = _strict_json(annotation)
    if not isinstance(raw_sources, list) or not raw_sources:
        return None
    allowed = ({"claim", "readOnly"}, {"claim", "readOnly", "subPath"})
    sources: dict[str, WorkspaceSource] = {}
    for raw in raw_sources:
        if not isinstance(raw, dict) or raw.keys() not in allowed:
            return None
        claim, ro, sub = raw["claim"], raw["readOnly"], raw.get("subPath", "")
        if not _valid_claim(claim) or claim in sources or type(ro) is not bool:
            return None
        if not isinstance(sub, str) or (sub and not _canonical_relative_path(sub)):
            return None
        sources[claim] = WorkspaceSource(sub, ro)
    return sources
