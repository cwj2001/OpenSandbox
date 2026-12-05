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

import logging
from dataclasses import dataclass
from threading import Lock
from typing import Callable, NamedTuple, Optional

from fastapi import HTTPException
from kubernetes.client import ApiException

from opensandbox_server.config import KubernetesRuntimeConfig
from opensandbox_server.services.k8s.client import K8sClient
from opensandbox_server.services.constants import SandboxErrorCodes
from opensandbox_server.services.fast_sandbox.workspace import (
    PendingWorkspaceSources,
    WorkspaceAdmission,
    WorkspaceServing,
    WorkspaceSources,
    is_strict_workspace_runtime_plan,
    serving_workspace_revisions,
    trusted_workspace_sources,
    verify_ready_workspace_pods,
)

GROUP = "sandbox.fast.io"
VERSION = "v1alpha2"
PLURAL = "sandboxes"
POOL_PLURAL = "sandboxpools"

logger = logging.getLogger(__name__)

# fast-sandbox counts any non-null member as declared; "" and {} are rejected
# by the CRD schema and only make the gate fail safe here.
_ABSENT = (None, "", {})
_RESOURCE_AWARE_MODE = "ResourceAware"
_WORKSPACE_READ_TIMEOUT = (3, 5)
_MAX_WORKSPACE_CACHE_ENTRIES = 256


class _WorkspaceTarget(NamedTuple):
    sources: WorkspaceSources
    fastlet_revision: str
    runtime_revision: str
    key: tuple[str, str, str, str]  # (namespace, pool_uid, fastlet_revision, source_revision)
    generation: int


def pool_not_found(namespace: str, pool_name: str) -> HTTPException:
    return HTTPException(
        404,
        detail={
            "code": SandboxErrorCodes.FSB_POOL_NOT_FOUND,
            "message": f"SandboxPool {pool_name!r} not found in namespace {namespace!r}.",
        },
    )


@dataclass(frozen=True)
class PoolSnapshot:
    """Create-path view of one SandboxPool.

    ``is_resource_aware`` and ``resources`` are the OSEP-0026 pool-mode gate and
    default profile; ``action_handlers`` lists ``spec.actionHandlers[].name`` in
    declaration order.
    """

    name: str
    namespace: str
    is_resource_aware: bool
    resources: dict[str, str]
    action_handlers: tuple[str, ...]
    workspace_sources: WorkspaceAdmission = None

    @classmethod
    def from_cr(cls, pool: dict, *, workspace_sources: WorkspaceAdmission = None) -> "PoolSnapshot":
        """Project a SandboxPool CR as fast-sandbox's ``ResourceMode()`` sees it."""
        metadata = pool.get("metadata") or {}
        spec = pool.get("spec") or {}
        if not isinstance(metadata, dict) or not isinstance(spec, dict):
            return cls(name="", namespace="", is_resource_aware=False, resources={}, action_handlers=())
        profile = spec.get("sandboxResources") or {}
        if not isinstance(profile, dict):
            profile = {}
        # cpu/memory are int-or-string; pids is omitted exactly as GetPool omits 0.
        resources = {
            key: str(profile[key])
            for key in ("cpu", "memory")
            if profile.get(key) not in _ABSENT
        }
        if profile.get("pids"):
            resources["pids"] = str(profile["pids"])
        return cls(
            name=metadata.get("name") or "",
            namespace=metadata.get("namespace") or "",
            is_resource_aware=(
                profile.get("mode") == _RESOURCE_AWARE_MODE
                and all(
                    profile.get(key) not in _ABSENT
                    for key in ("cpu", "memory", "overcommitRatio")
                )
            ),
            resources=resources,
            action_handlers=tuple(
                handler["name"]
                for handler in (spec.get("actionHandlers") or [])
                if isinstance(handler, dict) and isinstance(handler.get("name"), str)
            ),
            workspace_sources=workspace_sources,
        )


class PoolCRReader:
    """Serves create-path SandboxPool reads through the service's shared K8sClient.

    ``K8sClient.get_custom_object`` answers from the namespace LIST/WATCH
    informer once it has synced, so steady-state creates make no API call and
    a pool edit reaches the next create with the watch; a cache miss falls
    back to a direct GET.
    """

    def __init__(
        self,
        kubernetes: Callable[[], K8sClient],
        *,
        kubernetes_if_ready: Optional[Callable[[], Optional[K8sClient]]] = None,
    ):
        self._kubernetes = kubernetes
        self._kubernetes_if_ready = kubernetes_if_ready or kubernetes
        self._workspace_cache_lock = Lock()
        self._workspace_cache: dict[tuple[str, str], _WorkspaceTarget] = {}
        self._workspace_epochs: dict[tuple[str, str], int] = {}
        self._workspace_epoch_seq = 0

    def _epoch_locked(self, slot: tuple[str, str]) -> int:
        return max(self._workspace_epochs.get(slot, 0), self._workspace_epochs.get((slot[0], ""), 0))

    def _bump_epoch_locked(self, slot: tuple[str, str]) -> None:
        self._workspace_epoch_seq += 1
        if slot not in self._workspace_epochs and len(self._workspace_epochs) >= _MAX_WORKSPACE_CACHE_ENTRIES:
            victim = next(iter(self._workspace_epochs))
            self._workspace_epochs.pop(victim, None)
            self._workspace_cache.pop(victim, None)
        self._workspace_epochs[slot] = self._workspace_epoch_seq

    def _superseded_locked(self, slot: tuple[str, str], start: int, target: _WorkspaceTarget | None = None) -> bool:
        prev = self._workspace_cache.get(slot)
        return self._epoch_locked(slot) != start or (prev is not None and target is not None and prev.key[1] == target.key[1] and prev.generation > target.generation)

    def invalidate_workspace_cache(self, namespace: str, pool_name: Optional[str] = None) -> None:
        """Drop cached Ready Pod PVC verification facts for one pool or namespace."""
        with self._workspace_cache_lock:
            for key in [(namespace, pool_name)] if pool_name else [k for k in self._workspace_cache if k[0] == namespace]:
                self._workspace_cache.pop(key, None)
            self._bump_epoch_locked((namespace, pool_name or ""))

    def _inspect_pool_workspace(self, pool: dict, namespace: str, pool_name: str) -> _WorkspaceTarget | WorkspaceAdmission:
        meta = pool.get("metadata") or {}
        same_pool = meta.get("namespace") == namespace and meta.get("name") == pool_name
        sources = trusted_workspace_sources(pool) if same_pool else None
        revisions = serving_workspace_revisions(pool) if sources is not None else None
        if sources is None or revisions is None:
            return None
        if revisions is WorkspaceServing.PENDING:
            return PendingWorkspaceSources(sources)
        fastlet_rev, runtime_rev = revisions
        key = (namespace, meta["uid"], fastlet_rev, sources.revision)
        target = _WorkspaceTarget(sources, fastlet_rev, runtime_rev, key, meta["generation"])
        with self._workspace_cache_lock:
            entry = self._workspace_cache.get((namespace, pool_name))
            if entry is not None and entry.key == key and entry.runtime_revision == runtime_rev:
                return entry.sources
        return target

    def _reject(self, slot: tuple[str, str], start: int, sources: WorkspaceSources | None, pending: bool, target: _WorkspaceTarget | None = None) -> WorkspaceAdmission:
        with self._workspace_cache_lock:
            if self._superseded_locked(slot, start, target):
                return PendingWorkspaceSources()
            self._workspace_cache.pop(slot, None)
            self._bump_epoch_locked(slot)
        return PendingWorkspaceSources(sources) if pending and sources is not None else None

    def get_cached(
        self, namespace: str, pool_name: str, *, include_workspace: bool = False
    ) -> Optional[PoolSnapshot]:
        """Return a PoolSnapshot from an already-synced informer cache, or None.

        Does not lazily initialize a K8sClient, start an informer, or hit the
        API server, so callers can invoke it directly on an asyncio event loop.
        """
        client = self._kubernetes_if_ready()
        if client is None:
            return None
        cached = client.get_cached_custom_object(
            GROUP, VERSION, namespace, POOL_PLURAL, pool_name
        )
        if cached is None:
            return None
        if not include_workspace:
            return PoolSnapshot.from_cr(cached)
        state = self._inspect_pool_workspace(cached, namespace, pool_name)
        return PoolSnapshot.from_cr(cached, workspace_sources=state) if isinstance(state, WorkspaceSources) else None

    def get(
        self, namespace: str, pool_name: str, *, include_workspace: bool = False
    ) -> PoolSnapshot:
        """Read one pool; 404 when absent, 503 on other read failures.

        A 403 ``ApiException`` is the one failure that escapes: the server
        ClusterRole has not been granted ``sandboxpools`` yet, and the caller
        owns the FastPath fallback for that rolling-upgrade window.
        """
        slot = (namespace, pool_name)
        with self._workspace_cache_lock:
            start_epoch = self._epoch_locked(slot)
        try:
            client = self._kubernetes()
            pool = client.get_custom_object(
                GROUP, VERSION, namespace, POOL_PLURAL, pool_name
            )
        except ApiException as exc:
            if exc.status == 403:
                raise
            raise self._read_error(exc) from exc
        except Exception as exc:
            raise self._read_error(exc) from exc
        if pool is None:
            self._reject(slot, start_epoch, None, False)
            raise pool_not_found(namespace, pool_name)
        if not include_workspace:
            return PoolSnapshot.from_cr(pool)
        ws = self._serving_workspace_sources(client, pool, namespace, pool_name, start_epoch)
        return PoolSnapshot.from_cr(pool, workspace_sources=ws)

    def _serving_workspace_sources(self, client: K8sClient, pool: dict, namespace: str, pool_name: str, start_epoch: int) -> WorkspaceAdmission:
        slot = (namespace, pool_name)
        state = self._inspect_pool_workspace(pool, namespace, pool_name)
        if isinstance(state, WorkspaceSources):
            return state
        if not isinstance(state, _WorkspaceTarget):
            return self._reject(slot, start_epoch, state.declared if isinstance(state, PendingWorkspaceSources) else None, isinstance(state, PendingWorkspaceSources))
        target = state
        try:
            pods = client.list_pods(namespace, label_selector=f"fast-sandbox.io/pool={pool_name}", request_timeout=_WORKSPACE_READ_TIMEOUT)
        except Exception as exc:
            raise self._workspace_read_error(exc) from exc
        plan_name = verify_ready_workspace_pods(pods, pool, target.fastlet_revision, target.runtime_revision, target.sources)
        if plan_name is None or plan_name is WorkspaceServing.PENDING:
            return self._reject(slot, start_epoch, target.sources, plan_name is WorkspaceServing.PENDING, target)
        try:
            plan = client.read_config_map(namespace, plan_name, request_timeout=_WORKSPACE_READ_TIMEOUT)
        except Exception as exc:
            raise self._workspace_read_error(exc) from exc
        if plan is None or not is_strict_workspace_runtime_plan(plan, pool, plan_name, target.runtime_revision):
            return self._reject(slot, start_epoch, target.sources, plan is None, target)
        with self._workspace_cache_lock:
            prev = self._workspace_cache.get(slot)
            if self._superseded_locked(slot, start_epoch, target):
                if prev is not None and prev.key == target.key and prev.runtime_revision == target.runtime_revision:
                    return prev.sources
                return PendingWorkspaceSources()
            self._bump_epoch_locked(slot)
            self._workspace_cache[slot] = target
        return target.sources

    @staticmethod
    def _workspace_read_error(exc: Exception) -> HTTPException:
        logger.warning(f"Fsb workspace publication read failed: {exc}")
        return HTTPException(
            503, detail={"code": SandboxErrorCodes.FSB_API_ERROR, "message": "Unable to verify serving workspace Fastlet Pods and their runtime plan."}
        )

    @staticmethod
    def _read_error(exc: Exception) -> HTTPException:
        logger.warning(f"Fsb SandboxPool CR read failed: {exc}")
        return HTTPException(
            503,
            detail={
                "code": SandboxErrorCodes.FSB_API_ERROR,
                "message": "Fsb SandboxPool CRs are unavailable.",
            },
        )


class SandboxCRReader:
    def __init__(self, config: KubernetesRuntimeConfig, client: K8sClient | None = None):
        self._config = config
        self._client = client
        self._lock = Lock()

    def _kubernetes(self) -> K8sClient:
        with self._lock:
            if self._client is None:
                self._client = K8sClient(self._config)
            return self._client

    def get(self, namespace: str, sandbox_id: str) -> dict:
        try:
            result = self._kubernetes().get_custom_object(
                GROUP, VERSION, namespace, PLURAL, sandbox_id
            )
        except Exception as exc:
            raise self._read_error(exc) from exc
        if result is None:
            raise HTTPException(
                404,
                detail={
                    "code": SandboxErrorCodes.FSB_SANDBOX_NOT_FOUND,
                    "message": "Sandbox not found.",
                },
            )
        return result

    def list(self, namespace: str) -> list[dict]:
        try:
            client = self._kubernetes()
            objs = client.list_custom_objects(
                GROUP, VERSION, namespace, PLURAL, ignore_not_found=False
            )
        except ApiException as exc:
            # An uninstalled CRD is an empty list, not a read failure; every
            # other error surfaces as 503.
            if exc.status == 404:
                return []
            raise self._read_error(exc) from exc
        except Exception as exc:
            raise self._read_error(exc) from exc
        return [
            obj
            for obj in objs
            if obj.get("metadata", {}).get("name", "").startswith("fsb-")
        ]

    @staticmethod
    def _read_error(exc: Exception) -> HTTPException:
        logger.warning(f"Fsb Sandbox CR read failed: {exc}")
        return HTTPException(
            503,
            detail={
                "code": SandboxErrorCodes.FSB_API_ERROR,
                "message": "Fsb Sandbox CRs are unavailable.",
            },
        )

    def invalidate(self, namespace: str) -> None:
        with self._lock:
            if self._client is not None:
                self._client.invalidate_custom_objects(GROUP, VERSION, PLURAL, namespace)

    def close(self) -> None:
        with self._lock:
            if self._client is not None:
                self._client.stop_informers()
