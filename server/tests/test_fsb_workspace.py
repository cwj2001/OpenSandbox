# pyright: reportAttributeAccessIssue=false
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

"""Unit and HTTP integration tests for Fast Sandbox PVC subdirectory workspaces."""

from __future__ import annotations

from concurrent import futures
from copy import deepcopy
import hashlib
import json
from unittest.mock import Mock, patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
import grpc
from kubernetes import client as kc
import pytest

from opensandbox_server.api import lifecycle
from opensandbox_server.api.schema import CreateSandboxRequest
from opensandbox_server.config import (
    AppConfig,
    KubernetesRuntimeConfig,
    RuntimeConfig,
    ServerConfig,
)
from opensandbox_server.services.fast_sandbox.cr_reader import PoolCRReader
from opensandbox_server.services.fast_sandbox.create_mapping import (
    UnsupportedFieldError,
    WorkspaceUnavailableError,
    map_create_request,
    map_template_create_request,
)
from opensandbox_server.services.fast_sandbox.fastpath_client import FastPathClient
from opensandbox_server.services.fast_sandbox.generated import fastpath_pb2_grpc as pb2_grpc
from opensandbox_server.services.fast_sandbox.service import FastSandboxService
from opensandbox_server.services.fast_sandbox.workspace import (
    PendingWorkspaceSources,
    WorkspaceServing,
    WorkspaceSource,
    WorkspaceSources,
    compute_source_revision,
    has_workspace,
    is_strict_workspace_runtime_plan,
    serving_workspace_revisions,
    trusted_workspace_sources,
    validate_workspace_volumes,
    verify_ready_workspace_pods,
    workspace_input,
)
from opensandbox_server.services.k8s.client import K8sClient
from opensandbox_server.services.k8s.informer import WorkloadInformer
from tests.test_fsb_service import _FakeFastPathService

NS, POOL_NAME = "ns-1", "ws-pool"
REV_A, REV_B = "a" * 64, "b" * 64
RT_A, RT_B = "sha256:" + "c" * 64, "sha256:" + "d" * 64
PLAN_CM = "ws-pool-runtime-cccccccccccc"
SOURCES_ANN = "storage.opensandbox.io/sources"
SOURCES_FIELD = f"metadata.annotations['{SOURCES_ANN}']"
DEFAULT_SRC = [{"claim": "project-store", "readOnly": False}]


def _cond(kind: str, state: str, gen: int = 2, reason: str | None = None) -> dict:
    c = {"type": kind, "status": state, "observedGeneration": gen}
    return {**c, "reason": reason} if reason else c


def _pool_cr(
    *,
    uid: str = "pool-uid-1",
    generation: int = 2,
    sources: list[dict] | None = None,
    raw_sources: str | None = None,
    fastlet_rev: str | None = REV_A,
    runtime_rev: str | None = RT_A,
    infra_gen: int | None = 2,
    conditions: list[dict] | None = None,
    runtime: str = "firecracker",
) -> dict:
    src_list = sources if sources is not None else DEFAULT_SRC
    raw = raw_sources if raw_sources is not None else json.dumps(src_list, separators=(",", ":"))
    dapi = {"items": [{"path": "sources.json", "fieldRef": {"fieldPath": SOURCES_FIELD}}]}
    vols: list[dict] = [{"name": "workspace-sources", "downwardAPI": dapi}]
    ws_mnt = {
        "name": "workspace-sources",
        "mountPath": "/etc/opensandbox/workspaces",
        "readOnly": True,
    }
    mounts: list[dict] = [ws_mnt]
    for i, s in enumerate(src_list):
        ro, claim = s["readOnly"], s["claim"]
        vols.append(
            {"name": f"pvc-{i}", "persistentVolumeClaim": {"claimName": claim, "readOnly": ro}}
        )
        mnt = {"name": f"pvc-{i}", "mountPath": f"/pvc/{claim}", "readOnly": ro}
        if s.get("subPath"):
            mnt["subPath"] = s["subPath"]
        mounts.append(mnt)
    st: dict = {}
    if fastlet_rev is not None:
        st["fastletRevision"] = fastlet_rev
    if runtime_rev is not None:
        st["runtimeRevision"] = runtime_rev
    if conditions is not None:
        st["conditions"] = conditions
    elif infra_gen is not None:
        st["conditions"] = [_cond("InfraReady", "True", infra_gen)]
    meta = {
        "name": POOL_NAME,
        "namespace": NS,
        "uid": uid,
        "generation": generation,
        "resourceVersion": "10",
    }
    handlers = [
        {"name": "egress", "targetHTTPPort": 18080},
        {"name": "workspace", "targetHTTPPort": 18082, "hooks": ["sandbox.runtime-ready"]},
    ]
    ctrs = [{"name": "fastlet"}, {"name": "workspace-publisher", "volumeMounts": mounts}]
    tpl = {
        "metadata": {"annotations": {SOURCES_ANN: raw}},
        "spec": {"volumes": vols, "containers": ctrs},
    }
    return {
        "apiVersion": "sandbox.fast.io/v1alpha2",
        "kind": "SandboxPool",
        "metadata": meta,
        "spec": {
            "runtime": runtime,
            "sandboxResources": {"cpu": "1", "memory": "512Mi", "pids": 128},
            "actionHandlers": handlers,
            "fastletTemplate": tpl,
        },
        "status": st,
    }


def _owner(pool: dict) -> kc.V1OwnerReference:
    m = pool["metadata"]
    return kc.V1OwnerReference(
        api_version=pool["apiVersion"],
        kind=pool["kind"],
        name=m["name"],
        uid=m["uid"],
        controller=True,
    )


def _fastlet_pod(
    pool: dict,
    *,
    pod_rev: str = REV_A,
    runtime_rev: str = RT_A,
    sources: list[dict] | None = None,
    ready: bool = True,
    draining: bool = False,
    pvc_ro: bool | None = None,
    mount_ro: bool | None = None,
    pvc_as_emptydir: bool = False,
    swap_containers: bool = False,
) -> kc.V1Pod:
    src_list = sources if sources is not None else DEFAULT_SRC
    raw = pool["spec"]["fastletTemplate"]["metadata"]["annotations"][SOURCES_ANN]
    ann = {
        "fast-sandbox.io/pod-template-hash": pod_rev,
        "fast-sandbox.io/runtime-plan-revision": runtime_rev,
        SOURCES_ANN: raw,
    }
    if draining:
        ann["fast-sandbox.io/draining"] = "true"
    ref = kc.V1ObjectFieldSelector(api_version="v1", field_path=SOURCES_FIELD)
    dapi = kc.V1DownwardAPIVolumeSource(
        items=[kc.V1DownwardAPIVolumeFile(path="sources.json", field_ref=ref)]
    )
    cm_src = kc.V1ConfigMapVolumeSource(name=PLAN_CM)
    vols = [
        kc.V1Volume(name="runtime-plan", config_map=cm_src),
        kc.V1Volume(name="workspace-sources", downward_api=dapi),
    ]
    src_mnt = kc.V1VolumeMount(
        name="workspace-sources", mount_path="/etc/opensandbox/workspaces", read_only=True
    )
    pub_mounts = [src_mnt]
    for i, s in enumerate(src_list):
        ro = s["readOnly"]
        v_ro, m_ro = (ro if pvc_ro is None else pvc_ro), (ro if mount_ro is None else mount_ro)
        if pvc_as_emptydir:
            vols.append(kc.V1Volume(name=f"pvc-{i}", empty_dir=kc.V1EmptyDirVolumeSource()))
        else:
            pvc_src = kc.V1PersistentVolumeClaimVolumeSource(claim_name=s["claim"], read_only=v_ro)
            vols.append(kc.V1Volume(name=f"pvc-{i}", persistent_volume_claim=pvc_src))
        pub_mounts.append(
            kc.V1VolumeMount(
                name=f"pvc-{i}",
                mount_path=f"/pvc/{s['claim']}",
                read_only=m_ro,
                sub_path=s.get("subPath") or None,
            )
        )
    rt_mnt = kc.V1VolumeMount(
        name="runtime-plan", mount_path="/etc/fast-sandbox/runtime", read_only=True
    )
    if swap_containers:
        ctrs = [
            kc.V1Container(name="workspace-publisher", volume_mounts=[rt_mnt, *pub_mounts]),
            kc.V1Container(name="fastlet", volume_mounts=[]),
        ]
    else:
        ctrs = [
            kc.V1Container(name="fastlet", volume_mounts=[rt_mnt]),
            kc.V1Container(name="workspace-publisher", volume_mounts=pub_mounts),
        ]
    labels = {
        "fast-sandbox.io/pool": POOL_NAME,
        "app": "sandbox-fastlet",
        "fast-sandbox.io/runtime": "firecracker",
    }
    cond = kc.V1PodCondition(type="Ready", status="True" if ready else "False")
    meta = kc.V1ObjectMeta(
        name="fastlet-0",
        namespace=NS,
        uid="pod-uid-1",
        owner_references=[_owner(pool)],
        labels=labels,
        annotations=ann,
    )
    return kc.V1Pod(
        metadata=meta,
        spec=kc.V1PodSpec(containers=ctrs, volumes=vols),
        status=kc.V1PodStatus(phase="Running", pod_ip="10.0.0.9", conditions=[cond]),
    )


def _runtime_plan_cm(
    pool: dict,
    *,
    runtime_rev: str = RT_A,
    actions_api: str = "sandbox.fast.io/actions/v2",
    immutable: bool = True,
) -> kc.V1ConfigMap:
    plan = {
        "version": "v1",
        "revision": runtime_rev,
        "actionsApiVersion": actions_api,
        "profile": {"name": "firecracker", "driver": "firecracker"},
    }
    meta = kc.V1ObjectMeta(
        name=PLAN_CM,
        namespace=NS,
        owner_references=[_owner(pool)],
        annotations={"fast-sandbox.io/runtime-revision": runtime_rev},
    )
    return kc.V1ConfigMap(metadata=meta, immutable=immutable, data={"plan.json": json.dumps(plan)})


def _vol(
    name: str = "work",
    claim: str = "project-store",
    sub_path: str | None = "runs/job-1",
    mount_path: str = "/workspace/data",
    read_only: bool | None = False,
    **pvc_overrides,
) -> dict:
    pvc = {"claimName": claim, "createIfNotExists": False, **pvc_overrides}
    out: dict = {"name": name, "pvc": pvc, "mountPath": mount_path}
    if sub_path is not None:
        out["subPath"] = sub_path
    if read_only is not None:
        out["readOnly"] = read_only
    return out


def _req(volumes: list[dict], **extra) -> CreateSandboxRequest:
    return CreateSandboxRequest.model_validate(
        {"templateId": "tpl-1", "timeout": 600, "volumes": volumes, **extra}
    )


def test_compute_source_revision_matches_o2_canonical_json():
    by_claim = {
        "zeta-pvc": WorkspaceSource("team/a&b", True),
        "alpha-pvc": WorkspaceSource("", False),
    }
    expected = '[{"claim":"alpha-pvc","readOnly":false},{"claim":"zeta-pvc","readOnly":true,"subPath":"team/a&b"}]'
    digest = hashlib.sha256(expected.encode("utf-8")).hexdigest()
    assert compute_source_revision(by_claim) == digest

    raw = '[\n  {"subPath":"team/a&b","readOnly":true,"claim":"zeta-pvc"},\n  {"claim":"alpha-pvc","readOnly":false,"subPath":""}\n]\n'
    srcs = [
        {"claim": "zeta-pvc", "readOnly": True, "subPath": "team/a&b"},
        {"claim": "alpha-pvc", "readOnly": False},
    ]
    trusted = trusted_workspace_sources(_pool_cr(sources=srcs, raw_sources=raw))
    assert trusted is not None and trusted.revision == digest


def test_workspace_input_emits_o2_protocol_plan_json():
    by_claim = {"project-store": WorkspaceSource("", False)}
    src = WorkspaceSources(compute_source_revision(by_claim), by_claim)
    req = _req(
        [
            _vol("ref", "project-store", "datasets/參考", "/workspace/ref", True),
            _vol("out", "project-store", "runs/out", "/mnt/out", False),
        ]
    )
    m1 = {
        "claim": "project-store",
        "subPath": "datasets/參考",
        "mountPath": "/workspace/ref",
        "readOnly": True,
    }
    m2 = {
        "claim": "project-store",
        "subPath": "runs/out",
        "mountPath": "/mnt/out",
        "readOnly": False,
    }
    expected = json.dumps(
        {"sourceRevision": src.revision, "mounts": [m1, m2]},
        separators=(",", ":"),
        ensure_ascii=False,
    )
    assert workspace_input(req, src) == expected


def test_validate_workspace_volumes_rejects_invalid_requests():
    base = {"mountPath": "/workspace/x", "subPath": "a", "readOnly": True}
    host = {"name": "h", "host": {"path": "/tmp/x"}, **base}
    oss_cfg = {"bucket": "bkt", "endpoint": "ep", "accessKeyId": "k", "accessKeySecret": "s"}
    oss = {"name": "o", "ossfs": oss_cfg, **base}
    no_flag = {"name": "w", "pvc": {"claimName": "project-store"}, **base}
    idle = {"lifecycle": {"idlePolicy": {"idleTimeoutSeconds": 300, "onIdle": "pause"}}}
    bad_subs = [None, "", "/abs", "../esc", "a/./b", "a\\b", "a\x00b"]
    bad_tgts = ["/workspace", "/mnt", "/etc/passwd", "/workspace/../etc", "/workspace/a/"]
    dup = [_vol("dup", mount_path="/workspace/a"), _vol("dup", mount_path="/workspace/b")]
    ovlp = [_vol("a", mount_path="/workspace/d"), _vol("b", mount_path="/workspace/d/sub")]
    conf = [
        _vol("a", sub_path="Data/sub", mount_path="/workspace/a", read_only=False),
        _vol("b", sub_path="data", mount_path="/workspace/b", read_only=True),
    ]
    too_many = [_vol(f"v{i}", mount_path=f"/workspace/v{i}") for i in range(33)]
    cases = [
        ([host], {}, "retained PVC"),
        ([oss], {}, "retained PVC"),
        ([_vol(createIfNotExists=True)], {}, "createIfNotExists"),
        ([no_flag], {}, "createIfNotExists"),
        ([_vol(deleteOnSandboxTermination=True)], {}, "deleteOnSandboxTermination"),
        ([_vol(storage="1Gi")], {}, "provisioning hints"),
        ([_vol(read_only=None)], {}, "explicit boolean readOnly"),
        *([([_vol(sub_path=s)], {}, "subPath") for s in bad_subs]),
        *([([_vol(mount_path=m)], {}, "mountPath") for m in bad_tgts]),
        (dup, {}, "duplicate"),
        (ovlp, {}, "overlapping"),
        (conf, {}, "conflicting"),
        (too_many, {}, "at most 32"),
        ([_vol()], idle, "idlePolicy"),
    ]
    for vols, extra, match in cases:
        with pytest.raises(ValueError, match=match):
            validate_workspace_volumes(_req(vols, **extra))


def test_workspace_input_and_mapping_rules():
    by_claim = {"ro-pvc": WorkspaceSource("", True)}
    ro_src = WorkspaceSources(compute_source_revision(by_claim), by_claim)
    pending = PendingWorkspaceSources(ro_src)
    with pytest.raises(ValueError, match="not mounted"):
        workspace_input(_req([_vol(claim="unknown", read_only=True)]), pending)
    with pytest.raises(ValueError, match="read-only"):
        workspace_input(_req([_vol(claim="ro-pvc", read_only=False)]), pending)
    ok_req = _req([_vol(claim="ro-pvc", read_only=True)])
    assert workspace_input(ok_req, pending) is WorkspaceServing.PENDING

    img = "oci://reg/tpl@sha256:" + "1" * 64
    kw = {"sandbox_id": "fsb-1", "namespace": NS, "image_ref": img, "entrypoint": ["/bin/app"]}
    created = map_template_create_request(ok_req, **kw, workspace_sources=ro_src)
    assert [b.handler for b in created.action_bindings] == ["egress", "workspace"]
    assert has_workspace({"actionBindings": [{"handler": "workspace", "input": "{}"}]})
    assert not has_workspace({"actionBindings": [{"handler": "egress", "input": "{}"}]})
    with pytest.raises(WorkspaceUnavailableError):
        map_template_create_request(ok_req, **kw, workspace_sources=pending)

    raw_non_tpl = {
        "image": {"uri": "python:3.11"},
        "entrypoint": ["python"],
        "timeout": 600,
        "resourceLimits": {"cpu": "1"},
        "volumes": [_vol()],
    }
    with pytest.raises(UnsupportedFieldError, match="template mode"):
        map_create_request(CreateSandboxRequest.model_validate(raw_non_tpl), "fsb-2", NS)


def test_pod_and_runtime_plan_security_checks():
    pool = _pool_cr()
    sources = trusted_workspace_sources(pool)
    assert sources is not None and serving_workspace_revisions(pool) == (REV_A, RT_A)

    def verify(*pods):
        return verify_ready_workspace_pods(list(pods), pool, REV_A, RT_A, sources)

    good = _fastlet_pod(pool)
    assert verify(good) == PLAN_CM
    assert verify(good, _fastlet_pod(pool, pod_rev=REV_B, draining=True)) == PLAN_CM
    assert is_strict_workspace_runtime_plan(_runtime_plan_cm(pool), pool, PLAN_CM, RT_A)

    # Incompatible mounts, emptyDir swap, or publisher placed at containers[0] -> None (400).
    for bad in (
        _fastlet_pod(pool, mount_ro=True),
        _fastlet_pod(pool, pvc_ro=True),
        _fastlet_pod(pool, pvc_as_emptydir=True),
        _fastlet_pod(pool, swap_containers=True),
    ):
        assert verify(bad) is None

    # Mixed rollout (current + stale Ready non-draining Pod) -> PENDING (503), never cached.
    stale = _fastlet_pod(pool, pod_rev=REV_B)
    assert verify(good, stale) is WorkspaceServing.PENDING
    assert verify(stale, _fastlet_pod(pool, mount_ro=True)) is None
    assert (
        verify(_fastlet_pod(pool, draining=True), _fastlet_pod(pool, ready=False), stale)
        is WorkspaceServing.PENDING
    )

    v1_cm = _runtime_plan_cm(pool, actions_api="sandbox.fast.io/actions/v1")
    assert not is_strict_workspace_runtime_plan(v1_cm, pool, PLAN_CM, RT_A)
    assert not is_strict_workspace_runtime_plan(
        _runtime_plan_cm(pool, immutable=False), pool, PLAN_CM, RT_A
    )
    assert trusted_workspace_sources(_pool_cr(runtime="runc")) is None
    dup_json = '[{"claim":"a","claim":"a","readOnly":false}]'
    assert trusted_workspace_sources(_pool_cr(raw_sources=dup_json)) is None

    # Condition classification: transient/Unknown/non-fatal RuntimeReady -> PENDING; fatal current-gen False -> None.
    infra_ok = _cond("InfraReady", "True")
    pending_pools = [
        _pool_cr(fastlet_rev=None, runtime_rev=None, infra_gen=None),
        _pool_cr(generation=3, infra_gen=2),
        _pool_cr(conditions=[_cond("InfraReady", "Unknown")]),
        _pool_cr(conditions=[infra_ok, _cond("RegistryReady", "Unknown")]),
        _pool_cr(conditions=[infra_ok, _cond("RuntimeReady", "Unknown")]),
        _pool_cr(
            conditions=[infra_ok, _cond("RuntimeReady", "False", reason="RuntimeCapabilityPending")]
        ),
    ]
    assert all(serving_workspace_revisions(p) is WorkspaceServing.PENDING for p in pending_pools)
    fatal_pools = [
        _pool_cr(conditions=[_cond("InfraReady", "False")]),
        _pool_cr(conditions=[infra_ok, _cond("RegistryReady", "False")]),
        _pool_cr(
            conditions=[infra_ok, _cond("RuntimeReady", "False", reason="RuntimeProfileInvalid")]
        ),
    ]
    assert all(serving_workspace_revisions(p) is None for p in fatal_pools)


def test_pool_reader_cache_epoch_fencing_and_missing_plan(monkeypatch):
    pools = {(NS, POOL_NAME): _pool_cr()}
    custom_api, core_api = Mock(spec=kc.CustomObjectsApi), Mock(spec=kc.CoreV1Api)
    custom_api.get_namespaced_custom_object.side_effect = lambda **kw: deepcopy(
        pools[(kw["namespace"], kw["name"])]
    )
    custom_api.list_namespaced_custom_object.side_effect = lambda **kw: {
        "metadata": {"resourceVersion": "10"},
        "items": [deepcopy(pools[(NS, POOL_NAME)])],
    }
    core_api.list_namespaced_pod.return_value = kc.V1PodList(
        items=[_fastlet_pod(pools[(NS, POOL_NAME)])]
    )
    core_api.read_namespaced_config_map.return_value = _runtime_plan_cm(pools[(NS, POOL_NAME)])
    monkeypatch.setattr(WorkloadInformer, "start", lambda self: None)
    with patch.object(K8sClient, "_load_config"):
        k8s = K8sClient(KubernetesRuntimeConfig())
    k8s._custom_objects_api, k8s._core_v1_api = custom_api, core_api
    reader = PoolCRReader(lambda: k8s)
    get_ws = lambda: reader.get(NS, POOL_NAME, include_workspace=True).workspace_sources  # noqa: E731
    cached_ws = lambda: reader.get_cached(NS, POOL_NAME, include_workspace=True)  # noqa: E731

    ws1 = get_ws()
    assert isinstance(ws1, WorkspaceSources)
    assert (
        custom_api.get_namespaced_custom_object.call_count,
        core_api.list_namespaced_pod.call_count,
        core_api.read_namespaced_config_map.call_count,
    ) == (1, 1, 1)

    informer = k8s._lookup_informer("sandbox.fast.io", "v1alpha2", "sandboxpools", NS)
    assert informer is not None and informer._full_resync()
    snap2 = cached_ws()
    assert (
        snap2 is not None
        and snap2.workspace_sources == ws1
        and core_api.list_namespaced_pod.call_count == 1
    )

    # Disappeared plan ConfigMap -> PendingWorkspaceSources (503); incompatible actions/v1 plan -> None (400).
    reader.invalidate_workspace_cache(NS, POOL_NAME)
    core_api.read_namespaced_config_map.return_value = None
    assert isinstance(get_ws(), PendingWorkspaceSources) and cached_ws() is None
    v1_cm = _runtime_plan_cm(pools[(NS, POOL_NAME)], actions_api="sandbox.fast.io/actions/v1")
    core_api.read_namespaced_config_map.return_value = v1_cm
    assert get_ws() is None

    # Stale gen-2 invalidated mid-flight (during get_custom_object or list_pods) -> 503 & not cached.
    core_api.read_namespaced_config_map.return_value = _runtime_plan_cm(pools[(NS, POOL_NAME)])
    orig_get_cr = k8s.get_custom_object

    def get_cr_then_invalidate(*args):
        reader.invalidate_workspace_cache(NS, POOL_NAME)
        return orig_get_cr(*args)

    monkeypatch.setattr(k8s, "get_custom_object", get_cr_then_invalidate)
    assert isinstance(get_ws(), PendingWorkspaceSources) and cached_ws() is None
    monkeypatch.setattr(k8s, "get_custom_object", orig_get_cr)

    # Stale UID-1 seeing replacement UID-2 Pods (plan_name=None) -> 503 & UID-2 stays cached.
    new_src = [{"claim": "new-store", "readOnly": True}]
    uid2_pool = _pool_cr(
        uid="pool-uid-2",
        generation=1,
        infra_gen=1,
        fastlet_rev=REV_B,
        runtime_rev=RT_B,
        sources=new_src,
    )
    uid2_pods = kc.V1PodList(
        items=[_fastlet_pod(uid2_pool, pod_rev=REV_B, runtime_rev=RT_B, sources=new_src)]
    )

    def list_while_uid2_commits(**_kw):
        core_api.list_namespaced_pod.side_effect = None
        pools[(NS, POOL_NAME)] = uid2_pool
        informer._handle_event({"type": "MODIFIED", "object": deepcopy(uid2_pool)})
        core_api.list_namespaced_pod.return_value = uid2_pods
        core_api.read_namespaced_config_map.return_value = _runtime_plan_cm(
            uid2_pool, runtime_rev=RT_B
        )
        assert isinstance(get_ws(), WorkspaceSources)
        return uid2_pods

    core_api.list_namespaced_pod.side_effect = list_while_uid2_commits
    stale_ws = get_ws()
    assert isinstance(stale_ws, PendingWorkspaceSources)
    assert (
        workspace_input(_req([_vol(claim="new-store", read_only=True)]), stale_ws)
        is WorkspaceServing.PENDING
    )
    snap3 = cached_ws()
    assert snap3 is not None and isinstance(snap3.workspace_sources, WorkspaceSources)
    assert snap3.workspace_sources.by_claim["new-store"].read_only is True


@pytest.fixture
def ws_http(monkeypatch):
    fake = _FakeFastPathService()
    pool = _pool_cr()
    fake.pools[(NS, POOL_NAME)] = pool
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    pb2_grpc.add_FastPathServiceServicer_to_server(fake, server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()

    srv = ServerConfig(host="0.0.0.0", port=8080, api_key="x", max_sandbox_timeout_seconds=7200)
    k8s_cfg = KubernetesRuntimeConfig(namespace=NS, fastpath_resource_pool=POOL_NAME)
    config = AppConfig(
        server=srv,
        runtime=RuntimeConfig(type="kubernetes", execd_image="execd:latest"),
        kubernetes=k8s_cfg,
    )
    fastpath = FastPathClient(endpoint=f"127.0.0.1:{port}", auth_enabled=False)
    monkeypatch.setattr(WorkloadInformer, "start", lambda self: None)
    with patch.object(K8sClient, "_load_config"):
        k8s = K8sClient(KubernetesRuntimeConfig())
    custom_api, core_api = Mock(spec=kc.CustomObjectsApi), Mock(spec=kc.CoreV1Api)

    def get_cr(**kw):
        store = fake.pools if kw["plural"] == "sandboxpools" else fake.crs
        obj = store.get((kw["namespace"], kw["name"]))
        if obj is None:
            raise kc.ApiException(status=404)
        return deepcopy(obj)

    custom_api.get_namespaced_custom_object.side_effect = get_cr
    custom_api.list_namespaced_custom_object.side_effect = lambda **kw: {
        "metadata": {"resourceVersion": "10"},
        "items": [deepcopy(v) for (ns, _), v in fake.pools.items() if ns == kw["namespace"]],
    }
    core_api.list_namespaced_pod.return_value = kc.V1PodList(items=[_fastlet_pod(pool)])
    core_api.read_namespaced_config_map.return_value = _runtime_plan_cm(pool)
    k8s._custom_objects_api, k8s._core_v1_api = custom_api, core_api

    template = Mock()
    template.resolve_template_artifact.return_value = (
        "oci://reg/tpl@sha256:" + "1" * 64,
        ["/opt/opensandbox/execd", "workspace-init", "--", "/bin/app"],
        {"cpu": "1", "memory": "512Mi"},
    )
    service = FastSandboxService(
        config, fastpath_client=fastpath, k8s_client=k8s, template_service=template
    )
    monkeypatch.setattr(lifecycle, "sandbox_service", service)
    app = FastAPI()
    app.include_router(lifecycle.router, prefix="/v1")
    try:
        with TestClient(app) as client:
            yield client, fake, service, core_api, k8s
    finally:
        service.close()
        server.stop(None)


def test_http_workspace_create_cache_status_codes_and_pause_409(ws_http):
    client, fake, service, core_api, k8s = ws_http
    body = {"templateId": "tpl-1", "timeout": 600, "volumes": [_vol()]}
    post = lambda payload: client.post("/v1/sandboxes", json=payload).status_code  # noqa: E731

    r1 = client.post("/v1/sandboxes", json=body)
    assert r1.status_code == 202, r1.text
    sbx_id = r1.json()["id"]
    bindings = {b.handler: b.input for b in fake.last_create.action_bindings}
    assert set(bindings) == {"egress", "workspace"}
    plan = json.loads(bindings["workspace"])
    expected_rev = compute_source_revision({"project-store": WorkspaceSource("", False)})
    expected_mnt = {
        "claim": "project-store",
        "subPath": "runs/job-1",
        "mountPath": "/workspace/data",
        "readOnly": False,
    }
    assert plan == {"sourceRevision": expected_rev, "mounts": [expected_mnt]}
    assert core_api.list_namespaced_pod.call_count == 1

    # Steady-state create hits revision-scoped cache -> 0 extra K8s API round trips.
    informer = k8s._lookup_informer("sandbox.fast.io", "v1alpha2", "sandboxpools", NS)
    assert informer is not None and informer._full_resync()
    assert post(body) == 202
    assert (
        core_api.list_namespaced_pod.call_count == 1
        and core_api.read_namespaced_config_map.call_count == 1
    )

    # Non-workspace template create does not touch Pods/ConfigMaps; pause/resume -> 409.
    assert post({"templateId": "tpl-1", "timeout": 600}) == 202
    assert [b.handler for b in fake.last_create.action_bindings] == ["egress"]
    assert client.post(f"/v1/sandboxes/{sbx_id}/pause").status_code == 409
    assert client.post(f"/v1/sandboxes/{sbx_id}/resume").status_code == 409

    # Invalid volume / unlisted PVC / bad poolRef / non-template -> 400; ghost pool -> 404.
    assert post({**body, "volumes": [_vol(claim="missing")]}) == 400
    assert post({**body, "volumes": [_vol(sub_path="../bad")]}) == 400
    assert post({**body, "extensions": {"poolRef": "bad,sel"}}) == 400
    non_tpl = {
        "image": {"uri": "python:3.11"},
        "entrypoint": ["python"],
        "timeout": 600,
        "resourceLimits": {"cpu": "1"},
        "volumes": [_vol()],
    }
    assert post(non_tpl) == 400
    assert post({**body, "extensions": {"poolRef": "ghost"}}) == 404

    # Server SA 403 RBAC gap on SandboxPool -> 503 (fail-closed, no FastPath fallback).
    orig_get = k8s._custom_objects_api.get_namespaced_custom_object.side_effect
    k8s._custom_objects_api.get_namespaced_custom_object.side_effect = kc.ApiException(status=403)
    assert post({**body, "extensions": {"poolRef": "rbac-pool"}}) == 503
    k8s._custom_objects_api.get_namespaced_custom_object.side_effect = orig_get

    # Transiently unready Pool (0 Ready Pods) -> 503; capacity exhausted -> 429.
    service._pool_reader.invalidate_workspace_cache(NS, POOL_NAME)
    core_api.list_namespaced_pod.return_value = kc.V1PodList(items=[])
    assert post(body) == 503

    core_api.list_namespaced_pod.return_value = kc.V1PodList(
        items=[_fastlet_pod(fake.pools[(NS, POOL_NAME)])]
    )
    fake.reject_create_with = grpc.StatusCode.RESOURCE_EXHAUSTED
    r429 = client.post("/v1/sandboxes", json=body)
    assert r429.status_code == 429 and r429.headers.get("Retry-After") == "1"
