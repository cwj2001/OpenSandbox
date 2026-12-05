#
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
#
"""Opt-in E2E test for Firecracker Fast Sandbox PVC subdirectory workspace volumes.

Skipped unless ``OPENSANDBOX_TEST_FSB_WORKSPACE_E2E=1`` is set alongside
``OPENSANDBOX_TEST_FSB_TEMPLATE_ID`` and ``OPENSANDBOX_TEST_FSB_WORKSPACE_CLAIM``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shlex
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta
from uuid import uuid4

import pytest
from opensandbox.config import ConnectionConfig
from opensandbox.exceptions import SandboxApiException
from opensandbox.manager import SandboxManager
from opensandbox.models.execd import RunCommandOpts
from opensandbox.models.sandboxes import PVC, Volume
from opensandbox.sandbox import Sandbox

from .test_fsb_e2e import (
    COLD_READY_TIMEOUT,
    _connection_config,
    _get_sandbox_info,
    _wait_until,
)

logger = logging.getLogger(__name__)
_ENABLE_ENV = "OPENSANDBOX_TEST_FSB_WORKSPACE_E2E"
_ENABLED = os.getenv(_ENABLE_ENV, "").strip().lower() in {"1", "true", "yes"}
_RETRYABLE_CREATE_STATUSES = frozenset({429, 503})

pytestmark = pytest.mark.skipif(
    not _ENABLED,
    reason=f"{_ENABLE_ENV} is not enabled (requires a Firecracker workspace SandboxPool)",
)


@dataclass(frozen=True)
class _WorkspaceEnv:
    template_id: str
    pool_ref: str
    claim: str
    sub_path: str
    mount_path: str


def _env(name: str, default: str = "") -> str:
    return os.getenv(name, "").strip() or default


def _load_workspace_env() -> _WorkspaceEnv:
    template_id = _env("OPENSANDBOX_TEST_FSB_TEMPLATE_ID")
    claim = _env("OPENSANDBOX_TEST_FSB_WORKSPACE_CLAIM")
    if not template_id or not claim:
        pytest.fail(
            "Set OPENSANDBOX_TEST_FSB_TEMPLATE_ID and OPENSANDBOX_TEST_FSB_WORKSPACE_CLAIM "
            f"when {_ENABLE_ENV} is enabled"
        )
    return _WorkspaceEnv(
        template_id=template_id,
        pool_ref=_env(
            "OPENSANDBOX_TEST_FSB_WORKSPACE_POOL_REF", "workspace-firecracker"
        ),
        claim=claim,
        sub_path=_env("OPENSANDBOX_TEST_FSB_WORKSPACE_SUBPATH", "runs/output"),
        mount_path=_env(
            "OPENSANDBOX_TEST_FSB_WORKSPACE_MOUNT_PATH", "/mnt/deliverables"
        ).rstrip("/"),
    )


async def _create_workspace_sandbox(
    config: ConnectionConfig,
    env: _WorkspaceEnv,
    volumes: list[Volume],
    retry_budget: timedelta = timedelta(minutes=2),
    ready_timeout: timedelta = COLD_READY_TIMEOUT,
) -> Sandbox:
    deadline = time.monotonic() + retry_budget.total_seconds()
    for attempt in range(1, 1000):
        try:
            return await Sandbox.create_from_template(
                env.template_id,
                timeout=timedelta(minutes=15),
                ready_timeout=ready_timeout,
                extensions={"poolRef": env.pool_ref},
                volumes=volumes,
                connection_config=config,
            )
        except SandboxApiException as exc:
            if (
                exc.status_code not in _RETRYABLE_CREATE_STATUSES
                or time.monotonic() >= deadline
            ):
                raise
            logger.info(
                "Retrying workspace create after HTTP %s (attempt %d): %s",
                exc.status_code,
                attempt,
                exc,
            )
            await asyncio.sleep(2)
    raise AssertionError("unreachable")


async def _delete_and_wait_gone(
    manager: SandboxManager, sandbox_id: str, *, suppress_errors: bool
) -> None:
    async def _gone() -> bool:
        return await _get_sandbox_info(manager, sandbox_id) is None

    try:
        try:
            await manager.kill_sandbox(sandbox_id)
        except Exception as exc:  # noqa: BLE001
            if not await _gone():
                raise RuntimeError(
                    f"Failed to delete sandbox {sandbox_id}; still exists"
                ) from exc
        await _wait_until(_gone, timedelta(minutes=2), f"sandbox {sandbox_id} deleted")
    except Exception as exc:  # noqa: BLE001
        if suppress_errors:
            logger.warning(
                "Cleanup failed for workspace sandbox %s: %s", sandbox_id, exc
            )
            return
        raise


@asynccontextmanager
async def _workspace_sandbox(
    manager: SandboxManager,
    config: ConnectionConfig,
    env: _WorkspaceEnv,
    volumes: list[Volume],
    retry_budget: timedelta = timedelta(minutes=2),
    ready_timeout: timedelta = COLD_READY_TIMEOUT,
) -> AsyncIterator[Sandbox]:
    sandbox = await _create_workspace_sandbox(
        config, env, volumes, retry_budget, ready_timeout
    )
    body_failed = False
    async with sandbox:
        try:
            yield sandbox
        except BaseException:
            body_failed = True
            raise
        finally:
            await _delete_and_wait_gone(
                manager, sandbox.id, suppress_errors=body_failed
            )


async def _run_sh(sandbox: Sandbox, script: str, *args: str) -> str:
    cmd = shlex.join(["/bin/sh", "-euc", script, "_", *args])
    result = await sandbox.commands.run(
        cmd, opts=RunCommandOpts(timeout=timedelta(seconds=30))
    )
    assert result.error is None, (
        result.error,
        [line.text for line in result.logs.stderr],
    )
    return "".join(line.text for line in result.logs.stdout)


async def _cleanup_sentinel(
    sandbox: Sandbox, sentinel_file: str, sentinel_dir: str, *, strict: bool
) -> bool:
    try:
        await _run_sh(
            sandbox, 'rm -f -- "$1" && rmdir -- "$2"', sentinel_file, sentinel_dir
        )
        return True
    except Exception as exc:  # noqa: BLE001
        if strict:
            raise
        logger.warning("Failed to clean sentinel %s: %s", sentinel_file, exc)
        return False


@pytest.mark.timeout(1200)
async def test_fsb_workspace_pvc_subpath_persistence_and_cleanup() -> None:
    env = _load_workspace_env()
    volumes = [
        Volume(
            name="workspace-rw",
            pvc=PVC(
                claim_name=env.claim,
                create_if_not_exists=False,
                delete_on_sandbox_termination=False,
            ),
            sub_path=env.sub_path,
            mount_path=env.mount_path,
            read_only=False,
        )
    ]
    nonce = uuid4().hex
    sentinel_dir = f"{env.mount_path}/fsb-workspace-e2e-{nonce}"
    sentinel_file = f"{sentinel_dir}/sentinel.txt"
    payload = f"opensandbox-fsb-workspace-e2e:{nonce}"
    sentinel_written = False
    sentinel_cleaned = False
    first_deleted = False

    config = _connection_config().with_transport_if_missing()
    try:
        async with await SandboxManager.create(config) as manager:
            try:
                async with _workspace_sandbox(manager, config, env, volumes) as first:
                    first_id = first.id
                    await _run_sh(
                        first,
                        'mkdir -p "$1" && printf "%s" "$3" > "$2" && sync',
                        sentinel_dir,
                        sentinel_file,
                        payload,
                    )
                    sentinel_written = True
                    try:
                        with pytest.raises(SandboxApiException) as pause_exc:
                            await first.pause()
                        assert pause_exc.value.status_code == 409
                    except BaseException:
                        sentinel_cleaned = await _cleanup_sentinel(
                            first, sentinel_file, sentinel_dir, strict=False
                        )
                        raise
                first_deleted = True

                async with _workspace_sandbox(manager, config, env, volumes) as second:
                    assert second.id != first_id
                    try:
                        assert (
                            await _run_sh(second, 'cat "$1"', sentinel_file) == payload
                        )
                        sentinel_cleaned = await _cleanup_sentinel(
                            second, sentinel_file, sentinel_dir, strict=True
                        )
                    finally:
                        if not sentinel_cleaned:
                            sentinel_cleaned = await _cleanup_sentinel(
                                second, sentinel_file, sentinel_dir, strict=False
                            )
            finally:
                if sentinel_written and not sentinel_cleaned and first_deleted:
                    try:
                        async with _workspace_sandbox(
                            manager,
                            config,
                            env,
                            volumes,
                            timedelta(seconds=30),
                            timedelta(minutes=2),
                        ) as cleanup_sbx:
                            sentinel_cleaned = await _cleanup_sentinel(
                                cleanup_sbx, sentinel_file, sentinel_dir, strict=False
                            )
                    except Exception as exc:  # noqa: BLE001
                        logger.warning(
                            "Best-effort PVC cleanup failed for %s: %s",
                            sentinel_dir,
                            exc,
                        )
                elif sentinel_written and not sentinel_cleaned:
                    logger.warning(
                        "Leaving uncleaned PVC sentinel %s (first sandbox not confirmed deleted)",
                        sentinel_dir,
                    )
    finally:
        await config.close_transport_if_owned()
