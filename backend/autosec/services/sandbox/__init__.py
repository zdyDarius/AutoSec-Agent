"""沙箱会话工厂。"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path

from autosec.config import settings
from autosec.models import AssessmentTask, Project
from autosec.services.sandbox.base import (
    CommandResult,
    HttpResult,
    SandboxError,
    SandboxSession,
    ServiceHandle,
    ServiceStartError,
)

logger = logging.getLogger(__name__)

__all__ = [
    "SandboxSession",
    "SandboxError",
    "ServiceStartError",
    "CommandResult",
    "HttpResult",
    "ServiceHandle",
    "get_sandbox_session",
    "docker_available",
]


def _docker_daemon_reachable() -> bool:
    try:
        import docker

        if settings.docker_host:
            client = docker.DockerClient(base_url=settings.docker_host, timeout=5)
        else:
            client = docker.from_env(timeout=3)
        client.ping()
        client.close()
        return True
    except Exception:
        return False


def _dataagent_present() -> bool:
    root = settings.dataagent_root
    return bool(root) and (Path(root) / "app" / "sandbox").is_dir()


async def docker_available() -> bool:
    return _dataagent_present() and await asyncio.to_thread(_docker_daemon_reachable)


async def get_sandbox_session(
    task: AssessmentTask, project: Project
) -> SandboxSession:
    mode = settings.sandbox_mode.lower()
    if mode == "docker" or (mode == "auto" and await docker_available()):
        from autosec.services.sandbox.docker import DockerSandboxSession

        session = DockerSandboxSession(
            task_id=task.id,
            sandbox_seq=task.sandbox_seq,
            source_host_path=Path(project.workspace_path),
        )
    else:
        if mode == "docker":
            logger.warning("Docker 沙箱不可用，自动降级为本地沙箱")
        from autosec.services.sandbox.local import LocalSandboxSession

        session = LocalSandboxSession(task.id, Path(project.workspace_path))
    await session.initialize()
    return session
