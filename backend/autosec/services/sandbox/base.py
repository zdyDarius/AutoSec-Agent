"""沙箱执行抽象。

生产环境复用 dataAgent `app/sandbox`（Docker + 命名卷）；
本地开发使用受限子进程，保持相同的会话/工作区语义，便于无 Docker 演示。
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol


class SandboxError(RuntimeError):
    pass


class ServiceStartError(SandboxError):
    pass


@dataclass
class CommandResult:
    exit_code: int | None
    output: str
    timed_out: bool = False
    duration_ms: int = 0


@dataclass
class ServiceHandle:
    task_id: str
    port: int
    command: str
    log_path: str
    process: object | None = None
    pid: int | None = None
    extra: dict = field(default_factory=dict)


@dataclass
class HttpResult:
    status_code: int
    raw_request: str
    raw_response: str
    body: str
    headers: dict[str, str]
    elapsed_ms: int


class SandboxSession(Protocol):
    task_id: str
    workspace: Path
    source_host_path: Path

    async def initialize(self) -> None: ...

    async def execute(
        self, command: str, timeout: int = 60, cwd: str | None = None
    ) -> CommandResult: ...

    async def prepare_runtime(self) -> str: ...

    async def start_service(self, command: str, port: int) -> ServiceHandle: ...

    async def wait_port(self, port: int, timeout: int = 60) -> bool: ...

    async def http_request(
        self,
        method: str,
        path: str,
        port: int,
        headers: dict[str, str] | None = None,
        body: str | None = None,
    ) -> HttpResult: ...

    async def service_log(self, handle: ServiceHandle, max_bytes: int = 30000) -> str: ...

    async def stop_service(self, handle: ServiceHandle) -> None: ...

    async def write_text(self, relative_path: str, content: str) -> str: ...

    async def read_text(self, relative_path: str) -> str: ...

    async def cleanup(self) -> None: ...
