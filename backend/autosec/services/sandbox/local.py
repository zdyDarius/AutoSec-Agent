"""本地受限子进程沙箱（开发/演示降级路径）。

与 Docker 沙箱对齐三点：一任务一工作区、命令超时与进程组终止、运行日志归档。
不提供内核级隔离，仅用于本机开发；生产必须使用 `AUTOSEC_SANDBOX_MODE=docker`。
"""

from __future__ import annotations

import asyncio
import os
import shutil
import signal
import time
import uuid
from pathlib import Path, PurePosixPath

import httpx

from autosec.config import settings
from autosec.services.sandbox.base import (
    CommandResult,
    HttpResult,
    SandboxError,
    ServiceHandle,
    ServiceStartError,
)

_IGNORE = shutil.ignore_patterns(
    ".git", "node_modules", "target", "__pycache__", ".venv", "venv", "dist", ".idea"
)
_COPY_LINK_DIRS = ("node_modules",)


class LocalSandboxSession:
    def __init__(self, task_id: uuid.UUID | str, source_host_path: Path) -> None:
        self.task_id = str(task_id)
        self.source_host_path = Path(source_host_path).resolve()
        self.root = Path(settings.sandbox_root) / self.task_id
        self.workspace = self.root / "data" / self.task_id
        self.app_run = self.workspace / "app_run"
        self.log_dir = self.workspace / "logs"
        self._started = False
        self._services: list[ServiceHandle] = []

    async def initialize(self) -> None:
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._started = True

    def _env(self) -> dict[str, str]:
        home = self.workspace / ".home"
        tmp = self.workspace / ".tmp"
        cache = self.workspace / ".cache"
        for path in (home, tmp, cache):
            path.mkdir(parents=True, exist_ok=True)
        env = {
            "PATH": os.environ.get(
                "PATH", "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin"
            ),
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "XDG_CACHE_HOME": str(cache),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONUNBUFFERED": "1",
        }
        return env

    async def execute(
        self, command: str, timeout: int = 60, cwd: str | None = None
    ) -> CommandResult:
        if not self._started:
            await self.initialize()
        workdir = Path(cwd) if cwd else self.workspace
        workdir.mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        process = await asyncio.create_subprocess_shell(
            command,
            cwd=str(workdir),
            env=self._env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=True,
        )
        timed_out = False
        try:
            stdout, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            timed_out = True
            _kill_group(process)
            stdout, _ = await process.communicate()
        output = (stdout or b"").decode("utf-8", errors="replace")
        if len(output) > 120_000:
            output = output[:60_000] + "\n...[middle output truncated]...\n" + output[-60_000:]
        return CommandResult(
            exit_code=process.returncode,
            output=output,
            timed_out=timed_out,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    def _copy_source(self) -> None:
        if self.app_run.exists():
            shutil.rmtree(self.app_run)
        self.app_run.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            self.source_host_path,
            self.app_run,
            ignore=_IGNORE,
            symlinks=True,
            dirs_exist_ok=True,
        )
        # 依赖目录不复制，直接软链复用，避免演示工程反复拷贝 node_modules
        for name in _COPY_LINK_DIRS:
            source_dep = self.source_host_path / name
            target_dep = self.app_run / name
            if source_dep.is_dir() and not target_dep.exists():
                try:
                    target_dep.symlink_to(source_dep)
                except OSError:
                    pass

    async def prepare_runtime(self) -> str:
        if not self._started:
            await self.initialize()
        await asyncio.to_thread(self._copy_source)
        return str(self.app_run)

    async def start_service(self, command: str, port: int) -> ServiceHandle:
        if not self.app_run.exists():
            await self.prepare_runtime()
        log_path = self.log_dir / f"app-{port}.log"
        env = self._env()
        env["PORT"] = str(port)
        env["SERVER_PORT"] = str(port)
        log_handle = open(log_path, "ab", buffering=0)
        try:
            process = await asyncio.create_subprocess_shell(
                command,
                cwd=str(self.app_run),
                env=env,
                stdout=log_handle,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
            )
        finally:
            log_handle.close()
        handle = ServiceHandle(
            task_id=self.task_id,
            port=port,
            command=command,
            log_path=str(log_path),
            process=process,
            pid=process.pid,
        )
        self._services.append(handle)
        try:
            ready = await self.wait_port(port, timeout=60)
        except BaseException:
            await self.stop_service(handle)
            raise
        if not ready:
            log = await self.service_log(handle)
            await self.stop_service(handle)
            raise ServiceStartError(
                f"目标服务未在 60 秒内监听端口 {port}。启动命令: {command}\n"
                f"进程输出:\n{log[-4000:]}"
            )
        return handle

    async def wait_port(self, port: int, timeout: int = 60) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", port), timeout=1.0
                )
                writer.close()
                await writer.wait_closed()
                return True
            except (OSError, asyncio.TimeoutError):
                await asyncio.sleep(0.5)
        return False

    async def http_request(
        self,
        method: str,
        path: str,
        port: int,
        headers: dict[str, str] | None = None,
        body: str | None = None,
    ) -> HttpResult:
        url = f"http://127.0.0.1:{port}{path}"
        request_headers = dict(headers or {})
        raw_lines = [f"{method.upper()} {path} HTTP/1.1", f"Host: 127.0.0.1:{port}"]
        raw_lines.extend(f"{key}: {value}" for key, value in request_headers.items())
        if body is not None:
            raw_lines.append(f"Content-Length: {len(body.encode('utf-8'))}")
        raw_request = "\r\n".join(raw_lines) + "\r\n\r\n" + (body or "")
        started = time.monotonic()
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
            response = await client.request(
                method.upper(), url, headers=request_headers, content=body
            )
        elapsed = int((time.monotonic() - started) * 1000)
        raw_response = (
            f"HTTP/1.1 {response.status_code} {response.reason_phrase}\r\n"
            + "\r\n".join(f"{k}: {v}" for k, v in response.headers.items())
            + "\r\n\r\n"
            + response.text
        )
        return HttpResult(
            status_code=response.status_code,
            raw_request=raw_request,
            raw_response=raw_response[:20000],
            body=response.text[:50000],
            headers=dict(response.headers),
            elapsed_ms=elapsed,
        )

    async def service_log(self, handle: ServiceHandle, max_bytes: int = 30000) -> str:
        try:
            data = Path(handle.log_path).read_bytes()
        except OSError:
            return ""
        return data[-max_bytes:].decode("utf-8", errors="replace")

    async def stop_service(self, handle: ServiceHandle) -> None:
        process = handle.process
        if process is not None and process.returncode is None:
            _kill_group(process)
            try:
                await asyncio.wait_for(process.wait(), timeout=10)
            except asyncio.TimeoutError:
                pass

    async def write_text(self, relative_path: str, content: str) -> str:
        target = self._safe_path(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(target.write_text, content, "utf-8")
        return str(target)

    async def read_text(self, relative_path: str) -> str:
        target = self._safe_path(relative_path)
        return await asyncio.to_thread(target.read_text, "utf-8", "replace")

    def _safe_path(self, relative_path: str) -> Path:
        pure = PurePosixPath(relative_path.replace("\\", "/"))
        if pure.is_absolute() or ".." in pure.parts:
            raise SandboxError("非法沙箱路径")
        target = (self.workspace / pure).resolve()
        root = self.workspace.resolve()
        if target != root and root not in target.parents:
            raise SandboxError("沙箱路径越界")
        return target

    async def cleanup(self) -> None:
        for handle in list(self._services):
            await self.stop_service(handle)
        self._services.clear()
        root = Path(settings.sandbox_root) / self.task_id
        if root.exists():
            await asyncio.to_thread(shutil.rmtree, root, True)


def _kill_group(process: asyncio.subprocess.Process) -> None:
    try:
        os.killpg(os.getpgid(process.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            process.kill()
        except ProcessLookupError:
            pass
