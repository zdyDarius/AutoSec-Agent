"""Docker 沙箱适配器：复用 dataAgent `app/sandbox`。

- 任务 = 容器 = 命名卷：`user_id=task.sandbox_seq`、`conversation_id=task.id`；
- 源码目录以 `:ro` 挂到 `/workspace`（扩展点 ①）；
- 容器规格摘要纳入只读挂载与网络模式，变更时自动重建；
- 无 Redis 时注入内存版 Ownership，单进程开发可用。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import posixpath
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from threading import RLock
from typing import Generator

from autosec.config import settings
from autosec.services.sandbox.base import (
    CommandResult,
    HttpResult,
    SandboxError,
    ServiceHandle,
    ServiceStartError,
)

_LOCK = RLock()


class MemorySandboxOwnership:
    """单进程 Ownership 降级实现（无 Redis 的开发环境）。"""

    def __init__(self) -> None:
        self._activity: dict[int, float] = {}
        self._deleted: set[tuple[int, str]] = set()
        self._runtime = False

    def start_runtime(self) -> None:
        self._runtime = True

    @contextmanager
    def release_runtime(self) -> Generator[bool]:
        self._runtime = False
        yield True

    @contextmanager
    def capacity(self) -> Generator[None]:
        with _LOCK:
            yield

    @contextmanager
    def user_mutation(self, user_id: int) -> Generator[None]:
        with _LOCK:
            yield

    def assert_available(self, user_id: int, conversation_id=None) -> None:
        if conversation_id is not None and (user_id, str(conversation_id)) in self._deleted:
            raise RuntimeError("沙箱已被标记删除")

    def mark_conversation_deleted(self, user_id: int, conversation_id) -> None:
        self._deleted.add((user_id, str(conversation_id)))

    @contextmanager
    def operation(self, user_id: int, conversation_id) -> Generator[None]:
        yield

    @contextmanager
    def conversation_maintenance(self, user_id: int, conversation_id) -> Generator[None]:
        with _LOCK:
            yield

    @contextmanager
    def user_maintenance(self, user_id: int) -> Generator[None]:
        with _LOCK:
            yield

    def touch(self, user_id: int, activity_at: float) -> None:
        self._activity[user_id] = activity_at

    def last_activity(self, user_id: int) -> float:
        return self._activity.get(user_id, 0.0)

    def is_user_active(self, user_id: int) -> bool:
        return False

    def close(self) -> None:
        return None


def _ensure_dataagent_path() -> None:
    root = settings.dataagent_root
    if not root or not (Path(root) / "app" / "sandbox").is_dir():
        raise SandboxError(
            "未找到 dataAgent 源码目录，请设置 AUTOSEC_DATAAGENT_ROOT 指向含 app/sandbox 的仓库"
        )
    if root not in sys.path:
        sys.path.insert(0, root)


def _load_sandbox_modules():
    _ensure_dataagent_path()
    # 配置在导入 app.shared.config 时读取，先注入命名空间、Docker 与 Redis 地址
    os.environ.setdefault(
        "SANDBOX_REDIS_URL",
        settings.effective_sandbox_redis_url or "redis://127.0.0.1:6379/3",
    )
    if settings.docker_host:
        os.environ["SANDBOX_DOCKER_HOST"] = settings.docker_host
    from app.sandbox import DockerSandboxManager, constants  # noqa: PLC0415

    constants.DEPLOYMENT_NAMESPACE = settings.sandbox_namespace
    constants.IMAGE = settings.sandbox_image
    return DockerSandboxManager, constants


def _build_manager_class():
    DockerSandboxManager, _constants = _load_sandbox_modules()

    class AutoSecSandboxManager(DockerSandboxManager):
        """在 dataAgent 管理器上补两处扩展：只读源码挂载 + 规格摘要。"""

        def __init__(
            self,
            *,
            ownership,
            source_path: Path,
            network_mode: str = "none",
        ) -> None:
            super().__init__(ownership=ownership)
            self._autosec_source_path = Path(source_path)
            self._autosec_network_mode = network_mode

        def _runtime_container_spec(self):  # type: ignore[override]
            spec = super()._runtime_container_spec()
            spec["network_mode"] = self._autosec_network_mode
            return spec

        def _container_spec_digest(self, image_id: str) -> str:  # type: ignore[override]
            payload = {
                "base": super()._container_spec_digest(image_id),
                "readonly_mount": {
                    "source": str(self._autosec_source_path),
                    "target": "/workspace",
                    "mode": "ro",
                },
                "network_mode": self._autosec_network_mode,
            }
            return hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode()
            ).hexdigest()

        def _create_container(self, user_id: int):  # type: ignore[override]
            client = self._get_client()
            volume = self._get_or_create_volume(user_id)
            if self._container_spec is None:
                raise RuntimeError("Docker 沙箱容器配置不可用")
            source = str(self._autosec_source_path)
            container = client.containers.create(
                _constants.IMAGE,
                name=self._container_name(user_id),
                volumes={
                    volume.name: {"bind": "/data", "mode": "rw"},
                    source: {"bind": "/workspace", "mode": "ro"},
                },
                labels={
                    **self._resource_labels(user_id),
                    "dataagent.sandbox.spec": self._container_spec,
                },
                **self._runtime_container_spec(),
            )
            return container

    return AutoSecSandboxManager


_PROBE_SCRIPT = r"""
import sys, json, base64, urllib.request, urllib.error
method = sys.argv[1]
url = sys.argv[2]
headers = json.loads(base64.b64decode(sys.argv[3]).decode()) if sys.argv[3] else {}
body = base64.b64decode(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] else None
req = urllib.request.Request(url, data=body, headers=headers, method=method)
try:
    resp = urllib.request.urlopen(req, timeout=20)
except urllib.error.HTTPError as exc:
    resp = exc
except Exception as exc:
    print("__ERROR__" + repr(exc))
    sys.exit(1)
try:
    status = resp.status
    pairs = list(resp.headers.items())
    text = resp.read().decode("utf-8", "replace")
except Exception as exc:
    print("__ERROR__" + repr(exc))
    sys.exit(1)
print("__STATUS__" + str(status))
print("__HEADERS__" + json.dumps(pairs, ensure_ascii=False))
print("__BODY__")
print(text, end="")
"""

_PORT_SCRIPT = r"""
import socket, sys
sock = socket.socket()
sock.settimeout(2)
sock.connect(("127.0.0.1", int(sys.argv[1])))
sock.close()
print("ok")
"""


class DockerSandboxSession:
    def __init__(
        self,
        task_id: uuid.UUID | str,
        sandbox_seq: int,
        source_host_path: Path,
        network_mode: str = "none",
    ) -> None:
        self.task_id = str(task_id)
        self.sandbox_seq = int(sandbox_seq)
        self.local_source_path = Path(source_host_path).resolve()
        self.source_host_path = settings.docker_mount_source(self.local_source_path)
        self.network_mode = network_mode
        self.workspace = Path("/data") / self.task_id
        self.app_run_in_container = f"/data/{self.task_id}/app_run"
        self._manager = None
        self._backend = None
        self._started = False
        self._services: list[ServiceHandle] = []

    async def _sync_remote_source(self) -> None:
        """ssh 远程 Docker 时，把源码同步到 daemon 所在宿主机，供 :ro bind mount 使用。"""
        if not settings.remote_docker:
            return
        target = settings.ssh_target
        remote = str(self.source_host_path)
        parent = posixpath.dirname(remote)
        rsync = shutil.which("rsync")
        if not rsync:
            raise SandboxError("远程 Docker 需要本机安装 rsync 以同步源码")

        def _run() -> None:
            subprocess.run(
                ["ssh", "-o", "BatchMode=yes", target, f"mkdir -p {shlex.quote(parent)}"],
                check=True,
                capture_output=True,
                timeout=30,
            )
            subprocess.run(
                [
                    rsync,
                    "-a",
                    "--delete",
                    "-e",
                    "ssh -o BatchMode=yes",
                    f"{self.local_source_path}/",
                    f"{target}:{remote}/",
                ],
                check=True,
                capture_output=True,
                timeout=180,
            )

        try:
            await asyncio.to_thread(_run)
        except subprocess.CalledProcessError as exc:
            raise SandboxError(
                f"同步源码到远程 Docker 失败: {(exc.stderr or b'').decode(errors='replace')[-800:]}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxError("同步源码到远程 Docker 超时") from exc

    async def initialize(self) -> None:
        if self._started:
            return
        await self._sync_remote_source()
        manager_cls = _build_manager_class()
        ownership = MemorySandboxOwnership()
        if settings.redis_url:
            try:
                from app.sandbox.ownership import RedisSandboxOwnership  # noqa: PLC0415

                ownership = RedisSandboxOwnership()
            except Exception:
                ownership = MemorySandboxOwnership()
        self._manager = manager_cls(
            ownership=ownership,
            source_path=self.source_host_path,
            network_mode=self.network_mode,
        )
        try:
            await self._manager.init(start_cleanup=False)
            self._backend = await self._manager.get_backend(
                self.sandbox_seq, uuid.UUID(self.task_id)
            )
        except BaseException:
            await self.cleanup()
            raise
        self._started = True

    async def execute(
        self, command: str, timeout: int = 60, cwd: str | None = None
    ) -> CommandResult:
        await self.initialize()
        assert self._backend is not None
        if cwd:
            command = f"cd {shlex.quote(cwd)} && {command}"
        started = time.monotonic()
        result = await self._backend.aexecute(command, timeout=timeout)
        return CommandResult(
            exit_code=result.exit_code,
            output=result.output or "",
            timed_out=False,
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    async def prepare_runtime(self) -> str:
        await self.initialize()
        command = (
            f"rm -rf {shlex.quote(self.app_run_in_container)} && "
            f"mkdir -p {shlex.quote(self.app_run_in_container)} {shlex.quote('/data/' + self.task_id + '/logs')} && "
            "cp -a /workspace/. " + shlex.quote(self.app_run_in_container) + "/"
        )
        result = await self.execute(command, timeout=60)
        if result.exit_code not in (0, None):
            raise SandboxError(f"复制源码到运行目录失败: {result.output[-2000:]}")
        return self.app_run_in_container

    async def start_service(self, command: str, port: int) -> ServiceHandle:
        await self.initialize()
        log_path = f"/data/{self.task_id}/logs/app-{port}.log"
        inner = (
            f"cd {shlex.quote(self.app_run_in_container)} && "
            f"export PORT={port} SERVER_PORT={port} && "
            f"setsid sh -lc {shlex.quote(command)} > {shlex.quote(log_path)} 2>&1 < /dev/null & echo $!"
        )
        result = await self.execute(inner, timeout=60)
        pid = None
        for line in reversed(result.output.strip().splitlines()):
            if line.strip().isdigit():
                pid = int(line.strip())
                break
        handle = ServiceHandle(
            task_id=self.task_id,
            port=port,
            command=command,
            log_path=log_path,
            pid=pid,
        )
        self._services.append(handle)
        if not await self.wait_port(port, timeout=60):
            log = await self.service_log(handle)
            await self.stop_service(handle)
            raise ServiceStartError(
                f"目标服务未在 60 秒内监听端口 {port}。启动命令: {command}\n"
                f"容器内日志:\n{log[-4000:]}"
            )
        return handle

    async def wait_port(self, port: int, timeout: int = 60) -> bool:
        deadline = time.monotonic() + timeout
        encoded = base64.b64encode(_PORT_SCRIPT.encode()).decode()
        command = (
            f"python3 -c {shlex.quote(f'import base64;exec(base64.b64decode({encoded!r}).decode())')} "
            f"{port}"
        )
        while time.monotonic() < deadline:
            result = await self.execute(command, timeout=10)
            if "ok" in result.output:
                return True
            await asyncio.sleep(1)
        return False

    async def http_request(
        self,
        method: str,
        path: str,
        port: int,
        headers: dict[str, str] | None = None,
        body: str | None = None,
    ) -> HttpResult:
        await self.initialize()
        url = f"http://127.0.0.1:{port}{path}"
        headers_b64 = base64.b64encode(
            json.dumps(headers or {}, ensure_ascii=False).encode()
        ).decode()
        body_b64 = base64.b64encode(body.encode()).decode() if body is not None else ""
        script_b64 = base64.b64encode(_PROBE_SCRIPT.encode()).decode()
        code = f"import base64;exec(base64.b64decode({script_b64!r}).decode())"
        command = (
            f"python3 -c {shlex.quote(code)} {shlex.quote(method.upper())} "
            f"{shlex.quote(url)} {shlex.quote(headers_b64)} {shlex.quote(body_b64)}"
        )
        started = time.monotonic()
        result = await self.execute(command, timeout=45)
        elapsed = int((time.monotonic() - started) * 1000)
        raw = result.output or ""
        if "__ERROR__" in raw and "__STATUS__" not in raw:
            raise SandboxError(f"容器内 HTTP 探针失败: {raw[-500:]}")
        status = 0
        response_headers: dict[str, str] = {}
        body_text = ""
        for line in raw.splitlines():
            if line.startswith("__STATUS__"):
                try:
                    status = int(line[len("__STATUS__") :].strip())
                except ValueError:
                    status = 0
            elif line.startswith("__HEADERS__"):
                try:
                    pairs = json.loads(line[len("__HEADERS__") :])
                    response_headers = {str(k): str(v) for k, v in pairs}
                except json.JSONDecodeError:
                    response_headers = {}
        marker = "__BODY__\n"
        if marker in raw:
            body_text = raw.split(marker, 1)[1]
        header_block = "\r\n".join(f"{k}: {v}" for k, v in response_headers.items())
        raw_response = f"HTTP/1.1 {status} OK\r\n{header_block}\r\n\r\n{body_text}"
        request_header_text = "\r\n".join(f"{k}: {v}" for k, v in (headers or {}).items())
        return HttpResult(
            status_code=status,
            raw_request=(
                f"{method.upper()} {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n{request_header_text}\r\n\r\n{body or ''}"
            ),
            raw_response=raw_response[:20000],
            body=body_text[:50000],
            headers=response_headers,
            elapsed_ms=elapsed,
        )

    async def service_log(self, handle: ServiceHandle, max_bytes: int = 30000) -> str:
        result = await self.execute(
            f"tail -c {max_bytes} {shlex.quote(handle.log_path)} 2>/dev/null || true",
            timeout=20,
        )
        return result.output

    async def stop_service(self, handle: ServiceHandle) -> None:
        if handle.pid:
            await self.execute(
                f"kill -KILL -{int(handle.pid)} 2>/dev/null || kill -KILL {int(handle.pid)} 2>/dev/null || true",
                timeout=10,
            )

    async def write_text(self, relative_path: str, content: str) -> str:
        await self.initialize()
        assert self._backend is not None
        target = f"{self.workspace}/{relative_path}"
        result = await self._backend.awrite(target, content)
        if getattr(result, "error", None):
            raise SandboxError(str(result.error))
        return target

    async def read_text(self, relative_path: str) -> str:
        await self.initialize()
        assert self._backend is not None
        result = await self._backend.aread(f"{self.workspace}/{relative_path}")
        return getattr(result, "content", "") or ""

    async def cleanup(self) -> None:
        for handle in list(self._services):
            await self.stop_service(handle)
        self._services.clear()
        if self._manager is not None:
            try:
                await self._manager.delete_conversation(
                    self.sandbox_seq, uuid.UUID(self.task_id)
                )
            except Exception:
                pass
            try:
                client = self._manager._get_client()  # noqa: SLF001
                name = f"dataagent-{settings.sandbox_namespace}-sandbox-user-{self.sandbox_seq}"
                client.containers.get(name).remove(force=True)
                client.volumes.get(f"{name}-data").remove(force=True)
            except Exception:
                pass
            try:
                await self._manager.close()
            except Exception:
                pass
