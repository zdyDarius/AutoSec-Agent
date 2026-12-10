"""AutoSec-Agent 全局配置。

生产环境通过 `AUTOSEC_` 前缀的环境变量覆盖；本地开发缺省使用 SQLite、
进程内任务执行与本地沙箱，保证无 Docker/Redis/PG 时也能跑通演示链路。
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from typing import Any

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[1]
# 本地仓库：BASE_DIR = 仓库根（backend 的上一级）；容器内：BASE_DIR = /app
BASE_DIR = (
    BACKEND_DIR.parent
    if (BACKEND_DIR.parent / "frontend").is_dir()
    or (BACKEND_DIR.parent / "benchmarks").is_dir()
    else BACKEND_DIR
)
VAR_DIR = BASE_DIR / "var"


def _default_dataagent_root() -> str:
    candidates = [
        os.getenv("AUTOSEC_DATAAGENT_ROOT", ""),
        str(BASE_DIR.parent / "dataAgent"),
    ]
    for candidate in candidates:
        if candidate and (Path(candidate) / "app" / "sandbox").is_dir():
            return candidate
    return ""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AUTOSEC_",
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AutoSec-Agent"
    api_prefix: str = "/api/v1"
    debug: bool = False

    # --- HTTP 服务 ---
    host: str = "127.0.0.1"
    port: int = 8000
    reload: bool = False
    workers: int = 1

    # --- 存储 ---
    database_url: str = ""
    redis_url: str = ""
    sse_redis_url: str = ""
    sandbox_redis_url: str = ""
    sqlite_path: str = str(VAR_DIR / "autosec.db")

    # --- 执行 ---
    execution_mode: str = "local"  # local | celery
    orchestrator: str = "langgraph"  # langgraph | sequential
    sandbox_mode: str = "auto"  # auto | docker | local
    dataagent_root: str = Field(default_factory=_default_dataagent_root)
    sandbox_namespace: str = "autosec"
    sandbox_redis_db: int = 3
    work_root: str = str(VAR_DIR)
    project_root: str = str(VAR_DIR / "projects")
    sandbox_root: str = str(VAR_DIR / "sandboxes")
    artifact_root: str = str(VAR_DIR / "artifacts")
    task_timeout_sec: int = 900
    max_concurrent_tasks: int = 3
    max_upload_bytes: int = 500 * 1024 * 1024
    archive_inline_threshold: int = 32 * 1024 * 1024
    git_clone_timeout_sec: int = 120

    # --- 鉴权 ---
    jwt_secret: str = "autosec-dev-secret-change-me-please-use-32-bytes"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 12 * 60
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # --- LLM ---
    llm_base_url: str = "https://tokenhub.tencentmaas.com/v1"
    llm_api_key: str = ""
    llm_model: str = "deepseek-v4.1-flash-1017"
    llm_timeout_sec: float = 90.0
    llm_enabled: bool = True

    # --- 沙箱镜像 ---
    sandbox_image: str = "dataagent-sandbox:latest"
    semgrep_binary: str = ""
    # Docker 守护进程地址：留空为本机；远程示例 ssh://root@your-docker-host
    docker_host: str = ""
    # Docker 部署时，Worker 内看到的 project_root 与 Docker 宿主机路径不同；
    # 设置该值为宿主机上存放 projects 的绝对路径，用于只读 bind mount 翻译。
    docker_project_host_root: str = ""
    # ssh 远程 Docker 时，项目源码同步到远端的主机目录
    remote_project_root: str = "/opt/autosec/projects"

    def model_post_init(self, __context: Any) -> None:  # noqa: D401
        if not self.database_url:
            object.__setattr__(
                self, "database_url", f"sqlite+aiosqlite:///{VAR_DIR / 'autosec.db'}"
            )
        if not self.llm_api_key:
            inherited = os.getenv("DEEPSEEK_API_KEY") or os.getenv("OPENAI_API_KEY") or ""
            if inherited:
                object.__setattr__(self, "llm_api_key", inherited)

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def llm_available(self) -> bool:
        return bool(self.llm_enabled and self.llm_api_key.strip())

    @property
    def sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @staticmethod
    def _with_db(url: str, db: int) -> str:
        if not url:
            return ""
        base, sep, tail = url.rpartition("/")
        if not sep or not tail.isdigit():
            return url
        return f"{base}/{db}"

    @property
    def effective_sse_redis_url(self) -> str:
        return self.sse_redis_url or self._with_db(self.redis_url, 6)

    @property
    def effective_sandbox_redis_url(self) -> str:
        return self.sandbox_redis_url or self._with_db(self.redis_url, 3)

    @property
    def remote_docker(self) -> bool:
        return self.docker_host.startswith("ssh://")

    @property
    def effective_docker_project_host_root(self) -> str:
        if self.docker_project_host_root:
            return self.docker_project_host_root
        if self.remote_docker:
            return self.remote_project_root
        return ""

    @property
    def ssh_target(self) -> str:
        """从 ssh://root@host 中提取 root@host。"""
        if not self.remote_docker:
            return ""
        return self.docker_host.removeprefix("ssh://").rstrip("/")

    def docker_mount_source(self, workspace_path: str | Path) -> Path:
        path = Path(workspace_path)
        host_root = self.effective_docker_project_host_root
        if not host_root:
            return path
        project_root = Path(self.project_root)
        try:
            relative = path.resolve().relative_to(project_root.resolve())
        except ValueError:
            return path
        return Path(host_root) / relative

    def ensure_dirs(self) -> None:
        for path in (
            self.work_root,
            self.project_root,
            self.sandbox_root,
            self.artifact_root,
            str(Path(self.sqlite_path).parent),
        ):
            Path(path).mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_dirs()
    return settings


settings = get_settings()
