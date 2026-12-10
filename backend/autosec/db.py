"""数据库引擎、会话与初始化。"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

from sqlalchemy import event, func, select, text
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from autosec.config import settings
from autosec.models import (
    AssessmentTask,
    Base,
    SystemConfig,
    User,
)
from autosec.security import hash_password

connect_args: dict[str, Any] = {}
if settings.sqlite:
    connect_args = {"check_same_thread": False}

engine = create_async_engine(
    settings.database_url,
    echo=False,
    pool_pre_ping=True,
    connect_args=connect_args,
)

if settings.sqlite:

    @event.listens_for(engine.sync_engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _record):  # pragma: no cover - 驱动回调
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def get_session() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session


DEFAULT_USERS = [
    ("admin", "admin123", "admin"),
    ("engineer", "engineer123", "security_engineer"),
    ("developer", "dev123", "developer"),
]


async def next_sandbox_seq(session: AsyncSession) -> int:
    """分配任务级沙箱租户键（PG 的 IDENTITY 在 SQLite 下退化，这里统一分配）。"""
    result = await session.execute(select(func.coalesce(func.max(AssessmentTask.sandbox_seq), 0)))
    return int(result.scalar_one()) + 1


async def init_db() -> None:
    settings.ensure_dirs()
    async with engine.begin() as conn:
        if settings.database_url.startswith("postgresql"):
            try:
                await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
            except Exception:  # pragma: no cover - 无权限时忽略
                pass
        await conn.run_sync(Base.metadata.create_all)

    async with SessionLocal() as session:
        existing = await session.execute(select(func.count()).select_from(User))
        if int(existing.scalar_one()) == 0:
            for username, password, role in DEFAULT_USERS:
                session.add(
                    User(
                        id=uuid.uuid4(),
                        username=username,
                        password_hash=hash_password(password),
                        role=role,
                    )
                )
        config_count = await session.execute(select(func.count()).select_from(SystemConfig))
        if int(config_count.scalar_one()) == 0:
            session.add(
                SystemConfig(
                    sandbox_images={
                        "java": "dataagent-sandbox-java:latest",
                        "node": "dataagent-sandbox-node:latest",
                        "python": "dataagent-sandbox:latest",
                        "default": settings.sandbox_image,
                    },
                    task_timeout_sec=settings.task_timeout_sec,
                    max_concurrent_tasks=settings.max_concurrent_tasks,
                    llm_provider_config={
                        "base_url": settings.llm_base_url,
                        "model": settings.llm_model,
                        "api_key_configured": settings.llm_available,
                    },
                )
            )
        await session.commit()


async def dispose_db() -> None:
    await engine.dispose()
