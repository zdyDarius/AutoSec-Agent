"""源码包 / 报告 / 补丁 / 证据归档（单库存储）。

≤32MB 走 `inline_bytes`；更大在 PostgreSQL 上走 Large Object 流式读写。
SQLite 仅用于本地开发，大文件同样内联存储。
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import tempfile
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from autosec.config import settings
from autosec.models import ProjectArchive


def _sync_pg_dsn() -> str:
    return (
        settings.database_url.replace("postgresql+asyncpg://", "postgresql://")
        .replace("postgresql+psycopg://", "postgresql://")
    )


def _lo_write_bytes(data: bytes) -> int:
    """把字节写入 PostgreSQL Large Object，返回 oid（同步，在线程池执行）。"""
    import psycopg

    with psycopg.connect(_sync_pg_dsn(), autocommit=False) as conn:
        oid = conn.lo_create(0)
        fd = conn.lo_open(oid, mode=0x00020000)  # INV_WRITE
        try:
            view = memoryview(data)
            for offset in range(0, len(view), 64 * 1024):
                conn.lo_write(fd, view[offset : offset + 64 * 1024].tobytes())
        finally:
            conn.lo_close(fd)
        conn.commit()
        return oid


def _lo_read_chunks(oid: int) -> Iterator[bytes]:
    import psycopg

    with psycopg.connect(_sync_pg_dsn()) as conn:
        fd = conn.lo_open(oid, mode=0x00040000)  # INV_READ
        try:
            while True:
                chunk = conn.lo_read(fd, 64 * 1024)
                if not chunk:
                    break
                yield chunk
        finally:
            conn.lo_close(fd)


def _lo_unlink(oid: int) -> None:
    import psycopg

    with psycopg.connect(_sync_pg_dsn(), autocommit=True) as conn:
        conn.lo_unlink(oid)


async def save_archive(
    session: AsyncSession,
    *,
    data: bytes,
    file_name: str,
    content_type: str,
    kind: str,
    project_id: uuid.UUID | None = None,
    task_id: uuid.UUID | None = None,
) -> ProjectArchive:
    sha = hashlib.sha256(data).hexdigest()
    inline: bytes | None = None
    oid: int | None = None
    if len(data) <= settings.archive_inline_threshold or settings.sqlite:
        inline = data
    else:
        oid = await asyncio.to_thread(_lo_write_bytes, data)
    archive = ProjectArchive(
        project_id=project_id,
        task_id=task_id,
        kind=kind,
        file_name=file_name[:255],
        content_type=content_type,
        byte_size=len(data),
        sha256=sha,
        inline_bytes=inline,
        large_object_oid=oid,
    )
    session.add(archive)
    await session.flush()
    return archive


async def get_archive(
    session: AsyncSession,
    archive_id: uuid.UUID,
) -> Optional[ProjectArchive]:
    return await session.get(ProjectArchive, archive_id)


async def latest_archive(
    session: AsyncSession,
    *,
    project_id: uuid.UUID | None = None,
    task_id: uuid.UUID | None = None,
    kind: str | None = None,
) -> Optional[ProjectArchive]:
    stmt = select(ProjectArchive)
    if project_id is not None:
        stmt = stmt.where(ProjectArchive.project_id == project_id)
    if task_id is not None:
        stmt = stmt.where(ProjectArchive.task_id == task_id)
    if kind is not None:
        stmt = stmt.where(ProjectArchive.kind == kind)
    stmt = stmt.order_by(ProjectArchive.created_at.desc()).limit(1)
    return (await session.execute(stmt)).scalar_one_or_none()


def archive_chunks(archive: ProjectArchive) -> Iterator[bytes]:
    """按 64KB 分块读取归档，避免把 Large Object 整段读入内存。"""
    if archive.inline_bytes is not None:
        data = archive.inline_bytes
        for offset in range(0, len(data), 64 * 1024):
            yield data[offset : offset + 64 * 1024]
        return
    if archive.large_object_oid is not None:
        yield from _lo_read_chunks(archive.large_object_oid)
        return
    raise FileNotFoundError("归档内容不存在")


async def delete_archive(session: AsyncSession, archive: ProjectArchive) -> None:
    oid = archive.large_object_oid
    await session.delete(archive)
    await session.flush()
    if oid is not None:
        await asyncio.to_thread(_lo_unlink, oid)


async def archive_from_path(
    session: AsyncSession,
    path: Path,
    *,
    file_name: str,
    content_type: str,
    kind: str,
    project_id: uuid.UUID | None = None,
    task_id: uuid.UUID | None = None,
) -> ProjectArchive:
    data = await asyncio.to_thread(path.read_bytes)
    return await save_archive(
        session,
        data=data,
        file_name=file_name,
        content_type=content_type,
        kind=kind,
        project_id=project_id,
        task_id=task_id,
    )
