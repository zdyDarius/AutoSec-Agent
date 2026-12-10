"""任务日志：批量落库 + 实时变更通知（Redis Pub/Sub 可选）。"""

from __future__ import annotations

import asyncio
import contextlib
import json
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import psutil
from sqlalchemy import select

from autosec.config import settings
from autosec.db import SessionLocal
from autosec.models import TaskLog

LOG_CHANNEL_PREFIX = "autosec:logs:"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def metrics_snapshot() -> dict[str, float]:
    """当前 Worker 进程的资源占用（与日志消息体中的 metrics 对齐）。"""
    try:
        process = psutil.Process()
        memory_mb = round(process.memory_info().rss / (1024 * 1024), 1)
        return {
            "cpu_percent": round(process.cpu_percent(interval=None), 1),
            "memory_mb": memory_mb,
        }
    except Exception:
        return {"cpu_percent": 0.0, "memory_mb": 0.0}


class RealtimeBus:
    """进程内事件 + 可选 Redis Pub/Sub 跨进程唤醒。

    Redis 只承担“有新日志了”的唤醒信号，历史与正文以 task_logs 表为准。
    """

    def __init__(self) -> None:
        self._events: dict[str, set[asyncio.Event]] = {}
        self._redis = None
        self._listener: asyncio.Task | None = None

    async def start(self) -> None:
        redis_url = settings.effective_sse_redis_url
        if not redis_url or self._listener is not None:
            return
        try:
            import redis.asyncio as redis

            self._redis = redis.from_url(redis_url, decode_responses=True)
            await self._redis.ping()
            self._listener = asyncio.create_task(self._listen())
        except Exception:
            self._redis = None
            self._listener = None

    async def _listen(self) -> None:
        assert self._redis is not None
        pubsub = self._redis.pubsub()
        await pubsub.psubscribe(f"{LOG_CHANNEL_PREFIX}*")
        try:
            async for message in pubsub.listen():
                if message.get("type") != "pmessage":
                    continue
                channel = str(message.get("channel", ""))
                task_id = channel.removeprefix(LOG_CHANNEL_PREFIX)
                self._wake(task_id)
        finally:
            with contextlib.suppress(Exception):
                await pubsub.aclose()

    async def notify(self, task_id: uuid.UUID | str) -> None:
        task_key = str(task_id)
        self._wake(task_key)
        if self._redis is not None:
            with contextlib.suppress(Exception):
                await self._redis.publish(f"{LOG_CHANNEL_PREFIX}{task_key}", "1")

    def _wake(self, task_key: str) -> None:
        for event in self._events.get(task_key, set()):
            event.set()

    async def wait(self, task_id: uuid.UUID | str, timeout: float = 0.5) -> bool:
        task_key = str(task_id)
        event = asyncio.Event()
        listeners = self._events.setdefault(task_key, set())
        listeners.add(event)
        try:
            await asyncio.wait_for(event.wait(), timeout=timeout)
            return True
        except asyncio.TimeoutError:
            return False
        finally:
            listeners.discard(event)
            if not listeners:
                self._events.pop(task_key, None)

    async def close(self) -> None:
        if self._listener is not None:
            self._listener.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._listener
            self._listener = None
        if self._redis is not None:
            with contextlib.suppress(Exception):
                await self._redis.aclose()
            self._redis = None


class TaskLogWriter:
    """每 500ms 或 200 条批量写入，避免一条日志一次 INSERT。"""

    def __init__(self, bus: RealtimeBus) -> None:
        self.bus = bus
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=20000)
        self._task: asyncio.Task | None = None
        self._stop = asyncio.Event()

    def start(self) -> None:
        if self._task is None:
            self._stop.clear()
            self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            await self._task
            self._task = None
        await self.flush()

    def emit(
        self,
        task_id: uuid.UUID | str,
        *,
        stage: str,
        agent: str,
        level: str,
        message: str,
        metrics: dict[str, Any] | None = None,
    ) -> None:
        record = {
            "task_id": task_id if isinstance(task_id, uuid.UUID) else uuid.UUID(str(task_id)),
            "stage": stage,
            "agent": agent,
            "level": level,
            "message": message,
            "metrics": metrics,
            "created_at": utcnow(),
        }
        try:
            self._queue.put_nowait(record)
        except asyncio.QueueFull:
            # 极端情况下丢最旧的一条，保证任务继续推进
            with contextlib.suppress(asyncio.QueueEmpty):
                self._queue.get_nowait()
            with contextlib.suppress(asyncio.QueueFull):
                self._queue.put_nowait(record)
        try:
            asyncio.get_running_loop().create_task(self.bus.notify(record["task_id"]))
        except RuntimeError:
            pass

    async def _run(self) -> None:
        while not self._stop.is_set():
            batch = await self._collect_batch()
            if batch:
                await self._persist(batch)

    async def _collect_batch(self) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []
        try:
            first = await asyncio.wait_for(self._queue.get(), timeout=0.5)
        except asyncio.TimeoutError:
            return batch
        batch.append(first)
        deadline = time.monotonic() + 0.5
        while len(batch) < 200:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                item = await asyncio.wait_for(self._queue.get(), timeout=remaining)
            except asyncio.TimeoutError:
                break
            batch.append(item)
        return batch

    async def _persist(self, batch: list[dict[str, Any]]) -> None:
        if not batch:
            return
        async with SessionLocal() as session:
            for record in batch:
                session.add(TaskLog(**record))
            try:
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    async def flush(self) -> None:
        batch: list[dict[str, Any]] = []
        while not self._queue.empty():
            batch.append(self._queue.get_nowait())
        if batch:
            await self._persist(batch)


async def fetch_logs_after(
    task_id: uuid.UUID, after_id: int, limit: int = 500
) -> list[TaskLog]:
    async with SessionLocal() as session:
        stmt = (
            select(TaskLog)
            .where(TaskLog.task_id == task_id, TaskLog.id > after_id)
            .order_by(TaskLog.id)
            .limit(limit)
        )
        return list((await session.execute(stmt)).scalars())


bus = RealtimeBus()
log_writer = TaskLogWriter(bus)


def log_event(
    task_id: uuid.UUID | str,
    *,
    stage: str,
    agent: str,
    message: str,
    level: str = "INFO",
    metrics: Optional[dict[str, Any]] = None,
) -> None:
    log_writer.emit(
        task_id,
        stage=stage,
        agent=agent,
        level=level,
        message=message,
        metrics=metrics,
    )


def sse_payload(log: TaskLog) -> str:
    created_at = log.created_at or utcnow()
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    body = {
        "id": log.id,
        "timestamp": created_at.isoformat().replace("+00:00", "Z"),
        "stage": log.stage,
        "agent": log.agent,
        "level": log.level,
        "message": log.message,
        "metrics": log.metrics or {},
    }
    return (
        f"id: {log.id}\n"
        f"event: log\n"
        f"data: {json.dumps(body, ensure_ascii=False)}\n\n"
    )
