"""任务提交与本地执行注册表。"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import select

from autosec.config import settings
from autosec.db import SessionLocal
from autosec.models import AssessmentTask

logger = logging.getLogger(__name__)

_running: dict[str, asyncio.Task] = {}
_local_semaphore: Optional[asyncio.Semaphore] = None


async def execute_assessment(task_id: uuid.UUID | str) -> None:
    """按配置选择 LangGraph 状态机或顺序编排。"""
    if settings.orchestrator == "langgraph":
        try:
            from autosec.services.graph_pipeline import run_assessment_graph
        except ImportError as exc:  # 缺依赖时仍可运行
            logger.warning("LangGraph 不可用，降级顺序编排: %s", exc)
        else:
            await run_assessment_graph(task_id)
            return
    from autosec.services.pipeline import run_assessment

    await run_assessment(task_id)


def _semaphore() -> asyncio.Semaphore:
    global _local_semaphore
    if _local_semaphore is None:
        _local_semaphore = asyncio.Semaphore(max(1, settings.max_concurrent_tasks))
    return _local_semaphore


async def _run_guarded(task_id: str) -> None:
    async with _semaphore():
        await execute_assessment(task_id)


def submit_assessment(task_id: uuid.UUID | str) -> str:
    """本地模式后台执行；Celery 模式投递到队列。"""
    task_id = str(task_id)
    if settings.execution_mode == "celery" and settings.redis_url:
        from autosec.worker import celery_app

        celery_app.send_task(
            "autosec.run_assessment", args=[task_id], task_id=task_id
        )
        return "celery"
    if settings.execution_mode == "celery" and not settings.redis_url:
        logger.warning("AUTOSEC_EXECUTION_MODE=celery 但未配置 Redis，降级为本地执行")
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        asyncio.run(execute_assessment(task_id))
        return "local-sync"
    existing = _running.get(task_id)
    if existing is not None and not existing.done():
        return "local"
    task = loop.create_task(_run_guarded(task_id))
    _running[task_id] = task

    def _cleanup(_task: asyncio.Task) -> None:
        _running.pop(task_id, None)

    task.add_done_callback(_cleanup)
    return "local"


async def stop_local(task_id: uuid.UUID | str) -> bool:
    task = _running.get(str(task_id))
    if task is None or task.done():
        return False
    task.cancel()
    try:
        await asyncio.wait_for(asyncio.shield(task), timeout=15)
    except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
        pass
    return True


async def recover_orphan_tasks() -> int:
    """API/Worker 重启后，把无法继续的 running/created 任务标记为 failed。"""
    async with SessionLocal() as session:
        stmt = select(AssessmentTask).where(AssessmentTask.status.in_(["running", "created"]))
        tasks = list((await session.execute(stmt)).scalars())
        for task in tasks:
            task.status = "failed"
            task.finished_at = datetime.now(timezone.utc)
        if tasks:
            await session.commit()
    return len(tasks)
