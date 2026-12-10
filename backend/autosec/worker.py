"""Celery Worker 入口。

启动：`celery -A autosec.worker.celery_app worker --loglevel=INFO --concurrency=2`
"""

from __future__ import annotations

import asyncio

from celery import Celery

from autosec.config import settings

celery_app = Celery(
    "autosec",
    broker=settings.redis_url or "redis://127.0.0.1:6379/5",
    backend=settings.redis_url or "redis://127.0.0.1:6379/5",
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=settings.task_timeout_sec + 300,
    task_soft_time_limit=settings.task_timeout_sec + 240,
    broker_transport_options={"visibility_timeout": 3600},
)


@celery_app.task(name="autosec.run_assessment", bind=True)
def run_assessment_task(self, task_id: str) -> None:
    from autosec.services.runner import execute_assessment

    asyncio.run(execute_assessment(task_id))
