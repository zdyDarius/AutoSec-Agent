"""任务详情、实时日志流、终止与漏洞/攻击链查询。"""

from __future__ import annotations

import asyncio
import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from autosec.config import settings
from autosec.deps import get_current_user, get_db, require_roles
from autosec.models import (
    AssessmentTask,
    AttackChain,
    Project,
    TaskLog,
    User,
    Vulnerability,
)
from autosec.schemas import (
    AttackChainOut,
    StopTaskResult,
    TaskOut,
    VulnerabilityOut,
)
from autosec.services.runner import stop_local
from autosec.services.task_logs import bus, fetch_logs_after, sse_payload

router = APIRouter(prefix="/tasks", tags=["tasks"])
STOP_ROLES = ("security_engineer", "admin")


async def _get_task_or_404(session: AsyncSession, task_id: uuid.UUID) -> AssessmentTask:
    task = await session.get(AssessmentTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    return task


@router.get("/{task_id}")
async def get_task(
    task_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> dict:
    task = await _get_task_or_404(session, task_id)
    project = await session.get(Project, task.project_id) if task.project_id else None
    vulns = list(
        (
            await session.execute(
                select(Vulnerability).where(Vulnerability.task_id == task.id)
            )
        ).scalars()
    )
    stage_rows = (
        await session.execute(
            select(
                TaskLog.stage,
                func.min(TaskLog.created_at),
                func.max(TaskLog.created_at),
                func.count(TaskLog.id),
            )
            .where(TaskLog.task_id == task.id)
            .group_by(TaskLog.stage)
        )
    ).all()
    latest_metric = (
        await session.execute(
            select(TaskLog)
            .where(TaskLog.task_id == task.id, TaskLog.metrics.is_not(None))
            .order_by(TaskLog.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    stages = []
    for stage, first_at, last_at, count in stage_rows:
        duration = int((last_at - first_at).total_seconds() * 1000) if first_at and last_at else 0
        stages.append(
            {
                "stage": stage,
                "first_at": first_at,
                "last_at": last_at,
                "duration_ms": duration,
                "log_count": count,
            }
        )
    order = ["recon", "code_audit", "poc_verify", "exploit_chain", "report_gen"]
    stages.sort(key=lambda item: order.index(item["stage"]) if item["stage"] in order else 99)
    return {
        "task": TaskOut.model_validate(task).model_dump(),
        "project": {
            "id": str(project.id) if project else None,
            "name": project.name if project else None,
            "tech_stack": project.tech_stack if project else {},
            "total_lines": project.total_lines if project else 0,
        },
        "stages": stages,
        "metrics": latest_metric.metrics if latest_metric else {},
        "vulnerability_counts": {
            "total": len(vulns),
            "verified": sum(1 for v in vulns if v.verify_status == "Verified"),
            "critical": sum(1 for v in vulns if v.severity == "critical"),
            "high": sum(1 for v in vulns if v.severity == "high"),
            "medium": sum(1 for v in vulns if v.severity == "medium"),
            "low": sum(1 for v in vulns if v.severity == "low"),
        },
    }


@router.get("/{task_id}/stream")
async def stream_task_logs(
    task_id: uuid.UUID,
    request: Request,
    last_event_id: int | None = Query(None, alias="last_event_id"),
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> StreamingResponse:
    task = await _get_task_or_404(session, task_id)
    header_last = request.headers.get("last-event-id")
    try:
        cursor = int(header_last) if header_last else int(last_event_id or 0)
    except ValueError:
        cursor = 0

    async def event_generator():
        nonlocal cursor
        from autosec.db import SessionLocal

        yield "retry: 2000\nevent: ready\ndata: {\"task_id\": \"%s\"}\n\n" % task.id
        idle = 0.0
        while True:
            if await request.is_disconnected():
                break
            logs = await fetch_logs_after(task.id, cursor, limit=300)
            for log in logs:
                cursor = log.id
                yield sse_payload(log)
            async with SessionLocal() as live_session:
                current = await live_session.get(AssessmentTask, task.id)
            terminal = current is not None and current.status in (
                "completed",
                "failed",
                "stopped",
            )
            if terminal and not logs:
                # 等待批量日志落库的 500ms 宽限期后做最后一次补读
                await asyncio.sleep(0.6)
                tail = await fetch_logs_after(task.id, cursor, limit=300)
                for log in tail:
                    cursor = log.id
                    yield sse_payload(log)
                yield (
                    "event: done\ndata: "
                    + json.dumps(
                        {
                            "task_id": str(task.id),
                            "status": current.status if current else "unknown",
                        }
                    )
                    + "\n\n"
                )
                break
            changed = await bus.wait(task.id, timeout=0.5)
            if not changed:
                idle += 0.5
                if idle >= 15:
                    idle = 0.0
                    yield ": keep-alive\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("/{task_id}/stop", response_model=StopTaskResult)
async def stop_task(
    task_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_roles(*STOP_ROLES)),
) -> StopTaskResult:
    task = await _get_task_or_404(session, task_id)
    if task.status in ("completed", "failed", "stopped"):
        return StopTaskResult(status=task.status, message="任务已结束，无需终止")
    task.status = "stopped"
    from datetime import datetime, timezone

    task.finished_at = datetime.now(timezone.utc)
    await session.commit()
    if settings.redis_url:
        try:
            import redis.asyncio as redis

            client = redis.from_url(settings.redis_url, decode_responses=True)
            await client.set(f"task:abort:{task.id}", "1", ex=3600)
            await client.aclose()
        except Exception:
            pass
    if settings.execution_mode != "celery":
        try:
            await stop_local(task.id)
        except Exception:
            pass
    else:
        try:
            from autosec.worker import celery_app

            celery_app.control.revoke(str(task.id), terminate=True, signal="SIGTERM")
        except Exception:
            pass
    return StopTaskResult(status="stopped", message="沙箱已销毁")


@router.get("/{task_id}/vulnerabilities", response_model=list[VulnerabilityOut])
async def list_vulnerabilities(
    task_id: uuid.UUID,
    verify_status: str = Query("", description="Verified / Unverified"),
    severity: str = Query(""),
    category: str = Query(""),
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> list[VulnerabilityOut]:
    await _get_task_or_404(session, task_id)
    stmt = select(Vulnerability).where(Vulnerability.task_id == task_id)
    if verify_status:
        stmt = stmt.where(Vulnerability.verify_status == verify_status)
    if severity:
        stmt = stmt.where(Vulnerability.severity == severity)
    if category:
        stmt = stmt.where(Vulnerability.category == category)
    stmt = stmt.order_by(
        Vulnerability.verify_status.desc(), Vulnerability.cvss_score.desc()
    )
    vulns = list((await session.execute(stmt)).scalars())
    return [VulnerabilityOut.model_validate(vuln) for vuln in vulns]


@router.get("/{task_id}/attack-chains", response_model=list[AttackChainOut])
async def list_attack_chains(
    task_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> list[AttackChainOut]:
    await _get_task_or_404(session, task_id)
    chains = list(
        (
            await session.execute(
                select(AttackChain).where(AttackChain.task_id == task_id)
            )
        ).scalars()
    )
    return [AttackChainOut.model_validate(chain) for chain in chains]
