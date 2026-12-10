"""报告查询与多格式导出。"""

from __future__ import annotations

import asyncio
import urllib.parse
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from autosec.deps import get_current_user, get_db, require_roles
from autosec.models import AssessmentTask, Project, User
from autosec.services.reports import collect_report, render_html, render_pdf

router = APIRouter(prefix="/tasks", tags=["reports"])

EXPORT_ROLES = ("security_engineer", "developer", "admin")


async def _task_and_project(
    session: AsyncSession, task_id: uuid.UUID
) -> tuple[AssessmentTask, Project]:
    task = await session.get(AssessmentTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    project = await session.get(Project, task.project_id) if task.project_id else None
    if project is None:
        raise HTTPException(status_code=404, detail="项目不存在")
    return task, project


@router.get("/{task_id}/report")
async def get_report(
    task_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> dict:
    task, _project = await _task_and_project(session, task_id)
    structured, markdown = await collect_report(session, task)
    return {"json": structured, "markdown": markdown}


@router.get("/{task_id}/report/export")
async def export_report(
    task_id: uuid.UUID,
    format: str = Query("pdf", pattern="^(pdf|html|md)$"),
    session: AsyncSession = Depends(get_db),
    _user: User = Depends(require_roles(*EXPORT_ROLES)),
) -> Response:
    task, project = await _task_and_project(session, task_id)
    structured, markdown = await collect_report(session, task)
    title = f"{project.name} 安全评估报告"
    safe_name = f"autosec-report-{str(task.id)[:8]}"
    if format == "md":
        content = markdown.encode("utf-8")
        media_type = "text/markdown; charset=utf-8"
        extension = "md"
    elif format == "html":
        content = render_html(markdown, title).encode("utf-8")
        media_type = "text/html; charset=utf-8"
        extension = "html"
    else:
        content = await asyncio.to_thread(render_pdf, markdown, title)
        media_type = "application/pdf"
        extension = "pdf"
    encoded_name = urllib.parse.quote(f"{project.name}-安全评估报告.{extension}")
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": (
                f"attachment; filename=\"{safe_name}.{extension}\"; "
                f"filename*=UTF-8''{encoded_name}"
            )
        },
    )
