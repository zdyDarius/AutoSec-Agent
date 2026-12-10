"""项目接入、列表、源码预览与源码包下载。"""

from __future__ import annotations

import asyncio
import tempfile
import uuid
import zipfile
from pathlib import Path

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    UploadFile,
    status,
)
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from autosec.deps import get_current_user, get_db, require_roles
from autosec.models import AssessmentTask, Project, User, Vulnerability
from autosec.schemas import CreateProjectResult, ProjectOut
from autosec.services.archives import archive_chunks, latest_archive, save_archive
from autosec.services.project_import import (
    ProjectImportError,
    clone_git,
    import_archive,
    read_source_file,
)
from autosec.services.runner import submit_assessment
from autosec.db import next_sandbox_seq

router = APIRouter(prefix="/projects", tags=["projects"])

WRITE_ROLES = ("security_engineer", "admin")


def _make_source_archive(root: Path, name: str) -> bytes:
    """把 Git 工作区打成 zip，作为原始源码归档。"""
    buffer = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024)
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            parts = set(path.parts)
            if parts & {".git", "node_modules", "target", "__pycache__", ".venv", "dist"}:
                continue
            try:
                zf.write(path, path.relative_to(root).as_posix())
            except OSError:
                continue
    buffer.seek(0)
    return buffer.read()


@router.post("", response_model=CreateProjectResult, status_code=status.HTTP_201_CREATED)
async def create_project(
    name: str = Form(...),
    source_type: str = Form(...),
    git_url: str = Form(""),
    file: UploadFile | None = File(None),
    session: AsyncSession = Depends(get_db),
    user: User = Depends(require_roles(*WRITE_ROLES)),
) -> CreateProjectResult:
    if source_type not in ("git", "archive"):
        raise HTTPException(status_code=400, detail="source_type 必须是 git 或 archive")
    if source_type == "git" and not git_url.strip():
        raise HTTPException(status_code=400, detail="Git 项目必须提供 git_url")
    if source_type == "archive" and file is None:
        raise HTTPException(status_code=400, detail="压缩包项目必须上传文件")
    project_id = uuid.uuid4()
    try:
        if source_type == "git":
            imported = await asyncio.to_thread(clone_git, git_url.strip(), project_id, name)
            archive_data = await asyncio.to_thread(
                _make_source_archive, imported.root, name
            )
            archive_name = f"{name}-source.zip"
        else:
            assert file is not None
            data = await file.read()
            if len(data) > 500 * 1024 * 1024:
                raise ProjectImportError("上传文件超过 500MB 上限")
            imported = await asyncio.to_thread(
                import_archive, data, file.filename or "source.zip", project_id, name
            )
            archive_data = data
            archive_name = file.filename or "source.zip"
    except ProjectImportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    project = Project(
        id=project_id,
        name=name[:128],
        source_type=source_type,
        git_url=git_url.strip() or None,
        workspace_path=str(imported.root),
        tech_stack=imported.tech_stack,
        total_lines=imported.total_lines,
        created_by=user.id,
    )
    session.add(project)
    await session.flush()
    await save_archive(
        session,
        data=archive_data,
        file_name=archive_name,
        content_type="application/zip",
        kind="source",
        project_id=project.id,
    )
    sandbox_seq = await next_sandbox_seq(session)
    task = AssessmentTask(
        project_id=project.id,
        sandbox_seq=sandbox_seq,
        status="created",
        current_stage="recon",
    )
    session.add(task)
    await session.commit()
    submit_assessment(task.id)
    return CreateProjectResult(
        project_id=project.id,
        task_id=task.id,
        status="running",
        message="项目已建档，评估任务已进入队列",
    )


@router.get("")
async def list_projects(
    page: int = Query(1, ge=1),
    size: int = Query(10, ge=1, le=100),
    status_filter: str = Query("", alias="status"),
    keyword: str = Query("", alias="keyword"),
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> dict:
    stmt = select(Project)
    if keyword:
        stmt = stmt.where(Project.name.ilike(f"%{keyword}%"))
    total = int(
        (await session.execute(select(func.count()).select_from(stmt.subquery()))).scalar_one()
    )
    projects = list(
        (
            await session.execute(
                stmt.order_by(Project.created_at.desc())
                .offset((page - 1) * size)
                .limit(size)
            )
        ).scalars()
    )
    items = []
    for project in projects:
        tasks = list(
            (
                await session.execute(
                    select(AssessmentTask)
                    .where(AssessmentTask.project_id == project.id)
                    .order_by(AssessmentTask.created_at.desc())
                )
            ).scalars()
        )
        latest = tasks[0] if tasks else None
        if status_filter and (latest is None or latest.status != status_filter):
            continue
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "verified": 0, "total": 0}
        if latest is not None:
            vulns = list(
                (
                    await session.execute(
                        select(Vulnerability).where(Vulnerability.task_id == latest.id)
                    )
                ).scalars()
            )
            counts["total"] = len(vulns)
            counts["verified"] = sum(1 for v in vulns if v.verify_status == "Verified")
            for vuln in vulns:
                counts[vuln.severity] = counts.get(vuln.severity, 0) + 1
        items.append(
            {
                **ProjectOut.model_validate(project).model_dump(),
                "latest_task": {
                    "id": str(latest.id),
                    "status": latest.status,
                    "current_stage": latest.current_stage,
                    "security_score": latest.security_score,
                    "risk_level": latest.risk_level,
                    "started_at": latest.started_at,
                    "finished_at": latest.finished_at,
                    "created_at": latest.created_at,
                }
                if latest
                else None,
                "vulnerability_counts": counts,
                "task_count": len(tasks),
            }
        )
    return {"items": items, "total": total, "page": page, "size": size}


@router.get("/{project_id}", response_model=ProjectOut)
async def get_project(
    project_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> ProjectOut:
    project = await session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="项目不存在")
    return ProjectOut.model_validate(project)


@router.get("/{project_id}/file")
async def get_project_file(
    project_id: uuid.UUID,
    path: str = Query(..., description="项目内相对路径"),
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> dict:
    project = await session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="项目不存在")
    try:
        content = await asyncio.to_thread(
            read_source_file, Path(project.workspace_path), path
        )
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="文件不存在") from exc
    except ProjectImportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"path": path, "content": content, "language": Path(path).suffix.lstrip(".")}


@router.get("/{project_id}/archive")
async def download_source_archive(
    project_id: uuid.UUID,
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> StreamingResponse:
    project = await session.get(Project, project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="项目不存在")
    archive = await latest_archive(session, project_id=project_id, kind="source")
    if archive is None:
        raise HTTPException(status_code=404, detail="源码归档不存在")
    return StreamingResponse(
        archive_chunks(archive),
        media_type=archive.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{archive.file_name}"',
            "X-Content-SHA256": archive.sha256,
        },
    )
