"""概览大盘统计。"""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from autosec.deps import get_current_user, get_db
from autosec.models import AssessmentTask, Project, Vulnerability

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/stats")
async def stats(
    session: AsyncSession = Depends(get_db),
    _user=Depends(get_current_user),
) -> dict:
    project_count = int(
        (await session.execute(select(func.count()).select_from(Project))).scalar_one()
    )
    task_rows = list(
        (await session.execute(select(AssessmentTask).order_by(AssessmentTask.created_at.desc()))).scalars()
    )
    vulns = list((await session.execute(select(Vulnerability))).scalars())
    severity = Counter(vuln.severity for vuln in vulns)
    category = Counter(vuln.category for vuln in vulns)
    category_severity: dict[str, dict[str, int]] = {}
    for vuln in vulns:
        bucket = category_severity.setdefault(
            vuln.category, {"critical": 0, "high": 0, "medium": 0, "low": 0}
        )
        bucket[vuln.severity] = bucket.get(vuln.severity, 0) + 1
    verified = sum(1 for vuln in vulns if vuln.verify_status == "Verified")
    risk_distribution = Counter(task.risk_level or "unknown" for task in task_rows)
    running = sum(1 for task in task_rows if task.status == "running")
    return {
        "project_count": project_count,
        "task_count": len(task_rows),
        "running_tasks": running,
        "vulnerability_count": len(vulns),
        "verified_count": verified,
        "verified_ratio": round(verified / len(vulns) * 100, 1) if vulns else 0.0,
        "high_risk_count": severity.get("critical", 0) + severity.get("high", 0),
        "severity_distribution": dict(severity),
        "category_distribution": dict(category),
        "category_severity": category_severity,
        "risk_distribution": {
            key: risk_distribution.get(key, 0)
            for key in ("critical", "high", "medium", "safe", "unknown")
        },
        "recent_tasks": [
            {
                "id": str(task.id),
                "project_id": str(task.project_id) if task.project_id else None,
                "status": task.status,
                "current_stage": task.current_stage,
                "security_score": task.security_score,
                "risk_level": task.risk_level,
                "created_at": task.created_at,
            }
            for task in task_rows[:8]
        ],
    }
