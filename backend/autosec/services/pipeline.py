"""评估流水线编排：Recon → CodeAudit → PoC Verify → ExploitChain/Patch → Report。"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from autosec.config import settings
from autosec.db import SessionLocal
from autosec.models import (
    AssessmentTask,
    AttackChain,
    Project,
    Vulnerability,
)
from autosec.services.agents.audit import run_audit
from autosec.services.agents.exploit import build_attack_chains
from autosec.services.agents.patch import build_patch
from autosec.services.agents.poc import (
    Runtime,
    downgrade,
    start_runtime,
    verify_candidate,
)
from autosec.services.agents.recon import ReconResult, run_recon
from autosec.services.agents.report import build_report
from autosec.services.archives import save_archive
from autosec.services.llm import LLMClient
from autosec.services.sandbox import get_sandbox_session
from autosec.services.task_logs import bus, log_event, log_writer, metrics_snapshot
from autosec.services.scanner.taint import Candidate

logger = logging.getLogger(__name__)

STAGES = ["recon", "code_audit", "poc_verify", "exploit_chain", "report_gen"]
YEAR = datetime.now(timezone.utc).year


class TaskAborted(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def vuln_to_dict(vuln: Vulnerability) -> dict[str, Any]:
    return {
        "id": str(vuln.id),
        "task_id": str(vuln.task_id),
        "vuln_code": vuln.vuln_code,
        "title": vuln.title,
        "category": vuln.category,
        "severity": vuln.severity,
        "cvss_score": float(vuln.cvss_score),
        "verify_status": vuln.verify_status,
        "file_path": vuln.file_path,
        "start_line": vuln.start_line,
        "end_line": vuln.end_line,
        "taint_path": vuln.taint_path,
        "poc_evidence": vuln.poc_evidence,
        "patch_diff": vuln.patch_diff,
        "remediation_advice": vuln.remediation_advice,
        "explanation": (vuln.taint_path or [{}])[-1].get("explanation", ""),
    }


async def _abort_requested(session: AsyncSession, task: AssessmentTask) -> bool:
    status = await session.scalar(
        select(AssessmentTask.status).where(AssessmentTask.id == task.id)
    )
    if status == "stopped":
        return True
    if settings.redis_url:
        try:
            import redis.asyncio as redis

            client = redis.from_url(settings.redis_url, decode_responses=True)
            value = await client.get(f"task:abort:{task.id}")
            await client.aclose()
            if value:
                return True
        except Exception:
            pass
    return False


async def _set_stage(
    session: AsyncSession,
    task: AssessmentTask,
    stage: str,
    emit,
    message: str,
) -> None:
    task.current_stage = stage
    task.status = "running"
    await session.commit()
    await emit("INFO", message, {"stage": stage})


def _make_emit(task_id: uuid.UUID, stage: str, agent: str):
    async def emit(
        level: str,
        message: str,
        metrics: dict[str, Any] | None = None,
    ) -> None:
        log_event(
            task_id,
            stage=stage,
            agent=agent,
            level=level,
            message=message,
            metrics=metrics if metrics is not None else metrics_snapshot(),
        )

    return emit


async def _persist_candidates(
    session: AsyncSession,
    task: AssessmentTask,
    candidates: list[Candidate],
    emit,
) -> tuple[list[Vulnerability], dict[str, Candidate]]:
    # 控制单任务漏洞数量，避免异常工程把库撑爆
    candidates = candidates[:120]
    vulnerabilities: list[Vulnerability] = []
    mapping: dict[str, Candidate] = {}
    for index, candidate in enumerate(candidates, start=1):
        code = f"VULN-{YEAR}-{index:03d}"
        vuln = Vulnerability(
            task_id=task.id,
            vuln_code=code,
            title=candidate.title[:256],
            category=candidate.category,
            severity=candidate.severity,
            cvss_score=candidate.cvss,
            verify_status="Unverified",
            file_path=candidate.file_path,
            start_line=candidate.start_line,
            end_line=candidate.end_line,
            taint_path=candidate.taint_path,
            remediation_advice=None,
        )
        session.add(vuln)
        vulnerabilities.append(vuln)
        mapping[code] = candidate
        await emit(
            "INFO",
            f"[{code}] {candidate.category} 疑似漏洞：{candidate.file_path}:{candidate.start_line} "
            f"（置信度 {candidate.confidence:.0%}）",
            None,
        )
    await session.flush()
    await session.commit()
    return vulnerabilities, mapping


async def _apply_outcome(
    vuln: Vulnerability,
    candidate: Candidate,
    outcome,
    emit,
) -> None:
    if outcome is not None and outcome.verified:
        vuln.verify_status = "Verified"
        vuln.poc_evidence = outcome.evidence
        await emit(
            "INFO", f"[{vuln.vuln_code}] ✅ 动态验证成功：{outcome.note}", None
        )
        return
    vuln.verify_status = "Unverified"
    if candidate.category != "SecretLeak":
        original = vuln.severity
        vuln.severity = downgrade(vuln.severity)
        vuln.cvss_score = max(3.0, float(vuln.cvss_score) - 2.0)
        note = outcome.note if outcome is not None else "靶场不可用"
        await emit(
            "WARN",
            f"[{vuln.vuln_code}] PoC 未通过（{note}），等级 {original} → {vuln.severity}",
            None,
        )
    else:
        await emit("WARN", f"[{vuln.vuln_code}] 敏感信息静态确认失败", None)


async def _dynamic_verify(
    session: AsyncSession,
    task: AssessmentTask,
    project: Project,
    recon: ReconResult,
    vulnerabilities: list[Vulnerability],
    mapping: dict[str, Candidate],
    emit,
) -> None:
    if not vulnerabilities:
        await emit("INFO", "未发现候选漏洞，跳过动态验证", None)
        return
    sandbox = None
    runtime: Runtime | None = None
    try:
        try:
            sandbox = await get_sandbox_session(task, project)
        except Exception as exc:  # Docker/SSH 不可用时不应让整个评估失败
            await emit(
                "ERROR",
                f"沙箱初始化失败，降级为静态结论：{type(exc).__name__}: {exc}",
                None,
            )
            fallback = Runtime(session=None)  # type: ignore[arg-type]
            for vuln in vulnerabilities:
                candidate = mapping[vuln.vuln_code]
                outcome = (
                    await verify_candidate(fallback, candidate, emit=emit)
                    if candidate.category == "SecretLeak"
                    else None
                )
                await _apply_outcome(vuln, candidate, outcome, emit)
                await session.commit()
            return
        await emit("INFO", f"分配任务沙箱：user_id={task.sandbox_seq}, conversation={task.id}", None)
        runtime = await start_runtime(sandbox, recon, emit=emit)
        if runtime.error:
            await emit("WARN", "靶场未成功启动，全部候选漏洞保持 Unverified", None)
        for vuln in vulnerabilities:
            if await _abort_requested(session, task):
                raise TaskAborted()
            candidate = mapping[vuln.vuln_code]
            await emit("INFO", f"[{vuln.vuln_code}] 发送无害验证探针：{candidate.category}", None)
            outcome = await verify_candidate(runtime, candidate, emit=emit)
            await _apply_outcome(vuln, candidate, outcome, emit)
            await session.commit()
    finally:
        if sandbox is not None:
            if runtime is not None and runtime.handle is not None:
                await sandbox.stop_service(runtime.handle)
                await emit("INFO", "已终止靶场服务进程", None)
            await sandbox.cleanup()
            await emit("INFO", "沙箱工作区与临时网络已回收", None)


async def _patch_stage(
    session: AsyncSession,
    task: AssessmentTask,
    project: Project,
    vulnerabilities: list[Vulnerability],
    llm: LLMClient,
    emit,
) -> None:
    appliable = [
        vuln
        for vuln in vulnerabilities
        if vuln.verify_status == "Verified" or vuln.severity in ("critical", "high")
    ]
    await emit("INFO", f"为 {len(appliable)} 个漏洞生成 Diff 修复补丁", None)
    patches: list[str] = []
    for vuln in appliable:
        if await _abort_requested(session, task):
            raise TaskAborted()
        diff, advice, validated, note = build_patch(
            vuln=vuln_to_dict(vuln),
            source_root=Path(project.workspace_path),
            llm=llm,
            project_name=project.name,
        )
        if diff:
            vuln.patch_diff = diff
            vuln.remediation_advice = advice + ("" if validated else f"（{note}）")
            patches.append(f"# {vuln.vuln_code} {vuln.title}\n{diff}")
            await emit(
                "INFO",
                f"[{vuln.vuln_code}] 补丁生成完成，{note}",
                None,
            )
        else:
            vuln.remediation_advice = f"{advice}（自动补丁未生成：{note}）"
            await emit("WARN", f"[{vuln.vuln_code}] 自动补丁未生成：{note}", None)
    await session.commit()
    if patches:
        await save_archive(
            session,
            data=("\n".join(patches)).encode("utf-8"),
            file_name=f"{project.name}-patches.diff",
            content_type="text/x-diff",
            kind="patch",
            project_id=project.id,
            task_id=task.id,
        )
        await session.commit()


async def run_assessment(task_id: uuid.UUID | str) -> None:
    task_uuid = uuid.UUID(str(task_id))
    log_writer.start()
    await bus.start()
    started = time.monotonic()
    agent_summary: list[dict[str, Any]] = []
    async with SessionLocal() as session:
        task = await session.get(AssessmentTask, task_uuid)
        if task is None:
            logger.warning("任务不存在: %s", task_id)
            return
        project = await session.get(Project, task.project_id) if task.project_id else None
        if project is None:
            task.status = "failed"
            await session.commit()
            return
        if task.status == "stopped":
            return
        task.status = "running"
        task.started_at = task.started_at or _now()
        task.finished_at = None
        await session.commit()
        llm = LLMClient()
        recon: ReconResult | None = None
        vulnerabilities: list[Vulnerability] = []
        mapping: dict[str, Candidate] = {}
        chains: list[dict[str, Any]] = []

        try:
            # 1. 环境侦察
            stage_started = time.monotonic()
            emit = _make_emit(task.id, "recon", "ReconAgent")
            await _set_stage(session, task, "recon", emit, "阶段 1/5：环境侦察开始")
            recon = await asyncio.to_thread(
                run_recon, Path(project.workspace_path), llm
            )
            project.tech_stack = recon.tech_stack
            project.total_lines = project.total_lines or 0
            await session.commit()
            await emit(
                "INFO",
                f"识别技术栈：{recon.tech_stack.get('language')} / {recon.tech_stack.get('framework')} / "
                f"{recon.tech_stack.get('build_tool')}；启动命令 {recon.start_cmd}，端口 {recon.app_port}",
                None,
            )
            await emit(
                "INFO",
                f"发现 {len(recon.routes)} 个路由、{len(recon.auth.get('users', []))} 个测试账号；"
                f"登录接口 {recon.auth.get('login_endpoint')}",
                None,
            )
            agent_summary.append(
                {
                    "stage": "recon",
                    "agent": "ReconAgent",
                    "duration_ms": int((time.monotonic() - stage_started) * 1000),
                    "summary": f"{recon.tech_stack.get('language')} / {recon.tech_stack.get('framework')}，{len(recon.routes)} 个路由",
                }
            )

            # 2. 静态审计
            stage_started = time.monotonic()
            emit = _make_emit(task.id, "code_audit", "CodeAuditAgent")
            await _set_stage(session, task, "code_audit", emit, "阶段 2/5：静态源码审计开始")
            audit = await run_audit(
                Path(project.workspace_path),
                llm=llm,
                semgrep_binary=settings.semgrep_binary,
                emit=lambda level, message: emit(level, message, None),
            )
            vulnerabilities, mapping = await _persist_candidates(
                session, task, audit.candidates, emit
            )
            await emit(
                "INFO",
                f"静态审计完成：{audit.scan.files_scanned} 文件 / {len(vulnerabilities)} 个候选漏洞，已入库标记 Unverified",
                None,
            )
            agent_summary.append(
                {
                    "stage": "code_audit",
                    "agent": "CodeAuditAgent",
                    "duration_ms": int((time.monotonic() - stage_started) * 1000),
                    "summary": f"{len(vulnerabilities)} 个候选漏洞（{audit.scan.files_scanned} 文件）",
                }
            )

            if await _abort_requested(session, task):
                raise TaskAborted()

            # 3. 动态验证
            stage_started = time.monotonic()
            emit = _make_emit(task.id, "poc_verify", "PoCVerifyAgent")
            await _set_stage(session, task, "poc_verify", emit, "阶段 3/5：动态无害 PoC 验证开始")
            await _dynamic_verify(session, task, project, recon, vulnerabilities, mapping, emit)
            verified_count = sum(1 for v in vulnerabilities if v.verify_status == "Verified")
            await emit("INFO", f"动态验证完成：{verified_count}/{len(vulnerabilities)} 个漏洞转为 Verified", None)
            agent_summary.append(
                {
                    "stage": "poc_verify",
                    "agent": "PoCVerifyAgent",
                    "duration_ms": int((time.monotonic() - stage_started) * 1000),
                    "summary": f"{verified_count} 个已验证漏洞",
                }
            )

            if await _abort_requested(session, task):
                raise TaskAborted()

            # 4. 攻击链推演 + 补丁
            stage_started = time.monotonic()
            emit = _make_emit(task.id, "exploit_chain", "ExploitPatchAgent")
            await _set_stage(session, task, "exploit_chain", emit, "阶段 4/5：攻击链推演与补丁生成开始")
            vuln_dicts = [vuln_to_dict(v) for v in vulnerabilities]
            chain_results = build_attack_chains(vuln_dicts)
            for chain in chain_results:
                record = AttackChain(
                    task_id=task.id,
                    chain_name=chain.chain_name,
                    impact_summary=chain.impact_summary,
                    dag_nodes=chain.dag_nodes,
                    dag_edges=chain.dag_edges,
                )
                session.add(record)
                chains.append(
                    {
                        "chain_name": chain.chain_name,
                        "impact_summary": chain.impact_summary,
                        "dag_nodes": chain.dag_nodes,
                        "dag_edges": chain.dag_edges,
                    }
                )
                await emit("INFO", f"生成攻击链：{chain.chain_name}", None)
            await session.commit()
            await _patch_stage(session, task, project, vulnerabilities, llm, emit)
            await emit("INFO", f"攻击链与补丁阶段完成：{len(chain_results)} 条链路", None)
            agent_summary.append(
                {
                    "stage": "exploit_chain",
                    "agent": "ExploitPatchAgent",
                    "duration_ms": int((time.monotonic() - stage_started) * 1000),
                    "summary": f"{len(chain_results)} 条攻击链，{len([v for v in vulnerabilities if v.patch_diff])} 个补丁",
                }
            )

            if await _abort_requested(session, task):
                raise TaskAborted()

            # 5. 报告生成
            stage_started = time.monotonic()
            emit = _make_emit(task.id, "report_gen", "ReportAgent")
            await _set_stage(session, task, "report_gen", emit, "阶段 5/5：安全报告汇编开始")
            task.token_usage = llm.usage.as_dict()
            narrative = ""
            if llm.available:
                narrative = await llm.narrative(
                    "\n".join(
                        f"{v.vuln_code} {v.title} {v.verify_status} {v.severity}"
                        for v in vulnerabilities
                    )
                ) or ""
            structured, markdown = build_report(
                task={
                    "id": str(task.id),
                    "status": "completed",
                    "started_at": task.started_at,
                    "finished_at": _now(),
                    "sandbox_seq": task.sandbox_seq,
                    "token_usage": llm.usage.as_dict(),
                },
                project={
                    "id": str(project.id),
                    "name": project.name,
                    "source_type": project.source_type,
                    "git_url": project.git_url,
                    "tech_stack": project.tech_stack,
                    "total_lines": project.total_lines,
                },
                recon={"tech_stack": recon.tech_stack, "routes": recon.routes},
                vulnerabilities=[vuln_to_dict(v) for v in vulnerabilities],
                attack_chains=chains,
                agent_summary=agent_summary,
                narrative=narrative,
            )
            await save_archive(
                session,
                data=markdown.encode("utf-8"),
                file_name=f"{project.name}-report.md",
                content_type="text/markdown",
                kind="report",
                project_id=project.id,
                task_id=task.id,
            )
            import json

            await save_archive(
                session,
                data=json.dumps(structured, ensure_ascii=False, default=str).encode("utf-8"),
                file_name=f"{project.name}-report.json",
                content_type="application/json",
                kind="report",
                project_id=project.id,
                task_id=task.id,
            )
            task.status = "completed"
            task.current_stage = "report_gen"
            task.finished_at = _now()
            task.security_score = structured["score"]
            task.risk_level = structured["risk_level"]
            task.token_usage = llm.usage.as_dict()
            await session.commit()
            await emit(
                "INFO",
                f"评估完成：综合评分 {structured['score']}/100，风险等级 {structured['risk_label']}，"
                f"报告已归档",
                None,
            )
            agent_summary.append(
                {
                    "stage": "report_gen",
                    "agent": "ReportAgent",
                    "duration_ms": int((time.monotonic() - stage_started) * 1000),
                    "summary": f"评分 {structured['score']} / {structured['risk_label']}",
                }
            )
        except TaskAborted:
            await session.rollback()
            task = await session.get(AssessmentTask, task_uuid)
            if task is not None:
                task.status = "stopped"
                task.finished_at = _now()
                await session.commit()
            log_event(
                task_uuid,
                stage=task.current_stage if task else "unknown",
                agent="Orchestrator",
                level="WARN",
                message="任务被用户终止：已保留阶段性漏洞与日志，沙箱已销毁",
            )
        except asyncio.CancelledError:
            await session.rollback()
            task = await session.get(AssessmentTask, task_uuid)
            if task is not None and task.status not in ("completed", "failed"):
                task.status = "stopped"
                task.finished_at = _now()
                await session.commit()
            log_event(
                task_uuid,
                stage=(task.current_stage if task else "unknown"),
                agent="Orchestrator",
                level="WARN",
                message="任务被强制终止，阶段性结果已保留",
            )
            raise
        except Exception as exc:  # noqa: BLE001
            logger.exception("评估任务失败: %s", task_id)
            await session.rollback()
            task = await session.get(AssessmentTask, task_uuid)
            if task is not None:
                task.status = "failed"
                task.finished_at = _now()
                await session.commit()
            log_event(
                task_uuid,
                stage=(task.current_stage if task else "unknown"),
                agent="Orchestrator",
                level="ERROR",
                message=f"评估失败：{type(exc).__name__}: {exc}",
            )
        finally:
            if task is not None:
                task.token_usage = llm.usage.as_dict()
                await session.commit()
            await log_writer.flush()
            logger.info("任务 %s 流水线结束，耗时 %.1fs", task_id, time.monotonic() - started)
