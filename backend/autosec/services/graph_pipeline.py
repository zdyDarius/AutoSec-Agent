"""LangGraph 五阶段状态机编排。

状态只保存可序列化字段（不含 DockerSandboxBackend 等运行时对象）；每个节点
按 task_id 从数据库重新加载上下文，满足 checkpoint 可恢复的约束。
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph
from sqlalchemy import select

from autosec.config import settings
from autosec.db import SessionLocal
from autosec.models import AssessmentTask, AttackChain, Project, Vulnerability
from autosec.services.agents.audit import run_audit
from autosec.services.agents.exploit import build_attack_chains
from autosec.services.agents.recon import ReconResult, run_recon
from autosec.services.agents.report import build_report
from autosec.services.archives import save_archive
from autosec.services.llm import LLMClient
from autosec.services.pipeline import (
    TaskAborted,
    _abort_requested,
    _dynamic_verify,
    _make_emit,
    _patch_stage,
    _persist_candidates,
    _set_stage,
    vuln_to_dict,
)
from autosec.services.scanner.taint import Candidate
from autosec.services.task_logs import bus, log_event, log_writer

logger = logging.getLogger(__name__)


class AssessmentState(TypedDict, total=False):
    task_id: str
    project_id: str
    sandbox_seq: int
    stage: str
    recon: dict[str, Any]
    candidates: list[dict[str, Any]]
    agent_summary: list[dict[str, Any]]
    token_usage: dict[str, int]
    error: str | None
    completed: bool


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _load_context(session, task_id: str):
    task = await session.get(AssessmentTask, uuid.UUID(task_id))
    if task is None:
        raise RuntimeError("任务不存在")
    project = await session.get(Project, task.project_id) if task.project_id else None
    if project is None:
        raise RuntimeError("项目不存在")
    return task, project


def _summary(state: AssessmentState, stage: str, agent: str, started: float, summary: str) -> list[dict]:
    items = list(state.get("agent_summary") or [])
    items.append(
        {
            "stage": stage,
            "agent": agent,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "summary": summary,
        }
    )
    return items


def _merge_usage(state: AssessmentState, llm: LLMClient) -> dict[str, int]:
    previous = state.get("token_usage") or {}
    usage = llm.usage.as_dict()
    return {
        "prompt_tokens": int(previous.get("prompt_tokens", 0)) + usage["prompt_tokens"],
        "completion_tokens": int(previous.get("completion_tokens", 0))
        + usage["completion_tokens"],
    }


async def recon_node(state: AssessmentState) -> dict:
    started = time.monotonic()
    async with SessionLocal() as session:
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "recon", "ReconAgent")
        await _set_stage(session, task, "recon", emit, "阶段 1/5：环境侦察开始")
        llm = LLMClient()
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
        return {
            "stage": "recon",
            "project_id": str(project.id),
            "sandbox_seq": task.sandbox_seq,
            "recon": asdict(recon),
            "token_usage": _merge_usage(state, llm),
            "agent_summary": _summary(
                state,
                "recon",
                "ReconAgent",
                started,
                f"{recon.tech_stack.get('language')} / {recon.tech_stack.get('framework')}，{len(recon.routes)} 个路由",
            ),
        }


async def audit_node(state: AssessmentState) -> dict:
    started = time.monotonic()
    async with SessionLocal() as session:
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "code_audit", "CodeAuditAgent")
        await _set_stage(session, task, "code_audit", emit, "阶段 2/5：静态源码审计开始")
        llm = LLMClient()
        audit = await run_audit(
            Path(project.workspace_path),
            llm=llm,
            semgrep_binary=settings.semgrep_binary,
            emit=lambda level, message: emit(level, message, None),
        )
        vulnerabilities, _mapping = await _persist_candidates(
            session, task, audit.candidates, emit
        )
        await emit(
            "INFO",
            f"静态审计完成：{audit.scan.files_scanned} 文件 / {len(vulnerabilities)} 个候选漏洞，"
            f"已入库标记 Unverified",
            None,
        )
        return {
            "stage": "code_audit",
            "candidates": [asdict(candidate) for candidate in audit.candidates[:120]],
            "token_usage": _merge_usage(state, llm),
            "agent_summary": _summary(
                state,
                "code_audit",
                "CodeAuditAgent",
                started,
                f"{len(vulnerabilities)} 个候选漏洞（{audit.scan.files_scanned} 文件）",
            ),
        }


def _restore_candidates(state: AssessmentState) -> list[Candidate]:
    restored: list[Candidate] = []
    for item in state.get("candidates") or []:
        data = dict(item)
        data["taint_path"] = list(data.get("taint_path") or [])
        restored.append(Candidate(**data))
    return restored


async def poc_node(state: AssessmentState) -> dict:
    started = time.monotonic()
    async with SessionLocal() as session:
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "poc_verify", "PoCVerifyAgent")
        await _set_stage(session, task, "poc_verify", emit, "阶段 3/5：动态无害 PoC 验证开始")
        recon = ReconResult(**state["recon"])
        candidates = _restore_candidates(state)
        vulns = list(
            (
                await session.execute(
                    select(Vulnerability)
                    .where(Vulnerability.task_id == task.id)
                    .order_by(Vulnerability.created_at, Vulnerability.vuln_code)
                )
            ).scalars()
        )
        mapping = {
            vuln.vuln_code: candidates[index]
            for index, vuln in enumerate(vulns)
            if index < len(candidates)
        }
        await _dynamic_verify(session, task, project, recon, vulns, mapping, emit)
        verified = sum(1 for vuln in vulns if vuln.verify_status == "Verified")
        await emit(
            "INFO", f"动态验证完成：{verified}/{len(vulns)} 个漏洞转为 Verified", None
        )
        return {
            "stage": "poc_verify",
            "agent_summary": _summary(
                state, "poc_verify", "PoCVerifyAgent", started, f"{verified} 个已验证漏洞"
            ),
        }


async def exploit_node(state: AssessmentState) -> dict:
    started = time.monotonic()
    async with SessionLocal() as session:
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "exploit_chain", "ExploitPatchAgent")
        await _set_stage(
            session, task, "exploit_chain", emit, "阶段 4/5：攻击链推演与补丁生成开始"
        )
        vulns = list(
            (
                await session.execute(
                    select(Vulnerability).where(Vulnerability.task_id == task.id)
                )
            ).scalars()
        )
        vuln_dicts = [vuln_to_dict(vuln) for vuln in vulns]
        chains = build_attack_chains(vuln_dicts)
        for chain in chains:
            session.add(
                AttackChain(
                    task_id=task.id,
                    chain_name=chain.chain_name,
                    impact_summary=chain.impact_summary,
                    dag_nodes=chain.dag_nodes,
                    dag_edges=chain.dag_edges,
                )
            )
            await emit("INFO", f"生成攻击链：{chain.chain_name}", None)
        await session.commit()
        llm = LLMClient()
        await _patch_stage(session, task, project, vulns, llm, emit)
        return {
            "stage": "exploit_chain",
            "token_usage": _merge_usage(state, llm),
            "agent_summary": _summary(
                state,
                "exploit_chain",
                "ExploitPatchAgent",
                started,
                f"{len(chains)} 条攻击链，{len([v for v in vulns if v.patch_diff])} 个补丁",
            ),
        }


async def report_node(state: AssessmentState) -> dict:
    started = time.monotonic()
    async with SessionLocal() as session:
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "report_gen", "ReportAgent")
        await _set_stage(session, task, "report_gen", emit, "阶段 5/5：安全报告汇编开始")
        llm = LLMClient()
        vulns = list(
            (
                await session.execute(
                    select(Vulnerability).where(Vulnerability.task_id == task.id)
                )
            ).scalars()
        )
        chains = list(
            (
                await session.execute(
                    select(AttackChain).where(AttackChain.task_id == task.id)
                )
            ).scalars()
        )
        llm = LLMClient()
        narrative = ""
        if llm.available:
            narrative = await llm.narrative(
                "\n".join(
                    f"{vuln.vuln_code} {vuln.title} {vuln.verify_status} {vuln.severity}"
                    for vuln in vulns
                )
            ) or ""
        token_usage = _merge_usage(state, llm)
        structured, markdown = build_report(
            task={
                "id": str(task.id),
                "status": "completed",
                "started_at": task.started_at,
                "finished_at": _now(),
                "sandbox_seq": task.sandbox_seq,
                "token_usage": token_usage,
            },
            project={
                "id": str(project.id),
                "name": project.name,
                "source_type": project.source_type,
                "git_url": project.git_url,
                "tech_stack": project.tech_stack,
                "total_lines": project.total_lines,
            },
            recon=state.get("recon") or {},
            vulnerabilities=[vuln_to_dict(vuln) for vuln in vulns],
            attack_chains=[
                {
                    "chain_name": chain.chain_name,
                    "impact_summary": chain.impact_summary,
                    "dag_nodes": chain.dag_nodes,
                    "dag_edges": chain.dag_edges,
                }
                for chain in chains
            ],
            agent_summary=state.get("agent_summary") or [],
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
        task.token_usage = token_usage
        await session.commit()
        await emit(
            "INFO",
            f"评估完成：综合评分 {structured['score']}/100，风险等级 {structured['risk_label']}，报告已归档",
            None,
        )
        return {
            "stage": "report_gen",
            "completed": True,
            "token_usage": token_usage,
            "agent_summary": _summary(
                state,
                "report_gen",
                "ReportAgent",
                started,
                f"评分 {structured['score']} / {structured['risk_label']}",
            ),
        }


def build_graph():
    graph = StateGraph(AssessmentState)
    graph.add_node("recon", recon_node)
    graph.add_node("code_audit", audit_node)
    graph.add_node("poc_verify", poc_node)
    graph.add_node("exploit_chain", exploit_node)
    graph.add_node("report_gen", report_node)
    graph.set_entry_point("recon")
    graph.add_edge("recon", "code_audit")
    graph.add_edge("code_audit", "poc_verify")
    graph.add_edge("poc_verify", "exploit_chain")
    graph.add_edge("exploit_chain", "report_gen")
    graph.add_edge("report_gen", END)
    return graph.compile()


async def run_assessment_graph(task_id: uuid.UUID | str) -> None:
    task_uuid = uuid.UUID(str(task_id))
    log_writer.start()
    await bus.start()
    async with SessionLocal() as session:
        task = await session.get(AssessmentTask, task_uuid)
        if task is None or task.status == "stopped":
            return
        task.status = "running"
        task.started_at = task.started_at or _now()
        task.finished_at = None
        await session.commit()
    log_event(
        task_uuid,
        stage="recon",
        agent="Orchestrator",
        level="INFO",
        message="LangGraph 五阶段状态机启动：recon → code_audit → poc_verify → exploit_chain → report_gen",
    )
    try:
        compiled = build_graph()
        await compiled.ainvoke(
            {
                "task_id": str(task_uuid),
                "stage": "created",
                "agent_summary": [],
                "candidates": [],
                "token_usage": {"prompt_tokens": 0, "completion_tokens": 0},
            }
        )
    except TaskAborted:
        async with SessionLocal() as session:
            task = await session.get(AssessmentTask, task_uuid)
            if task is not None and task.status not in ("completed", "failed"):
                task.status = "stopped"
                task.finished_at = _now()
                await session.commit()
                log_event(
                    task_uuid,
                    stage=task.current_stage,
                    agent="Orchestrator",
                    level="WARN",
                    message="任务被用户终止：已保留阶段性漏洞与日志，沙箱已销毁",
                )
    except asyncio.CancelledError:
        async with SessionLocal() as session:
            task = await session.get(AssessmentTask, task_uuid)
            if task is not None and task.status not in ("completed", "failed"):
                task.status = "stopped"
                task.finished_at = _now()
                await session.commit()
                log_event(
                    task_uuid,
                    stage=task.current_stage,
                    agent="Orchestrator",
                    level="WARN",
                    message="任务被强制终止，阶段性结果已保留",
                )
        raise
    except Exception as exc:  # noqa: BLE001
        logger.exception("LangGraph 评估失败: %s", task_id)
        async with SessionLocal() as session:
            task = await session.get(AssessmentTask, task_uuid)
            if task is not None:
                task.status = "failed"
                task.finished_at = _now()
                await session.commit()
                log_event(
                    task_uuid,
                    stage=task.current_stage,
                    agent="Orchestrator",
                    level="ERROR",
                    message=f"评估失败：{type(exc).__name__}: {exc}",
                )
    finally:
        await log_writer.flush()
