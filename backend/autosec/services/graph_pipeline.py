"""LangGraph 五阶段状态机编排。

本模块是评估流水线的"图编排实现"（另一种是 pipeline.py 的顺序调用），
由 AUTOSEC_ORCHESTRATOR=langgraph 启用；两条路径共享同一套阶段函数与
业务 Agent，只是调度方式不同。

图结构（线性五节点，无条件边）：

    START → recon → code_audit → poc_verify → exploit_chain → report_gen → END

设计约束（全部为了"可恢复、可序列化"）：
1. 状态（AssessmentState）只保存可序列化字段——不含 DockerSandboxBackend、
   SQLAlchemy session、httpx 客户端等运行时对象，这样才能写入 LangGraph
   checkpoint / 断点续跑；
2. 每个节点执行时按 task_id 从数据库重新加载 task/project 上下文，而不是
   依赖状态里传递的内存对象——数据库是唯一事实来源（Single Source of Truth）；
3. 节点返回值是"增量字段"：LangGraph 会自动浅合并到当前状态，
   因此节点只返回本阶段新增/更新的字段，不回传整份状态；
4. 漏洞等大结果直接落库（vulnerabilities 表），状态里只保留摘要
   （candidates 最多 120 条），避免状态随项目规模膨胀。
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

# ---- 第三方：LangGraph 图构建 + SQLAlchemy 异步查询 ----
from langgraph.graph import END, StateGraph
from sqlalchemy import select

# ---- 项目内：配置 / 数据库会话工厂 / ORM 模型 ----
from autosec.config import settings
from autosec.db import SessionLocal
from autosec.models import AssessmentTask, AttackChain, Project, Vulnerability

# ---- 五个业务 Agent（节点内部真正干活的地方） ----
from autosec.services.agents.audit import run_audit
from autosec.services.agents.exploit import build_attack_chains
from autosec.services.agents.recon import ReconResult, run_recon
from autosec.services.agents.report import build_report
from autosec.services.archives import save_archive
from autosec.services.llm import LLMClient

# ---- 与顺序编排共享的阶段函数（两条编排路径复用同一套落库/终止逻辑） ----
from autosec.services.pipeline import (
    TaskAborted,          # 用户终止信号：节点内 raise，由外层统一落库为 stopped
    _abort_requested,     # 查询任务是否被用户请求终止
    _dynamic_verify,      # 阶段 3 动态 PoC 验证主流程（共享实现）
    _make_emit,           # 构造日志发射器（批量写 task_logs + Redis 实时推送）
    _patch_stage,         # 阶段 4 补丁生成主流程（共享实现）
    _persist_candidates,  # 阶段 2 把候选漏洞批量落库（标记 Unverified）
    _set_stage,           # 推进 current_stage 字段（先写库再广播）
    vuln_to_dict,         # ORM Vulnerability → 可序列化 dict
)
from autosec.services.scanner.taint import Candidate  # 静态审计的候选漏洞数据类
from autosec.services.task_logs import bus, log_event, log_writer

logger = logging.getLogger(__name__)


class AssessmentState(TypedDict, total=False):
    """图的共享状态（LangGraph 各节点之间传递的唯一"信封"）。

    total=False：所有键可选——节点只返回增量字段，LangGraph 自动合并。
    硬约束：每个值必须可 JSON 序列化（不含 session / 沙箱句柄等运行时
    对象），否则无法写入 checkpoint，也就无法断点恢复。
    """

    task_id: str                 # 任务主键（UUID 字符串）——节点用它从库中重载上下文
    project_id: str              # 项目主键（recon 节点回填）
    sandbox_seq: int             # 任务序号（沙箱租户隔离键，recon 节点回填）
    stage: str                   # 当前阶段名（展示用；真正的路由靠图的拓扑，不看它）
    recon: dict[str, Any]        # ReconResult 序列化结果：技术栈/路由/测试账号/启动命令
    candidates: list[dict[str, Any]]  # 审计候选漏洞（≤120 条，超出部分只存库里）
    agent_summary: list[dict[str, Any]]  # 各节点执行摘要（耗时/一句话结论），报告附录用
    token_usage: dict[str, int]   # LLM token 累计（各节点增量合并，report 节点写回）
    error: str | None             # 预留错误字段（当前未在节点间传递异常详情）
    completed: bool               # report_gen 节点结束时置 True


def _now() -> datetime:
    """统一取"带时区的 UTC 时间"。数据库列是 TIMESTAMP WITH TIME ZONE，
    用 naive 本地时间写入会在跨时区部署时产生歧义。"""
    return datetime.now(timezone.utc)


async def _load_context(session, task_id: str):
    """按 task_id 重载任务与项目（节点五步契约的第 1 步，每个节点开头必调）。

    不把 ORM 对象放进图状态，而是每个节点各自重开 session 重查：
    - 状态保持可序列化（可写 checkpoint）；
    - 数据库始终是唯一事实来源——外层或其他进程（如终止接口）改了
      task.status，这里读到的永远是最新值。
    任务或项目不存在直接抛 RuntimeError，由外层 except 落库为 failed。
    """
    task = await session.get(AssessmentTask, uuid.UUID(task_id))
    if task is None:
        raise RuntimeError("任务不存在")
    project = await session.get(Project, task.project_id) if task.project_id else None
    if project is None:
        raise RuntimeError("项目不存在")
    return task, project


def _summary(state: AssessmentState, stage: str, agent: str, started: float, summary: str) -> list[dict]:
    """向 agent_summary 追加一条节点执行摘要（阶段/Agent/毫秒耗时/一句话结论）。

    先 list(...) 复制旧列表再 append——节点返回值必须整体替换该字段
    （LangGraph 浅合并），原地修改不会被感知。最终拼进报告的
    "Agent 执行摘要"章节。
    """
    items = list(state.get("agent_summary") or [])
    items.append(
        {
            "stage": stage,
            "agent": agent,
            "duration_ms": int((time.monotonic() - started) * 1000),  # 单调时钟，不受系统改时间影响
            "summary": summary,
        }
    )
    return items


def _merge_usage(state: AssessmentState, llm: LLMClient) -> dict[str, int]:
    """把本节点 LLMClient 消耗的 token 合并进状态累计值。

    每个节点各自 new LLMClient（各算各的 usage、互不干扰），这里做跨节点
    累加；report_gen 节点最后把总和写回 assessment_tasks.token_usage，
    用于成本核算与前端展示。
    """
    previous = state.get("token_usage") or {}
    usage = llm.usage.as_dict()
    return {
        "prompt_tokens": int(previous.get("prompt_tokens", 0)) + usage["prompt_tokens"],
        "completion_tokens": int(previous.get("completion_tokens", 0))
        + usage["completion_tokens"],
    }


async def recon_node(state: AssessmentState) -> dict:
    """阶段 1/5 · ReconAgent：环境侦察。

    识别技术栈（语言/框架/构建工具/数据库）、提取路由与测试账号、
    推断容器内启动命令与监听端口。结果两条出路：
    - 回写 projects.tech_stack（落库，跨任务复用）；
    - 序列化进 state["recon"]，供阶段 3 动态验证直接复用（无需重跑）。

    节点五步契约（所有节点一致，这里以本节点为例）：
    1) 重开 session 按 task_id 重载上下文；2) 检查用户终止请求；
    3) _set_stage 先写库再广播阶段推进；4) 业务放线程池执行；
    5) 只返回增量字段（LangGraph 自动合并进状态）。
    """
    started = time.monotonic()
    async with SessionLocal() as session:  # 节点内自开短生命周期会话
        # 契约第 1 步：重载上下文（状态里只有 task_id，不带 ORM 对象）
        task, project = await _load_context(session, state["task_id"])
        # 契约第 2 步：终止检查——用户点"停止"后，节点在干正事之前先退出
        if await _abort_requested(session, task):
            raise TaskAborted()
        # 契约第 3 步：先落库再广播（前端进度条与 task_logs 都以此为准）
        emit = _make_emit(task.id, "recon", "ReconAgent")
        await _set_stage(session, task, "recon", emit, "阶段 1/5：环境侦察开始")
        # 契约第 4 步：run_recon 是同步阻塞代码（遍历源码树），
        # 用 to_thread 丢进线程池，避免卡死 Worker 的事件循环
        llm = LLMClient()
        recon = await asyncio.to_thread(
            run_recon, Path(project.workspace_path), llm
        )
        # 识别出的技术栈回写项目表；total_lines 兜底为 0（避免 None 写库）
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
    """阶段 2/5 · CodeAuditAgent：静态源码审计。

    三层扫描：规则污点追踪（全量文件）→ 可选 Semgrep（若安装）→
    LLM 复核（最多挑 8 个高危候选判断真伪）。候选经
    _persist_candidates 批量落库为 Unverified；前 120 条同时放进
    state["candidates"]——阶段 3 靠它反查出每条漏洞对应的污点路径。
    """
    started = time.monotonic()
    async with SessionLocal() as session:
        # 契约第 1~3 步：重载上下文 / 终止检查 / 阶段推进（同 recon_node）
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "code_audit", "CodeAuditAgent")
        await _set_stage(session, task, "code_audit", emit, "阶段 2/5：静态源码审计开始")
        # run_audit 内部自带 to_thread，这里可直接 await（与 recon 不同）
        llm = LLMClient()
        audit = await run_audit(
            Path(project.workspace_path),
            llm=llm,
            semgrep_binary=settings.semgrep_binary,
            emit=lambda level, message: emit(level, message, None),  # 适配签名差异
        )
        # 批量落库：candidates → vulnerabilities（verify_status=Unverified）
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
            # 只取前 120 条进状态：防状态膨胀，库里才是全量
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
    """把状态里的 dict 列表反序列化回 Candidate 数据类（阶段 3 用）。

    checkpoint / 状态里只能存 JSON，taint_path 经序列化可能变成
    tuple→list 之外的形态，这里显式归一成 list 再重建对象。
    """
    restored: list[Candidate] = []
    for item in state.get("candidates") or []:
        data = dict(item)
        data["taint_path"] = list(data.get("taint_path") or [])  # 归一污点路径类型
        restored.append(Candidate(**data))
    return restored


async def poc_node(state: AssessmentState) -> dict:
    """阶段 3/5 · PoCVerifyAgent：动态无害 PoC 验证。

    从状态恢复侦察结果与候选列表、从库里读出漏洞记录，按"创建顺序"
    重建 vuln_code → Candidate 映射（落库与入状态同序，见 audit_node），
    交给共享的 _dynamic_verify：在一次性沙箱里启动目标应用、发送
    无害探针（如 ' OR '1'='1），验证通过升级 Verified，失败的按规则
    降级 severity/CVSS。验证结论直接写库、不回传状态——后续节点从库里读。
    """
    started = time.monotonic()
    async with SessionLocal() as session:
        # 契约第 1~3 步：重载上下文 / 终止检查 / 阶段推进
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "poc_verify", "PoCVerifyAgent")
        await _set_stage(session, task, "poc_verify", emit, "阶段 3/5：动态无害 PoC 验证开始")
        # 从状态反序列化（这是状态存在的意义：阶段 1 的成果免重跑）
        recon = ReconResult(**state["recon"])
        candidates = _restore_candidates(state)
        # 从库里读全量漏洞；排序键与 _persist_candidates 的插入顺序一致，
        # 保证 candidates[i] 对应第 i 条漏洞
        vulns = list(
            (
                await session.execute(
                    select(Vulnerability)
                    .where(Vulnerability.task_id == task.id)
                    .order_by(Vulnerability.created_at, Vulnerability.vuln_code)
                )
            ).scalars()
        )
        # 建立漏洞编号 → 污点候选 的映射：动态验证要拿到代码位置与污点路径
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
    """阶段 4/5 · ExploitPatchAgent：攻击链推演 + 补丁生成。

    从库里读全部漏洞（Verified 优先参与组链），按权限跃迁规则组装
    攻击 DAG（如 SQLi→FileUpload→RCE）落库 attack_chains，供前端
    Vue Flow 渲染；再由共享的 _patch_stage 为每个可修复漏洞生成
    unified diff 补丁（git apply --check 校验后写 patch_diff）。
    """
    started = time.monotonic()
    async with SessionLocal() as session:
        # 契约第 1~3 步：重载上下文 / 终止检查 / 阶段推进
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "exploit_chain", "ExploitPatchAgent")
        await _set_stage(
            session, task, "exploit_chain", emit, "阶段 4/5：攻击链推演与补丁生成开始"
        )
        # 漏洞全量从库里来（含阶段 3 刚升级为 Verified 的），状态里没有
        vulns = list(
            (
                await session.execute(
                    select(Vulnerability).where(Vulnerability.task_id == task.id)
                )
            ).scalars()
        )
        vuln_dicts = [vuln_to_dict(vuln) for vuln in vulns]
        chains = build_attack_chains(vuln_dicts)  # 纯函数：规则组链，不碰库
        for chain in chains:
            # dag_nodes/dag_edges 是 JSONB 列，结构与前端 Vue Flow 直接兼容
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
        await session.commit()  # 攻击链先落库，后面补丁失败也不丢链
        # 补丁生成：模板化修复 + LLM 兜底 + git apply --check 校验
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
    """阶段 5/5 · ReportAgent：报告汇编与收尾（唯一修改任务终态的节点）。

    汇总库里全部漏洞/攻击链 + 状态里的 recon/agent_summary，计算
    评分（critical -25 / high -15 / medium -8，未验证减半）与风险等级，
    产出 Markdown + JSON 双格式报告归档到 project_archives，
    最后把任务置 completed 并写回评分/token 用量。
    """
    started = time.monotonic()
    async with SessionLocal() as session:
        # 契约第 1~3 步：重载上下文 / 终止检查 / 阶段推进
        task, project = await _load_context(session, state["task_id"])
        if await _abort_requested(session, task):
            raise TaskAborted()
        emit = _make_emit(task.id, "report_gen", "ReportAgent")
        await _set_stage(session, task, "report_gen", emit, "阶段 5/5：安全报告汇编开始")
        # 从库里读最终态数据（漏洞 + 攻击链）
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
        # LLM 可用则生成 200 字中文摘要；离线/失败时留空，不阻塞收尾
        llm = LLMClient()
        narrative = ""
        if llm.available:
            narrative = await llm.narrative(
                "\n".join(
                    f"{vuln.vuln_code} {vuln.title} {vuln.verify_status} {vuln.severity}"
                    for vuln in vulns
                )
            ) or ""
        token_usage = _merge_usage(state, llm)  # 含本节点 + 前四节点的总用量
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
        # 双格式归档：Markdown（人读/下载）+ JSON（前端结构化渲染）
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
        # 收尾：写任务终态（评分/等级/token），一次 commit 原子提交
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
            "completed": True,  # 图即将走完 report_gen → END，标记完成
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
    """构建并编译五节点线性图（每次评估现建一张，图本身无状态）。

    拓扑（无条件边——所有转移都是静态的，"下一步去哪"不依赖运行时数据）：

        START → recon → code_audit → poc_verify → exploit_chain → report_gen → END

    - add_node 只是"注册"节点，不决定执行顺序；
    - set_entry_point("recon") 声明唯一入口。初始状态里没有任何路由信息，
      第一个执行谁完全由它决定（新版 API 等价写法：add_edge(START, "recon")）；
      若不设入口，compile() 会直接报错；
    - add_edge 逐段接线；report_gen 接 END 表示图在此终止，
      LangGraph 随后把最终状态作为 ainvoke 的返回值。
    """
    graph = StateGraph(AssessmentState)  # 状态 schema：节点返回值会按键浅合并
    graph.add_node("recon", recon_node)
    graph.add_node("code_audit", audit_node)
    graph.add_node("poc_verify", poc_node)
    graph.add_node("exploit_chain", exploit_node)
    graph.add_node("report_gen", report_node)
    # 入口：唯一。图从这里开始遍历
    graph.set_entry_point("recon")
    # 线性接线：上一阶段的产出（状态 + 数据库）就是下一阶段的输入
    graph.add_edge("recon", "code_audit")
    graph.add_edge("code_audit", "poc_verify")
    graph.add_edge("poc_verify", "exploit_chain")
    graph.add_edge("exploit_chain", "report_gen")
    graph.add_edge("report_gen", END)  # 出口：报告完成即终止
    # compile() 做完整性校验（无入口/无出口/悬空节点都会报错），
    # 返回的可执行体支持 invoke / ainvoke / stream
    return graph.compile()


async def run_assessment_graph(task_id: uuid.UUID | str) -> None:
    """图编排总入口（runner 在 AUTOSEC_ORCHESTRATOR=langgraph 时调用）。

    流程：启动日志基础设施 → 置 running → ainvoke 初始状态 → 异常分类落库。
    三类异常与 DB status 的对应关系（与顺序编排保持一致）：
    - TaskAborted    → stopped（用户主动终止，保留阶段性漏洞/日志/沙箱销毁）
    - CancelledError → stopped（Worker 超时/被杀；处理完继续 raise 让上层感知）
    - 其他 Exception → failed（记录异常类型与消息，供前端排障）
    finally 里 flush 日志缓冲，保证最后一批 task_logs 不丢。
    """
    task_uuid = uuid.UUID(str(task_id))
    # 基础设施：后台批量写日志线程 + Redis Pub/Sub 实时通道
    log_writer.start()
    await bus.start()
    # 预置阶段：把任务置 running。若已 stopped（用户抢在启动前点了停止），
    # 或任务不存在（被删除），直接退出不进图
    async with SessionLocal() as session:
        task = await session.get(AssessmentTask, task_uuid)
        if task is None or task.status == "stopped":
            return
        task.status = "running"
        task.started_at = task.started_at or _now()  # 幂等：重跑不覆盖原始开始时间
        task.finished_at = None                      # 清掉上次失败/停止的结束时间
        await session.commit()
    # 启动事件（Orchestrator 身份）：前端日志面板第一条"流水线开始"消息
    log_event(
        task_uuid,
        stage="recon",
        agent="Orchestrator",
        level="INFO",
        message="LangGraph 五阶段状态机启动：recon → code_audit → poc_verify → exploit_chain → report_gen",
    )
    try:
        compiled = build_graph()
        # 初始状态：只带 task_id 与空集合。不含任何路由信息——
        # 第一个执行哪个节点由 set_entry_point 决定，后续由边决定
        await compiled.ainvoke(
            {
                "task_id": str(task_uuid),
                "stage": "created",  # 仅展示用，图的执行不看这个字段
                "agent_summary": [],
                "candidates": [],
                "token_usage": {"prompt_tokens": 0, "completion_tokens": 0},
            }
        )
    except TaskAborted:
        # 用户终止：节点在干正事前检查到 abort 标志并抛出。
        # 只在任务尚未完成/失败时才改状态，避免覆盖正常终态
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
        # 强制终止（Celery 超时回收 / 进程被杀）：同样落 stopped，
        # 但必须继续向上抛，让调用方（asyncio.run / Celery）感知到取消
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
        # 兜底异常：任何节点抛出的非终止类异常（LLM 崩溃、沙箱错误、脏数据…）
        # 都落 failed，完整堆栈进 Worker 日志，摘要进 task_logs 给前端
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
        # 无论成败：把缓冲里最后一批日志强制刷进 task_logs，
        # 否则任务结束后前端会"丢"最后几条流水
        await log_writer.flush()
