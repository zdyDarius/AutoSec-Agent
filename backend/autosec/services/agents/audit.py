"""Code Audit Agent：规则扫描 + 污点追踪 + 可选 LLM 复核。"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Awaitable, Callable

from autosec.services.llm import LLMClient
from autosec.services.scanner.engine import ScanResult, scan_source
from autosec.services.scanner.taint import Candidate

Emit = Callable[[str, str], Awaitable[None]]


@dataclass
class AuditResult:
    candidates: list[Candidate]
    scan: ScanResult
    llm_judged: int = 0


async def run_audit(
    root: Path,
    *,
    llm: LLMClient | None = None,
    semgrep_binary: str = "",
    emit: Emit | None = None,
) -> AuditResult:
    async def log(level: str, message: str) -> None:
        if emit is not None:
            await emit(level, message)

    await log("INFO", "启动静态审计：Semgrep 粗筛 + Tree-sitter 风格调用链提取 + 污点传播判定")
    scan: ScanResult = await asyncio.to_thread(
        scan_source, root, use_semgrep=True, semgrep_binary=semgrep_binary
    )
    await log(
        "INFO",
        f"扫描完成：{scan.files_scanned} 个文件，{scan.units} 个分析单元，"
        f"候选漏洞 {len(scan.candidates)} 个；Semgrep={'可用' if scan.semgrep_used else '未启用'}",
    )
    if scan.semgrep_error:
        await log("WARN", f"Semgrep 运行异常：{scan.semgrep_error}")

    judged = 0
    if llm is not None and llm.available:
        # 只复核置信度较低或高危类别，控制 token 消耗
        targets = [c for c in scan.candidates if c.category in ("SQLi", "RCE", "IDOR", "Deserialization")][:8]
        for candidate in targets:
            context = (
                f"类别: {candidate.category}\n文件: {candidate.file_path}:{candidate.start_line}\n"
                f"污点轨迹: {candidate.taint_path}\n代码:\n{candidate.code_snippet}"
            )
            verdict = await llm.judge_taint(context)
            judged += 1
            if not verdict:
                continue
            if verdict.get("exploitable") is False:
                candidate.confidence *= 0.5
                candidate.explanation += f"；LLM 复核倾向于误报：{verdict.get('reason', '')}"
                candidate.severity = "medium" if candidate.severity in ("critical", "high") else "low"
                await log("WARN", f"[{candidate.file_path}:{candidate.start_line}] LLM 判定为疑似误报，降级为潜在隐患")
            else:
                candidate.confidence = min(0.98, candidate.confidence + 0.1)
                if verdict.get("reason"):
                    candidate.explanation += f"；LLM 判定：{verdict['reason']}"
                await log("INFO", f"[{candidate.file_path}:{candidate.start_line}] LLM 确认可利用性")

    return AuditResult(candidates=scan.candidates, scan=scan, llm_judged=judged)
