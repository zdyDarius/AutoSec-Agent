"""Report Agent：安全评分、结构化 JSON 与 Markdown 报告汇编。"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

SEVERITY_DEDUCTION = {"critical": 25, "high": 15, "medium": 8, "low": 0}
SEVERITY_LABEL = {"critical": "极高危", "high": "高危", "medium": "中危", "low": "低危"}
RISK_LABEL = {"critical": "极高危", "high": "高危", "medium": "中危", "safe": "安全"}
CATEGORY_LABEL = {
    "SQLi": "SQL 注入",
    "RCE": "远程代码执行",
    "IDOR": "越权访问",
    "FileUpload": "任意文件上传",
    "Deserialization": "不安全反序列化",
    "SecretLeak": "敏感信息泄露",
    "PathTraversal": "路径遍历",
}


def compute_score(vulnerabilities: list[dict[str, Any]]) -> int:
    score = 100.0
    for vuln in vulnerabilities:
        deduction = SEVERITY_DEDUCTION.get(vuln.get("severity", "low"), 0)
        if vuln.get("verify_status") != "Verified":
            deduction *= 0.5
        score -= deduction
    return max(0, int(round(score)))


def compute_risk(vulnerabilities: list[dict[str, Any]], score: int) -> str:
    verified = [v for v in vulnerabilities if v.get("verify_status") == "Verified"]
    if any(v.get("severity") == "critical" for v in verified):
        return "critical"
    if any(v.get("severity") == "high" for v in verified):
        return "high"
    if any(v.get("severity") == "critical" for v in vulnerabilities):
        return "high"
    if any(v.get("severity") == "medium" for v in verified):
        return "medium"
    if score < 90:
        return "medium"
    return "safe"


def _fmt_time(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    return str(value or "-")


def build_report(
    *,
    task: dict[str, Any],
    project: dict[str, Any],
    recon: dict[str, Any],
    vulnerabilities: list[dict[str, Any]],
    attack_chains: list[dict[str, Any]],
    agent_summary: list[dict[str, Any]],
    narrative: str = "",
) -> tuple[dict[str, Any], str]:
    score = compute_score(vulnerabilities)
    risk = compute_risk(vulnerabilities, score)
    verified = [v for v in vulnerabilities if v.get("verify_status") == "Verified"]
    unverified = [v for v in vulnerabilities if v.get("verify_status") != "Verified"]
    category_counts = Counter(v.get("category", "Unknown") for v in vulnerabilities)
    severity_counts = Counter(v.get("severity", "low") for v in vulnerabilities)
    verified_ratio = round(len(verified) / len(vulnerabilities) * 100, 1) if vulnerabilities else 0.0

    structured = {
        "task_id": task.get("id"),
        "project": {
            "id": project.get("id"),
            "name": project.get("name"),
            "source_type": project.get("source_type"),
            "git_url": project.get("git_url"),
            "tech_stack": project.get("tech_stack", {}),
            "total_lines": project.get("total_lines", 0),
        },
        "execution": {
            "status": task.get("status"),
            "started_at": task.get("started_at"),
            "finished_at": task.get("finished_at"),
            "sandbox_seq": task.get("sandbox_seq"),
            "token_usage": task.get("token_usage", {}),
            "agent_summary": agent_summary,
        },
        "score": score,
        "risk_level": risk,
        "risk_label": RISK_LABEL[risk],
        "verified_ratio": verified_ratio,
        "counts": {
            "total": len(vulnerabilities),
            "verified": len(verified),
            "unverified": len(unverified),
            "by_severity": dict(severity_counts),
            "by_category": dict(category_counts),
        },
        "vulnerabilities": vulnerabilities,
        "attack_chains": attack_chains,
        "narrative": narrative,
    }

    lines: list[str] = []
    lines.append(f"# {project.get('name', '项目')} 自动化安全评估报告")
    lines.append("")
    lines.append("> 本报告由 AutoSec-Agent 多智能体系统自动生成：静态污点分析 + 沙箱内动态无害验证。")
    lines.append("")
    lines.append("## 一、项目概况与执行信息")
    lines.append("")
    lines.append(f"- **项目名称**：{project.get('name', '-')}")
    stack = project.get("tech_stack") or {}
    lines.append(
        f"- **技术栈**：{stack.get('language', '-')} / {stack.get('framework', '-')} / "
        f"{stack.get('build_tool', '-')} / 数据库 {stack.get('database', '-')}"
    )
    lines.append(f"- **扫描代码行数**：{project.get('total_lines', 0):,}")
    lines.append(f"- **评估起止时间**：{_fmt_time(task.get('started_at'))} ~ {_fmt_time(task.get('finished_at'))}")
    lines.append(f"- **沙箱租户序号**：{task.get('sandbox_seq', '-')}")
    usage = task.get("token_usage") or {}
    lines.append(
        f"- **模型消耗**：prompt {usage.get('prompt_tokens', 0):,} tokens / "
        f"completion {usage.get('completion_tokens', 0):,} tokens"
    )
    lines.append("")
    if agent_summary:
        lines.append("| 阶段 | Agent | 耗时(ms) | 产出摘要 |")
        lines.append("| --- | --- | ---: | --- |")
        for item in agent_summary:
            lines.append(
                f"| {item.get('stage')} | {item.get('agent')} | {item.get('duration_ms', 0)} | "
                f"{item.get('summary', '')} |"
            )
        lines.append("")

    lines.append("## 二、安全评分与风险大盘")
    lines.append("")
    lines.append(f"- **综合安全评分**：**{score} / 100**")
    lines.append(f"- **综合风险等级**：**{RISK_LABEL[risk]}**")
    lines.append(f"- **漏洞总数**：{len(vulnerabilities)}（已验证 {len(verified)}，疑似 {len(unverified)}）")
    lines.append(f"- **验证率**：{verified_ratio}%")
    lines.append("")
    lines.append("### 2.1 严重等级分布")
    lines.append("")
    lines.append("| 等级 | 数量 |")
    lines.append("| --- | ---: |")
    for severity in ("critical", "high", "medium", "low"):
        lines.append(f"| {SEVERITY_LABEL[severity]} | {severity_counts.get(severity, 0)} |")
    lines.append("")
    lines.append("### 2.2 漏洞类型占比")
    lines.append("")
    lines.append("| 类型 | 数量 |")
    lines.append("| --- | ---: |")
    for category, count in category_counts.most_common():
        lines.append(f"| {CATEGORY_LABEL.get(category, category)} | {count} |")
    lines.append("")

    lines.append("## 三、已验证漏洞清单")
    lines.append("")
    if not verified:
        lines.append("本次评估未发现通过动态验证的漏洞。")
        lines.append("")
    for index, vuln in enumerate(verified, start=1):
        lines.append(f"### 3.{index} {vuln.get('vuln_code')} {vuln.get('title')}")
        lines.append("")
        lines.append(f"- **漏洞类型**：{CATEGORY_LABEL.get(vuln.get('category'), vuln.get('category'))}")
        lines.append(f"- **严重等级**：{SEVERITY_LABEL.get(vuln.get('severity'), vuln.get('severity'))}（CVSS {vuln.get('cvss_score')}）")
        lines.append(f"- **验证状态**：✅ Verified")
        lines.append(f"- **源码位置**：`{vuln.get('file_path')}:{vuln.get('start_line')}-{vuln.get('end_line')}`")
        lines.append("")
        lines.append("**污点传播轨迹：**")
        lines.append("")
        lines.append("| 步骤 | 节点 | 位置 | 变量 | 说明 |")
        lines.append("| ---: | --- | --- | --- | --- |")
        for node in vuln.get("taint_path") or []:
            lines.append(
                f"| {node.get('step')} | {node.get('node_type')} | "
                f"`{node.get('file_path')}:{node.get('line_number')}` | "
                f"`{node.get('variable_name')}` | {node.get('explanation')} |"
            )
        lines.append("")
        evidence = vuln.get("poc_evidence") or {}
        if evidence:
            lines.append("**动态 PoC 验证证据：**")
            lines.append("")
            lines.append(f"- 目标：`{evidence.get('http_method')} {evidence.get('target_endpoint')}`")
            lines.append(f"- 命中特征：`{evidence.get('matched_signature')}`")
            lines.append(f"- 耗时：{evidence.get('execution_time_ms')} ms")
            lines.append("")
            lines.append("```http")
            lines.append((evidence.get("raw_request") or "")[:4000])
            lines.append("")
            lines.append((evidence.get("raw_response") or "")[:6000])
            lines.append("```")
            lines.append("")
        if vuln.get("patch_diff"):
            lines.append("**AI 推荐修复补丁（Unified Diff）：**")
            lines.append("")
            lines.append("```diff")
            lines.append(vuln["patch_diff"].strip())
            lines.append("```")
            lines.append("")
        if vuln.get("remediation_advice"):
            lines.append(f"**修复建议**：{vuln['remediation_advice']}")
            lines.append("")

    lines.append("## 四、未验证潜在隐患")
    lines.append("")
    if not unverified:
        lines.append("无。")
    else:
        lines.append("| 编号 | 类型 | 等级 | 位置 | 说明 |")
        lines.append("| --- | --- | --- | --- | --- |")
        for vuln in unverified:
            lines.append(
                f"| {vuln.get('vuln_code')} | {CATEGORY_LABEL.get(vuln.get('category'), vuln.get('category'))} | "
                f"{SEVERITY_LABEL.get(vuln.get('severity'), vuln.get('severity'))} | "
                f"`{vuln.get('file_path')}:{vuln.get('start_line')}` | {vuln.get('explanation', '')[:160]} |"
            )
    lines.append("")

    lines.append("## 五、多步攻击路径推演")
    lines.append("")
    if not attack_chains:
        lines.append("未形成多步组合攻击链。")
        lines.append("")
    for chain in attack_chains:
        lines.append(f"### {chain.get('chain_name')}")
        lines.append("")
        lines.append(chain.get("impact_summary", ""))
        lines.append("")
        nodes = {node["id"]: node for node in chain.get("dag_nodes", [])}
        for edge in chain.get("dag_edges", []):
            source = nodes.get(edge.get("source"), {})
            target = nodes.get(edge.get("target"), {})
            lines.append(
                f"{edge.get('source')} → {edge.get('target')}："
                f"**{source.get('label', '')}** 满足条件「{edge.get('condition_label')}」后进入 "
                f"**{target.get('label', '')}**（权限 {target.get('privilege_level', '-')}）"
            )
        lines.append("")
        lines.append("| 步骤 | 节点 | 权限级别 | 说明 |")
        lines.append("| ---: | --- | --- | --- |")
        for node in sorted(chain.get("dag_nodes", []), key=lambda item: item.get("step_order", 0)):
            lines.append(
                f"| {node.get('step_order')} | {node.get('label')} | {node.get('privilege_level')} | "
                f"{node.get('description')} |"
            )
        lines.append("")

    lines.append("## 六、安全整改建议")
    lines.append("")
    priority = {"critical": 1, "high": 2, "medium": 3, "low": 4}
    ordered = sorted(vulnerabilities, key=lambda item: (priority.get(item.get("severity"), 9), item.get("vuln_code", "")))
    lines.append("| 优先级 | 漏洞 | 建议 |")
    lines.append("| --- | --- | --- |")
    for vuln in ordered:
        lines.append(
            f"| P{priority.get(vuln.get('severity'), 4)} | {vuln.get('vuln_code')} {vuln.get('title')} | "
            f"{vuln.get('remediation_advice', '请参考修复补丁')} |"
        )
    lines.append("")
    if narrative:
        lines.append("## 七、评估摘要")
        lines.append("")
        lines.append(narrative)
        lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("*报告由 AutoSec-Agent 自动生成。动态验证载荷均为无害探针，不包含写入、删除、外连或持久化操作。*")
    markdown = "\n".join(lines)
    return structured, markdown
