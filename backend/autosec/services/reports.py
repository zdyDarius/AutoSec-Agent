"""报告重建、HTML 渲染与 PDF 导出。"""

from __future__ import annotations

import io
import logging
import re
from datetime import datetime
from typing import Any

from jinja2 import Template
from markdown_it import MarkdownIt
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from autosec.models import (
    AssessmentTask,
    AttackChain,
    Project,
    TaskLog,
    Vulnerability,
)
from autosec.services.agents.report import build_report
from autosec.services.pipeline import vuln_to_dict

logger = logging.getLogger(__name__)

md = MarkdownIt("commonmark").enable(["table", "strikethrough"])

HTML_TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<title>{{ title }}</title>
<style>
  @page { size: A4; margin: 18mm 16mm 18mm 16mm;
    @top-center { content: "{{ title }}"; font-size: 9pt; color: #667; }
    @bottom-right { content: "第 " counter(page) " / " counter(pages) " 页"; font-size: 9pt; color: #667; } }
  body { font-family: "PingFang SC", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif;
         color: #1f2937; line-height: 1.7; font-size: 11pt; }
  h1 { font-size: 22pt; color: #0f172a; border-bottom: 3px solid #2563eb; padding-bottom: 8px; }
  h2 { font-size: 16pt; color: #1d4ed8; margin-top: 28px; border-left: 5px solid #2563eb; padding-left: 10px; }
  h3 { font-size: 13pt; color: #0f172a; margin-top: 20px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 9.5pt; }
  th, td { border: 1px solid #d1d5db; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #eff6ff; }
  pre { background: #0f172a; color: #e2e8f0; padding: 12px; border-radius: 6px; overflow-x: auto;
        font-size: 8.5pt; white-space: pre-wrap; word-break: break-all; }
  code { font-family: "SFMono-Regular", Consolas, monospace; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
  blockquote { border-left: 4px solid #f59e0b; background: #fffbeb; margin: 10px 0; padding: 8px 12px; color: #92400e; }
  .meta { color: #64748b; font-size: 9.5pt; }
</style>
</head>
<body>
<div class="meta">生成时间：{{ generated_at }}</div>
{{ body | safe }}
</body>
</html>
"""


async def collect_report(session: AsyncSession, task: AssessmentTask) -> tuple[dict[str, Any], str]:
    project = await session.get(Project, task.project_id) if task.project_id else None
    if project is None:
        raise ValueError("项目不存在")
    vulns = list(
        (await session.execute(select(Vulnerability).where(Vulnerability.task_id == task.id))).scalars()
    )
    chains = list(
        (await session.execute(select(AttackChain).where(AttackChain.task_id == task.id))).scalars()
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
    order = ["recon", "code_audit", "poc_verify", "exploit_chain", "report_gen"]
    agent_names = {
        "recon": "ReconAgent",
        "code_audit": "CodeAuditAgent",
        "poc_verify": "PoCVerifyAgent",
        "exploit_chain": "ExploitPatchAgent",
        "report_gen": "ReportAgent",
    }
    summary = []
    for stage, first_at, last_at, count in sorted(
        stage_rows, key=lambda row: order.index(row[0]) if row[0] in order else 99
    ):
        summary.append(
            {
                "stage": stage,
                "agent": agent_names.get(stage, "Agent"),
                "duration_ms": int((last_at - first_at).total_seconds() * 1000) if first_at and last_at else 0,
                "summary": f"{count} 条执行日志",
            }
        )
    structured, markdown = build_report(
        task={
            "id": str(task.id),
            "status": task.status,
            "started_at": task.started_at,
            "finished_at": task.finished_at,
            "sandbox_seq": task.sandbox_seq,
            "token_usage": task.token_usage,
        },
        project={
            "id": str(project.id),
            "name": project.name,
            "source_type": project.source_type,
            "git_url": project.git_url,
            "tech_stack": project.tech_stack,
            "total_lines": project.total_lines,
        },
        recon={"tech_stack": project.tech_stack},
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
        agent_summary=summary,
    )
    structured["project_name"] = project.name
    return structured, markdown


def render_html(markdown: str, title: str) -> str:
    body = md.render(markdown)
    return Template(HTML_TEMPLATE).render(
        title=title,
        body=body,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    )


def render_pdf(markdown: str, title: str) -> bytes:
    html_text = render_html(markdown, title)
    try:
        from weasyprint import HTML  # type: ignore

        return HTML(string=html_text).write_pdf()
    except Exception as exc:  # WeasyPrint 依赖系统库，缺失时走 ReportLab
        logger.info("WeasyPrint 不可用，使用 ReportLab 生成 PDF: %s", exc)
    return _reportlab_pdf(markdown, title)


def _reportlab_pdf(markdown: str, title: str) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.platypus import (
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
    base = getSampleStyleSheet()
    styles = {
        "title": ParagraphStyle(
            "CJKTitle", parent=base["Title"], fontName="STSong-Light", fontSize=20, leading=27
        ),
        "h1": ParagraphStyle(
            "CJKH1", parent=base["Heading1"], fontName="STSong-Light", fontSize=14.5,
            leading=21, spaceBefore=14, textColor=colors.HexColor("#1d4ed8"),
        ),
        "h2": ParagraphStyle(
            "CJKH2", parent=base["Heading2"], fontName="STSong-Light", fontSize=12,
            leading=18, spaceBefore=10, textColor=colors.HexColor("#0f172a"),
        ),
        "body": ParagraphStyle(
            "CJKBody", parent=base["BodyText"], fontName="STSong-Light", fontSize=9.5,
            leading=15, spaceAfter=3,
        ),
        "quote": ParagraphStyle(
            "CJKQuote", parent=base["BodyText"], fontName="STSong-Light", fontSize=9,
            leading=14, leftIndent=8, textColor=colors.HexColor("#92400e"),
            backColor=colors.HexColor("#fffbeb"), borderPadding=4, spaceAfter=6,
        ),
        "code": ParagraphStyle(
            "CJKCode", parent=base["Code"], fontName="Courier", fontSize=7.5,
            leading=10, backColor=colors.HexColor("#0f172a"),
            textColor=colors.HexColor("#e2e8f0"), borderPadding=4, spaceAfter=6,
        ),
        "cell": ParagraphStyle(
            "CJKCell", parent=base["BodyText"], fontName="STSong-Light", fontSize=7.5,
            leading=10,
        ),
        "head": ParagraphStyle(
            "CJKHead", parent=base["BodyText"], fontName="STSong-Light", fontSize=7.8,
            leading=11, textColor=colors.HexColor("#1e3a8a"),
        ),
    }

    def inline(text: str) -> str:
        safe = _escape(text)
        safe = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", safe)
        safe = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", safe)
        safe = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", safe)
        safe = re.sub(r"`([^`]+)`", r'<font name="Courier">\1</font>', safe)
        return safe

    def is_separator(cells: list[str]) -> bool:
        return bool(cells) and all(re.fullmatch(r":?-{2,}:?", cell.strip()) for cell in cells)

    def build_table(raw_lines: list[list[str]]):
        width = 178 * mm
        lengths = []
        for col in range(max(len(row) for row in raw_lines)):
            lengths.append(max((len(row[col]) if col < len(row) else 1) for row in raw_lines))
        total = sum(lengths) or 1
        col_widths = [max(18 * mm, width * (length / total)) for length in lengths]
        scale = width / sum(col_widths)
        col_widths = [item * scale for item in col_widths]
        data = []
        for row_index, row in enumerate(raw_lines):
            style = styles["head"] if row_index == 0 else styles["cell"]
            data.append(
                [Paragraph(inline(row[col]) if col < len(row) else "", style) for col in range(len(lengths))]
            )
        table = Table(data, colWidths=col_widths, repeatRows=1)
        table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eff6ff")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 3),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        return table

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=title,
    )
    story: list[Any] = []
    in_code = False
    code_lines: list[str] = []
    table_lines: list[list[str]] = []

    def flush_table() -> None:
        nonlocal table_lines
        if not table_lines:
            return
        rows = [row for row in table_lines if not is_separator(row)]
        if rows:
            story.append(build_table(rows))
            story.append(Spacer(1, 5))
        table_lines = []

    for raw_line in markdown.splitlines():
        line = raw_line.rstrip()
        if line.startswith("```"):
            if in_code:
                story.append(
                    Paragraph("<br/>".join(_escape(item) for item in code_lines), styles["code"])
                )
                code_lines = []
                in_code = False
            else:
                flush_table()
                in_code = True
            continue
        if in_code:
            code_lines.append(line)
            continue
        if line.strip().startswith("|"):
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            table_lines.append(cells)
            continue
        flush_table()
        if not line.strip():
            story.append(Spacer(1, 3))
            continue
        if line.startswith("# "):
            story.append(Paragraph(inline(line[2:]), styles["title"]))
        elif line.startswith("## "):
            story.append(Paragraph(inline(line[3:]), styles["h1"]))
        elif line.startswith("### "):
            story.append(Paragraph(inline(line[4:]), styles["h2"]))
        elif line.startswith("> "):
            story.append(Paragraph(inline(line[2:]), styles["quote"]))
        elif line.startswith(("- ", "* ")):
            story.append(Paragraph("- " + inline(line[2:]), styles["body"]))
        elif line.strip() == "---":
            story.append(Spacer(1, 6))
        else:
            story.append(Paragraph(inline(line), styles["body"]))
    flush_table()
    if code_lines:
        story.append(Paragraph("<br/>".join(_escape(item) for item in code_lines), styles["code"]))
    doc.build(story)
    return buffer.getvalue()


def _escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
