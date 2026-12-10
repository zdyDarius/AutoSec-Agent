"""Semgrep CLI 集成（可选）。

Semgrep 只作为粗筛补充：命中后仍交给污点引擎/LLM 判定。
未安装 semgrep 时静默跳过，内置规则引擎继续工作。
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess
from pathlib import Path

from autosec.services.scanner import rules as R
from autosec.services.scanner.taint import Candidate

logger = logging.getLogger(__name__)

_RULES_FILE = Path(__file__).with_name("semgrep_rules.yaml")

_CHECK_CATEGORY = [
    ("sql", "SQLi"),
    ("sqli", "SQLi"),
    ("exec", "RCE"),
    ("rce", "RCE"),
    ("command", "RCE"),
    ("upload", "FileUpload"),
    ("idor", "IDOR"),
    ("authz", "IDOR"),
    ("deserial", "Deserialization"),
    ("pickle", "Deserialization"),
    ("secret", "SecretLeak"),
    ("traversal", "PathTraversal"),
]


def _category_for(check_id: str) -> str | None:
    lowered = check_id.lower()
    for token, category in _CHECK_CATEGORY:
        if token in lowered:
            return category
    return None


def run_semgrep(
    root: Path, *, binary: str = "", timeout: int = 120
) -> tuple[list[Candidate], bool, str | None]:
    executable = binary or shutil.which("semgrep")
    if not executable:
        return [], False, None
    command = [
        executable,
        "--config",
        str(_RULES_FILE),
        "--json",
        "--quiet",
        "--timeout",
        "30",
        "--max-target-bytes",
        "2000000",
        str(root),
    ]
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("Semgrep 执行失败: %s", exc)
        return [], False, str(exc)
    if result.returncode not in (0, 1):
        return [], True, (result.stderr or "")[-500:]
    try:
        payload = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        return [], True, f"Semgrep JSON 解析失败: {exc}"

    candidates: list[Candidate] = []
    for item in payload.get("results", []):
        check_id = str(item.get("check_id", ""))
        category = _category_for(check_id)
        if category is None:
            continue
        path = str(item.get("path", ""))
        path_obj = Path(path)
        if path_obj.is_absolute():
            try:
                relative = path_obj.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                relative = path_obj.name
        else:
            relative = path_obj.as_posix()
        start_line = int(item.get("start", {}).get("line", 1))
        end_line = int(item.get("end", {}).get("line", start_line))
        snippet = str(item.get("extra", {}).get("lines", ""))[:500]
        meta = R.CATEGORY_META[category]
        candidates.append(
            Candidate(
                category=category,
                title=f"{meta['title']} - Semgrep",
                severity=meta["severity"],
                cvss=float(meta["cvss"]),
                file_path=relative,
                start_line=start_line,
                end_line=end_line,
                taint_path=[
                    {
                        "step": 1,
                        "node_type": "SINK",
                        "file_path": relative,
                        "line_number": start_line,
                        "code_snippet": snippet.strip(),
                        "variable_name": "semgrep_match",
                        "explanation": f"Semgrep 规则 `{check_id}` 命中危险模式",
                    }
                ],
                code_snippet=snippet,
                explanation=f"Semgrep 规则 `{check_id}` 命中；待污点引擎/动态验证确认可利用性",
                confidence=0.62,
            )
        )
    return candidates, True, None
