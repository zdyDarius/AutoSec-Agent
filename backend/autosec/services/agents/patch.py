"""Diff 修复补丁生成与 `git apply --check` 校验。"""

from __future__ import annotations

import difflib
import logging
import re
import subprocess
from pathlib import Path
from typing import Any

from autosec.services.llm import LLMClient

logger = logging.getLogger(__name__)

ADVICE = {
    "SQLi": "使用参数化查询/预编译语句；动态表名或排序字段必须走白名单校验，禁止字符串拼接 SQL。",
    "IDOR": "对资源访问统一做归属校验（resource.owner_id == current_user.id），或使用不可枚举的资源令牌。",
    "SecretLeak": "立即轮换泄露凭据，改用环境变量/密钥管理服务注入，并在 CI 中加入密钥扫描。",
    "RCE": "禁止把外部输入拼入命令；使用无 shell 的参数化调用并对可执行命令做白名单。",
    "FileUpload": "校验扩展名白名单、真实文件类型与大小，上传目录禁止执行权限，文件重命名存储。",
    "Deserialization": "禁止反序列化不可信数据；改用 JSON 等数据格式，并对反序列化类做白名单。",
    "PathTraversal": "对文件名调用 basename，规范化后校验必须位于允许目录内，拒绝 `..` 与绝对路径。",
}


def _language(path: str) -> str:
    suffix = Path(path).suffix.lower()
    if suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"):
        return "js"
    if suffix in (".java", ".kt"):
        return "java"
    if suffix == ".py":
        return "python"
    if suffix == ".go":
        return "go"
    if suffix == ".xml":
        return "xml"
    return "text"


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" "))]


def _find_line(lines: list[str], target: int, needle: str = "") -> int:
    index = max(0, min(len(lines) - 1, target - 1))
    if needle and needle in lines[index]:
        return index
    for offset in range(0, min(40, len(lines))):
        for candidate in (index + offset, index - offset):
            if 0 <= candidate < len(lines) and (not needle or needle in lines[candidate]):
                return candidate
    return index


def _source_variable(lines: list[str], line_index: int, category: str) -> str:
    window = "\n".join(lines[max(0, line_index - 6) : line_index + 2])
    patterns = [
        r"req\.(?:query|body|params)\.([A-Za-z_$][\w$]*)",
        r"req\.(?:query|body|params)\[['\"]([^'\"]+)['\"]\]",
        r"request\.(?:args|form)\.get\(\s*['\"]([^'\"]+)['\"]",
        r"@RequestParam\([^)]*\)\s+\w+\s+([A-Za-z_]\w*)",
        r"@PathVariable\([^)]*\)\s+\w+\s+([A-Za-z_]\w*)",
    ]
    for pattern in patterns:
        match = re.search(pattern, window)
        if match:
            return match.group(1)
    return "input" if category in ("RCE", "FileUpload") else "id"


def _guard(category: str, language: str, variable: str, indent: str) -> list[str]:
    var = variable
    if category == "IDOR":
        if language == "js":
            return [
                f"{indent}if (req.user && String(req.user.id) !== String(req.params.{var})) {{",
                f"{indent}  return res.status(403).json({{ error: 'Forbidden' }});",
                f"{indent}}}",
            ]
        if language == "java":
            return [
                f"{indent}if (currentUser == null || !currentUser.getId().equals({var})) {{",
                f"{indent}    throw new org.springframework.security.access.AccessDeniedException(\"Forbidden\");",
                f"{indent}}}",
            ]
        if language == "python":
            return [
                f"{indent}if current_user is None or str(current_user.id) != str({var}):",
                f"{indent}    raise HTTPException(status_code=403, detail=\"Forbidden\")",
            ]
    if category in ("SQLi", "RCE", "PathTraversal"):
        if language == "js":
            check = "[A-Za-z0-9_\\-]" if category == "SQLi" else "[^;|&`$\\n]"
            return [
                f"{indent}if (!/^{check}+$/.test(String({var}))) {{",
                f"{indent}  return res.status(400).json({{ error: 'invalid parameter' }});",
                f"{indent}}}",
            ]
        if language == "java":
            return [
                f"{indent}if ({var} == null || !{var}.matches(\"^[A-Za-z0-9_-]+\")) {{",
                f"{indent}    throw new IllegalArgumentException(\"invalid parameter\");",
                f"{indent}}}",
            ]
        if language == "python":
            return [
                f"{indent}if not re.fullmatch(r\"[A-Za-z0-9_-]+\", str({var})):",
                f"{indent}    raise HTTPException(status_code=400, detail=\"invalid parameter\")",
            ]
    if category == "FileUpload":
        if language == "js":
            return [
                f"{indent}const autosecExt = require('path').extname({var}.originalname || '').toLowerCase();",
                f"{indent}if (!['.png', '.jpg', '.jpeg', '.gif', '.pdf', '.txt'].includes(autosecExt)) {{",
                f"{indent}  return res.status(400).json({{ error: 'file type not allowed' }});",
                f"{indent}}}",
            ]
        if language == "java":
            return [
                f"{indent}String autosecName = {var}.getOriginalFilename();",
                f"{indent}if (autosecName == null || !autosecName.matches(\"(?i).*\\\\.(png|jpg|jpeg|gif|pdf|txt)$\")) {{",
                f"{indent}    throw new IllegalArgumentException(\"file type not allowed\");",
                f"{indent}}}",
            ]
    if category == "PathTraversal" and language == "js":
        return [
            f"{indent}if (String({var}).includes('..') || String({var}).includes('/')) {{",
            f"{indent}  return res.status(400).json({{ error: 'invalid path' }});",
            f"{indent}}}",
        ]
    return []


def _replace_secret(line: str, language: str, secret: str) -> str:
    env_name = "AUTOSEC_SECRET_KEY"
    if language == "js":
        replacement = f"process.env.{env_name}"
    elif language == "java":
        replacement = f'System.getenv("{env_name}")'
    elif language == "python":
        replacement = f'os.environ.get("{env_name}", "")'
    else:
        replacement = f'"${{{env_name}}}"'
    # 只替换带引号的字面量，保留赋值语句结构
    return re.sub(r"(['\"])" + re.escape(secret) + r"\1", replacement, line)


def build_patch(
    *,
    vuln: dict[str, Any],
    source_root: Path,
    llm: LLMClient | None = None,
    project_name: str = "",
) -> tuple[str | None, str, bool, str]:
    """返回 (unified diff, remediation advice, validated, note)。"""
    file_path = vuln.get("file_path", "")
    category = vuln.get("category", "")
    advice = ADVICE.get(category, "请人工复核并采用最小权限、输入校验与安全编码规范修复。")
    if not file_path:
        return None, advice, False, "缺少文件路径"
    target = (source_root / file_path).resolve()
    root = source_root.resolve()
    if root not in target.parents and target != root:
        return None, advice, False, "文件路径越界"
    if not target.is_file():
        return None, advice, False, "源码文件不存在"
    original = target.read_text(encoding="utf-8", errors="replace")
    lines = original.splitlines()
    language = _language(file_path)
    line_index = _find_line(lines, int(vuln.get("start_line", 1)))
    variable = _source_variable(lines, line_index, category)
    indent = _indent(lines[line_index]) if lines else "    "
    modified = list(lines)

    if category == "SecretLeak":
        secret_match = re.search(
            r"(['\"])([A-Za-z0-9/+=_\-]{16,})\1", lines[line_index] if lines else ""
        )
        if not secret_match:
            return None, advice, False, "未能在目标行定位硬编码字面量"
        modified[line_index] = _replace_secret(
            lines[line_index], language, secret_match.group(2)
        )
    elif category == "SQLi" and language == "xml":
        modified = [re.sub(r"\$\{([^}]+)\}", r"#{\1}", line) for line in lines]
    else:
        guard = _guard(category, language, variable, indent)
        if not guard:
            return None, advice, False, f"{category} 暂无模板化补丁"
        modified[line_index:line_index] = guard

    diff = list(
        difflib.unified_diff(
            lines,
            modified,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="",
        )
    )
    if not diff:
        return None, advice, False, "补丁为空"
    patch_text = "\n".join(diff) + "\n"
    validated, note = _validate_patch(source_root, patch_text)
    if category == "SQLi":
        advice += " 若无法使用参数化查询，至少对排序字段/表名做严格白名单。"
    return patch_text, advice, validated, note


def _validate_patch(source_root: Path, patch_text: str) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            ["git", "apply", "--check", "-p1", "--unsafe-paths", "-"],
            input=patch_text,
            text=True,
            capture_output=True,
            cwd=str(source_root),
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"补丁校验无法执行: {exc}"
    if result.returncode == 0:
        return True, "补丁已通过 git apply --check"
    return False, f"补丁校验未通过: {(result.stderr or result.stdout).strip()[-300:]}"
