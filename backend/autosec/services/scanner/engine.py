"""扫描引擎：规则扫描 + 污点追踪 + Semgrep 合并。"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from autosec.services.scanner import rules as R
from autosec.services.scanner.semgrep import run_semgrep
from autosec.services.scanner.taint import (
    Candidate,
    Unit,
    analyze_cross_file,
    analyze_unit,
    extract_units,
)

logger = logging.getLogger(__name__)

SKIP_DIRS = {
    ".git", "node_modules", "target", "build", "dist", ".venv", "venv",
    "__pycache__", ".idea", ".gradle", "vendor", "bin", "obj", "coverage",
}
MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024
MAX_SCAN_FILES = 5000


@dataclass
class ScanResult:
    candidates: list[Candidate]
    files_scanned: int
    units: int
    semgrep_used: bool = False
    semgrep_error: str | None = None
    notes: list[str] = field(default_factory=list)


def _iter_source_files(root: Path):
    count = 0
    for path in root.rglob("*"):
        if count >= MAX_SCAN_FILES:
            break
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        suffix = path.suffix.lower()
        if suffix not in R.COMPILED_EXTENSIONS and suffix not in (".xml", ".properties", ".env", ".yml", ".yaml", ".json"):
            continue
        try:
            if path.stat().st_size > MAX_SCAN_FILE_BYTES:
                continue
        except OSError:
            continue
        count += 1
        yield path


def _scan_secrets(root: Path, files: list[Path]) -> list[Candidate]:
    candidates: list[Candidate] = []
    skip_json = {"package-lock.json", "composer.lock", "yarn.lock"}
    for path in files:
        if path.suffix.lower() in (".json",) and path.name in skip_json:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(text) > MAX_SCAN_FILE_BYTES:
            continue
        rel = path.relative_to(root).as_posix()
        for line_number, line in enumerate(text.splitlines(), start=1):
            if len(line) > 1000:
                continue
            for pattern, label in R.SECRET_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                value = match.group(1) if match.groups() else match.group(0)
                if any(token in line.lower() for token in ("example", "placeholder", "your_", "changeme", "dummy", "xxxx")):
                    continue
                if "${" in line or "process.env" in line or "os.environ" in line:
                    continue
                masked = value[:6] + "..." if len(value) > 6 else value
                candidates.append(
                    Candidate(
                        category="SecretLeak",
                        title=f"{R.CATEGORY_META['SecretLeak']['title']} - {label}",
                        severity=R.CATEGORY_META["SecretLeak"]["severity"],
                        cvss=float(R.CATEGORY_META["SecretLeak"]["cvss"]),
                        file_path=rel,
                        start_line=line_number,
                        end_line=line_number,
                        taint_path=[
                            {
                                "step": 1,
                                "node_type": "SOURCE",
                                "file_path": rel,
                                "line_number": line_number,
                                "code_snippet": line.strip()[:500],
                                "variable_name": label,
                                "explanation": f"源码中硬编码了可复用的敏感凭据（{masked}）",
                            }
                        ],
                        code_snippet=line.strip(),
                        explanation="凭据进入版本库后可被任何有代码访问权限的人复用，且无法按环境轮换",
                        confidence=0.92,
                    )
                )
                break
    return candidates


def _scan_mybatis(root: Path, files: list[Path]) -> list[Candidate]:
    """MyBatis XML 中 `${}` 直接拼接参数是典型 SQL 注入。"""
    candidates: list[Candidate] = []
    for path in files:
        if path.suffix.lower() != ".xml":
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        for index, line in enumerate(lines):
            match = re.search(r"\$\{([^}]+)\}", line)
            if not match:
                continue
            candidates.append(
                Candidate(
                    category="SQLi",
                    title=f"{R.CATEGORY_META['SQLi']['title']} - MyBatis ${match.group(1)}",
                    severity="critical",
                    cvss=9.1,
                    file_path=rel,
                    start_line=index + 1,
                    end_line=index + 1,
                    taint_path=[
                        {
                            "step": 1,
                            "node_type": "SOURCE",
                            "file_path": rel,
                            "line_number": index + 1,
                            "code_snippet": line.strip(),
                            "variable_name": match.group(1),
                            "explanation": "MyBatis `${}` 会直接字符串替换，而不是预编译参数",
                        },
                        {
                            "step": 2,
                            "node_type": "SINK",
                            "file_path": rel,
                            "line_number": index + 1,
                            "code_snippet": line.strip(),
                            "variable_name": match.group(1),
                            "explanation": "未转义参数进入 SQL 语句",
                        },
                    ],
                    code_snippet=line.strip(),
                    explanation="MyBatis `#{}` 才是预编译；`${}` 直接拼接存在注入",
                    confidence=0.9,
                )
            )
    return candidates


def _dedupe(candidates: list[Candidate]) -> list[Candidate]:
    seen: dict[tuple, Candidate] = {}
    for candidate in candidates:
        key = (candidate.category, candidate.file_path, candidate.start_line)
        current = seen.get(key)
        if current is None or candidate.confidence > current.confidence:
            seen[key] = candidate
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    return sorted(
        seen.values(),
        key=lambda item: (-order.get(item.severity, 0), -item.cvss, item.file_path, item.start_line),
    )


def scan_source(
    root: Path,
    *,
    use_semgrep: bool = True,
    semgrep_binary: str = "",
) -> ScanResult:
    root = root.resolve()
    files = list(_iter_source_files(root))
    units: list[Unit] = []
    for path in files:
        if path.suffix.lower() not in R.COMPILED_EXTENSIONS:
            continue
        rel = path.relative_to(root).as_posix()
        units.extend(extract_units(path, rel))

    candidates: list[Candidate] = []
    for unit in units:
        try:
            candidates.extend(analyze_unit(unit))
        except Exception as exc:  # 单个文件解析失败不影响整体扫描
            logger.debug("单元分析失败 %s:%s: %s", unit.file_path, unit.start, exc)
    candidates.extend(analyze_cross_file(units, candidates))
    candidates.extend(_scan_secrets(root, files))
    candidates.extend(_scan_mybatis(root, files))

    semgrep_used = False
    semgrep_error = None
    if use_semgrep:
        semgrep_candidates, semgrep_used, semgrep_error = run_semgrep(
            root, binary=semgrep_binary
        )
        candidates.extend(semgrep_candidates)

    return ScanResult(
        candidates=_dedupe(candidates),
        files_scanned=len(files),
        units=len(units),
        semgrep_used=semgrep_used,
        semgrep_error=semgrep_error,
    )
