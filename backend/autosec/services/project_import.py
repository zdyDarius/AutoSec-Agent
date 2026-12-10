"""项目源码导入：Git 克隆 / 压缩包安全解压 / 技术栈识别 / 代码行统计。"""

from __future__ import annotations

import io
import json
import re
import shutil
import stat
import subprocess
import tarfile
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from autosec.config import settings

TEXT_SUFFIXES = {
    ".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".vue", ".py", ".go", ".rb",
    ".php", ".cs", ".c", ".h", ".cpp", ".hpp", ".rs", ".scala", ".sql", ".xml",
    ".yaml", ".yml", ".json", ".properties", ".md", ".txt", ".sh", ".toml",
    ".ini", ".conf", ".html", ".css", ".scss",
}
IGNORE_DIRS = {
    ".git", "node_modules", "target", "build", "dist", ".venv", "venv",
    "__pycache__", ".idea", ".gradle", "vendor", "bin", "obj",
}
MAX_FILES = 20000


class ProjectImportError(ValueError):
    pass


@dataclass
class ImportedSource:
    root: Path
    file_count: int
    total_lines: int
    tech_stack: dict
    archive_bytes: bytes | None = None
    archive_name: str = ""
    warnings: list[str] = field(default_factory=list)


def _safe_member_path(base: Path, member: str) -> Path:
    """拒绝 Zip Slip / 绝对路径 / 上级目录穿越。"""
    normalized = member.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    pure = PurePosixPath(normalized)
    if pure.is_absolute() or ".." in pure.parts:
        raise ProjectImportError(f"压缩包包含非法路径: {member}")
    if any(part in ("", ".", "..") for part in pure.parts):
        raise ProjectImportError(f"压缩包包含非法路径: {member}")
    candidate = (base / pure).resolve()
    if base.resolve() != candidate and base.resolve() not in candidate.parents:
        raise ProjectImportError(f"压缩包路径越界: {member}")
    return candidate


def _check_total_size(infos: list[tuple[str, int]]) -> None:
    if len(infos) > 20000:
        raise ProjectImportError("压缩包文件数量超过 20000 上限")
    total = sum(size for _, size in infos)
    if total > settings.max_upload_bytes:
        raise ProjectImportError(
            f"压缩包解压后总大小 {total} 字节超过上限 {settings.max_upload_bytes} 字节"
        )


def extract_archive(data: bytes, filename: str, base: Path) -> None:
    """安全解压 zip / tar.* 到 base。"""
    if len(data) > settings.max_upload_bytes:
        raise ProjectImportError("上传压缩包超过 500MB 上限")
    lower = filename.lower()
    if lower.endswith(".zip"):
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise ProjectImportError("不是合法的 ZIP 文件") from exc
        with zf:
            infos = []
            for info in zf.infolist():
                if info.is_dir():
                    continue
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ProjectImportError(f"压缩包不允许包含符号链接: {info.filename}")
                infos.append((info.filename, info.file_size))
            _check_total_size(infos)
            for member, _size in infos:
                target = _safe_member_path(base, member)
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=64 * 1024)
        return
    if lower.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2")):
        try:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        except tarfile.TarError as exc:
            raise ProjectImportError("不是合法的 TAR 文件") from exc
        with tf:
            infos = []
            for info in tf.getmembers():
                if not info.isfile():
                    continue
                infos.append((info.name, info.size))
            _check_total_size(infos)
            for member in tf.getmembers():
                if member.issym() or member.islnk():
                    raise ProjectImportError(f"压缩包不允许包含链接: {member.name}")
                if member.isdir():
                    _safe_member_path(base, member.name).mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                target = _safe_member_path(base, member.name)
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst, length=64 * 1024)
        return
    raise ProjectImportError("仅支持 .zip / .tar / .tar.gz / .tgz 压缩包")


def _strip_single_root(base: Path) -> Path:
    entries = [entry for entry in base.iterdir() if entry.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return base


def detect_tech_stack(root: Path) -> dict:
    """根据特征文件识别语言、框架、构建工具与数据库依赖。"""
    stack: dict = {
        "language": "Unknown",
        "framework": "Unknown",
        "build_tool": "Unknown",
        "database": "Unknown",
        "dependencies": [],
        "manifests": [],
    }
    manifests: list[str] = []
    dependencies: list[str] = []
    for path in root.rglob("*"):
        if len(manifests) > 60:
            break
        if not path.is_file() or any(part in IGNORE_DIRS for part in path.parts):
            continue
        name = path.name.lower()
        rel = path.relative_to(root).as_posix()
        if name == "pom.xml":
            manifests.append(rel)
            stack.update(language="Java", build_tool="Maven", framework="Spring Boot")
            text = _read_text(path)
            deps = re.findall(r"<artifactId>([^<]+)</artifactId>", text)
            dependencies.extend(deps[:40])
        elif name == "build.gradle" or name == "build.gradle.kts":
            manifests.append(rel)
            stack.update(language="Java/Kotlin", build_tool="Gradle", framework="Spring Boot")
        elif name == "package.json":
            manifests.append(rel)
            stack["language"] = "JavaScript/TypeScript"
            stack["build_tool"] = "npm"
            try:
                pkg = json.loads(_read_text(path) or "{}")
                deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
                dependencies.extend(list(deps)[:60])
                joined = " ".join(deps)
                if "express" in joined:
                    stack["framework"] = "Express"
                elif "koa" in joined:
                    stack["framework"] = "Koa"
                elif "fastify" in joined:
                    stack["framework"] = "Fastify"
                elif "next" in joined:
                    stack["framework"] = "Next.js"
                elif "vue" in joined:
                    stack["framework"] = "Vue"
                if any(item in joined for item in ("sqlite", "bettersqlite", "sqlite3")):
                    stack["database"] = "SQLite"
                elif "mysql" in joined:
                    stack["database"] = "MySQL"
                elif "pg" in joined or "postgres" in joined:
                    stack["database"] = "PostgreSQL"
            except (json.JSONDecodeError, OSError):
                pass
        elif name == "requirements.txt" or name == "pyproject.toml":
            manifests.append(rel)
            if name == "requirements.txt":
                stack["language"] = "Python"
                stack["build_tool"] = "pip"
                text = _read_text(path)
                dependencies.extend(
                    re.findall(r"^([A-Za-z0-9_.\-]+)", text, flags=re.MULTILINE)[:40]
                )
                if "django" in text.lower():
                    stack["framework"] = "Django"
                elif "flask" in text.lower():
                    stack["framework"] = "Flask"
                elif "fastapi" in text.lower():
                    stack["framework"] = "FastAPI"
            else:
                stack["language"] = "Python"
                stack["build_tool"] = "pip"
        elif name == "go.mod":
            manifests.append(rel)
            stack.update(language="Go", build_tool="go modules")
            text = _read_text(path)
            if "gin-gonic" in text:
                stack["framework"] = "Gin"
        elif name.endswith(".csproj"):
            manifests.append(rel)
            stack.update(language="C#", build_tool="dotnet")
    if stack["language"] == "Unknown":
        counts: dict[str, int] = {}
        suffix_lang = {
            ".java": "Java", ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
            ".go": "Go", ".php": "PHP", ".rb": "Ruby", ".cs": "C#",
        }
        for path in root.rglob("*"):
            if path.is_file() and path.suffix.lower() in suffix_lang:
                lang = suffix_lang[path.suffix.lower()]
                counts[lang] = counts.get(lang, 0) + 1
        if counts:
            stack["language"] = max(counts, key=counts.get)
    stack["dependencies"] = sorted(set(dependencies))
    stack["manifests"] = manifests[:12]
    return stack


def _read_text(path: Path, limit: int = 512 * 1024) -> str:
    try:
        with open(path, "rb") as handle:
            raw = handle.read(limit)
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def count_lines(root: Path) -> tuple[int, int]:
    total = 0
    files = 0
    for path in root.rglob("*"):
        if files >= MAX_FILES:
            break
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        parts = set(path.parts)
        if parts & IGNORE_DIRS:
            continue
        try:
            with open(path, "rb") as handle:
                total += sum(1 for _ in handle)
            files += 1
        except OSError:
            continue
    return files, total


def import_archive(
    data: bytes, filename: str, project_id: uuid.UUID, name: str
) -> ImportedSource:
    destination = Path(settings.project_root) / str(project_id)
    destination.mkdir(parents=True, exist_ok=True)
    extract_archive(data, filename, destination)
    root = _strip_single_root(destination)
    files, lines = count_lines(root)
    return ImportedSource(
        root=root,
        file_count=files,
        total_lines=lines,
        tech_stack=detect_tech_stack(root),
        archive_bytes=data,
        archive_name=filename,
    )


_ALLOWED_GIT_PREFIXES = ("https://", "http://", "git://", "ssh://", "git@")


def clone_git(git_url: str, project_id: uuid.UUID, name: str) -> ImportedSource:
    if not git_url.startswith(_ALLOWED_GIT_PREFIXES):
        raise ProjectImportError("仅支持 https/http/git/ssh 协议的 Git 仓库地址")
    destination = Path(settings.project_root) / str(project_id)
    if destination.exists():
        shutil.rmtree(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["git", "clone", "--depth", "1", "--single-branch", git_url, str(destination)]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=settings.git_clone_timeout_sec,
            env={"GIT_TERMINAL_PROMPT": "0", "PATH": _path_env()},
        )
    except subprocess.TimeoutExpired as exc:
        raise ProjectImportError("Git 克隆超时") from exc
    if result.returncode != 0:
        shutil.rmtree(destination, ignore_errors=True)
        message = (result.stderr or result.stdout or "").strip()[-500:]
        raise ProjectImportError(f"Git 克隆失败: {message}")
    root = _strip_single_root(destination)
    files, lines = count_lines(root)
    return ImportedSource(
        root=root,
        file_count=files,
        total_lines=lines,
        tech_stack=detect_tech_stack(root),
    )


def _path_env() -> str:
    import os

    return os.environ.get("PATH", "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin")


def read_source_file(project_root: Path, relative_path: str) -> str:
    """按项目内相对路径读取源码，阻止目录穿越。"""
    pure = PurePosixPath(relative_path.replace("\\", "/"))
    if pure.is_absolute() or ".." in pure.parts:
        raise ProjectImportError("非法文件路径")
    target = (project_root / pure).resolve()
    root = project_root.resolve()
    if target != root and root not in target.parents:
        raise ProjectImportError("文件路径越界")
    if not target.is_file():
        raise FileNotFoundError(relative_path)
    if target.stat().st_size > 2 * 1024 * 1024:
        raise ProjectImportError("文件超过 2MB，无法在线预览")
    return target.read_text(encoding="utf-8", errors="replace")
