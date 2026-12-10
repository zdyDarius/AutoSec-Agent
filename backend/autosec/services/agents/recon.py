"""Recon Agent：技术栈、依赖、启动命令、端口与测试账号识别。"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from autosec.services.llm import LLMClient
from autosec.services.project_import import detect_tech_stack


@dataclass
class ReconResult:
    tech_stack: dict
    start_cmd: str
    app_port: int
    install_cmd: str = ""
    needs_install: bool = False
    database: str = "Unknown"
    routes: list[dict] = field(default_factory=list)
    auth: dict = field(default_factory=dict)
    tree: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _read(path: Path, limit: int = 400_000) -> str:
    try:
        return path.read_bytes()[:limit].decode("utf-8", errors="ignore")
    except OSError:
        return ""


def project_tree(root: Path, max_entries: int = 300) -> list[str]:
    entries: list[str] = []
    for path in sorted(root.rglob("*")):
        if len(entries) >= max_entries:
            break
        rel = path.relative_to(root)
        if len(rel.parts) > 4:
            continue
        if any(part in {".git", "node_modules", "target", "__pycache__", ".venv"} for part in rel.parts):
            continue
        suffix = "/" if path.is_dir() else ""
        entries.append(rel.as_posix() + suffix)
    return entries


def discover_routes(root: Path) -> list[dict]:
    routes: list[dict] = []
    patterns = [
        (re.compile(r"\b(?:app|router|server)\.(get|post|put|delete|patch)\(\s*['\"]([^'\"]+)['\"]", re.I), "js"),
        (re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?\{?\s*['\"]([^'\"]+)['\"]", re.I), "java"),
        (re.compile(r"@(?:app|router|bp)\.(get|post|put|delete|patch|route)\(\s*['\"]([^'\"]+)['\"]", re.I), "py"),
        (re.compile(r"\.(GET|POST|PUT|DELETE|PATCH)\(\s*\"([^\"]+)\"", re.I), "go"),
    ]
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in {
            ".js", ".ts", ".java", ".kt", ".py", ".go"
        }:
            continue
        if any(part in {"node_modules", ".git", "target", "dist"} for part in path.parts):
            continue
        text = _read(path)
        for pattern, _kind in patterns:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                routes.append(
                    {
                        "method": match.group(1).upper(),
                        "path": match.group(2),
                        "file": path.relative_to(root).as_posix(),
                        "line": line,
                    }
                )
    dedup: dict[tuple, dict] = {}
    for route in routes:
        dedup.setdefault((route["method"], route["path"]), route)
    return list(dedup.values())


def discover_test_users(root: Path, routes: list[dict]) -> dict:
    """从种子脚本/初始化 SQL 中提取演示账号，并定位登录接口。"""
    users: list[dict] = []
    text_blobs: list[str] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in {"node_modules", ".git", "target", "dist"} for part in path.parts):
            continue
        if path.suffix.lower() not in {".js", ".ts", ".sql", ".json", ".java", ".py", ".yaml", ".yml"}:
            continue
        if path.stat().st_size > 1_000_000:
            continue
        text_blobs.append(_read(path, 200_000))
    joined = "\n".join(text_blobs)
    patterns = [
        re.compile(
            r"(?:id\s*[:=]\s*['\"]?(\d+|[\w-]{8,})['\"]?[\s,;]*)?"
            r"(?:username|user|name)\s*[:=]\s*['\"]([A-Za-z0-9_]+)['\"][\s\S]{0,160}?"
            r"(?:password|passwd|pwd)\s*[:=]\s*['\"]([^'\"]{3,64})['\"]",
            re.I,
        ),
        re.compile(
            r"INSERT\s+INTO\s+\w*users?\w*\s*\([^)]*\)\s*VALUES\s*\(\s*['\"]?(\d+)['\"]?\s*,\s*"
            r"['\"]([A-Za-z0-9_]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]",
            re.I,
        ),
    ]
    seen: set[str] = set()
    for pattern in patterns:
        for match in pattern.finditer(joined):
            user_id, username, password = match.group(1), match.group(2), match.group(3)
            if username in seen:
                continue
            if password.startswith("$") or username.lower() in {"username", "user"}:
                continue
            seen.add(username)
            users.append(
                {
                    "id": user_id,
                    "username": username,
                    "password": password,
                }
            )
    login_route = next(
        (route for route in routes if "login" in route["path"].lower()), None
    )
    auth_style = "jwt" if re.search(r"jwt|jsonwebtoken|Bearer", joined, re.I) else "cookie"
    return {
        "login_endpoint": login_route["path"] if login_route else "/api/v1/auth/login",
        "login_method": login_route["method"] if login_route else "POST",
        "users": users[:10],
        "style": auth_style,
        "jwt_secret_in_source": bool(
            re.search(r"(?:JWT_SECRET|jwtSecret|secret)\s*[:=]\s*['\"][^'\"]{8,}['\"]", joined)
        ),
    }


def _infer_node(root: Path) -> tuple[str, int, str, bool]:
    package_json = root / "package.json"
    pkg = {}
    if package_json.exists():
        try:
            pkg = json.loads(_read(package_json))
        except json.JSONDecodeError:
            pkg = {}
    scripts = pkg.get("scripts", {}) or {}
    if "start" in scripts:
        start_cmd = "npm start"
    elif pkg.get("main"):
        start_cmd = f"node {pkg['main']}"
    else:
        entry = next(
            (name for name in ("server.js", "app.js", "index.js", "src/server.js", "src/index.js") if (root / name).exists()),
            "server.js",
        )
        start_cmd = f"node {entry}"
    port = 3000
    for path in root.rglob("*"):
        if path.is_file() and path.suffix in {".js", ".ts", ".mjs", ".cjs"}:
            text = _read(path, 120_000)
            match = re.search(r"(?:process\.env\.PORT|PORT)\s*(?:\|\||\?\?|:)\s*(\d{2,5})", text)
            if match:
                port = int(match.group(1))
                break
            match = re.search(r"\.listen\(\s*(\d{2,5})", text)
            if match:
                port = int(match.group(1))
                break
    needs_install = not (root / "node_modules").exists() and bool(pkg.get("dependencies"))
    return start_cmd, port, "npm install --no-audit --no-fund", needs_install


def _infer_python(root: Path) -> tuple[str, int, str, bool]:
    py_files = list(root.rglob("*.py"))[:200]
    joined = "\n".join(_read(path, 80_000) for path in py_files)
    if "FastAPI(" in joined:
        module = "main:app" if (root / "main.py").exists() else "app:app"
        return (
            f"python3 -m uvicorn {module} --host 127.0.0.1 --port $PORT",
            8000,
            "python3 -m pip install -r requirements.txt",
            (root / "requirements.txt").exists(),
        )
    if "Flask(" in joined:
        entry = "app.py" if (root / "app.py").exists() else "main.py"
        return f"python3 {entry}", 5000, "python3 -m pip install -r requirements.txt", (root / "requirements.txt").exists()
    return "python3 main.py", 8000, "", False


def _infer_java(root: Path) -> tuple[str, int, str, bool]:
    if (root / "pom.xml").exists():
        return "mvn -q -DskipTests spring-boot:run", 8080, "", False
    jars = list(root.rglob("*.jar"))
    if jars:
        return f"java -jar {jars[0].name}", 8080, "", False
    return "java -jar app.jar", 8080, "", False


def _infer_go(root: Path) -> tuple[str, int, str, bool]:
    return "go run .", 8080, "go mod download", (root / "go.mod").exists()


def run_recon(root: Path, llm: LLMClient | None = None) -> ReconResult:
    root = root.resolve()
    tech = detect_tech_stack(root)
    routes = discover_routes(root)
    auth = discover_test_users(root, routes)
    # 内置 node:sqlite / better-sqlite3 等依赖不在 package.json 时也能识别
    js_text = "\n".join(
        _read(path, 60_000)
        for path in root.rglob("*.js")
        if path.is_file() and "node_modules" not in path.parts
    )
    if "node:sqlite" in js_text or "DatabaseSync" in js_text or "better-sqlite3" in js_text:
        tech["database"] = "SQLite"
    language = tech.get("language", "")
    if language in ("Java", "Java/Kotlin", "Kotlin"):
        start_cmd, port, install_cmd, needs_install = _infer_java(root)
    elif language.startswith("Python"):
        start_cmd, port, install_cmd, needs_install = _infer_python(root)
    elif language == "Go":
        start_cmd, port, install_cmd, needs_install = _infer_go(root)
    elif language.startswith("JavaScript") or language.startswith("TypeScript"):
        start_cmd, port, install_cmd, needs_install = _infer_node(root)
    else:
        start_cmd, port, install_cmd, needs_install = _infer_node(root)

    tree = project_tree(root)
    notes: list[str] = []
    # 扫描到明确的进程内数据库时，动态验证用 SQLite
    if "sqlite" in json.dumps(tech).lower() or "sqlite3" in json.dumps(tech).lower():
        tech["database"] = "SQLite"
    return ReconResult(
        tech_stack=tech,
        start_cmd=start_cmd,
        app_port=port,
        install_cmd=install_cmd,
        needs_install=needs_install,
        database=tech.get("database", "Unknown"),
        routes=routes,
        auth=auth,
        tree=tree,
        notes=notes,
    )
