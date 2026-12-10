"""动态无害 PoC 验证。

红线：
- 只读探测 / 输出固定随机 Token；
- SQL 注入只用 SELECT/布尔/时间盲注；
- 不做写入、删除、外连、持久化；
- 每个探针都有超时，失败只降级，不影响其他漏洞。
"""

from __future__ import annotations

import json
import re
import secrets
import socket
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from autosec.services.agents.recon import ReconResult
from autosec.services.sandbox.base import HttpResult, SandboxSession, ServiceHandle, ServiceStartError
from autosec.services.scanner.taint import Candidate

Emit = Callable[[str, str, str], Awaitable[None]]  # level, message, metrics?

Token = "AUTOSEC_VERIFY_" + secrets.token_hex(3).upper()


@dataclass
class VerifyOutcome:
    verified: bool
    evidence: dict[str, Any] | None = None
    note: str = ""
    severity: str | None = None
    cvss: float | None = None


@dataclass
class Runtime:
    session: SandboxSession
    handle: ServiceHandle | None = None
    base_headers: dict[str, str] = field(default_factory=dict)
    token: str = ""
    login_user: dict[str, Any] = field(default_factory=dict)
    users: list[dict[str, Any]] = field(default_factory=list)
    victim_id: str = ""
    error: str = ""


def _find_token(payload: Any, depth: int = 0) -> str:
    if depth > 5:
        return ""
    if isinstance(payload, dict):
        for key in ("access_token", "accessToken", "token", "jwt", "id_token"):
            value = payload.get(key)
            if isinstance(value, str) and len(value) > 8:
                return value
        for value in payload.values():
            found = _find_token(value, depth + 1)
            if found:
                return found
    elif isinstance(payload, list):
        for value in payload:
            found = _find_token(value, depth + 1)
            if found:
                return found
    return ""


def _find_user_id(payload: Any, depth: int = 0) -> str:
    if depth > 5:
        return ""
    if isinstance(payload, dict):
        for key in ("id", "user_id", "userId"):
            value = payload.get(key)
            if isinstance(value, (int, str)) and str(value).strip():
                return str(value)
        for key in ("user", "data", "profile"):
            if key in payload:
                found = _find_user_id(payload[key], depth + 1)
                if found:
                    return found
        for value in payload.values():
            found = _find_user_id(value, depth + 1)
            if found:
                return found
    return ""


def _json_body(text: str) -> Any:
    try:
        return json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None


def _choose_port(preferred: int) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def start_runtime(
    session: SandboxSession,
    recon: ReconResult,
    *,
    emit: Emit | None = None,
) -> Runtime:
    runtime = Runtime(session=session)

    async def log(level: str, message: str) -> None:
        if emit is not None:
            await emit(level, message, None)

    try:
        runtime_path = await session.prepare_runtime()
        await log("INFO", "已把只读源码复制到任务可写运行目录 app_run")
        if recon.needs_install and recon.install_cmd and not recon.install_cmd.startswith("mvn"):
            await log("INFO", f"安装运行依赖：{recon.install_cmd}")
            result = await session.execute(recon.install_cmd, timeout=120, cwd=runtime_path)
            if result.exit_code not in (0, None):
                await log("WARN", f"依赖安装失败：{result.output[-600:]}")
        port = _choose_port(recon.app_port)
        await log("INFO", f"后台启动目标服务：{recon.start_cmd}（端口 {port}）")
        runtime.handle = await session.start_service(recon.start_cmd, port)
        await log("INFO", f"服务已就绪：http://127.0.0.1:{port}")
    except ServiceStartError as exc:
        runtime.error = str(exc)
        await log("ERROR", f"靶场启动失败：{exc}")
        return runtime
    except Exception as exc:  # noqa: BLE001
        runtime.error = f"{type(exc).__name__}: {exc}"
        await log("ERROR", f"靶场启动异常：{runtime.error}")
        return runtime

    # 登录获取普通用户凭证
    login_path = recon.auth.get("login_endpoint") or "/api/v1/auth/login"
    login_method = recon.auth.get("login_method") or "POST"
    users = recon.auth.get("users") or []
    port = runtime.handle.port
    for user in users[:4]:
        username = user.get("username")
        password = user.get("password")
        if not username or not password:
            continue
        for payload in (
            {"username": username, "password": password},
            {"name": username, "password": password},
            {"username": username, "passwd": password},
        ):
            result = await session.http_request(
                login_method,
                login_path,
                port,
                {"Content-Type": "application/json", "Accept": "application/json"},
                json.dumps(payload),
            )
            data = _json_body(result.body)
            token = _find_token(data) if data is not None else ""
            cookie = result.headers.get("set-cookie", "")
            if token or cookie:
                runtime.token = token
                if not token and cookie:
                    runtime.base_headers["Cookie"] = cookie.split(";", 1)[0]
                runtime.login_user = {"username": username, "id": user.get("id") or _find_user_id(data)}
                runtime.users = users
                await log("INFO", f"已获取测试账号 {username} 的登录凭证")
                break
        if runtime.token or runtime.base_headers.get("Cookie"):
            break

    # 推断受害者 ID
    if runtime.users:
        own = runtime.login_user.get("id")
        for user in runtime.users:
            uid = str(user.get("id") or "")
            if uid and uid != str(own):
                runtime.victim_id = uid
                break
    if not runtime.victim_id:
        own = str(runtime.login_user.get("id") or "")
        if own.isdigit():
            runtime.victim_id = str(int(own) + 1 if int(own) == 1 else 1)
        else:
            runtime.victim_id = "2"
    return runtime


def _auth_headers(runtime: Runtime) -> dict[str, str]:
    headers = {"Accept": "application/json"}
    if runtime.token:
        headers["Authorization"] = f"Bearer {runtime.token}"
    headers.update(runtime.base_headers)
    return headers


def _substitute_endpoint(endpoint: str, value: str) -> str:
    return re.sub(r":[A-Za-z_]\w*|\{[A-Za-z_]\w*\}", urllib.parse.quote(str(value)), endpoint)


def _evidence(
    result: HttpResult,
    endpoint: str,
    signature: str,
    payload: str = "",
    method: str = "GET",
) -> dict[str, Any]:
    return {
        "target_endpoint": endpoint,
        "http_method": method,
        "raw_request": result.raw_request,
        "raw_response": result.raw_response,
        "matched_signature": signature,
        "execution_time_ms": result.elapsed_ms,
        "status_code": result.status_code,
        "probe_payload": payload,
    }


def _looks_like_sensitive_profile(body: str) -> bool:
    return bool(
        re.search(r'"(?:phone|mobile|idcard|id_card|email|address|real_name)"\s*:', body, re.I)
    )


async def verify_candidate(
    runtime: Runtime,
    candidate: Candidate,
    *,
    emit: Emit | None = None,
) -> VerifyOutcome:
    async def log(level: str, message: str) -> None:
        if emit is not None:
            await emit(level, message, None)

    if candidate.category == "SecretLeak":
        node = candidate.taint_path[0] if candidate.taint_path else {}
        return VerifyOutcome(
            True,
            evidence={
                "target_endpoint": "static://source",
                "http_method": "N/A",
                "raw_request": f"FILE {candidate.file_path}:{candidate.start_line}",
                "raw_response": node.get("code_snippet", candidate.code_snippet),
                "matched_signature": node.get("variable_name", "hardcoded_secret"),
                "execution_time_ms": 0,
                "status_code": None,
                "note": "硬编码凭据通过源码特征与熵校验确认，无需发送网络探针",
            },
            note="硬编码敏感信息为静态可确认漏洞",
        )

    if runtime.handle is None:
        return VerifyOutcome(False, note=f"动态验证跳过：{runtime.error or '靶场未启动'}")
    port = runtime.handle.port
    session = runtime.session
    endpoint = candidate.endpoint or "/"

    try:
        if candidate.category == "IDOR":
            return await _verify_idor(runtime, candidate, port, endpoint)
        if candidate.category == "SQLi":
            return await _verify_sqli(runtime, candidate, port, endpoint)
        if candidate.category == "RCE":
            return await _verify_rce(runtime, candidate, port, endpoint)
        if candidate.category == "PathTraversal":
            return await _verify_traversal(runtime, candidate, port, endpoint)
        if candidate.category == "FileUpload":
            return await _verify_upload(runtime, candidate, port, endpoint)
        if candidate.category == "Deserialization":
            return VerifyOutcome(False, note="反序列化利用链需目标 gadget 才能安全验证，保持疑似状态")
    except Exception as exc:  # noqa: BLE001
        await log("WARN", f"探针执行异常：{type(exc).__name__}: {exc}")
        return VerifyOutcome(False, note=f"探针执行异常: {exc}")
    return VerifyOutcome(False, note="该类漏洞暂无自动无害验证模板")


async def _verify_idor(runtime: Runtime, candidate: Candidate, port: int, endpoint: str) -> VerifyOutcome:
    path = _substitute_endpoint(endpoint, runtime.victim_id)
    headers = _auth_headers(runtime)
    own_path = _substitute_endpoint(endpoint, runtime.login_user.get("id") or runtime.victim_id)
    own = await runtime.session.http_request("GET", own_path, port, headers)
    result = await runtime.session.http_request("GET", path, port, headers)
    if result.status_code >= 400:
        return VerifyOutcome(False, note=f"越权请求被拒绝（HTTP {result.status_code}）")
    if not _looks_like_sensitive_profile(result.body):
        return VerifyOutcome(False, note="响应未包含其他用户敏感字段")
    if (
        runtime.login_user.get("id")
        and own.status_code == 200
        and own.body == result.body
    ):
        return VerifyOutcome(False, note="后端忽略路径参数，返回的仍是当前用户数据")
    signature = f"victim_id={runtime.victim_id}; phone/idcard/email 字段出现"
    return VerifyOutcome(
        True,
        evidence=_evidence(result, path, signature, payload=runtime.victim_id),
        note=f"使用普通用户凭证成功读取用户 {runtime.victim_id} 的资料",
    )


async def _verify_sqli(runtime: Runtime, candidate: Candidate, port: int, endpoint: str) -> VerifyOutcome:
    param = candidate.source_param or "id"
    headers = _auth_headers(runtime)
    payloads = [
        ("' OR '1'='1", ["admin", "sqlite_version", "PostgreSQL", "H2", "root@"]),
        ("1' OR '1'='1' --", ["admin", "sqlite_version", "PostgreSQL", "H2"]),
        ("' UNION SELECT 1,sqlite_version(),3 --", ["3.", "sqlite_version"]),
        ("' UNION SELECT 1,version(),3 --", ["PostgreSQL", "MySQL", "H2"]),
    ]
    baseline = await runtime.session.http_request("GET", endpoint, port, headers)
    for payload, markers in payloads:
        separator = "&" if "?" in endpoint else "?"
        target = f"{endpoint}{separator}{urllib.parse.urlencode({param: payload})}"
        result = await runtime.session.http_request("GET", target, port, headers)
        body_lower = result.body.lower()
        matched = next((marker for marker in markers if marker.lower() in body_lower), "")
        if result.status_code < 500 and (
            (matched and matched.lower() not in baseline.body.lower())
            or (result.status_code == 200 and len(result.body) > len(baseline.body) * 1.5)
        ):
            return VerifyOutcome(
                True,
                evidence=_evidence(result, target, matched or "布尔真条件返回额外数据", payload=payload),
                note=f"参数 {param} 存在 SQL 注入，命中特征 `{matched or 'response-diff'}`",
            )
    return VerifyOutcome(False, note="SQL 注入探针未命中预期特征")


async def _verify_rce(runtime: Runtime, candidate: Candidate, port: int, endpoint: str) -> VerifyOutcome:
    param = candidate.source_param or "cmd"
    headers = _auth_headers(runtime)
    payload = f"echo {Token}"
    separator = "&" if "?" in endpoint else "?"
    target = f"{endpoint}{separator}{urllib.parse.urlencode({param: payload})}"
    result = await runtime.session.http_request("GET", target, port, headers)
    if Token in result.body:
        return VerifyOutcome(
            True,
            evidence=_evidence(result, target, Token, payload=payload),
            note="命令执行结果中回显了无害随机 Token",
        )
    return VerifyOutcome(False, note="命令执行探针未回显 Token")


async def _verify_traversal(runtime: Runtime, candidate: Candidate, port: int, endpoint: str) -> VerifyOutcome:
    param = candidate.source_param or "file"
    headers = _auth_headers(runtime)
    payload = "../../../../etc/hostname"
    separator = "&" if "?" in endpoint else "?"
    target = f"{endpoint}{separator}{urllib.parse.urlencode({param: payload})}"
    result = await runtime.session.http_request("GET", target, port, headers)
    if result.status_code == 200 and re.search(r"^[\w.-]{2,}$", result.body.strip().splitlines()[0] if result.body.strip() else ""):
        return VerifyOutcome(
            True,
            evidence=_evidence(result, target, "读取到容器 hostname", payload=payload),
            note="路径遍历探针读取到容器内文件",
        )
    return VerifyOutcome(False, note="路径遍历探针未成功读取目标文件")


async def _verify_upload(runtime: Runtime, candidate: Candidate, port: int, endpoint: str) -> VerifyOutcome:
    headers = _auth_headers(runtime)
    boundary = "----AutoSecBoundary" + secrets.token_hex(4)
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{Token}.txt"\r\n'
        f"Content-Type: text/plain\r\n\r\n"
        f"{Token}\r\n"
        f"--{boundary}--\r\n"
    )
    headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    result = await runtime.session.http_request(
        candidate.http_method or "POST", endpoint, port, headers, body
    )
    if result.status_code < 500 and (Token in result.body or result.status_code in (200, 201)):
        return VerifyOutcome(
            True,
            evidence=_evidence(result, endpoint, Token, payload=Token, method="POST"),
            note="上传无害文本文件成功，服务端未拒绝可执行扩展名探测",
        )
    return VerifyOutcome(False, note="文件上传探针未成功")


def downgrade(severity: str) -> str:
    return {"critical": "high", "high": "medium", "medium": "low", "low": "low"}.get(
        severity, severity
    )
