"""轻量 AST/规则污点追踪引擎。

不是完整编译器级数据流分析，而是面向审计场景的可解释近似：
1. 以路由/函数为分析单元提取 Source；
2. 单元内做赋值传播，遇到净化器截断；
3. 命中 Sink API 且参数带污点 → 生成 Source-to-Sink 轨迹；
4. 跨文件调用图做一层函数级传播（Controller → Service）。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from autosec.services.scanner import rules as R


@dataclass
class Unit:
    name: str
    kind: str
    start: int
    end: int
    file_path: str
    abs_path: Path
    route_path: str = ""
    method: str = ""
    lines: list[str] = field(default_factory=list)


@dataclass
class Candidate:
    category: str
    title: str
    severity: str
    cvss: float
    file_path: str
    start_line: int
    end_line: int
    taint_path: list[dict]
    code_snippet: str
    explanation: str
    confidence: float = 0.8
    endpoint: str = ""
    http_method: str = ""
    function_name: str = ""
    source_param: str = ""


_ROUTE_JS = re.compile(
    r"\b(?:app|router|server|api)\.(get|post|put|delete|patch|all)\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_ROUTE_JAVA = re.compile(
    r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?\{?\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_ROUTE_PY = re.compile(
    r"@(?:app|router|bp|blueprint)\.(get|post|put|delete|patch|route)\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_FUNC_JS = re.compile(r"(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)")
_FUNC_JS_ARROW = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"
)
_FUNC_JAVA = re.compile(
    r"(?:public|private|protected|static|final|\s)+[\w<>\[\], ?]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:throws [^{]+)?\{"
)
_FUNC_PY = re.compile(r"\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")
_CALL = re.compile(r"\b([A-Za-z_$][\w$.]*)\s*\(")


def _brace_block_end(lines: list[str], start: int) -> int:
    depth = 0
    opened = False
    for index in range(start, min(len(lines), start + 600)):
        line = _strip_strings_and_comments(lines[index])
        depth += line.count("{") - line.count("}")
        if "{" in line:
            opened = True
        if opened and depth <= 0:
            return index
    return min(len(lines), start + 120)


def _strip_strings_and_comments(line: str) -> str:
    line = re.sub(r"//.*$", "", line)
    line = re.sub(r"/\*.*?\*/", "", line)
    line = re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", "''", line)
    return line


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def extract_units(path: Path, file_path: str) -> list[Unit]:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    suffix = path.suffix.lower()
    units: list[Unit] = []
    route_starts: list[int] = []

    if suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"):
        for index, line in enumerate(lines):
            match = _ROUTE_JS.search(line)
            if match:
                route_starts.append(index)
                units.append(
                    Unit(
                        name=f"{match.group(1).upper()} {match.group(2)}",
                        kind="route",
                        start=index,
                        end=len(lines) - 1,
                        file_path=file_path,
                        abs_path=path,
                        route_path=match.group(2),
                        method=match.group(1).upper(),
                        lines=lines,
                    )
                )
        # 路由单元截止到下一个路由
        for i, unit in enumerate(units):
            if i + 1 < len(units):
                unit.end = max(unit.start, units[i + 1].start - 1)
            else:
                unit.end = min(len(lines) - 1, unit.start + 180)
        for index, line in enumerate(lines):
            for pattern in (_FUNC_JS, _FUNC_JS_ARROW):
                match = pattern.search(line)
                if not match:
                    continue
                if any(unit.start == index for unit in units):
                    continue
                end = _brace_block_end(lines, index)
                units.append(
                    Unit(
                        name=match.group(1),
                        kind="function",
                        start=index,
                        end=end,
                        file_path=file_path,
                        abs_path=path,
                        lines=lines,
                    )
                )
    elif suffix in (".java", ".kt"):
        for index, line in enumerate(lines):
            match = _ROUTE_JAVA.search(line)
            if not match:
                continue
            end = min(len(lines) - 1, index + 120)
            for cursor in range(index, min(len(lines), index + 8)):
                if "{" in lines[cursor] or ")" in lines[cursor]:
                    end = _brace_block_end(lines, cursor)
                    break
            units.append(
                Unit(
                    name=f"{match.group(1).upper()} {match.group(2)}",
                    kind="route",
                    start=index,
                    end=end,
                    file_path=file_path,
                    abs_path=path,
                    route_path=match.group(2),
                    method=match.group(1).upper(),
                    lines=lines,
                )
            )
        for index, line in enumerate(lines):
            match = _FUNC_JAVA.search(line)
            if match:
                units.append(
                    Unit(
                        name=match.group(1),
                        kind="function",
                        start=index,
                        end=_brace_block_end(lines, index),
                        file_path=file_path,
                        abs_path=path,
                        lines=lines,
                    )
                )
    elif suffix == ".py":
        for index, line in enumerate(lines):
            match = _ROUTE_PY.search(line)
            if match:
                indent = _indent(line)
                end = len(lines) - 1
                for cursor in range(index + 1, len(lines)):
                    if lines[cursor].strip() and _indent(lines[cursor]) <= indent:
                        end = cursor - 1
                        break
                units.append(
                    Unit(
                        name=f"{match.group(1).upper()} {match.group(2)}",
                        kind="route",
                        start=index,
                        end=end,
                        file_path=file_path,
                        abs_path=path,
                        route_path=match.group(2),
                        method=match.group(1).upper(),
                        lines=lines,
                    )
                )
        for index, line in enumerate(lines):
            match = _FUNC_PY.search(line)
            if match:
                indent = _indent(line)
                end = len(lines) - 1
                for cursor in range(index + 1, len(lines)):
                    if lines[cursor].strip() and _indent(lines[cursor]) <= indent:
                        end = cursor - 1
                        break
                units.append(
                    Unit(
                        name=match.group(1),
                        kind="function",
                        start=index,
                        end=end,
                        file_path=file_path,
                        abs_path=path,
                        lines=lines,
                    )
                )
    else:
        for index, line in enumerate(lines):
            for pattern in (_FUNC_JS, _FUNC_JAVA, _FUNC_PY):
                match = pattern.search(line)
                if match:
                    units.append(
                        Unit(
                            name=match.group(1),
                            kind="function",
                            start=index,
                            end=min(len(lines) - 1, index + 120),
                            file_path=file_path,
                            abs_path=path,
                            lines=lines,
                        )
                    )
                    break
    # 去重
    seen: set[tuple] = set()
    unique: list[Unit] = []
    for unit in units:
        key = (unit.file_path, unit.start, unit.end, unit.name)
        if key not in seen:
            seen.add(key)
            unique.append(unit)
    return unique


def _unit_lines(unit: Unit) -> list[str]:
    return unit.lines[unit.start : unit.end + 1]


def _make_node(step: int, node_type: str, unit: Unit, line_offset: int, variable: str, explanation: str) -> dict:
    absolute_line = unit.start + line_offset + 1
    snippet = unit.lines[absolute_line - 1].strip()[:500] if absolute_line - 1 < len(unit.lines) else ""
    return {
        "step": step,
        "node_type": node_type,
        "file_path": unit.file_path,
        "line_number": absolute_line,
        "code_snippet": snippet,
        "variable_name": variable,
        "explanation": explanation,
    }


def _taint_state(unit: Unit) -> tuple[dict[str, int], list[dict], list[dict]]:
    """返回 tainted 变量 → 首次出现行偏移、初始节点、净化节点。"""
    unit_lines = _unit_lines(unit)
    tainted: dict[str, int] = {}
    nodes: list[dict] = []
    sanitizer_nodes: list[dict] = []
    for index, line in enumerate(unit_lines):
        for match in R.SOURCE_PATTERNS:
            for source_match in match.finditer(line):
                variable = source_match.group(1)
                if variable and variable not in tainted:
                    tainted[variable] = index
                    nodes.append(
                        _make_node(
                            len(nodes) + 1,
                            "SOURCE",
                            unit,
                            index,
                            variable,
                            f"外部不可信输入 `{variable}` 进入业务处理单元",
                        )
                    )
    # 赋值传播（两遍足以覆盖常见链式赋值）
    for _ in range(2):
        for index, line in enumerate(unit_lines):
            assign = R.ASSIGN_PATTERN.search(line.strip())
            if not assign:
                continue
            target, rhs = assign.group(1), assign.group(2)
            if target in tainted:
                continue
            carries = R.tainted_in_line(rhs, set(tainted))
            if not carries and not any(p.search(rhs) for p in R.SOURCE_PATTERNS):
                continue
            if R.is_sanitized(rhs):
                sanitizer_nodes.append(
                    _make_node(
                        len(nodes) + len(sanitizer_nodes) + 1,
                        "SANITIZER_CHECK",
                        unit,
                        index,
                        target,
                        f"`{target}` 在赋值时经过净化/类型转换，污点在此截断",
                    )
                )
                continue
            tainted[target] = index
            nodes.append(
                _make_node(
                    len(nodes) + 1,
                    "PROPAGATOR",
                    unit,
                    index,
                    target,
                    f"污点由 `{', '.join(carries) or target}` 传播到 `{target}`",
                )
            )
    return tainted, nodes, sanitizer_nodes


def analyze_unit(unit: Unit) -> list[Candidate]:
    candidates: list[Candidate] = []
    tainted, nodes, sanitizer_nodes = _taint_state(unit)
    unit_lines = _unit_lines(unit)
    sink_nodes: list[dict] = []

    def add_sink(index: int, variable: str, category: str, explanation: str) -> dict:
        node = _make_node(
            len(nodes) + len(sink_nodes) + 1,
            "SINK",
            unit,
            index,
            variable,
            explanation,
        )
        sink_nodes.append(node)
        return node

    for index, line in enumerate(unit_lines):
        if not tainted:
            break
        stripped = line.strip()
        # SQL 注入
        if R.SQL_MARKERS.search(stripped) and R.looks_dynamic(stripped):
            hits = R.tainted_in_line(stripped, set(tainted))
            if hits and not R.is_sanitized(stripped) and "#{" not in stripped:
                sink = add_sink(
                    index,
                    hits[0],
                    "SQLi",
                    f"外部输入 `{hits[0]}` 被直接拼接到 SQL 语句，未使用参数化预编译",
                )
                candidates.append(
                    _candidate(
                        "SQLi",
                        unit,
                        index,
                        tainted,
                        nodes + [sink],
                        "不可信输入进入 SQL 语句拼接，可能导致数据泄露或认证绕过",
                    )
                )
        # API 型 Sink
        for category, pattern in R.SINK_APIS.items():
            if category in ("SQLi", "FileUpload", "PathTraversal"):
                continue
            if not pattern.search(stripped):
                continue
            hits = R.tainted_in_line(stripped, set(tainted))
            if not hits:
                continue
            if R.is_sanitized(stripped):
                sanitizer_nodes.append(
                    _make_node(
                        len(nodes) + len(sanitizer_nodes) + 1,
                        "SANITIZER_CHECK",
                        unit,
                        index,
                        hits[0],
                        "Sink 调用前存在净化或白名单校验",
                    )
                )
                continue
            sink = add_sink(
                index,
                hits[0],
                category,
                f"不可信输入 `{hits[0]}` 直接进入 {category} 危险 API",
            )
            candidates.append(
                _candidate(
                    category,
                    unit,
                    index,
                    tainted,
                    nodes + [sink],
                    f"不可信数据流汇聚到 {category} 危险操作",
                )
            )
        # 文件上传
        if R.SINK_APIS["FileUpload"].search(stripped) and R.tainted_in_line(stripped, set(tainted)):
            if not R.UPLOAD_EXTENSION_CHECK.search("\n".join(unit_lines)):
                hits = R.tainted_in_line(stripped, set(tainted))
                sink = add_sink(
                    index,
                    hits[0],
                    "FileUpload",
                    "上传文件未校验扩展名/真实类型，直接落盘",
                )
                candidates.append(
                    _candidate(
                        "FileUpload",
                        unit,
                        index,
                        tainted,
                        nodes + [sink],
                        "仅依赖 Content-Type 或未校验扩展名，可能上传可执行脚本",
                    )
                )
        # 路径遍历
        if R.SINK_APIS["PathTraversal"].search(stripped):
            hits = R.tainted_in_line(stripped, set(tainted))
            if hits and not R.is_sanitized(stripped):
                sink = add_sink(
                    index,
                    hits[0],
                    "PathTraversal",
                    f"文件路径由外部输入 `{hits[0]}` 拼接，未做 basename/白名单校验",
                )
                candidates.append(
                    _candidate(
                        "PathTraversal",
                        unit,
                        index,
                        tainted,
                        nodes + [sink],
                        "外部输入参与文件路径构造，可能读取或写入任意文件",
                    )
                )

    # IDOR：路由参数直接作为资源标识，且缺少归属校验
    if unit.kind == "route" and re.search(r":[A-Za-z_]|\{[A-Za-z_]+\}", unit.route_path):
        param_source = None
        for variable, offset in tainted.items():
            if variable.lower() in ("id", "userid", "user_id", "orderid", "order_id", "accountid"):
                param_source = (variable, offset)
                break
        if param_source and not R.OWNERSHIP_GUARD.search("\n".join(unit_lines)):
            variable, offset = param_source
            sink_index = len(unit_lines) - 1
            for index in range(offset + 1, len(unit_lines)):
                line = unit_lines[index]
                if re.search(r"\b(?:find|getById|query|select|load|read|profile)\w*\s*\(", line) and variable in line:
                    sink_index = index
                    break
                if re.search(r"\b(?:db|repository|mapper|service)\b", line) and variable in line:
                    sink_index = index
                    break
            source_node = nodes[0] if nodes else _make_node(
                1, "SOURCE", unit, offset, variable, "路由参数可被任意已登录用户控制"
            )
            sink = add_sink(
                sink_index,
                variable,
                "IDOR",
                f"使用 `{variable}` 查询资源，但未校验资源归属当前登录用户",
            )
            candidates.append(
                _candidate(
                    "IDOR",
                    unit,
                    sink_index,
                    tainted,
                    [source_node, sink],
                    "仅校验登录态、未校验资源所有者，可能导致平行越权",
                )
            )

    # 去重（同类别同行）
    dedup: dict[tuple, Candidate] = {}
    for candidate in candidates:
        key = (candidate.category, candidate.file_path, candidate.start_line)
        dedup.setdefault(key, candidate)
    return list(dedup.values())


def _candidate(
    category: str,
    unit: Unit,
    index: int,
    tainted: dict[str, int],
    nodes: list[dict],
    explanation: str,
) -> Candidate:
    meta = R.CATEGORY_META[category]
    first_line = min([node["line_number"] for node in nodes] or [unit.start + index + 1])
    source_param = ""
    for node in nodes:
        if node.get("node_type") == "SOURCE":
            source_param = node.get("variable_name", "")
            break
    return Candidate(
        category=category,
        title=f"{meta['title']} - {unit.name}",
        severity=meta["severity"],
        cvss=float(meta["cvss"]),
        file_path=unit.file_path,
        start_line=first_line,
        end_line=unit.start + index + 1,
        taint_path=nodes,
        code_snippet="\n".join(_unit_lines(unit)[max(0, index - 2) : index + 3]),
        explanation=explanation,
        confidence=0.86 if category in ("SQLi", "RCE", "IDOR") else 0.78,
        endpoint=unit.route_path,
        http_method=unit.method,
        function_name=unit.name,
        source_param=source_param,
    )


def analyze_cross_file(units: list[Unit], all_candidates: list[Candidate]) -> list[Candidate]:
    """一层调用图传播：Controller 中的污点实参进入 Service 函数内的 Sink。"""
    functions: dict[str, Unit] = {}
    for unit in units:
        if unit.kind == "function":
            functions.setdefault(unit.name, unit)
    extra: list[Candidate] = []
    for unit in units:
        if unit.kind != "route":
            continue
        tainted, nodes, _sanitizers = _taint_state(unit)
        if not tainted:
            continue
        unit_lines = _unit_lines(unit)
        for index, line in enumerate(unit_lines):
            for call in _CALL.finditer(line):
                callee_name = call.group(1).split(".")[-1]
                if callee_name not in functions:
                    continue
                argument_text = line[call.end() :]
                hits = R.tainted_in_line(argument_text, set(tainted))
                if not hits:
                    continue
                callee = functions[callee_name]
                callee_lines = _unit_lines(callee)
                callee_tainted = {hit: 0 for hit in hits}
                # 参数名近似映射：函数声明中的形参都视为潜在污点
                declaration = callee.lines[callee.start]
                params = re.findall(r"[A-Za-z_]\w*", declaration.split("(", 1)[-1].split(")")[0])
                callee_tainted.update({param: 0 for param in params if param not in {"String", "int", "long", "id", "final"}})
                for sink_index, sink_line in enumerate(callee_lines):
                    for category, pattern in R.SINK_APIS.items():
                        if category in ("FileUpload", "PathTraversal"):
                            continue
                        if not pattern.search(sink_line):
                            continue
                        sink_hits = R.tainted_in_line(sink_line, set(callee_tainted))
                        if not sink_hits:
                            continue
                        if R.is_sanitized(sink_line):
                            continue
                        call_node = _make_node(
                            len(nodes) + 1,
                            "PROPAGATOR",
                            unit,
                            index,
                            hits[0],
                            f"污点作为实参传入跨文件函数 `{callee_name}`",
                        )
                        sink_node = _make_node(
                            len(nodes) + 2,
                            "SINK",
                            callee,
                            sink_index,
                            sink_hits[0],
                            f"跨文件调用链在 `{callee_name}` 内汇聚到危险操作",
                        )
                        meta = R.CATEGORY_META.get(category)
                        if not meta:
                            continue
                        extra.append(
                            Candidate(
                                category=category,
                                title=meta["title"],
                                severity=meta["severity"],
                                cvss=float(meta["cvss"]),
                                file_path=callee.file_path,
                                start_line=unit.start + index + 1,
                                end_line=callee.start + sink_index + 1,
                                taint_path=nodes + [call_node, sink_node],
                                code_snippet="\n".join(callee_lines[max(0, sink_index - 2) : sink_index + 3]),
                                explanation=f"污点从 `{unit.file_path}` 经 `{callee_name}` 跨文件传播到 Sink",
                                confidence=0.8,
                                endpoint=unit.route_path,
                                http_method=unit.method,
                                function_name=callee_name,
                                source_param=next(iter(callee_tainted), ""),
                            )
                        )
    return extra
