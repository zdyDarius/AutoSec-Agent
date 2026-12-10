"""静态审计规则：Source / Sink / 净化器 / 高危特征。"""

from __future__ import annotations

import re
from dataclasses import dataclass

CATEGORY_META = {
    "SQLi": {"title": "SQL 注入", "severity": "critical", "cvss": 9.1},
    "RCE": {"title": "远程代码执行", "severity": "critical", "cvss": 9.8},
    "IDOR": {"title": "越权访问（IDOR）", "severity": "high", "cvss": 7.5},
    "FileUpload": {"title": "任意文件上传", "severity": "high", "cvss": 8.8},
    "Deserialization": {"title": "不安全反序列化", "severity": "critical", "cvss": 9.0},
    "SecretLeak": {"title": "敏感信息硬编码", "severity": "high", "cvss": 7.5},
    "PathTraversal": {"title": "路径遍历", "severity": "high", "cvss": 7.5},
}

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# 外部可控输入
SOURCE_PATTERNS = [
    re.compile(r"req\.(?:query|body|params|headers)\.([A-Za-z_$][\w$]*)"),
    re.compile(r"req\.(?:query|body|params)\[['\"]([^'\"]+)['\"]\]"),
    re.compile(r"request\.(?:args|form|values|json|GET|POST)(?:\.get\(|\[)\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"searchParams\.get\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"@RequestParam(?:\([^)]*\))?\s+[\w<>\[\], ?]+\s+([A-Za-z_]\w*)"),
    re.compile(r"@PathVariable(?:\([^)]*\))?\s+[\w<>\[\], ?]+\s+([A-Za-z_]\w*)"),
    re.compile(r"@RequestBody(?:\([^)]*\))?\s+[\w<>\[\], ?]+\s+([A-Za-z_]\w*)"),
    re.compile(r"@RequestHeader(?:\([^)]*\))?\s+[\w<>\[\], ?]+\s+([A-Za-z_]\w*)"),
    re.compile(r"request\.getParameter\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"\bc\.(?:Query|Param|PostForm|GetHeader)\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"context\.(?:query|request)\.(?:get|post)\(\s*['\"]([^'\"]+)['\"]"),
]

# 变量传播：x = <rhs>
ASSIGN_PATTERN = re.compile(
    r"(?:^|[;{]\s*)(?:let|const|var|String|int|long|var|val|char\*|auto)?\s*"
    r"([A-Za-z_$][\w$]*)\s*=\s*(.+)$"
)

SINK_APIS = {
    "SQLi": re.compile(
        r"\b(?:query|executeQuery|executeUpdate|execute|rawQuery|createQuery|createNativeQuery|"
        r"JdbcTemplate|sqlmap|db\.all|db\.get|db\.run|find|findAll)\s*\(",
        re.IGNORECASE,
    ),
    "RCE": re.compile(
        r"\b(?:exec|execSync|spawn|spawnSync|eval|Function|Runtime\.getRuntime\(\)\.exec|"
        r"ProcessBuilder|os\.system|subprocess\.(?:run|call|Popen)|child_process|"
        r"Process\.Start|system)\s*\(",
        re.IGNORECASE,
    ),
    "Deserialization": re.compile(
        r"\b(?:pickle\.loads|yaml\.load|unserialize|readObject|ObjectInputStream|"
        r"JSON\.parse\s*\(\s*req|marshal\.loads|node-serialize)\b",
        re.IGNORECASE,
    ),
    "PathTraversal": re.compile(
        r"(?:readFile|readFileSync|createReadStream|Files\.read|new File|"
        r"sendFile|open\s*\(|Path\().*(?:req\.|request\.|params|query|body)",
        re.IGNORECASE,
    ),
    "FileUpload": re.compile(
        r"\b(?:multer|MultipartFile|transferTo|\.save\s*\(|writeFile|writeFileSync|"
        r"upload\.single|upload\.array|copyfileobj|shutil\.copy)\b",
        re.IGNORECASE,
    ),
}

SQL_MARKERS = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b|ORDER\s+BY|WHERE\s+", re.IGNORECASE
)
DYNAMIC_STRING = re.compile(
    r"\$\{[^}]+\}|\+\s*[A-Za-z_$][\w$.\[\]'\"()]*|\bString\.format\(|%s|\.format\("
)

SANITIZER_PATTERNS = [
    re.compile(r"\b(?:parseInt|parseFloat|Number|Integer\.parseInt|Long\.parseLong|int|float)\s*\(", re.I),
    re.compile(r"(?:whitelist|allowlist|allowed|SAFE_|includes\(|equals\(|contains\()", re.I),
    re.compile(r"PreparedStatement|setString\(|setInt\(|parameterized", re.I),
    re.compile(r"path\.basename|sanitize|escape|quote\(|filepath\.Clean", re.I),
]

OWNERSHIP_GUARD = re.compile(
    r"(?:req\.user\.(?:id|userId)\s*[!=]==?\s*(?:req\.)?params\.(?:userId|id)|"
    r"(?:req\.)?params\.(?:userId|id)\s*[!=]==?\s*req\.user\.(?:id|userId)|"
    r"getCurrentUser\(\)\.getId\(\)\.equals\(|"
    r"currentUser\.(?:id|userId)\s*[!=]==|"
    r"assertOwner|checkOwnership|ensureOwner|verifyOwner|requireOwner)",
    re.IGNORECASE,
)

UPLOAD_EXTENSION_CHECK = re.compile(
    r"(?:extname|endsWith|allowedExtensions|allowed_types|ALLOWED_EXT|getExtension|"
    r"mimetype|originalFilename.*\.(?:endsWith|matches))",
    re.IGNORECASE,
)

SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key"),
    (re.compile(r"(?:secret|token|password|passwd|api[_-]?key|access[_-]?key)[^=\n]{0,24}[=:]\s*['\"]([A-Za-z0-9/+=_\-]{16,})['\"]", re.I), "硬编码密钥/口令"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "私钥硬编码"),
]

COMPILED_EXTENSIONS = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue",
    ".java", ".kt", ".py", ".go", ".php", ".rb", ".cs",
}


@dataclass
class SourceHit:
    variable: str
    line_offset: int
    snippet: str


def find_sources(lines: list[str]) -> list[SourceHit]:
    hits: list[SourceHit] = []
    for index, line in enumerate(lines):
        for pattern in SOURCE_PATTERNS:
            for match in pattern.finditer(line):
                variable = match.group(1)
                if variable and variable not in {hit.variable for hit in hits}:
                    hits.append(SourceHit(variable, index, line.strip()))
    return hits


def looks_dynamic(line: str) -> bool:
    return bool(DYNAMIC_STRING.search(line))


def is_sanitized(line: str) -> bool:
    return any(pattern.search(line) for pattern in SANITIZER_PATTERNS)


def tainted_in_line(line: str, tainted: set[str]) -> list[str]:
    found = []
    for variable in tainted:
        if re.search(rf"(?<![\w$]){re.escape(variable)}(?![\w$])", line):
            found.append(variable)
    return found
