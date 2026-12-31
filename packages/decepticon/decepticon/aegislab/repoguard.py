"""Module B: RepoGuard AI — read-only local repository security analyzer.

Supports Python (AST + pattern rules), JavaScript, TypeScript, Java, C, C++,
PHP, and Go, plus dependency manifest SCA parsing, redacted secret detection,
optional host-installed external scanner execution (Semgrep / Bandit / Gitleaks
/ OSV-Scanner / Trivy), finding deduplication, and JSON/SARIF 2.1.0 export.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from decepticon.aegislab.models import (
    AuditRunOut,
    ConfidenceLevel,
    DependencyItem,
    FindingOut,
    FindingStatus,
    ScanResult,
    SeverityLevel,
)
from decepticon.aegislab.security import (
    redact_secrets,
    safe_resolve_child,
    validate_local_repo_path,
)
from decepticon.tools.research.sarif import _result_location, _result_severity

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".next",
    }
)

_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".php": "php",
    ".go": "go",
}

MAX_FILE_BYTES = 1_048_576  # 1 MiB safety bound per file
MAX_FILES_SCANNED = 5_000

# Baseline advisory signatures for common vulnerable packages when offline.
# Clearly marked as baseline heuristic advisories; live OSV/NVD lookups enrich via CVE module.
_OFFLINE_PACKAGE_ADVISORIES: dict[tuple[str, str], list[tuple[str, str]]] = {
    ("pypi", "pyyaml"): [("CVE-2020-14343", "<5.4")],
    ("pypi", "flask"): [("CVE-2023-30861", "<2.3.2")],
    ("pypi", "requests"): [("CVE-2023-32681", "<2.31.0")],
    ("pypi", "django"): [("CVE-2024-27351", "<4.2.11")],
    ("npm", "lodash"): [("CVE-2021-23337", "<4.17.21")],
    ("npm", "minimist"): [("CVE-2021-44906", "<1.2.6")],
}


@dataclass(frozen=True)
class _RuleSpec:
    rule_id: str
    title: str
    category: str
    cwe: str
    severity: SeverityLevel
    confidence: ConfidenceLevel
    languages: frozenset[str]
    pattern: re.Pattern[str]
    impact: str
    remediation: str
    references: tuple[str, ...]


_MULTI_LANG_RULES: tuple[_RuleSpec, ...] = (
    _RuleSpec(
        rule_id="AGL-SQLI-001",
        title="Potential SQL Injection via Dynamic Query Construction",
        category="Injection",
        cwe="CWE-89",
        severity=SeverityLevel.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        languages=frozenset({"python", "javascript", "typescript", "java", "php", "go"}),
        pattern=re.compile(
            r"""(?i)(?:execute|executemany|query|raw|executeQuery|mysqli_query|db\.Query)\s*\(\s*(?:f['"]|['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*[+.%]|.*\$\{)""",
        ),
        impact="Attackers may alter query logic to read, modify, or delete database records.",
        remediation="Use parameterized queries / prepared statements instead of string concatenation or interpolation.",
        references=("https://cwe.mitre.org/data/definitions/89.html", "https://owasp.org/Top10/A03_2021-Injection/"),
    ),
    _RuleSpec(
        rule_id="AGL-XSS-001",
        title="DOM-Based Cross-Site Scripting Sink",
        category="Cross-Site Scripting",
        cwe="CWE-79",
        severity=SeverityLevel.HIGH,
        confidence=ConfidenceLevel.MEDIUM,
        languages=frozenset({"javascript", "typescript", "php"}),
        pattern=re.compile(
            r"\b(?:innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML)\b"
        ),
        impact="Untrusted data written into HTML sinks can execute arbitrary scripts in a victim's browser.",
        remediation="Use textContent or framework-escaped JSX/DOM APIs; sanitize untrusted HTML with DOMPurify if required.",
        references=("https://cwe.mitre.org/data/definitions/79.html",),
    ),
    _RuleSpec(
        rule_id="AGL-CMDI-001",
        title="OS Command Execution Risk",
        category="Command Injection",
        cwe="CWE-78",
        severity=SeverityLevel.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        languages=frozenset({"javascript", "typescript", "java", "php", "go", "c", "cpp"}),
        pattern=re.compile(
            r"\b(?:child_process\.exec\s*\(|execSync\s*\(|Runtime\.getRuntime\(\)\.exec\s*\(|shell_exec\s*\(|passthru\s*\(|proc_open\s*\(|system\s*\(|popen\s*\()"
        ),
        impact="Passing untrusted input to a shell or OS execution API can lead to remote code execution.",
        remediation="Avoid shell invocation; pass argument arrays to safe process APIs and strictly validate inputs.",
        references=("https://cwe.mitre.org/data/definitions/78.html",),
    ),
    _RuleSpec(
        rule_id="AGL-MEM-001",
        title="Unsafe C/C++ Buffer Function Usage",
        category="Memory Safety",
        cwe="CWE-120",
        severity=SeverityLevel.HIGH,
        confidence=ConfidenceLevel.HIGH,
        languages=frozenset({"c", "cpp"}),
        pattern=re.compile(r"\b(?:strcpy|strcat|gets|sprintf|vsprintf)\s*\("),
        impact="Unbounded buffer copies can trigger stack/heap overflows and arbitrary memory corruption.",
        remediation="Replace with bounded alternatives (snprintf, strlcpy/strncpy with explicit null-termination, or std::string).",
        references=("https://cwe.mitre.org/data/definitions/120.html",),
    ),
    _RuleSpec(
        rule_id="AGL-CODE-001",
        title="Dynamic Code Evaluation (eval / new Function)",
        category="Code Injection",
        cwe="CWE-94",
        severity=SeverityLevel.HIGH,
        confidence=ConfidenceLevel.MEDIUM,
        languages=frozenset({"javascript", "typescript", "php"}),
        pattern=re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
        impact="Evaluating dynamic strings as code allows attackers to execute arbitrary logic.",
        remediation="Replace eval/new Function with structured JSON parsing or explicit dispatch tables.",
        references=("https://cwe.mitre.org/data/definitions/94.html",),
    ),
    _RuleSpec(
        rule_id="AGL-DESER-001",
        title="Insecure Deserialization Sink",
        category="Deserialization",
        cwe="CWE-502",
        severity=SeverityLevel.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        languages=frozenset({"java", "php"}),
        pattern=re.compile(r"\b(?:ObjectInputStream|unserialize\s*\()"),
        impact="Deserializing untrusted byte streams can instantiate gadget chains leading to code execution.",
        remediation="Use safe data-only formats such as JSON with strict schema validation.",
        references=("https://cwe.mitre.org/data/definitions/502.html",),
    ),
    _RuleSpec(
        rule_id="AGL-CRYPTO-001",
        title="Weak Cryptographic Hash or PRNG",
        category="Cryptography",
        cwe="CWE-328",
        severity=SeverityLevel.MEDIUM,
        confidence=ConfidenceLevel.MEDIUM,
        languages=frozenset({"javascript", "typescript", "java", "php", "go", "c", "cpp"}),
        pattern=re.compile(
            r"""(?i)\b(?:createHash\s*\(\s*['"](?:md5|sha1)['"]|MessageDigest\.getInstance\s*\(\s*['"](?:MD5|SHA-1)['"]|md5\s*\(|math/rand\b)"""
        ),
        impact="Legacy digests (MD5/SHA-1) and non-cryptographic RNGs are vulnerable to collisions and prediction.",
        remediation="Use SHA-256/SHA-3 for integrity, Argon2id/bcrypt for passwords, and crypto/rand or CSPRNGs for tokens.",
        references=("https://cwe.mitre.org/data/definitions/328.html",),
    ),
)

_SECRET_RULE_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "Hardcoded AWS Access Key",
        "CWE-798",
        re.compile(r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"),
    ),
    (
        "Hardcoded GitHub Token",
        "CWE-798",
        re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    ),
    (
        "Hardcoded Private Key Header",
        "CWE-321",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
    (
        "Hardcoded Password or API Secret Literal",
        "CWE-798",
        re.compile(
            r"""(?i)\b(?:password|api_key|secret_key|client_secret)\s*=\s*['"][A-Za-z0-9_!@#$%^&*\-]{8,}['"]"""
        ),
    ),
)


def _fingerprint(category: str, cwe: str | None, rel_path: str, line_start: int, title: str) -> str:
    discriminator = cwe if cwe else title.lower()
    raw = f"{category}|{discriminator}|{rel_path.replace('\\', '/')}|{line_start}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def _make_finding(
    *,
    audit_id: str,
    project_id: str,
    title: str,
    category: str,
    cwe: str | None,
    file_path: str,
    line_start: int,
    line_end: int,
    snippet: str,
    severity: SeverityLevel,
    confidence: ConfidenceLevel,
    evidence_type: str,
    explanation: str,
    impact: str,
    remediation: str,
    references: list[str],
    scanner_source: str,
    is_demo: bool,
    created_at: str,
) -> FindingOut:
    norm_path = file_path.replace("\\", "/")
    return FindingOut(
        id=str(uuid.uuid4()),
        audit_id=audit_id,
        project_id=project_id,
        fingerprint=_fingerprint(category, cwe, norm_path, line_start, title),
        title=title,
        category=category,
        cwe=cwe,
        file_path=norm_path,
        line_start=max(1, line_start),
        line_end=max(1, line_end),
        code_snippet=redact_secrets(snippet.strip())[:600],
        severity=severity,
        confidence=confidence,
        evidence_type=evidence_type,
        explanation=explanation,
        potential_impact=impact,
        recommended_correction=remediation,
        references=references,
        verification_status=FindingStatus.OPEN,
        scanner_source=scanner_source,
        is_demo=is_demo,
        created_at=created_at,
    )


def _analyze_python_ast(
    *,
    source: str,
    lines: list[str],
    rel_path: str,
    audit_id: str,
    project_id: str,
    is_demo: bool,
    created_at: str,
) -> list[FindingOut]:
    findings: list[FindingOut] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    def _snippet(lineno: int) -> str:
        idx = max(0, lineno - 1)
        return lines[idx] if idx < len(lines) else ""

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno) or lineno
        func_name = _call_name(node.func)

        if func_name in {"eval", "exec"}:
            findings.append(
                _make_finding(
                    audit_id=audit_id,
                    project_id=project_id,
                    title=f"Dangerous Python {func_name}() Call",
                    category="Code Injection",
                    cwe="CWE-94",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    snippet=_snippet(lineno),
                    severity=SeverityLevel.HIGH,
                    confidence=ConfidenceLevel.HIGH,
                    evidence_type="python-ast",
                    explanation=f"Detected call to built-in `{func_name}()` which executes arbitrary code strings.",
                    impact="If any portion of the evaluated string comes from external input, attackers gain code execution.",
                    remediation="Replace dynamic evaluation with `ast.literal_eval()` for literals or explicit function mapping.",
                    references=["https://cwe.mitre.org/data/definitions/94.html"],
                    scanner_source="repoguard-python-ast",
                    is_demo=is_demo,
                    created_at=created_at,
                )
            )
        elif func_name in {"os.system", "os.popen"} or (
            func_name.startswith("subprocess.")
            and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
        ):
            findings.append(
                _make_finding(
                    audit_id=audit_id,
                    project_id=project_id,
                    title="OS Command Injection via Shell Execution",
                    category="Command Injection",
                    cwe="CWE-78",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    snippet=_snippet(lineno),
                    severity=SeverityLevel.CRITICAL,
                    confidence=ConfidenceLevel.HIGH,
                    evidence_type="python-ast",
                    explanation=f"Detected shell-enabled process execution (`{func_name}`).",
                    impact="Unsanitized arguments interpreted by `/bin/sh` or `cmd.exe` allow arbitrary command injection.",
                    remediation="Pass an argument list to `subprocess.run(..., shell=False)` and validate input values.",
                    references=["https://cwe.mitre.org/data/definitions/78.html"],
                    scanner_source="repoguard-python-ast",
                    is_demo=is_demo,
                    created_at=created_at,
                )
            )
        elif func_name in {"pickle.loads", "pickle.load", "marshal.loads"}:
            findings.append(
                _make_finding(
                    audit_id=audit_id,
                    project_id=project_id,
                    title=f"Insecure Deserialization via {func_name}",
                    category="Deserialization",
                    cwe="CWE-502",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    snippet=_snippet(lineno),
                    severity=SeverityLevel.CRITICAL,
                    confidence=ConfidenceLevel.HIGH,
                    evidence_type="python-ast",
                    explanation=f"`{func_name}` can instantiate arbitrary Python objects during deserialization.",
                    impact="Untrusted payloads can trigger arbitrary code execution upon loading.",
                    remediation="Use JSON or Pydantic validation for untrusted data interchange.",
                    references=["https://cwe.mitre.org/data/definitions/502.html"],
                    scanner_source="repoguard-python-ast",
                    is_demo=is_demo,
                    created_at=created_at,
                )
            )
        elif func_name == "yaml.load" and not any(kw.arg == "Loader" for kw in node.keywords):
            findings.append(
                _make_finding(
                    audit_id=audit_id,
                    project_id=project_id,
                    title="Unsafe YAML Deserialization (yaml.load without SafeLoader)",
                    category="Deserialization",
                    cwe="CWE-502",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    snippet=_snippet(lineno),
                    severity=SeverityLevel.HIGH,
                    confidence=ConfidenceLevel.HIGH,
                    evidence_type="python-ast",
                    explanation="Calling `yaml.load()` without `SafeLoader` risks executing arbitrary YAML tags.",
                    impact="Untrusted YAML documents can execute arbitrary constructors or code.",
                    remediation="Use `yaml.safe_load()` or explicitly pass `Loader=yaml.SafeLoader`.",
                    references=["https://cwe.mitre.org/data/definitions/502.html"],
                    scanner_source="repoguard-python-ast",
                    is_demo=is_demo,
                    created_at=created_at,
                )
            )
        elif func_name in {"hashlib.md5", "hashlib.sha1"}:
            findings.append(
                _make_finding(
                    audit_id=audit_id,
                    project_id=project_id,
                    title=f"Weak Hash Algorithm ({func_name})",
                    category="Cryptography",
                    cwe="CWE-328",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    snippet=_snippet(lineno),
                    severity=SeverityLevel.MEDIUM,
                    confidence=ConfidenceLevel.MEDIUM,
                    evidence_type="python-ast",
                    explanation=f"`{func_name}` uses a collision-prone cryptographic hash function.",
                    impact="Weak hashes compromise integrity checks and expose password/token digests.",
                    remediation="Use `hashlib.sha256` for integrity or Argon2id/bcrypt for password hashing.",
                    references=["https://cwe.mitre.org/data/definitions/328.html"],
                    scanner_source="repoguard-python-ast",
                    is_demo=is_demo,
                    created_at=created_at,
                )
            )
        elif func_name.endswith(".execute") or func_name.endswith(".executemany"):
            if node.args and _is_dynamic_sql_expr(node.args[0]):
                findings.append(
                    _make_finding(
                        audit_id=audit_id,
                        project_id=project_id,
                        title="SQL Injection via Dynamic Query Formatting",
                        category="Injection",
                        cwe="CWE-89",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        snippet=_snippet(lineno),
                        severity=SeverityLevel.CRITICAL,
                        confidence=ConfidenceLevel.HIGH,
                        evidence_type="python-ast",
                        explanation="Database `.execute()` receives a dynamically formatted string (f-string, `+`, `%`, or `.format()`).",
                        impact="User-controlled values inside SQL strings allow attackers to bypass auth or dump data.",
                        remediation="Pass SQL placeholders (`?` or `%s`) and a parameter tuple to `.execute(sql, (param,))`.",
                        references=[
                            "https://cwe.mitre.org/data/definitions/89.html",
                            "https://owasp.org/Top10/A03_2021-Injection/",
                        ],
                        scanner_source="repoguard-python-ast",
                        is_demo=is_demo,
                        created_at=created_at,
                    )
                )
        elif (
            func_name in {"requests.get", "requests.post", "requests.request", "httpx.get", "httpx.Client"}
            and any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            )
        ):
            findings.append(
                _make_finding(
                    audit_id=audit_id,
                    project_id=project_id,
                    title="TLS Certificate Verification Disabled (verify=False)",
                    category="Transport Security",
                    cwe="CWE-295",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    snippet=_snippet(lineno),
                    severity=SeverityLevel.HIGH,
                    confidence=ConfidenceLevel.HIGH,
                    evidence_type="python-ast",
                    explanation="HTTP client disables TLS certificate validation (`verify=False`).",
                    impact="On-path attackers can intercept or tamper with encrypted traffic undetected.",
                    remediation="Remove `verify=False` and configure trusted CA certificates.",
                    references=["https://cwe.mitre.org/data/definitions/295.html"],
                    scanner_source="repoguard-python-ast",
                    is_demo=is_demo,
                    created_at=created_at,
                )
            )
    return findings


def _call_name(expr: ast.expr) -> str:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        parent = _call_name(expr.value)
        return f"{parent}.{expr.attr}" if parent else expr.attr
    return ""


def _is_dynamic_sql_expr(expr: ast.expr) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    if isinstance(expr, ast.Name):
        # Heuristic: non-constant variable passed directly without parameters
        return True
    return False


def _parse_dependencies(
    *,
    root: Path,
    audit_id: str,
    project_id: str,
    is_demo: bool,
) -> list[DependencyItem]:
    deps: list[DependencyItem] = []
    for manifest_name, ecosystem in (
        ("requirements.txt", "pypi"),
        ("package.json", "npm"),
        ("go.mod", "go"),
        ("composer.json", "packagist"),
    ):
        for candidate in root.rglob(manifest_name):
            if any(part in _SKIP_DIRS for part in candidate.parts):
                continue
            safe = safe_resolve_child(root, candidate)
            if safe is None or safe.stat().st_size > MAX_FILE_BYTES:
                continue
            rel = str(safe.relative_to(root)).replace("\\", "/")
            text = safe.read_text(encoding="utf-8", errors="replace")
            if manifest_name == "requirements.txt":
                for raw_line in text.splitlines():
                    line = raw_line.split("#", 1)[0].strip()
                    if not line or line.startswith("-"):
                        continue
                    m = re.match(r"^([A-Za-z0-9_.\-]+)\s*([=<>!~]=?.*)?$", line)
                    if m:
                        pkg = m.group(1).lower()
                        ver = (m.group(2) or "*").strip()
                        cves = _offline_cves("pypi", pkg, ver)
                        deps.append(
                            DependencyItem(
                                id=str(uuid.uuid4()),
                                audit_id=audit_id,
                                project_id=project_id,
                                ecosystem="pypi",
                                package_name=pkg,
                                version_spec=ver,
                                manifest_path=rel,
                                known_cves=cves,
                                is_demo=is_demo,
                            )
                        )
            elif manifest_name == "package.json":
                try:
                    data = json.loads(text)
                except ValueError:
                    continue
                for section in ("dependencies", "devDependencies"):
                    block = data.get(section)
                    if isinstance(block, dict):
                        for pkg_name, ver_spec in block.items():
                            ver_str = str(ver_spec)
                            cves = _offline_cves("npm", str(pkg_name).lower(), ver_str)
                            deps.append(
                                DependencyItem(
                                    id=str(uuid.uuid4()),
                                    audit_id=audit_id,
                                    project_id=project_id,
                                    ecosystem="npm",
                                    package_name=str(pkg_name),
                                    version_spec=ver_str,
                                    manifest_path=rel,
                                    known_cves=cves,
                                    is_demo=is_demo,
                                )
                            )
            elif manifest_name == "go.mod":
                for raw_line in text.splitlines():
                    m = re.match(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_/]+)\s+(v[0-9]+\S+)", raw_line)
                    if m:
                        deps.append(
                            DependencyItem(
                                id=str(uuid.uuid4()),
                                audit_id=audit_id,
                                project_id=project_id,
                                ecosystem="go",
                                package_name=m.group(1),
                                version_spec=m.group(2),
                                manifest_path=rel,
                                known_cves=[],
                                is_demo=is_demo,
                            )
                        )
            elif manifest_name == "composer.json":
                try:
                    data = json.loads(text)
                except ValueError:
                    continue
                req = data.get("require")
                if isinstance(req, dict):
                    for pkg_name, ver_spec in req.items():
                        if pkg_name == "php":
                            continue
                        deps.append(
                            DependencyItem(
                                id=str(uuid.uuid4()),
                                audit_id=audit_id,
                                project_id=project_id,
                                ecosystem="packagist",
                                package_name=str(pkg_name),
                                version_spec=str(ver_spec),
                                manifest_path=rel,
                                known_cves=[],
                                is_demo=is_demo,
                            )
                        )
    return deps


def _offline_cves(ecosystem: str, package_name: str, version_spec: str) -> list[str]:
    advisories = _OFFLINE_PACKAGE_ADVISORIES.get((ecosystem, package_name), [])
    if not advisories:
        return []
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", version_spec)
    if not m:
        return []
    current = tuple(int(x) for x in m.group(1).split("."))
    matched: list[str] = []
    for cve_id, bound in advisories:
        if bound.startswith("<"):
            limit = tuple(int(x) for x in bound[1:].split("."))
            if current < limit:
                matched.append(cve_id)
    return matched


def _run_optional_external_scanners(
    *,
    root: Path,
    audit_id: str,
    project_id: str,
    is_demo: bool,
    created_at: str,
) -> tuple[list[FindingOut], list[str]]:
    """Run read-only external scanners if installed on the host PATH."""
    extra_findings: list[FindingOut] = []
    tools_used: list[str] = []

    semgrep = shutil.which("semgrep")
    if semgrep:
        try:
            proc = subprocess.run(
                [semgrep, "scan", "--config", "auto", "--sarif", "--quiet", str(root)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if proc.stdout.strip():
                sarif_doc = json.loads(proc.stdout)
                tools_used.append("semgrep")
                extra_findings.extend(
                    _findings_from_sarif(
                        sarif_doc=sarif_doc,
                        root=root,
                        audit_id=audit_id,
                        project_id=project_id,
                        scanner="semgrep",
                        is_demo=is_demo,
                        created_at=created_at,
                    )
                )
        except Exception:
            pass

    gitleaks = shutil.which("gitleaks")
    if gitleaks:
        with tempfile.NamedTemporaryFile(suffix=".sarif", delete=False) as tf:
            sarif_path = Path(tf.name)
        try:
            subprocess.run(
                [
                    gitleaks,
                    "detect",
                    "--no-git",
                    "--source",
                    str(root),
                    "--report-format",
                    "sarif",
                    "--report-path",
                    str(sarif_path),
                ],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            if sarif_path.exists() and sarif_path.stat().st_size > 0:
                sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8", errors="replace"))
                tools_used.append("gitleaks")
                extra_findings.extend(
                    _findings_from_sarif(
                        sarif_doc=sarif_doc,
                        root=root,
                        audit_id=audit_id,
                        project_id=project_id,
                        scanner="gitleaks",
                        is_demo=is_demo,
                        created_at=created_at,
                    )
                )
        except Exception:
            pass
        finally:
            sarif_path.unlink(missing_ok=True)

    return extra_findings, tools_used


def _findings_from_sarif(
    *,
    sarif_doc: dict[str, Any],
    root: Path,
    audit_id: str,
    project_id: str,
    scanner: str,
    is_demo: bool,
    created_at: str,
) -> list[FindingOut]:
    out: list[FindingOut] = []
    for run in sarif_doc.get("runs") or []:
        for res in run.get("results") or []:
            uri, start, end = _result_location(res)
            sev_val = _result_severity(res, None).value
            sev = SeverityLevel(sev_val) if sev_val in SeverityLevel._value2member_map_ else SeverityLevel.MEDIUM
            msg = ((res.get("message") or {}).get("text")) or str(res.get("ruleId") or "Static finding")
            rel_uri = str(uri or "unknown")
            try:
                p = Path(rel_uri)
                if p.is_absolute():
                    rel_uri = str(p.relative_to(root))
            except ValueError:
                pass
            out.append(
                _make_finding(
                    audit_id=audit_id,
                    project_id=project_id,
                    title=str(res.get("ruleId") or msg[:80]),
                    category=scanner,
                    cwe=None,
                    file_path=rel_uri,
                    line_start=start or 1,
                    line_end=end or start or 1,
                    snippet=msg,
                    severity=sev,
                    confidence=ConfidenceLevel.HIGH,
                    evidence_type=f"{scanner}-sarif",
                    explanation=redact_secrets(msg),
                    impact="Reported by external static analyzer; review context to confirm exploitability.",
                    remediation="Apply secure coding remediation matching the rule guidance.",
                    references=[],
                    scanner_source=scanner,
                    is_demo=is_demo,
                    created_at=created_at,
                )
            )
    return out


def _consolidate_findings(findings: list[FindingOut]) -> list[FindingOut]:
    """Deduplicate findings by fingerprint, upgrading confidence on multi-scanner agreement."""
    merged: dict[str, FindingOut] = {}
    for item in findings:
        existing = merged.get(item.fingerprint)
        if existing is None:
            merged[item.fingerprint] = item
            continue
        if item.scanner_source not in existing.scanner_source:
            combined_src = f"{existing.scanner_source}+{item.scanner_source}"
            upgraded_conf = ConfidenceLevel.HIGH
            merged[item.fingerprint] = existing.model_copy(
                update={"scanner_source": combined_src, "confidence": upgraded_conf}
            )
    sev_rank = {
        SeverityLevel.CRITICAL: 0,
        SeverityLevel.HIGH: 1,
        SeverityLevel.MEDIUM: 2,
        SeverityLevel.LOW: 3,
        SeverityLevel.INFO: 4,
    }
    return sorted(merged.values(), key=lambda f: (sev_rank[f.severity], f.file_path, f.line_start))


def scan_repository(
    *,
    project_id: str,
    repo_path: str,
    run_external_tools: bool = False,
    allow_external_ai: bool = False,
    methodology: str = "repoguard-static-v1",
    scope_label: str = "read_only",
    is_demo: bool = False,
) -> ScanResult:
    """Perform a read-only local repository security audit."""
    root = validate_local_repo_path(repo_path)
    audit_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()
    raw_findings: list[FindingOut] = []
    scanners_used = ["repoguard-python-ast", "repoguard-multilang-rules", "repoguard-secrets", "repoguard-sca"]
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            if files_scanned >= MAX_FILES_SCANNED:
                break
            candidate = Path(dirpath) / fname
            safe_file = safe_resolve_child(root, candidate)
            if safe_file is None or not safe_file.is_file():
                continue
            try:
                size = safe_file.stat().st_size
            except OSError:
                continue
            if size == 0 or size > MAX_FILE_BYTES:
                continue

            ext = safe_file.suffix.lower()
            lang = _EXT_TO_LANG.get(ext)
            if lang is None and safe_file.name not in {".env", ".env.local"}:
                continue

            files_scanned += 1
            rel_path = str(safe_file.relative_to(root)).replace("\\", "/")
            text = safe_file.read_text(encoding="utf-8", errors="replace")
            lines = text.splitlines()

            if lang == "python":
                raw_findings.extend(
                    _analyze_python_ast(
                        source=text,
                        lines=lines,
                        rel_path=rel_path,
                        audit_id=audit_id,
                        project_id=project_id,
                        is_demo=is_demo,
                        created_at=created_at,
                    )
                )

            if lang is not None:
                for idx, line in enumerate(lines, start=1):
                    for rule in _MULTI_LANG_RULES:
                        if lang in rule.languages and rule.pattern.search(line):
                            raw_findings.append(
                                _make_finding(
                                    audit_id=audit_id,
                                    project_id=project_id,
                                    title=rule.title,
                                    category=rule.category,
                                    cwe=rule.cwe,
                                    file_path=rel_path,
                                    line_start=idx,
                                    line_end=idx,
                                    snippet=line,
                                    severity=rule.severity,
                                    confidence=rule.confidence,
                                    evidence_type=f"{lang}-static-rule",
                                    explanation=f"Matched `{rule.rule_id}` in {lang} source file.",
                                    impact=rule.impact,
                                    remediation=rule.remediation,
                                    references=list(rule.references),
                                    scanner_source="repoguard-multilang-rules",
                                    is_demo=is_demo,
                                    created_at=created_at,
                                )
                            )

            # Secret scanning across supported files & .env files (secrets always redacted).
            for idx, line in enumerate(lines, start=1):
                for title, cwe, pat in _SECRET_RULE_PATTERNS:
                    if pat.search(line):
                        raw_findings.append(
                            _make_finding(
                                audit_id=audit_id,
                                project_id=project_id,
                                title=title,
                                category="Secret Exposure",
                                cwe=cwe,
                                file_path=rel_path,
                                line_start=idx,
                                line_end=idx,
                                snippet=line,
                                severity=SeverityLevel.CRITICAL,
                                confidence=ConfidenceLevel.HIGH,
                                evidence_type="secret-pattern",
                                explanation="Potential hardcoded credential detected; value redacted before storage.",
                                impact="Exposed credentials in source repositories allow unauthorized access to services.",
                                remediation="Revoke and rotate the credential immediately, then load it from environment variables or a secret manager.",
                                references=["https://cwe.mitre.org/data/definitions/798.html"],
                                scanner_source="repoguard-secrets",
                                is_demo=is_demo,
                                created_at=created_at,
                            )
                        )

    if run_external_tools:
        ext_findings, ext_tools = _run_optional_external_scanners(
            root=root,
            audit_id=audit_id,
            project_id=project_id,
            is_demo=is_demo,
            created_at=created_at,
        )
        raw_findings.extend(ext_findings)
        scanners_used.extend(ext_tools)

    deps = _parse_dependencies(root=root, audit_id=audit_id, project_id=project_id, is_demo=is_demo)
    for dep in deps:
        if dep.known_cves:
            raw_findings.append(
                _make_finding(
                    audit_id=audit_id,
                    project_id=project_id,
                    title=f"Vulnerable Dependency: {dep.package_name} ({dep.version_spec})",
                    category="Vulnerable Component",
                    cwe="CWE-1104",
                    file_path=dep.manifest_path,
                    line_start=1,
                    line_end=1,
                    snippet=f"{dep.package_name} {dep.version_spec}",
                    severity=SeverityLevel.HIGH,
                    confidence=ConfidenceLevel.MEDIUM,
                    evidence_type="sca-manifest",
                    explanation=f"Manifest specifies `{dep.package_name}{dep.version_spec}`, associated with {', '.join(dep.known_cves)}.",
                    impact="Using components with known vulnerabilities may expose the application to public exploits.",
                    remediation=f"Upgrade `{dep.package_name}` to a patched release and re-run dependency verification.",
                    references=[f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in dep.known_cves],
                    scanner_source="repoguard-sca",
                    is_demo=is_demo,
                    created_at=created_at,
                )
            )

    findings = _consolidate_findings(raw_findings)
    counts = {s: 0 for s in SeverityLevel}
    for f in findings:
        counts[f.severity] += 1

    audit = AuditRunOut(
        id=audit_id,
        project_id=project_id,
        repo_path=str(root),
        methodology=methodology,
        scope_label=scope_label,
        files_scanned=files_scanned,
        total_findings=len(findings),
        critical_count=counts[SeverityLevel.CRITICAL],
        high_count=counts[SeverityLevel.HIGH],
        medium_count=counts[SeverityLevel.MEDIUM],
        low_count=counts[SeverityLevel.LOW],
        scanners_used=scanners_used,
        external_ai_consented=allow_external_ai,
        is_demo=is_demo,
        created_at=created_at,
    )
    return ScanResult(audit=audit, findings=findings, dependencies=deps)


def findings_to_sarif(audit: AuditRunOut, findings: list[FindingOut]) -> dict[str, Any]:
    """Export RepoGuard findings to OASIS SARIF 2.1.0 format."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    sev_to_sarif = {
        SeverityLevel.CRITICAL: ("error", "9.5"),
        SeverityLevel.HIGH: ("error", "7.5"),
        SeverityLevel.MEDIUM: ("warning", "5.0"),
        SeverityLevel.LOW: ("note", "3.0"),
        SeverityLevel.INFO: ("none", "0.0"),
    }

    for f in findings:
        rule_id = f"aegislab/{f.cwe or f.category.lower().replace(' ', '-')}"
        level, score = sev_to_sarif[f.severity]
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.explanation},
                "help": {"text": f.recommended_correction},
                "properties": {"security-severity": score},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{f.title}: {f.explanation}"},
                "partialFingerprints": {"aegislab/v1": f.fingerprint},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {
                                "startLine": f.line_start,
                                "endLine": f.line_end,
                            },
                        }
                    }
                ],
                "properties": {
                    "confidence": f.confidence.value,
                    "verificationStatus": f.verification_status.value,
                    "scannerSource": f.scanner_source,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisLab RepoGuard AI",
                        "informationUri": "https://github.com/BitterSecurity/Decepticon",
                        "version": "0.1.0",
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "auditId": audit.id,
                            "methodology": audit.methodology,
                            "filesScanned": audit.files_scanned,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
