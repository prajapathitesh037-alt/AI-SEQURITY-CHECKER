"""Unit and security tests for RepoGuard AI, secret redaction, and SARIF export."""

from __future__ import annotations

from pathlib import Path

import pytest

from decepticon.aegislab.models import SeverityLevel
from decepticon.aegislab.repoguard import (
    _consolidate_findings,
    findings_to_sarif,
    scan_repository,
)
from decepticon.aegislab.security import (
    redact_secrets,
    safe_resolve_child,
    validate_local_repo_path,
)


def test_redact_secrets_masks_tokens_and_passwords() -> None:
    sample = (
        'AWS_KEY="AKIAIOSFODNN7EXAMPLE"\n'
        'GH="ghp_1234567890abcdefghij1234567890abcdef"\n'
        'password = "SuperSecretValue123"\n'
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payloadvalue123456\n"
        "postgres://admin:TopSecretPass@db.internal:5432/app\n"
    )
    redacted = redact_secrets(sample)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ghp_1234567890abcdefghij1234567890abcdef" not in redacted
    assert "SuperSecretValue123" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "TopSecretPass" not in redacted


def test_repoguard_multilanguage_and_sca_scan(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        'import sqlite3, subprocess, yaml\n'
        'def q(c, u): return c.execute(f"SELECT * FROM users WHERE name=\'{u}\'")\n'
        'def run(h): return subprocess.call(f"ping {h}", shell=True)\n'
        'def cfg(s): return yaml.load(s)\n'
        'API_SECRET = "ghp_1234567890abcdefghij1234567890abcdef"\n',
        encoding="utf-8",
    )
    (tmp_path / "ui.js").write_text(
        "export function show(el, html) { el.innerHTML = html; }\n",
        encoding="utf-8",
    )
    (tmp_path / "legacy.c").write_text(
        '#include <string.h>\nvoid f(char *d, char *s) { strcpy(d, s); }\n',
        encoding="utf-8",
    )
    (tmp_path / "main.go").write_text(
        'package main\nimport "math/rand"\nfunc r() int { return rand.Int() }\n',
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("Flask==2.0.1\nPyYAML==5.3.1\n", encoding="utf-8")

    result = scan_repository(project_id="proj-1", repo_path=str(tmp_path))
    assert result.audit.files_scanned == 4
    assert result.audit.total_findings >= 6
    cwes = {f.cwe for f in result.findings}
    assert {"CWE-89", "CWE-78", "CWE-79", "CWE-120", "CWE-502", "CWE-798"} <= cwes
    for f in result.findings:
        assert "ghp_1234567890abcdefghij1234567890abcdef" not in f.code_snippet

    deps = {d.package_name: d for d in result.dependencies}
    assert "flask" in deps and "CVE-2023-30861" in deps["flask"].known_cves
    assert "pyyaml" in deps and "CVE-2020-14343" in deps["pyyaml"].known_cves

    sarif = findings_to_sarif(result.audit, result.findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(result.findings)


def test_repoguard_empty_directory(tmp_path: Path) -> None:
    res = scan_repository(project_id="proj-empty", repo_path=str(tmp_path))
    assert res.audit.files_scanned == 0
    assert res.audit.total_findings == 0
    assert res.findings == []


def test_repoguard_invalid_path_rejected(tmp_path: Path) -> None:
    missing = tmp_path / "does-not-exist"
    with pytest.raises(ValueError):
        validate_local_repo_path(str(missing))

    file_path = tmp_path / "file.py"
    file_path.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        validate_local_repo_path(str(file_path))

    outside = tmp_path.parent
    assert safe_resolve_child(tmp_path, outside) is None


def test_repoguard_duplicate_consolidation(tmp_path: Path) -> None:
    (tmp_path / "dup.py").write_text(
        'import sqlite3\ndef f(c, x): return c.execute(f"SELECT * FROM t WHERE id={x}")\n',
        encoding="utf-8",
    )
    res = scan_repository(project_id="proj-dup", repo_path=str(tmp_path))
    sqli = [f for f in res.findings if f.cwe == "CWE-89"]
    assert len(sqli) == 1
    assert sqli[0].severity == SeverityLevel.CRITICAL

    # Explicit duplicate merging upgrades confidence
    f1 = sqli[0]
    f2 = f1.model_copy(update={"scanner_source": "semgrep"})
    merged = _consolidate_findings([f1, f2])
    assert len(merged) == 1
    assert "semgrep" in merged[0].scanner_source
