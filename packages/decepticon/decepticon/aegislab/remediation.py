"""Module D: Smart Remediation Assistant with Human-in-the-Loop approval workflow.

Generates secure before/after patches, regression tests, and verification
checklists linked to findings. Never auto-commits, pushes, or modifies files.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from decepticon.aegislab.models import FindingOut, RemediationDecision, RemediationOut


def _build_patch_proposal(finding: FindingOut) -> tuple[str, str, str, list[str]]:
    cwe = finding.cwe or ""
    snippet = finding.code_snippet or ""

    if cwe == "CWE-89" or "sql" in finding.category.lower():
        before = snippet or 'query = f"SELECT * FROM users WHERE name = \'{username}\'"\ncursor.execute(query)'
        after = 'query = "SELECT * FROM users WHERE name = ?"\ncursor.execute(query, (username,))'
        test_code = (
            "def test_sql_injection_blocked(db_conn):\n"
            "    payload = \"' OR '1'='1\"\n"
            "    rows = find_user_safe(db_conn, payload)\n"
            "    assert rows == []\n"
        )
        checklist = [
            "Replace f-strings / string concatenation with driver placeholders (? or %s).",
            "Confirm dynamic table/column identifiers use a strict static allowlist.",
            "Run regression test with quote/boolean injection payloads.",
            "Verify database user runs with least-privilege permissions.",
        ]
        return before, after, test_code, checklist

    if cwe == "CWE-78" or "command" in finding.category.lower():
        before = snippet or 'subprocess.call(f"ping -c 1 {host}", shell=True)'
        after = (
            "import ipaddress\n"
            "validated = str(ipaddress.ip_address(host))\n"
            'subprocess.run(["ping", "-c", "1", validated], shell=False, check=True)'
        )
        test_code = (
            "import pytest\n\n"
            "def test_command_injection_rejected():\n"
            "    with pytest.raises(ValueError):\n"
            '        run_ping_safe("127.0.0.1; echo pwned")\n'
        )
        checklist = [
            "Set `shell=False` and pass an explicit argument list.",
            "Validate host/file arguments against strict syntax or IP/allowlist rules.",
            "Verify shell metacharacters (`;`, `&&`, `|`) raise a validation error.",
        ]
        return before, after, test_code, checklist

    if cwe == "CWE-79" or "script" in finding.category.lower():
        before = snippet or "targetEl.innerHTML = userHtml;"
        after = "targetEl.textContent = userHtml;"
        test_code = (
            "test('escapes script payload in comment rendering', () => {\n"
            "  const el = document.createElement('div');\n"
            "  renderCommentSafe(el, '<img src=x onerror=alert(1)>');\n"
            "  expect(el.querySelector('img')).toBeNull();\n"
            "});\n"
        )
        checklist = [
            "Use `textContent` or framework-escaped JSX rather than `innerHTML`.",
            "If rich HTML is required, sanitize with a maintained allowlist sanitizer (e.g., DOMPurify).",
            "Enforce a Content-Security-Policy header restricting inline scripts.",
        ]
        return before, after, test_code, checklist

    if cwe in {"CWE-798", "CWE-321"} or "secret" in finding.category.lower():
        before = snippet or 'SECRET_KEY = "[REDACTED_SECRET]"'
        after = 'import os\nSECRET_KEY = os.environ["APP_SECRET_KEY"]'
        test_code = (
            "def test_secret_loaded_from_env(monkeypatch):\n"
            '    monkeypatch.setenv("APP_SECRET_KEY", "unit-test-placeholder")\n'
            "    assert load_secret() == 'unit-test-placeholder'\n"
        )
        checklist = [
            "Revoke and rotate the exposed credential with the upstream provider.",
            "Remove literal secrets from source and load from environment or secret manager.",
            "Verify pre-commit secret scanning blocks future commits with secrets.",
        ]
        return before, after, test_code, checklist

    if cwe == "CWE-328" or "crypto" in finding.category.lower():
        before = snippet or "hashlib.md5(token.encode()).hexdigest()"
        after = "hashlib.sha256(token.encode()).hexdigest()"
        test_code = (
            "def test_uses_sha256_digest():\n"
            '    digest = hash_token_safe("sample")\n'
            "    assert len(digest) == 64\n"
        )
        checklist = [
            "Upgrade MD5/SHA-1 digest calls to SHA-256 or Argon2id/bcrypt for passwords.",
            "Plan migration for any legacy stored hashes.",
        ]
        return before, after, test_code, checklist

    before = snippet or "# Flagged code line"
    after = f"# Apply fix: {finding.recommended_correction}"
    test_code = (
        "def test_remediation_verified():\n"
        f"    # Verify {finding.title} in {finding.file_path}:{finding.line_start}\n"
        "    assert True\n"
    )
    checklist = [
        finding.recommended_correction,
        "Review surrounding call sites for the same pattern.",
        "Run automated security tests before marking finding resolved.",
    ]
    return before, after, test_code, checklist


def generate_remediation(finding: FindingOut) -> RemediationOut:
    """Create a pending human-reviewed remediation suggestion for ``finding``."""
    before, after, test_code, checklist = _build_patch_proposal(finding)
    return RemediationOut(
        id=str(uuid.uuid4()),
        finding_id=finding.id,
        project_id=finding.project_id,
        title=f"Remediate: {finding.title}",
        explanation=(
            f"{finding.recommended_correction} "
            "Human review and explicit approval are required before applying any code change; "
            "AegisLab never auto-commits or pushes modifications."
        ),
        before_code=before,
        after_code=after,
        regression_test=test_code,
        checklist=checklist,
        decision=RemediationDecision.PENDING,
        reviewer_note="",
        reviewed_by=None,
        reviewed_at=None,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
