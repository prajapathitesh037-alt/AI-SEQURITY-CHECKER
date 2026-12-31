"""Tests for Explainer, Remediation, Blue Team, KG, CVE, Academy, Reports, and History."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx

from decepticon.aegislab.academy import (
    ask_academy_tutor,
    get_academy_module,
    list_academy_modules,
    submit_academy_quiz,
)
from decepticon.aegislab.blue_team import SYNTHETIC_SAMPLE_LOGS, analyze_security_logs
from decepticon.aegislab.cve_intel import lookup_cve_intelligence
from decepticon.aegislab.explainer import explain_finding
from decepticon.aegislab.history import compare_audits
from decepticon.aegislab.knowledge_graph import build_security_knowledge_graph
from decepticon.aegislab.models import (
    ExplanationLanguage,
    ExplanationLevel,
    FindingStatus,
    RemediationDecision,
    ReportFormat,
    ReportStyle,
)
from decepticon.aegislab.remediation import generate_remediation
from decepticon.aegislab.repoguard import scan_repository
from decepticon.aegislab.reports import generate_report
from decepticon.aegislab.storage import AegisStore
from decepticon.tools.research.cve import _Cache


def test_explainer_levels_and_languages(tmp_path: Path) -> None:
    (tmp_path / "db.py").write_text(
        'def q(c, u): return c.execute(f"SELECT * FROM users WHERE name=\'{u}\'")\n',
        encoding="utf-8",
    )
    res = scan_repository(project_id="p1", repo_path=str(tmp_path))
    finding = res.findings[0]

    for level in ExplanationLevel:
        for lang in ExplanationLanguage:
            exp = explain_finding(finding, level=level, language=lang)
            assert exp.finding_id == finding.id
            assert exp.confirmed_evidence
            assert exp.theoretical_considerations
            assert exp.secure_code_example["after"]


def test_remediation_human_approval_and_audit_history(tmp_path: Path) -> None:
    store = AegisStore(tmp_path / "aegis.db")
    user = store.ensure_default_user()
    proj = store.create_project(owner_id=user.id, name="RemProj")
    (tmp_path / "app.py").write_text(
        'def q(c, u): return c.execute(f"SELECT * FROM users WHERE name=\'{u}\'")\n',
        encoding="utf-8",
    )
    scan_res = scan_repository(project_id=proj.id, repo_path=str(tmp_path))
    store.save_scan_run(scan_res.audit, scan_res.findings, scan_res.dependencies)
    finding = scan_res.findings[0]

    rem = generate_remediation(finding)
    store.save_remediation(rem)
    assert rem.decision == RemediationDecision.PENDING

    decided = store.decide_remediation(rem.id, RemediationDecision.ACCEPTED, user.username, "Verified locally")
    assert decided is not None
    assert decided.decision == RemediationDecision.ACCEPTED
    updated_finding = store.get_finding(finding.id)
    assert updated_finding is not None
    assert updated_finding.verification_status == FindingStatus.RESOLVED
    history = store.list_remediation_history()
    assert len(history) == 1
    assert history[0].actor == user.username


def test_blue_team_analysis_and_sigma_rules() -> None:
    out = analyze_security_logs(
        project_id="p1",
        source_name="synthetic-demo",
        raw_logs=SYNTHETIC_SAMPLE_LOGS,
        is_demo=True,
    )
    assert out.total_events == 6
    assert out.suspicious_events >= 4
    assert len(out.alerts) >= 2
    assert any(a.sigma_rule is not None and "detection:" in a.sigma_rule.yaml_text for a in out.alerts)
    assert out.correlations


def test_knowledge_graph_and_reports_redact_secrets(tmp_path: Path) -> None:
    store = AegisStore(tmp_path / "aegis.db")
    user = store.ensure_default_user()
    proj = store.create_project(owner_id=user.id, name="GraphProj")
    (tmp_path / "secrets.py").write_text(
        'AWS="AKIAIOSFODNN7EXAMPLE"\n',
        encoding="utf-8",
    )
    res = scan_repository(project_id=proj.id, repo_path=str(tmp_path))
    store.save_scan_run(res.audit, res.findings, res.dependencies)

    kg = build_security_knowledge_graph(store, project_id=proj.id)
    assert len(kg.nodes) >= 3
    assert len(kg.edges) >= 2

    for fmt in (ReportFormat.PDF, ReportFormat.HTML, ReportFormat.JSON, ReportFormat.SARIF):
        rep = generate_report(
            store,
            project=proj,
            audit=res.audit,
            findings=res.findings,
            remediations=[],
            scope_policies=[],
            style=ReportStyle.TECHNICAL,
            fmt=fmt,
        )
        loaded = store.get_report_payload(rep.id)
        assert loaded is not None
        _, raw_bytes = loaded
        assert b"AKIAIOSFODNN7EXAMPLE" not in raw_bytes
        if fmt == ReportFormat.PDF:
            assert raw_bytes.startswith(b"%PDF-1.4")


def test_cve_intel_offline_and_mocked_transport(tmp_path: Path) -> None:
    store = AegisStore(tmp_path / "aegis.db")
    user = store.ensure_default_user()
    proj = store.create_project(owner_id=user.id, name="CveProj")
    (tmp_path / "requirements.txt").write_text("Flask==2.0.1\n", encoding="utf-8")
    res = scan_repository(project_id=proj.id, repo_path=str(tmp_path))
    store.save_scan_run(res.audit, res.findings, res.dependencies)

    def handler(request: httpx.Request) -> httpx.Response:
        if "nvd.nist.gov" in str(request.url):
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cve": {
                                "published": "2023-05-02T00:00:00Z",
                                "descriptions": [{"lang": "en", "value": "Flask cookie issue"}],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}}
                                    ]
                                },
                                "weaknesses": [{"description": [{"value": "CWE-539"}]}],
                                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-30861"}],
                            }
                        }
                    ]
                },
            )
        return httpx.Response(200, json={"data": [{"epss": "0.12", "percentile": "0.85"}]})

    async def _run():
        cache = _Cache(path=tmp_path / "cve_cache.json")
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            confirmed = await lookup_cve_intelligence(
                store, "CVE-2023-30861", client=client, cache=cache
            )
            external = await lookup_cve_intelligence(
                store, "CVE-2021-44228", allow_network=False, cache=cache
            )
            return confirmed, external

    confirmed, external = asyncio.run(_run())
    assert confirmed.is_confirmed_in_project is True
    assert len(confirmed.project_matches) == 1
    assert external.is_confirmed_in_project is False
    assert "External vulnerability advisory only" in external.applicability_note


def test_academy_10_modules_quiz_and_tutor(tmp_path: Path) -> None:
    store = AegisStore(tmp_path / "aegis.db")
    user = store.ensure_default_user()
    modules = list_academy_modules(store, user.id)
    assert len(modules) == 10

    mod = get_academy_module(store, user.id, modules[0].id)
    assert mod is not None
    answers = {q.id: q.correct_index for q in mod.quiz}
    quiz_res = submit_academy_quiz(store, user.id, mod.id, answers)
    assert quiz_res is not None
    assert quiz_res.score_pct == 100
    assert quiz_res.passed is True

    updated_modules = list_academy_modules(store, user.id)
    assert updated_modules[0].completed is True

    tutor = ask_academy_tutor(
        question="Explain SQL injection in Hinglish.",
        language=ExplanationLanguage.HINGLISH,
    )
    assert tutor.language == ExplanationLanguage.HINGLISH
    assert "parameterized" in tutor.answer.lower()


def test_history_comparison_and_scope_incompatibility(tmp_path: Path) -> None:
    store = AegisStore(tmp_path / "aegis.db")
    user = store.ensure_default_user()
    proj = store.create_project(owner_id=user.id, name="HistProj")

    src = tmp_path / "repo"
    src.mkdir()
    app = src / "app.py"
    app.write_text('def a(x): return eval(x)\n', encoding="utf-8")
    r1 = scan_repository(project_id=proj.id, repo_path=str(src), methodology="v1", scope_label="read_only")
    store.save_scan_run(r1.audit, r1.findings, r1.dependencies)

    app.write_text(
        'import hashlib\ndef b(x): return hashlib.md5(x.encode()).hexdigest()\n',
        encoding="utf-8",
    )
    r2 = scan_repository(project_id=proj.id, repo_path=str(src), methodology="v2", scope_label="training_lab")
    store.save_scan_run(r2.audit, r2.findings, r2.dependencies)

    cmp_out = compare_audits(store, baseline=r1.audit, current=r2.audit)
    assert cmp_out.scope_compatible is False
    assert cmp_out.compatibility_warning is not None
    assert len(cmp_out.newly_detected) == 1
    assert len(cmp_out.resolved_findings) == 1
    assert json.loads(cmp_out.model_dump_json())["baseline_audit_id"] == r1.audit.id
