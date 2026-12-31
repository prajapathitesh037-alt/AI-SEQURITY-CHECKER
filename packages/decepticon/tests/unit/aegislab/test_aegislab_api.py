"""End-to-end API, permission, database error, and SPA serving tests for AegisLab."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from decepticon.aegislab.api import create_aegislab_app
from decepticon.aegislab.storage import AegisStore, StorageError


def test_api_vertical_slice_and_permissions(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("AEGISLAB_DISABLE_RATE_LIMIT", "1")
    store = AegisStore(tmp_path / "aegislab.db")
    app = create_aegislab_app(store)
    client = TestClient(app)

    # Unauthenticated request is rejected
    assert client.get("/api/aegislab/dashboard").status_code == 401

    # Register user A and create a project
    reg_a = client.post(
        "/api/aegislab/auth/register",
        json={
            "username": "alice_sec",
            "display_name": "Alice",
            "password": "Password123!",
            "role": "developer",
        },
    )
    assert reg_a.status_code == 200
    token_a = reg_a.json()["token"]
    headers_a = {"Authorization": f"Bearer {token_a}"}

    # Register user B
    reg_b = client.post(
        "/api/aegislab/auth/register",
        json={
            "username": "bob_sec",
            "display_name": "Bob",
            "password": "Password123!",
            "role": "developer",
        },
    )
    assert reg_b.status_code == 200
    headers_b = {"Authorization": f"Bearer {reg_b.json()['token']}"}

    # Seed isolated demo lab as Alice
    demo = client.post("/api/aegislab/demo/seed", headers=headers_a)
    assert demo.status_code == 200
    proj_id = demo.json()["id"]
    assert demo.json()["is_demo"] is True

    # Cross-user project access (IDOR) is blocked with 403
    assert client.get(f"/api/aegislab/findings?project_id={proj_id}", headers=headers_b).status_code == 403

    # Command center reflects seeded demo metrics
    dash = client.get("/api/aegislab/dashboard", headers=headers_a)
    assert dash.status_code == 200
    dash_json = dash.json()
    assert dash_json["has_demo_data"] is True
    assert dash_json["overview"]["total_findings"] >= 3

    # Findings + Explainer + Remediation + Decision
    findings = client.get(f"/api/aegislab/findings?project_id={proj_id}", headers=headers_a).json()
    fid = findings[0]["id"]

    exp = client.post(
        f"/api/aegislab/findings/{fid}/explain",
        headers=headers_a,
        json={"level": "beginner", "language": "hinglish", "allow_external_ai": False},
    )
    assert exp.status_code == 200
    assert exp.json()["language"] == "hinglish"

    rem = client.post(f"/api/aegislab/findings/{fid}/remediate", headers=headers_a)
    assert rem.status_code == 200
    rem_id = rem.json()["id"]

    dec = client.post(
        f"/api/aegislab/remediations/{rem_id}/decide",
        headers=headers_a,
        json={"decision": "accepted", "reviewer_note": "Approved after manual review"},
    )
    assert dec.status_code == 200
    assert dec.json()["decision"] == "accepted"

    # Knowledge Graph + CVE + Academy + Reports
    kg = client.get(f"/api/aegislab/graph?project_id={proj_id}", headers=headers_a)
    assert kg.status_code == 200
    assert len(kg.json()["nodes"]) >= 3

    cve = client.get("/api/aegislab/cve/CVE-2023-30861?allow_network=false", headers=headers_a)
    assert cve.status_code == 200
    assert cve.json()["is_confirmed_in_project"] is True

    bad_cve = client.get("/api/aegislab/cve/NOT-A-CVE?allow_network=false", headers=headers_a)
    assert bad_cve.status_code == 422

    rep = client.post(
        "/api/aegislab/reports",
        headers=headers_a,
        json={"project_id": proj_id, "style": "executive", "format": "pdf", "title": "Demo PDF"},
    )
    assert rep.status_code == 200
    dl = client.get(f"/api/aegislab/reports/{rep.json()['id']}/download", headers=headers_a)
    assert dl.status_code == 200
    assert dl.content.startswith(b"%PDF-1.4")

    # Academy tutor
    tutor = client.post(
        "/api/aegislab/academy/tutor",
        headers=headers_a,
        json={"question": "What is XSS?", "language": "english", "level": "beginner"},
    )
    assert tutor.status_code == 200
    assert "cross-site scripting" in tutor.json()["answer"].lower()


def test_storage_error_returns_safe_503(tmp_path: Path, monkeypatch) -> None:
    store = AegisStore(tmp_path / "err.db")
    app = create_aegislab_app(store)
    client = TestClient(app, raise_server_exceptions=False)

    def _boom(*_args, **_kwargs):
        raise StorageError("Database operation failed: OperationalError")

    monkeypatch.setattr(store, "list_projects", _boom)
    login = client.post("/api/aegislab/auth/local-workspace")
    token = login.json()["token"]
    resp = client.get("/api/aegislab/projects", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 503
    assert resp.json()["detail"] == "Database temporarily unavailable."


def test_spa_static_index_and_cli_scan(tmp_path: Path, monkeypatch) -> None:
    from decepticon.aegislab.cli import main as aegislab_cli

    monkeypatch.setenv("AEGISLAB_DB_PATH", str(tmp_path / "cli.db"))
    app = create_aegislab_app(AegisStore(tmp_path / "spa.db"))
    client = TestClient(app)
    root_resp = client.get("/")
    assert root_resp.status_code == 200
    assert "AegisLab" in root_resp.text

    sample = tmp_path / "sample_repo"
    sample.mkdir()
    (sample / "vuln.py").write_text('def f(x): return eval(x)\n', encoding="utf-8")
    assert aegislab_cli(["scan", str(sample), "--format", "summary"]) == 0

