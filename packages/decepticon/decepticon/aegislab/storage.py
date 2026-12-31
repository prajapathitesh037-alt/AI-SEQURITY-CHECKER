"""Relational persistence layer for AegisLab (SQLite with PostgreSQL-compatible schema)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from decepticon.aegislab.models import (
    AuditRunOut,
    BlueAlertOut,
    DependencyItem,
    FindingOut,
    FindingStatus,
    NotificationOut,
    OperatingMode,
    ProjectOut,
    RemediationAuditEntry,
    RemediationDecision,
    RemediationOut,
    ReportFormat,
    ReportOut,
    ReportStyle,
    ScopePolicyOut,
    SeverityLevel,
    SigmaRuleOut,
    UserOut,
    UserRole,
)
from decepticon.aegislab.security import hash_password, redact_secrets

_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','analyst','developer','student')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    local_path TEXT NOT NULL DEFAULT '',
    asset_type TEXT NOT NULL DEFAULT 'repository',
    is_demo INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scope_policies (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    authorized_by TEXT NOT NULL,
    owner_contact TEXT NOT NULL,
    authorization_reference TEXT NOT NULL,
    approved_scope_json TEXT NOT NULL,
    excluded_assets_json TEXT NOT NULL,
    approved_activities_json TEXT NOT NULL,
    rules_of_engagement TEXT NOT NULL,
    operating_mode TEXT NOT NULL CHECK (operating_mode IN ('read_only','training_lab','authorized_assessment')),
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_runs (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    repo_path TEXT NOT NULL,
    methodology TEXT NOT NULL,
    scope_label TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    total_findings INTEGER NOT NULL DEFAULT 0,
    critical_count INTEGER NOT NULL DEFAULT 0,
    high_count INTEGER NOT NULL DEFAULT 0,
    medium_count INTEGER NOT NULL DEFAULT 0,
    low_count INTEGER NOT NULL DEFAULT 0,
    scanners_used_json TEXT NOT NULL,
    external_ai_consented INTEGER NOT NULL DEFAULT 0,
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    cwe TEXT,
    file_path TEXT NOT NULL,
    line_start INTEGER NOT NULL,
    line_end INTEGER NOT NULL,
    code_snippet TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    confidence TEXT NOT NULL CHECK (confidence IN ('high','medium','low')),
    evidence_type TEXT NOT NULL,
    explanation TEXT NOT NULL,
    potential_impact TEXT NOT NULL,
    recommended_correction TEXT NOT NULL,
    references_json TEXT NOT NULL,
    verification_status TEXT NOT NULL CHECK (verification_status IN ('open','in_review','resolved','accepted_risk','false_positive')),
    scanner_source TEXT NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (audit_id) REFERENCES audit_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS dependencies (
    id TEXT PRIMARY KEY,
    audit_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    version_spec TEXT NOT NULL,
    manifest_path TEXT NOT NULL,
    known_cves_json TEXT NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (audit_id) REFERENCES audit_runs(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS remediations (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    title TEXT NOT NULL,
    explanation TEXT NOT NULL,
    before_code TEXT NOT NULL,
    after_code TEXT NOT NULL,
    regression_test TEXT NOT NULL,
    checklist_json TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('pending','accepted','rejected')),
    reviewer_note TEXT NOT NULL DEFAULT '',
    reviewed_by TEXT,
    reviewed_at TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS remediation_audit_log (
    id TEXT PRIMARY KEY,
    remediation_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    actor TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (remediation_id) REFERENCES remediations(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS blue_imports (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    source_name TEXT NOT NULL,
    log_format TEXT NOT NULL,
    total_events INTEGER NOT NULL,
    suspicious_events INTEGER NOT NULL,
    summary TEXT NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS blue_alerts (
    id TEXT PRIMARY KEY,
    import_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    event_source TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    related_evidence_json TEXT NOT NULL,
    explanation TEXT NOT NULL,
    confidence TEXT NOT NULL,
    suggested_defensive_action TEXT NOT NULL,
    sigma_rule_json TEXT,
    is_demo INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (import_id) REFERENCES blue_imports(id) ON DELETE CASCADE,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    audit_id TEXT,
    title TEXT NOT NULL,
    style TEXT NOT NULL CHECK (style IN ('executive','technical')),
    format TEXT NOT NULL CHECK (format IN ('pdf','html','json','sarif')),
    content_bytes BLOB NOT NULL,
    content_preview TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS academy_progress (
    user_id TEXT NOT NULL,
    module_id TEXT NOT NULL,
    completed INTEGER NOT NULL DEFAULT 0,
    quiz_score INTEGER,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (user_id, module_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    level TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_owner ON projects(owner_id);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id, severity, verification_status);
CREATE INDEX IF NOT EXISTS idx_findings_audit ON findings(audit_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(project_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_deps_project ON dependencies(project_id, package_name);
CREATE INDEX IF NOT EXISTS idx_blue_alerts_project ON blue_alerts(project_id, severity);
CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_db_path() -> Path:
    override = os.environ.get("AEGISLAB_DB_PATH", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".aegislab" / "aegislab.db"


class StorageError(RuntimeError):
    """Raised when a persistence operation fails safely without leaking internals."""


class AegisStore:
    """Thread-safe SQLite repository for AegisLab state."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_db_path()
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                conn = sqlite3.connect(str(self.db_path), timeout=10.0)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA foreign_keys = ON;")
                conn.execute("PRAGMA journal_mode = WAL;")
                yield conn
                conn.commit()
            except sqlite3.Error as exc:
                raise StorageError(f"Database operation failed: {exc.__class__.__name__}") from exc
            finally:
                try:
                    conn.close()  # type: ignore[possibly-undefined]
                except Exception:
                    pass

    def _init_schema(self) -> None:
        with self._conn() as conn:
            conn.executescript(_SCHEMA_V1)
            row = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
            if not row or row["v"] is None:
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (1, _utc_now()),
                )

    def ensure_default_user(self) -> UserOut:
        """Create an initial local workspace user if no users exist yet."""
        with self._conn() as conn:
            existing = conn.execute("SELECT * FROM users ORDER BY created_at LIMIT 1").fetchone()
            if existing:
                return self._row_to_user(existing)
            uid = str(uuid.uuid4())
            now = _utc_now()
            # Generate a random initial password if none provided via env, avoiding hardcoded creds.
            initial_pw = os.environ.get("AEGISLAB_BOOTSTRAP_PASSWORD") or uuid.uuid4().hex
            conn.execute(
                """
                INSERT INTO users (id, username, display_name, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    uid,
                    "aegis-admin",
                    "AegisLab Workspace Owner",
                    hash_password(initial_pw),
                    UserRole.ADMIN.value,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            assert row is not None
            return self._row_to_user(row)

    # ── Users ────────────────────────────────────────────────────────────────

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> UserOut:
        return UserOut(
            id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            role=UserRole(row["role"]),
            created_at=row["created_at"],
        )

    def create_user(
        self, username: str, display_name: str, password_hash: str, role: UserRole
    ) -> UserOut:
        uid = str(uuid.uuid4())
        now = _utc_now()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO users (id, username, display_name, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (uid, username, display_name, password_hash, role.value, now),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            assert row is not None
            return self._row_to_user(row)

    def get_user_auth(self, username: str) -> tuple[UserOut, str] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if not row:
                return None
            return self._row_to_user(row), row["password_hash"]

    def get_user_by_id(self, user_id: str) -> UserOut | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._row_to_user(row) if row else None

    # ── Audit Log & Notifications ────────────────────────────────────────────

    def record_audit_event(
        self, actor: str, action: str, resource_type: str, resource_id: str, detail: str
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (id, actor, action, resource_type, resource_id, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    actor,
                    action,
                    resource_type,
                    resource_id,
                    redact_secrets(detail)[:1000],
                    _utc_now(),
                ),
            )

    def list_audit_log(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def add_notification(self, user_id: str, level: str, title: str, message: str) -> NotificationOut:
        nid = str(uuid.uuid4())
        now = _utc_now()
        clean_msg = redact_secrets(message)[:500]
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO notifications (id, user_id, level, title, message, read, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (nid, user_id, level, title, clean_msg, now),
            )
        return NotificationOut(
            id=nid, level=level, title=title, message=clean_msg, read=False, created_at=now
        )

    def list_notifications(self, user_id: str, limit: int = 30) -> list[NotificationOut]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
            return [
                NotificationOut(
                    id=r["id"],
                    level=r["level"],
                    title=r["title"],
                    message=r["message"],
                    read=bool(r["read"]),
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    def mark_notification_read(self, user_id: str, notification_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE notifications SET read = 1 WHERE id = ? AND user_id = ?",
                (notification_id, user_id),
            )
            return cur.rowcount > 0

    # ── Projects ─────────────────────────────────────────────────────────────

    @staticmethod
    def _row_to_project(row: sqlite3.Row) -> ProjectOut:
        return ProjectOut(
            id=row["id"],
            name=row["name"],
            description=row["description"],
            local_path=row["local_path"],
            asset_type=row["asset_type"],
            is_demo=bool(row["is_demo"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def create_project(
        self,
        owner_id: str,
        name: str,
        description: str = "",
        local_path: str = "",
        asset_type: str = "repository",
        *,
        is_demo: bool = False,
    ) -> ProjectOut:
        pid = str(uuid.uuid4())
        now = _utc_now()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO projects
                (id, owner_id, name, description, local_path, asset_type, is_demo, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (pid, owner_id, name, description, local_path, asset_type, int(is_demo), now, now),
            )
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (pid,)).fetchone()
            assert row is not None
            return self._row_to_project(row)

    def list_projects(self, owner_id: str | None = None) -> list[ProjectOut]:
        with self._conn() as conn:
            if owner_id:
                rows = conn.execute(
                    "SELECT * FROM projects WHERE owner_id = ? ORDER BY updated_at DESC",
                    (owner_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM projects ORDER BY updated_at DESC").fetchall()
            return [self._row_to_project(r) for r in rows]

    def get_project(self, project_id: str) -> ProjectOut | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM projects WHERE id = ?", (project_id,)).fetchone()
            return self._row_to_project(row) if row else None

    def get_project_owner(self, project_id: str) -> str | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT owner_id FROM projects WHERE id = ?", (project_id,)
            ).fetchone()
            return str(row["owner_id"]) if row else None

    # ── Scope Policies ───────────────────────────────────────────────────────

    @staticmethod
    def _row_to_scope(row: sqlite3.Row) -> ScopePolicyOut:
        return ScopePolicyOut(
            id=row["id"],
            project_id=row["project_id"],
            authorized_by=row["authorized_by"],
            owner_contact=row["owner_contact"],
            authorization_reference=row["authorization_reference"],
            approved_scope=json.loads(row["approved_scope_json"]),
            excluded_assets=json.loads(row["excluded_assets_json"]),
            approved_activities=json.loads(row["approved_activities_json"]),
            rules_of_engagement=row["rules_of_engagement"],
            operating_mode=OperatingMode(row["operating_mode"]),
            expires_at=row["expires_at"],
            revoked=bool(row["revoked"]),
            created_at=row["created_at"],
        )

    def save_scope_policy(
        self,
        *,
        project_id: str,
        authorized_by: str,
        owner_contact: str,
        authorization_reference: str,
        approved_scope: list[str],
        excluded_assets: list[str],
        approved_activities: list[str],
        rules_of_engagement: str,
        operating_mode: OperatingMode,
        expires_at: str,
    ) -> ScopePolicyOut:
        sid = str(uuid.uuid4())
        now = _utc_now()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO scope_policies (
                    id, project_id, authorized_by, owner_contact, authorization_reference,
                    approved_scope_json, excluded_assets_json, approved_activities_json,
                    rules_of_engagement, operating_mode, expires_at, revoked, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    sid,
                    project_id,
                    authorized_by,
                    owner_contact,
                    authorization_reference,
                    json.dumps(approved_scope),
                    json.dumps(excluded_assets),
                    json.dumps(approved_activities),
                    rules_of_engagement,
                    operating_mode.value,
                    expires_at,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM scope_policies WHERE id = ?", (sid,)).fetchone()
            assert row is not None
            return self._row_to_scope(row)

    def list_scope_policies(self, project_id: str | None = None) -> list[ScopePolicyOut]:
        with self._conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM scope_policies WHERE project_id = ? ORDER BY created_at DESC",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scope_policies ORDER BY created_at DESC"
                ).fetchall()
            return [self._row_to_scope(r) for r in rows]

    def revoke_scope_policy(self, policy_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE scope_policies SET revoked = 1 WHERE id = ?", (policy_id,)
            )
            return cur.rowcount > 0

    # ── Audits, Findings, Dependencies ───────────────────────────────────────

    @staticmethod
    def _row_to_audit(row: sqlite3.Row) -> AuditRunOut:
        return AuditRunOut(
            id=row["id"],
            project_id=row["project_id"],
            repo_path=row["repo_path"],
            methodology=row["methodology"],
            scope_label=row["scope_label"],
            files_scanned=row["files_scanned"],
            total_findings=row["total_findings"],
            critical_count=row["critical_count"],
            high_count=row["high_count"],
            medium_count=row["medium_count"],
            low_count=row["low_count"],
            scanners_used=json.loads(row["scanners_used_json"]),
            external_ai_consented=bool(row["external_ai_consented"]),
            is_demo=bool(row["is_demo"]),
            created_at=row["created_at"],
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> FindingOut:
        return FindingOut(
            id=row["id"],
            audit_id=row["audit_id"],
            project_id=row["project_id"],
            fingerprint=row["fingerprint"],
            title=row["title"],
            category=row["category"],
            cwe=row["cwe"],
            file_path=row["file_path"],
            line_start=row["line_start"],
            line_end=row["line_end"],
            code_snippet=row["code_snippet"],
            severity=SeverityLevel(row["severity"]),
            confidence=row["confidence"],
            evidence_type=row["evidence_type"],
            explanation=row["explanation"],
            potential_impact=row["potential_impact"],
            recommended_correction=row["recommended_correction"],
            references=json.loads(row["references_json"]),
            verification_status=FindingStatus(row["verification_status"]),
            scanner_source=row["scanner_source"],
            is_demo=bool(row["is_demo"]),
            created_at=row["created_at"],
        )

    def save_scan_run(
        self,
        audit: AuditRunOut,
        findings: list[FindingOut],
        dependencies: list[DependencyItem],
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO audit_runs (
                    id, project_id, repo_path, methodology, scope_label, files_scanned,
                    total_findings, critical_count, high_count, medium_count, low_count,
                    scanners_used_json, external_ai_consented, is_demo, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit.id,
                    audit.project_id,
                    audit.repo_path,
                    audit.methodology,
                    audit.scope_label,
                    audit.files_scanned,
                    audit.total_findings,
                    audit.critical_count,
                    audit.high_count,
                    audit.medium_count,
                    audit.low_count,
                    json.dumps(audit.scanners_used),
                    int(audit.external_ai_consented),
                    int(audit.is_demo),
                    audit.created_at,
                ),
            )
            for f in findings:
                conn.execute(
                    """
                    INSERT INTO findings (
                        id, audit_id, project_id, fingerprint, title, category, cwe,
                        file_path, line_start, line_end, code_snippet, severity, confidence,
                        evidence_type, explanation, potential_impact, recommended_correction,
                        references_json, verification_status, scanner_source, is_demo, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.id,
                        f.audit_id,
                        f.project_id,
                        f.fingerprint,
                        f.title,
                        f.category,
                        f.cwe,
                        f.file_path,
                        f.line_start,
                        f.line_end,
                        redact_secrets(f.code_snippet),
                        f.severity.value,
                        f.confidence.value,
                        f.evidence_type,
                        f.explanation,
                        f.potential_impact,
                        f.recommended_correction,
                        json.dumps(f.references),
                        f.verification_status.value,
                        f.scanner_source,
                        int(f.is_demo),
                        f.created_at,
                    ),
                )
            for d in dependencies:
                conn.execute(
                    """
                    INSERT INTO dependencies (
                        id, audit_id, project_id, ecosystem, package_name,
                        version_spec, manifest_path, known_cves_json, is_demo
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        d.id,
                        d.audit_id,
                        d.project_id,
                        d.ecosystem,
                        d.package_name,
                        d.version_spec,
                        d.manifest_path,
                        json.dumps(d.known_cves),
                        int(d.is_demo),
                    ),
                )
            conn.execute(
                "UPDATE projects SET updated_at = ? WHERE id = ?",
                (_utc_now(), audit.project_id),
            )

    def list_audits(self, project_id: str | None = None, limit: int = 50) -> list[AuditRunOut]:
        with self._conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM audit_runs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                    (project_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_runs ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            return [self._row_to_audit(r) for r in rows]

    def get_audit(self, audit_id: str) -> AuditRunOut | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM audit_runs WHERE id = ?", (audit_id,)).fetchone()
            return self._row_to_audit(row) if row else None

    def list_findings(
        self,
        *,
        project_id: str | None = None,
        audit_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        search: str | None = None,
    ) -> list[FindingOut]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if audit_id:
            clauses.append("audit_id = ?")
            params.append(audit_id)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if status:
            clauses.append("verification_status = ?")
            params.append(status)
        if search:
            clauses.append("(title LIKE ? OR category LIKE ? OR file_path LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM findings {where} ORDER BY created_at DESC"
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_finding(r) for r in rows]

    def get_finding(self, finding_id: str) -> FindingOut | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return self._row_to_finding(row) if row else None

    def update_finding_status(self, finding_id: str, status: FindingStatus) -> FindingOut | None:
        with self._conn() as conn:
            cur = conn.execute(
                "UPDATE findings SET verification_status = ? WHERE id = ?",
                (status.value, finding_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            return self._row_to_finding(row) if row else None

    def list_dependencies(
        self, *, project_id: str | None = None, audit_id: str | None = None
    ) -> list[DependencyItem]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_id:
            clauses.append("project_id = ?")
            params.append(project_id)
        if audit_id:
            clauses.append("audit_id = ?")
            params.append(audit_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._conn() as conn:
            rows = conn.execute(f"SELECT * FROM dependencies {where}", params).fetchall()
            return [
                DependencyItem(
                    id=r["id"],
                    audit_id=r["audit_id"],
                    project_id=r["project_id"],
                    ecosystem=r["ecosystem"],
                    package_name=r["package_name"],
                    version_spec=r["version_spec"],
                    manifest_path=r["manifest_path"],
                    known_cves=json.loads(r["known_cves_json"]),
                    is_demo=bool(r["is_demo"]),
                )
                for r in rows
            ]

    # ── Remediations & Approval Audit History ────────────────────────────────

    @staticmethod
    def _row_to_remediation(row: sqlite3.Row) -> RemediationOut:
        return RemediationOut(
            id=row["id"],
            finding_id=row["finding_id"],
            project_id=row["project_id"],
            title=row["title"],
            explanation=row["explanation"],
            before_code=row["before_code"],
            after_code=row["after_code"],
            regression_test=row["regression_test"],
            checklist=json.loads(row["checklist_json"]),
            decision=RemediationDecision(row["decision"]),
            reviewer_note=row["reviewer_note"],
            reviewed_by=row["reviewed_by"],
            reviewed_at=row["reviewed_at"],
            created_at=row["created_at"],
        )

    def save_remediation(self, rem: RemediationOut) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO remediations (
                    id, finding_id, project_id, title, explanation, before_code,
                    after_code, regression_test, checklist_json, decision,
                    reviewer_note, reviewed_by, reviewed_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rem.id,
                    rem.finding_id,
                    rem.project_id,
                    rem.title,
                    rem.explanation,
                    redact_secrets(rem.before_code),
                    redact_secrets(rem.after_code),
                    rem.regression_test,
                    json.dumps(rem.checklist),
                    rem.decision.value,
                    rem.reviewer_note,
                    rem.reviewed_by,
                    rem.reviewed_at,
                    rem.created_at,
                ),
            )

    def get_remediation_for_finding(self, finding_id: str) -> RemediationOut | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM remediations WHERE finding_id = ? ORDER BY created_at DESC LIMIT 1",
                (finding_id,),
            ).fetchone()
            return self._row_to_remediation(row) if row else None

    def get_remediation(self, remediation_id: str) -> RemediationOut | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM remediations WHERE id = ?", (remediation_id,)
            ).fetchone()
            return self._row_to_remediation(row) if row else None

    def list_remediations(self, project_id: str | None = None) -> list[RemediationOut]:
        with self._conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM remediations WHERE project_id = ? ORDER BY created_at DESC",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM remediations ORDER BY created_at DESC"
                ).fetchall()
            return [self._row_to_remediation(r) for r in rows]

    def decide_remediation(
        self,
        remediation_id: str,
        decision: RemediationDecision,
        actor: str,
        note: str,
    ) -> RemediationOut | None:
        now = _utc_now()
        clean_note = redact_secrets(note)[:2000]
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM remediations WHERE id = ?", (remediation_id,)
            ).fetchone()
            if not row:
                return None
            conn.execute(
                """
                UPDATE remediations
                SET decision = ?, reviewer_note = ?, reviewed_by = ?, reviewed_at = ?
                WHERE id = ?
                """,
                (decision.value, clean_note, actor, now, remediation_id),
            )
            conn.execute(
                """
                INSERT INTO remediation_audit_log
                (id, remediation_id, finding_id, decision, actor, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    remediation_id,
                    row["finding_id"],
                    decision.value,
                    actor,
                    clean_note,
                    now,
                ),
            )
            if decision == RemediationDecision.ACCEPTED:
                conn.execute(
                    "UPDATE findings SET verification_status = ? WHERE id = ?",
                    (FindingStatus.RESOLVED.value, row["finding_id"]),
                )
            updated = conn.execute(
                "SELECT * FROM remediations WHERE id = ?", (remediation_id,)
            ).fetchone()
            assert updated is not None
            return self._row_to_remediation(updated)

    def list_remediation_history(self, limit: int = 100) -> list[RemediationAuditEntry]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM remediation_audit_log ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                RemediationAuditEntry(
                    id=r["id"],
                    remediation_id=r["remediation_id"],
                    finding_id=r["finding_id"],
                    decision=RemediationDecision(r["decision"]),
                    actor=r["actor"],
                    note=r["note"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    # ── Blue Team ────────────────────────────────────────────────────────────

    def save_blue_analysis(
        self,
        *,
        import_id: str,
        project_id: str,
        source_name: str,
        log_format: str,
        total_events: int,
        suspicious_events: int,
        summary: str,
        alerts: list[BlueAlertOut],
        is_demo: bool,
    ) -> None:
        now = _utc_now()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO blue_imports (
                    id, project_id, source_name, log_format, total_events,
                    suspicious_events, summary, is_demo, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    import_id,
                    project_id,
                    source_name,
                    log_format,
                    total_events,
                    suspicious_events,
                    summary,
                    int(is_demo),
                    now,
                ),
            )
            for a in alerts:
                conn.execute(
                    """
                    INSERT INTO blue_alerts (
                        id, import_id, project_id, timestamp, event_source, severity,
                        category, related_evidence_json, explanation, confidence,
                        suggested_defensive_action, sigma_rule_json, is_demo
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        a.id,
                        a.import_id,
                        a.project_id,
                        a.timestamp,
                        a.event_source,
                        a.severity.value,
                        a.category,
                        json.dumps([redact_secrets(ev) for ev in a.related_evidence]),
                        a.explanation,
                        a.confidence.value,
                        a.suggested_defensive_action,
                        a.sigma_rule.model_dump_json() if a.sigma_rule else None,
                        int(a.is_demo),
                    ),
                )

    def list_blue_alerts(
        self, project_id: str | None = None, limit: int = 100
    ) -> list[BlueAlertOut]:
        with self._conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT * FROM blue_alerts WHERE project_id = ? ORDER BY timestamp DESC LIMIT ?",
                    (project_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM blue_alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
                ).fetchall()
            out: list[BlueAlertOut] = []
            for r in rows:
                sigma = (
                    SigmaRuleOut.model_validate_json(r["sigma_rule_json"])
                    if r["sigma_rule_json"]
                    else None
                )
                out.append(
                    BlueAlertOut(
                        id=r["id"],
                        import_id=r["import_id"],
                        project_id=r["project_id"],
                        timestamp=r["timestamp"],
                        event_source=r["event_source"],
                        severity=SeverityLevel(r["severity"]),
                        category=r["category"],
                        related_evidence=json.loads(r["related_evidence_json"]),
                        explanation=r["explanation"],
                        confidence=r["confidence"],
                        suggested_defensive_action=r["suggested_defensive_action"],
                        sigma_rule=sigma,
                        is_demo=bool(r["is_demo"]),
                    )
                )
            return out

    # ── Reports ──────────────────────────────────────────────────────────────

    def save_report(
        self,
        *,
        report_id: str,
        project_id: str,
        audit_id: str | None,
        title: str,
        style: ReportStyle,
        fmt: ReportFormat,
        content_bytes: bytes,
        content_preview: str,
    ) -> ReportOut:
        now = _utc_now()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO reports (
                    id, project_id, audit_id, title, style, format,
                    content_bytes, content_preview, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    project_id,
                    audit_id,
                    title,
                    style.value,
                    fmt.value,
                    content_bytes,
                    content_preview[:2000],
                    now,
                ),
            )
        return ReportOut(
            id=report_id,
            project_id=project_id,
            audit_id=audit_id,
            title=title,
            style=style,
            format=fmt,
            content_preview=content_preview[:2000],
            created_at=now,
        )

    def list_reports(self, project_id: str | None = None) -> list[ReportOut]:
        with self._conn() as conn:
            if project_id:
                rows = conn.execute(
                    "SELECT id, project_id, audit_id, title, style, format, content_preview, created_at "
                    "FROM reports WHERE project_id = ? ORDER BY created_at DESC",
                    (project_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, project_id, audit_id, title, style, format, content_preview, created_at "
                    "FROM reports ORDER BY created_at DESC"
                ).fetchall()
            return [
                ReportOut(
                    id=r["id"],
                    project_id=r["project_id"],
                    audit_id=r["audit_id"],
                    title=r["title"],
                    style=ReportStyle(r["style"]),
                    format=ReportFormat(r["format"]),
                    content_preview=r["content_preview"],
                    created_at=r["created_at"],
                )
                for r in rows
            ]

    def get_report_payload(self, report_id: str) -> tuple[ReportOut, bytes] | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
            if not row:
                return None
            meta = ReportOut(
                id=row["id"],
                project_id=row["project_id"],
                audit_id=row["audit_id"],
                title=row["title"],
                style=ReportStyle(row["style"]),
                format=ReportFormat(row["format"]),
                content_preview=row["content_preview"],
                created_at=row["created_at"],
            )
            return meta, bytes(row["content_bytes"])

    # ── Academy Progress ─────────────────────────────────────────────────────

    def save_academy_progress(
        self, user_id: str, module_id: str, *, completed: bool, quiz_score: int | None
    ) -> None:
        now = _utc_now()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO academy_progress (user_id, module_id, completed, quiz_score, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(user_id, module_id) DO UPDATE SET
                    completed = MAX(academy_progress.completed, excluded.completed),
                    quiz_score = COALESCE(excluded.quiz_score, academy_progress.quiz_score),
                    updated_at = excluded.updated_at
                """,
                (user_id, module_id, int(completed), quiz_score, now),
            )

    def get_academy_progress(self, user_id: str) -> dict[str, dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT module_id, completed, quiz_score, updated_at FROM academy_progress WHERE user_id = ?",
                (user_id,),
            ).fetchall()
            return {
                r["module_id"]: {
                    "completed": bool(r["completed"]),
                    "quiz_score": r["quiz_score"],
                    "updated_at": r["updated_at"],
                }
                for r in rows
            }
