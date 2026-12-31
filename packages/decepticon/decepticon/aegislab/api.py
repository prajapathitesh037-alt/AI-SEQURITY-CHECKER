"""FastAPI application and APIRouter for the AegisLab Security Workbench."""

# Deliberately omit ``from __future__ import annotations`` so FastAPI/Pydantic
# OpenAPI generation works cleanly even when mounted into LangGraph Platform.

import os
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from decepticon.aegislab import AEGISLAB_NAME, AEGISLAB_TAGLINE, AEGISLAB_VERSION
from decepticon.aegislab.academy import (
    ask_academy_tutor,
    get_academy_module,
    list_academy_modules,
    submit_academy_quiz,
)
from decepticon.aegislab.blue_team import SYNTHETIC_SAMPLE_LOGS, analyze_security_logs
from decepticon.aegislab.cve_intel import lookup_cve_intelligence
from decepticon.aegislab.dashboard import build_command_center
from decepticon.aegislab.explainer import explain_finding
from decepticon.aegislab.history import compare_audits
from decepticon.aegislab.knowledge_graph import build_security_knowledge_graph
from decepticon.aegislab.models import (
    AcademyModuleDetail,
    AcademyModuleSummary,
    AuditComparisonOut,
    AuditRunOut,
    AuthResponse,
    BlueAlertOut,
    BlueAnalysisOut,
    BlueImportRequest,
    CommandCenterOut,
    CveLookupOut,
    ExplainRequest,
    ExplanationOut,
    FindingOut,
    FindingStatusUpdate,
    KnowledgeGraphOut,
    LoginRequest,
    OperatingMode,
    ProjectCreate,
    ProjectOut,
    QuizResult,
    QuizSubmission,
    RegisterRequest,
    RemediationAuditEntry,
    RemediationDecisionRequest,
    RemediationOut,
    ReportFormat,
    ReportOut,
    ReportRequest,
    ScanRequest,
    ScanResult,
    ScopePolicyCreate,
    ScopePolicyOut,
    ScopeValidationRequest,
    ScopeValidationResult,
    TutorRequest,
    TutorResponse,
    UserOut,
    UserRole,
)
from decepticon.aegislab.remediation import generate_remediation
from decepticon.aegislab.repoguard import findings_to_sarif, scan_repository
from decepticon.aegislab.reports import generate_report
from decepticon.aegislab.scope_guardian import (
    ScopeAuthorizationError,
    ScopeGuardian,
    ensure_training_lab_fixture,
)
from decepticon.aegislab.security import (
    create_session_token,
    hash_password,
    verify_password,
    verify_session_token,
)
from decepticon.aegislab.storage import AegisStore, StorageError

_RATE_WINDOWS: dict[str, deque[float]] = defaultdict(deque)


def _check_rate_limit(request: Request, *, limit: int = 180, window_sec: float = 60.0) -> None:
    if os.environ.get("AEGISLAB_DISABLE_RATE_LIMIT") == "1":
        return
    client_ip = request.client.host if request.client else "local"
    now = time.monotonic()
    bucket = _RATE_WINDOWS[client_ip]
    while bucket and now - bucket[0] > window_sec:
        bucket.popleft()
    if len(bucket) >= limit:
        raise HTTPException(status_code=429, detail="Rate limit exceeded; retry shortly.")
    bucket.append(now)


class _LazyStore:
    """Defer SQLite creation until the first request so importing FastAPI routes has no disk side effects."""

    def __init__(self) -> None:
        self._instance: AegisStore | None = None

    def _get(self) -> AegisStore:
        if self._instance is None:
            st = AegisStore()
            st.ensure_default_user()
            self._instance = st
        return self._instance

    def __getattr__(self, name: str) -> Any:
        return getattr(self._get(), name)


def _create_router(store: AegisStore) -> APIRouter:
    router = APIRouter(prefix="/api/aegislab", tags=["aegislab"])
    guardian = ScopeGuardian(store)

    def _current_user(
        authorization: Annotated[str | None, Header()] = None,
    ) -> UserOut:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Authentication required.")
        token = authorization.removeprefix("Bearer ").strip()
        payload = verify_session_token(token)
        if not payload:
            raise HTTPException(status_code=401, detail="Invalid or expired session token.")
        user = store.get_user_by_id(str(payload.get("sub", "")))
        if user is None:
            raise HTTPException(status_code=401, detail="User account no longer exists.")
        return user

    def _authorize_project(user: UserOut, project_id: str) -> ProjectOut:
        project = store.get_project(project_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found.")
        owner = store.get_project_owner(project_id)
        if user.role != UserRole.ADMIN and owner != user.id:
            raise HTTPException(status_code=403, detail="Forbidden: project access denied.")
        return project

    # ── Health & Identity ────────────────────────────────────────────────────

    @router.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "product": AEGISLAB_NAME,
            "tagline": AEGISLAB_TAGLINE,
            "version": AEGISLAB_VERSION,
        }

    # ── Authentication ───────────────────────────────────────────────────────

    @router.post("/auth/register", response_model=AuthResponse)
    def register(payload: RegisterRequest, request: Request) -> AuthResponse:
        _check_rate_limit(request, limit=30)
        if store.get_user_auth(payload.username) is not None:
            raise HTTPException(status_code=409, detail="Username is already taken.")
        # Prevent unauthenticated self-escalation to ADMIN if users already exist.
        assigned_role = (
            UserRole.DEVELOPER if payload.role == UserRole.ADMIN else payload.role
        )
        user = store.create_user(
            payload.username,
            payload.display_name,
            hash_password(payload.password),
            assigned_role,
        )
        token, exp = create_session_token(user.id, user.username, user.role.value)
        store.record_audit_event(user.username, "auth.register", "user", user.id, "Account created")
        return AuthResponse(
            token=token,
            expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
            user=user,
        )

    @router.post("/auth/login", response_model=AuthResponse)
    def login(payload: LoginRequest, request: Request) -> AuthResponse:
        _check_rate_limit(request, limit=30)
        record = store.get_user_auth(payload.username)
        if record is None:
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        user, pw_hash = record
        if not verify_password(payload.password, pw_hash):
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        token, exp = create_session_token(user.id, user.username, user.role.value)
        store.record_audit_event(user.username, "auth.login", "user", user.id, "Signed in")
        return AuthResponse(
            token=token,
            expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
            user=user,
        )

    @router.post("/auth/local-workspace", response_model=AuthResponse)
    def local_workspace_session(request: Request) -> AuthResponse:
        """Issue a local loopback session for the default workspace owner (localhost only)."""
        _check_rate_limit(request, limit=20)
        host = request.client.host if request.client else ""
        if host not in {"127.0.0.1", "::1", "testclient", "localhost", ""}:
            raise HTTPException(
                status_code=403,
                detail="Automatic workspace sign-in is restricted to loopback hosts.",
            )
        user = store.ensure_default_user()
        token, exp = create_session_token(user.id, user.username, user.role.value)
        return AuthResponse(
            token=token,
            expires_at=datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
            user=user,
        )

    @router.get("/auth/me", response_model=UserOut)
    def me(user: Annotated[UserOut, Depends(_current_user)]) -> UserOut:
        return user

    # ── Command Center & Demo Lab Seeding ────────────────────────────────────

    @router.get("/dashboard", response_model=CommandCenterOut)
    def dashboard(user: Annotated[UserOut, Depends(_current_user)]) -> CommandCenterOut:
        return build_command_center(store, user_id=user.id)

    @router.post("/notifications/{notification_id}/read")
    def read_notification(
        notification_id: str, user: Annotated[UserOut, Depends(_current_user)]
    ) -> dict[str, bool]:
        ok = store.mark_notification_read(user.id, notification_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Notification not found.")
        return {"read": True}

    @router.post("/demo/seed", response_model=ProjectOut)
    def seed_demo_workspace(user: Annotated[UserOut, Depends(_current_user)]) -> ProjectOut:
        """Create an isolated synthetic training project for safe exploration."""
        lab_root = Path(store.db_path).parent if str(store.db_path) != ":memory:" else Path.home() / ".aegislab"
        lab_dir = ensure_training_lab_fixture(lab_root)
        project = store.create_project(
            owner_id=user.id,
            name="AegisLab Training Lab (Demo)",
            description="Synthetic vulnerable training project and sample Blue Team telemetry for education.",
            local_path=str(lab_dir),
            asset_type="training_lab",
            is_demo=True,
        )
        guardian.register_policy(
            ScopePolicyCreate(
                project_id=project.id,
                authorized_by="AegisLab Local Lab",
                owner_contact="local-educator@example.invalid",
                authorization_reference="DEMO-LAB-001",
                approved_scope=[str(lab_dir)],
                excluded_assets=[],
                approved_activities=["static_analysis", "dependency_audit", "log_review", "educational_lab"],
                rules_of_engagement="Isolated read-only educational training fixture; no external targets.",
                operating_mode=OperatingMode.TRAINING_LAB,
                expires_at=datetime.now(timezone.utc) + timedelta(days=30),
            ),
            actor=user.username,
        )
        scan_res = scan_repository(
            project_id=project.id,
            repo_path=str(lab_dir),
            run_external_tools=False,
            allow_external_ai=False,
            methodology="repoguard-static-v1",
            scope_label="training_lab",
            is_demo=True,
        )
        store.save_scan_run(scan_res.audit, scan_res.findings, scan_res.dependencies)
        blue_res = analyze_security_logs(
            project_id=project.id,
            source_name="synthetic-demo-telemetry",
            raw_logs=SYNTHETIC_SAMPLE_LOGS,
            is_demo=True,
        )
        store.save_blue_analysis(
            import_id=blue_res.import_id,
            project_id=project.id,
            source_name="synthetic-demo-telemetry",
            log_format="jsonl",
            total_events=blue_res.total_events,
            suspicious_events=blue_res.suspicious_events,
            summary=blue_res.summary,
            alerts=blue_res.alerts,
            is_demo=True,
        )
        store.add_notification(
            user.id,
            "info",
            "Training Lab Ready (Demo Data)",
            f"Seeded {scan_res.audit.total_findings} sample findings and {len(blue_res.alerts)} synthetic Blue Team alerts.",
        )
        return project

    # ── Projects ─────────────────────────────────────────────────────────────

    @router.get("/projects", response_model=list[ProjectOut])
    def list_projects(user: Annotated[UserOut, Depends(_current_user)]) -> list[ProjectOut]:
        if user.role == UserRole.ADMIN:
            return store.list_projects()
        return store.list_projects(owner_id=user.id)

    @router.post("/projects", response_model=ProjectOut)
    def create_project(
        payload: ProjectCreate, user: Annotated[UserOut, Depends(_current_user)]
    ) -> ProjectOut:
        project = store.create_project(
            owner_id=user.id,
            name=payload.name.strip(),
            description=payload.description.strip(),
            local_path=payload.local_path.strip(),
            asset_type=payload.asset_type.strip(),
            is_demo=payload.is_demo,
        )
        store.record_audit_event(
            user.username, "project.created", "project", project.id, project.name
        )
        return project

    # ── Scope Guardian (Module I) ────────────────────────────────────────────

    @router.get("/scopes", response_model=list[ScopePolicyOut])
    def list_scopes(
        user: Annotated[UserOut, Depends(_current_user)],
        project_id: str | None = None,
    ) -> list[ScopePolicyOut]:
        if project_id:
            _authorize_project(user, project_id)
            return store.list_scope_policies(project_id)
        if user.role == UserRole.ADMIN:
            return store.list_scope_policies()
        allowed_ids = {p.id for p in store.list_projects(owner_id=user.id)}
        return [s for s in store.list_scope_policies() if s.project_id in allowed_ids]

    @router.post("/scopes", response_model=ScopePolicyOut)
    def create_scope(
        payload: ScopePolicyCreate, user: Annotated[UserOut, Depends(_current_user)]
    ) -> ScopePolicyOut:
        _authorize_project(user, payload.project_id)
        try:
            return guardian.register_policy(payload, actor=user.username)
        except ScopeAuthorizationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @router.post("/scopes/{policy_id}/revoke")
    def revoke_scope(
        policy_id: str, user: Annotated[UserOut, Depends(_current_user)]
    ) -> dict[str, bool]:
        if not store.revoke_scope_policy(policy_id):
            raise HTTPException(status_code=404, detail="Scope policy not found.")
        store.record_audit_event(user.username, "scope.revoked", "scope_policy", policy_id, "Revoked")
        return {"revoked": True}

    @router.post("/scopes/validate", response_model=ScopeValidationResult)
    def validate_scope(
        payload: ScopeValidationRequest, user: Annotated[UserOut, Depends(_current_user)]
    ) -> ScopeValidationResult:
        _authorize_project(user, payload.project_id)
        return guardian.validate_action(
            project_id=payload.project_id,
            target=payload.target,
            activity=payload.activity,
        )

    # ── RepoGuard AI & Findings (Module B) ───────────────────────────────────

    @router.post("/scans", response_model=ScanResult)
    def run_scan(
        payload: ScanRequest,
        request: Request,
        user: Annotated[UserOut, Depends(_current_user)],
    ) -> ScanResult:
        _check_rate_limit(request, limit=30)
        project = _authorize_project(user, payload.project_id)
        scope_check = guardian.validate_action(
            project_id=project.id,
            target=payload.repo_path,
            activity="static_analysis",
        )
        if not scope_check.allowed:
            raise HTTPException(status_code=403, detail=scope_check.reason)
        try:
            res = scan_repository(
                project_id=project.id,
                repo_path=payload.repo_path,
                run_external_tools=payload.run_external_tools,
                allow_external_ai=payload.allow_external_ai,
                methodology=payload.methodology,
                scope_label=scope_check.operating_mode.value,
                is_demo=project.is_demo,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        store.save_scan_run(res.audit, res.findings, res.dependencies)
        store.record_audit_event(
            user.username,
            "repoguard.scan",
            "audit_run",
            res.audit.id,
            f"Scanned {res.audit.files_scanned} files; {res.audit.total_findings} findings",
        )
        store.add_notification(
            user.id,
            "warning" if res.audit.critical_count > 0 else "info",
            f"Audit Complete: {project.name}",
            f"Found {res.audit.total_findings} issue(s) across {res.audit.files_scanned} file(s).",
        )
        return res

    @router.get("/audits", response_model=list[AuditRunOut])
    def list_audits(
        user: Annotated[UserOut, Depends(_current_user)],
        project_id: str | None = None,
    ) -> list[AuditRunOut]:
        if project_id:
            _authorize_project(user, project_id)
            return store.list_audits(project_id=project_id)
        if user.role == UserRole.ADMIN:
            return store.list_audits()
        allowed = {p.id for p in store.list_projects(owner_id=user.id)}
        return [a for a in store.list_audits() if a.project_id in allowed]

    @router.get("/audits/{audit_id}/export")
    def export_audit(
        audit_id: str,
        user: Annotated[UserOut, Depends(_current_user)],
        format: Annotated[str, Query(pattern="^(json|sarif)$")] = "json",
    ) -> JSONResponse:
        audit = store.get_audit(audit_id)
        if audit is None:
            raise HTTPException(status_code=404, detail="Audit run not found.")
        _authorize_project(user, audit.project_id)
        findings = store.list_findings(audit_id=audit_id)
        if format == "sarif":
            return JSONResponse(content=findings_to_sarif(audit, findings))
        return JSONResponse(
            content={
                "audit": audit.model_dump(),
                "findings": [f.model_dump() for f in findings],
            }
        )

    @router.get("/findings", response_model=list[FindingOut])
    def list_findings(
        user: Annotated[UserOut, Depends(_current_user)],
        project_id: str | None = None,
        audit_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        search: str | None = None,
    ) -> list[FindingOut]:
        if project_id:
            _authorize_project(user, project_id)
        rows = store.list_findings(
            project_id=project_id,
            audit_id=audit_id,
            severity=severity,
            status=status,
            search=search,
        )
        if user.role == UserRole.ADMIN:
            return rows
        allowed = {p.id for p in store.list_projects(owner_id=user.id)}
        return [f for f in rows if f.project_id in allowed]

    @router.get("/findings/{finding_id}", response_model=FindingOut)
    def get_finding(
        finding_id: str, user: Annotated[UserOut, Depends(_current_user)]
    ) -> FindingOut:
        f = store.get_finding(finding_id)
        if f is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        _authorize_project(user, f.project_id)
        return f

    @router.patch("/findings/{finding_id}/status", response_model=FindingOut)
    def update_finding_status(
        finding_id: str,
        payload: FindingStatusUpdate,
        user: Annotated[UserOut, Depends(_current_user)],
    ) -> FindingOut:
        existing = store.get_finding(finding_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        _authorize_project(user, existing.project_id)
        updated = store.update_finding_status(finding_id, payload.status)
        assert updated is not None
        store.record_audit_event(
            user.username,
            "finding.status.updated",
            "finding",
            finding_id,
            f"status={payload.status.value} note={payload.note}",
        )
        return updated

    # ── AI Vulnerability Explainer (Module C) ────────────────────────────────

    @router.post("/findings/{finding_id}/explain", response_model=ExplanationOut)
    def explain(
        finding_id: str,
        payload: ExplainRequest,
        request: Request,
        user: Annotated[UserOut, Depends(_current_user)],
    ) -> ExplanationOut:
        _check_rate_limit(request, limit=60)
        f = store.get_finding(finding_id)
        if f is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        _authorize_project(user, f.project_id)
        return explain_finding(
            f,
            level=payload.level,
            language=payload.language,
            allow_external_ai=payload.allow_external_ai,
        )

    # ── Smart Remediation Assistant (Module D) ───────────────────────────────

    @router.post("/findings/{finding_id}/remediate", response_model=RemediationOut)
    def create_remediation(
        finding_id: str, user: Annotated[UserOut, Depends(_current_user)]
    ) -> RemediationOut:
        f = store.get_finding(finding_id)
        if f is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        _authorize_project(user, f.project_id)
        existing = store.get_remediation_for_finding(finding_id)
        if existing is not None:
            return existing
        rem = generate_remediation(f)
        store.save_remediation(rem)
        store.record_audit_event(
            user.username, "remediation.proposed", "remediation", rem.id, rem.title
        )
        return rem

    @router.get("/remediations", response_model=list[RemediationOut])
    def list_remediations(
        user: Annotated[UserOut, Depends(_current_user)], project_id: str | None = None
    ) -> list[RemediationOut]:
        if project_id:
            _authorize_project(user, project_id)
            return store.list_remediations(project_id=project_id)
        if user.role == UserRole.ADMIN:
            return store.list_remediations()
        allowed = {p.id for p in store.list_projects(owner_id=user.id)}
        return [r for r in store.list_remediations() if r.project_id in allowed]

    @router.get("/remediations/history", response_model=list[RemediationAuditEntry])
    def remediation_history(
        _user: Annotated[UserOut, Depends(_current_user)],
    ) -> list[RemediationAuditEntry]:
        return store.list_remediation_history()

    @router.post("/remediations/{remediation_id}/decide", response_model=RemediationOut)
    def decide_remediation(
        remediation_id: str,
        payload: RemediationDecisionRequest,
        user: Annotated[UserOut, Depends(_current_user)],
    ) -> RemediationOut:
        existing = store.get_remediation(remediation_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Remediation proposal not found.")
        _authorize_project(user, existing.project_id)
        updated = store.decide_remediation(
            remediation_id, payload.decision, user.username, payload.reviewer_note
        )
        assert updated is not None
        store.record_audit_event(
            user.username,
            f"remediation.{payload.decision.value}",
            "remediation",
            remediation_id,
            payload.reviewer_note or "Decision recorded",
        )
        return updated

    # ── Blue Team Intelligence (Module E) ────────────────────────────────────

    @router.get("/blue/sample-logs")
    def blue_sample_logs(_user: Annotated[UserOut, Depends(_current_user)]) -> dict[str, Any]:
        return {"is_demo": True, "format": "jsonl", "raw_logs": SYNTHETIC_SAMPLE_LOGS}

    @router.post("/blue/analyze", response_model=BlueAnalysisOut)
    def blue_analyze(
        payload: BlueImportRequest, user: Annotated[UserOut, Depends(_current_user)]
    ) -> BlueAnalysisOut:
        project = _authorize_project(user, payload.project_id)
        result = analyze_security_logs(
            project_id=project.id,
            source_name=payload.source_name,
            raw_logs=payload.raw_logs,
            is_demo=payload.is_demo or project.is_demo,
        )
        store.save_blue_analysis(
            import_id=result.import_id,
            project_id=project.id,
            source_name=payload.source_name,
            log_format=payload.log_format,
            total_events=result.total_events,
            suspicious_events=result.suspicious_events,
            summary=result.summary,
            alerts=result.alerts,
            is_demo=result.is_demo,
        )
        store.record_audit_event(
            user.username,
            "blue.logs.analyzed",
            "blue_import",
            result.import_id,
            result.summary,
        )
        return result

    @router.get("/blue/alerts", response_model=list[BlueAlertOut])
    def blue_alerts(
        user: Annotated[UserOut, Depends(_current_user)], project_id: str | None = None
    ) -> list[BlueAlertOut]:
        if project_id:
            _authorize_project(user, project_id)
            return store.list_blue_alerts(project_id=project_id)
        if user.role == UserRole.ADMIN:
            return store.list_blue_alerts()
        allowed = {p.id for p in store.list_projects(owner_id=user.id)}
        return [a for a in store.list_blue_alerts() if a.project_id in allowed]

    # ── Security Knowledge Graph (Module F) ──────────────────────────────────

    @router.get("/graph", response_model=KnowledgeGraphOut)
    def knowledge_graph(
        user: Annotated[UserOut, Depends(_current_user)],
        project_id: str | None = None,
        search: str | None = None,
        node_kind: str | None = None,
        min_severity: str | None = None,
    ) -> KnowledgeGraphOut:
        if project_id:
            _authorize_project(user, project_id)
        return build_security_knowledge_graph(
            store,
            project_id=project_id,
            search=search,
            node_kind=node_kind,
            min_severity=min_severity,
        )

    # ── CVE Intelligence (Module G) ──────────────────────────────────────────

    @router.get("/cve/{cve_id}", response_model=CveLookupOut)
    async def cve_lookup(
        cve_id: str,
        user: Annotated[UserOut, Depends(_current_user)],
        allow_network: bool = True,
    ) -> CveLookupOut:
        _ = user
        try:
            return await lookup_cve_intelligence(store, cve_id, allow_network=allow_network)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # ── Security Learning Academy (Module H) ─────────────────────────────────

    @router.get("/academy/modules", response_model=list[AcademyModuleSummary])
    def academy_list(user: Annotated[UserOut, Depends(_current_user)]) -> list[AcademyModuleSummary]:
        return list_academy_modules(store, user.id)

    @router.get("/academy/modules/{module_id}", response_model=AcademyModuleDetail)
    def academy_detail(
        module_id: str, user: Annotated[UserOut, Depends(_current_user)]
    ) -> AcademyModuleDetail:
        mod = get_academy_module(store, user.id, module_id)
        if mod is None:
            raise HTTPException(status_code=404, detail="Learning module not found.")
        return mod

    @router.post("/academy/modules/{module_id}/quiz", response_model=QuizResult)
    def academy_quiz(
        module_id: str,
        payload: QuizSubmission,
        user: Annotated[UserOut, Depends(_current_user)],
    ) -> QuizResult:
        res = submit_academy_quiz(store, user.id, module_id, payload.answers)
        if res is None:
            raise HTTPException(status_code=404, detail="Learning module not found.")
        return res

    @router.post("/academy/tutor", response_model=TutorResponse)
    def academy_tutor(
        payload: TutorRequest,
        request: Request,
        _user: Annotated[UserOut, Depends(_current_user)],
    ) -> TutorResponse:
        _check_rate_limit(request, limit=60)
        return ask_academy_tutor(
            question=payload.question,
            language=payload.language,
            level=payload.level,
            allow_external_ai=payload.allow_external_ai,
        )

    # ── Report Generator (Module J) ──────────────────────────────────────────

    @router.post("/reports", response_model=ReportOut)
    def create_report(
        payload: ReportRequest, user: Annotated[UserOut, Depends(_current_user)]
    ) -> ReportOut:
        project = _authorize_project(user, payload.project_id)
        audit = store.get_audit(payload.audit_id) if payload.audit_id else None
        if audit is None:
            audits = store.list_audits(project_id=project.id, limit=1)
            audit = audits[0] if audits else None
        findings = store.list_findings(
            project_id=project.id,
            audit_id=audit.id if payload.audit_id and audit else None,
        )
        remediations = store.list_remediations(project_id=project.id)
        scopes = store.list_scope_policies(project_id=project.id)
        rep = generate_report(
            store,
            project=project,
            audit=audit,
            findings=findings,
            remediations=remediations,
            scope_policies=scopes,
            style=payload.style,
            fmt=payload.format,
            title=payload.title,
        )
        store.record_audit_event(
            user.username, "report.generated", "report", rep.id, f"{rep.format.value}/{rep.style.value}"
        )
        return rep

    @router.get("/reports", response_model=list[ReportOut])
    def list_reports(
        user: Annotated[UserOut, Depends(_current_user)], project_id: str | None = None
    ) -> list[ReportOut]:
        if project_id:
            _authorize_project(user, project_id)
            return store.list_reports(project_id=project_id)
        if user.role == UserRole.ADMIN:
            return store.list_reports()
        allowed = {p.id for p in store.list_projects(owner_id=user.id)}
        return [r for r in store.list_reports() if r.project_id in allowed]

    @router.get("/reports/{report_id}/download")
    def download_report(
        report_id: str, user: Annotated[UserOut, Depends(_current_user)]
    ) -> Response:
        item = store.get_report_payload(report_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Report not found.")
        meta, raw_bytes = item
        _authorize_project(user, meta.project_id)
        media_map = {
            ReportFormat.PDF: "application/pdf",
            ReportFormat.HTML: "text/html; charset=utf-8",
            ReportFormat.JSON: "application/json",
            ReportFormat.SARIF: "application/sarif+json",
        }
        ext = "sarif.json" if meta.format == ReportFormat.SARIF else meta.format.value
        return Response(
            content=raw_bytes,
            media_type=media_map[meta.format],
            headers={"Content-Disposition": f'attachment; filename="aegislab-report-{meta.id[:8]}.{ext}"'},
        )

    # ── History & Comparison (Module K) ──────────────────────────────────────

    @router.get("/history/compare", response_model=AuditComparisonOut)
    def compare_history(
        baseline_audit_id: str,
        current_audit_id: str,
        user: Annotated[UserOut, Depends(_current_user)],
    ) -> AuditComparisonOut:
        baseline = store.get_audit(baseline_audit_id)
        current = store.get_audit(current_audit_id)
        if baseline is None or current is None:
            raise HTTPException(status_code=404, detail="One or both audit runs not found.")
        _authorize_project(user, baseline.project_id)
        _authorize_project(user, current.project_id)
        try:
            return compare_audits(store, baseline=baseline, current=current)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # ── Audit Log ────────────────────────────────────────────────────────────

    @router.get("/audit-log")
    def get_audit_log(user: Annotated[UserOut, Depends(_current_user)]) -> list[dict[str, Any]]:
        if user.role != UserRole.ADMIN:
            return [e for e in store.list_audit_log(limit=50) if e.get("actor") == user.username]
        return store.list_audit_log(limit=100)

    return router


def _resolve_web_dist() -> Path | None:
    candidates = [
        Path(__file__).resolve().parents[4] / "clients" / "aegislab-web" / "dist",
        Path.cwd() / "clients" / "aegislab-web" / "dist",
    ]
    for c in candidates:
        if (c / "index.html").is_file():
            return c
    return None


def create_aegislab_app(store: AegisStore | None = None) -> FastAPI:
    """Build a standalone FastAPI application serving AegisLab API + Web UI."""
    db_store = store or AegisStore()
    db_store.ensure_default_user()

    app = FastAPI(
        title="AegisLab Security Intelligence Platform",
        summary=AEGISLAB_TAGLINE,
        version=AEGISLAB_VERSION,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:8740", "http://localhost:8740"],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.exception_handler(StorageError)
    async def _storage_exc(_req: Request, _exc: StorageError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": "Database temporarily unavailable."})

    app.include_router(_create_router(db_store))

    dist = _resolve_web_dist()
    if dist is not None:
        assets_dir = dist / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="aegislab-assets")

        @app.get("/{full_path:path}")
        def spa_fallback(full_path: str) -> Response:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found.")
            return FileResponse(dist / "index.html")

    return app


def get_aegislab_router(store: AegisStore | None = None) -> APIRouter:
    """Return an APIRouter suitable for mounting on Decepticon's existing FastAPI server."""
    if store is not None:
        store.ensure_default_user()
        return _create_router(store)
    lazy: Any = _LazyStore()
    return _create_router(lazy)
