"""Strictly typed Pydantic schemas for the AegisLab Security Workbench."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class UserRole(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    DEVELOPER = "developer"
    STUDENT = "student"


class SeverityLevel(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ConfidenceLevel(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(StrEnum):
    OPEN = "open"
    IN_REVIEW = "in_review"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class ExplanationLevel(StrEnum):
    BEGINNER = "beginner"
    INTERMEDIATE = "intermediate"
    ADVANCED = "advanced"


class ExplanationLanguage(StrEnum):
    ENGLISH = "english"
    HINGLISH = "hinglish"
    HINDI = "hindi"


class RemediationDecision(StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class OperatingMode(StrEnum):
    READ_ONLY = "read_only"
    TRAINING_LAB = "training_lab"
    AUTHORIZED_ASSESSMENT = "authorized_assessment"


class ReportStyle(StrEnum):
    EXECUTIVE = "executive"
    TECHNICAL = "technical"


class ReportFormat(StrEnum):
    PDF = "pdf"
    HTML = "html"
    JSON = "json"
    SARIF = "sarif"


# ── Auth & Users ─────────────────────────────────────────────────────────────


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    display_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=8, max_length=256)
    role: UserRole = UserRole.DEVELOPER


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(BaseModel):
    id: str
    username: str
    display_name: str
    role: UserRole
    created_at: str


class AuthResponse(BaseModel):
    token: str
    expires_at: str
    user: UserOut


# ── Projects & Scope Guardian (Module I) ─────────────────────────────────────


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    local_path: str = Field(default="", max_length=1024)
    asset_type: str = Field(default="repository", max_length=64)
    is_demo: bool = False


class ProjectOut(BaseModel):
    id: str
    name: str
    description: str
    local_path: str
    asset_type: str
    is_demo: bool
    created_at: str
    updated_at: str


class ScopePolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=64)
    authorized_by: str = Field(min_length=1, max_length=120)
    owner_contact: str = Field(min_length=1, max_length=200)
    authorization_reference: str = Field(min_length=1, max_length=120)
    approved_scope: list[str] = Field(min_length=1)
    excluded_assets: list[str] = Field(default_factory=list)
    approved_activities: list[str] = Field(
        default_factory=lambda: ["static_analysis", "dependency_audit", "log_review"]
    )
    rules_of_engagement: str = Field(min_length=5, max_length=4000)
    operating_mode: OperatingMode = OperatingMode.READ_ONLY
    expires_at: datetime


class ScopePolicyOut(BaseModel):
    id: str
    project_id: str
    authorized_by: str
    owner_contact: str
    authorization_reference: str
    approved_scope: list[str]
    excluded_assets: list[str]
    approved_activities: list[str]
    rules_of_engagement: str
    operating_mode: OperatingMode
    expires_at: str
    revoked: bool
    created_at: str


class ScopeValidationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=512)
    activity: str = Field(default="static_analysis", max_length=64)


class ScopeValidationResult(BaseModel):
    allowed: bool
    reason: str
    operating_mode: OperatingMode
    policy_id: str | None = None
    expires_at: str | None = None


# ── RepoGuard AI & Findings (Module B) ───────────────────────────────────────


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=64)
    repo_path: str = Field(min_length=1, max_length=1024)
    run_external_tools: bool = False
    allow_external_ai: bool = False
    methodology: str = Field(default="repoguard-static-v1", max_length=64)


class FindingOut(BaseModel):
    id: str
    audit_id: str
    project_id: str
    fingerprint: str
    title: str
    category: str
    cwe: str | None = None
    file_path: str
    line_start: int
    line_end: int
    code_snippet: str
    severity: SeverityLevel
    confidence: ConfidenceLevel
    evidence_type: str
    explanation: str
    potential_impact: str
    recommended_correction: str
    references: list[str]
    verification_status: FindingStatus
    scanner_source: str
    is_demo: bool = False
    created_at: str


class FindingStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: FindingStatus
    note: str = Field(default="", max_length=1000)


class DependencyItem(BaseModel):
    id: str
    audit_id: str
    project_id: str
    ecosystem: str
    package_name: str
    version_spec: str
    manifest_path: str
    known_cves: list[str] = Field(default_factory=list)
    is_demo: bool = False


class AuditRunOut(BaseModel):
    id: str
    project_id: str
    repo_path: str
    methodology: str
    scope_label: str
    files_scanned: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    scanners_used: list[str]
    external_ai_consented: bool
    is_demo: bool = False
    created_at: str


class ScanResult(BaseModel):
    audit: AuditRunOut
    findings: list[FindingOut]
    dependencies: list[DependencyItem]


# ── AI Vulnerability Explainer (Module C) ────────────────────────────────────


class ExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level: ExplanationLevel = ExplanationLevel.BEGINNER
    language: ExplanationLanguage = ExplanationLanguage.ENGLISH
    allow_external_ai: bool = False


class ExplanationOut(BaseModel):
    finding_id: str
    level: ExplanationLevel
    language: ExplanationLanguage
    summary: str
    what_it_means: str
    why_risky: str
    root_cause_practice: str
    how_fix_works: str
    how_to_verify: str
    confirmed_evidence: list[str]
    theoretical_considerations: list[str]
    secure_code_example: dict[str, str]
    ai_provider_used: str
    confidence_note: str


# ── Smart Remediation Assistant (Module D) ───────────────────────────────────


class RemediationDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: RemediationDecision
    reviewer_note: str = Field(default="", max_length=2000)


class RemediationOut(BaseModel):
    id: str
    finding_id: str
    project_id: str
    title: str
    explanation: str
    before_code: str
    after_code: str
    regression_test: str
    checklist: list[str]
    decision: RemediationDecision
    reviewer_note: str
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    created_at: str


class RemediationAuditEntry(BaseModel):
    id: str
    remediation_id: str
    finding_id: str
    decision: RemediationDecision
    actor: str
    note: str
    created_at: str


# ── Blue Team Intelligence (Module E) ────────────────────────────────────────


class BlueImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=64)
    source_name: str = Field(min_length=1, max_length=120)
    log_format: str = Field(default="auto", max_length=32)
    raw_logs: str = Field(min_length=1, max_length=500_000)
    is_demo: bool = False


class BlueEventOut(BaseModel):
    id: str
    timestamp: str
    source: str
    actor: str
    action: str
    outcome: str
    severity: SeverityLevel
    summary: str
    suspicious: bool


class SigmaRuleOut(BaseModel):
    id: str
    title: str
    status: str
    level: str
    logsource: dict[str, str]
    detection: dict[str, Any]
    yaml_text: str


class BlueAlertOut(BaseModel):
    id: str
    import_id: str
    project_id: str
    timestamp: str
    event_source: str
    severity: SeverityLevel
    category: str
    related_evidence: list[str]
    explanation: str
    confidence: ConfidenceLevel
    suggested_defensive_action: str
    sigma_rule: SigmaRuleOut | None = None
    is_demo: bool = False


class BlueAnalysisOut(BaseModel):
    import_id: str
    total_events: int
    suspicious_events: int
    alerts: list[BlueAlertOut]
    timeline: list[BlueEventOut]
    correlations: list[str]
    summary: str
    is_demo: bool = False


# ── Security Knowledge Graph (Module F) ──────────────────────────────────────


class GraphNodeOut(BaseModel):
    id: str
    kind: str
    label: str
    severity: str | None = None
    props: dict[str, Any] = Field(default_factory=dict)


class GraphEdgeOut(BaseModel):
    id: str
    src: str
    dst: str
    kind: str
    weight: float = 1.0


class KnowledgeGraphOut(BaseModel):
    project_id: str | None = None
    backend: str
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
    stats: dict[str, Any]


# ── CVE Intelligence (Module G) ──────────────────────────────────────────────


class DependencyMatchOut(BaseModel):
    project_id: str
    project_name: str
    package_name: str
    version_spec: str
    ecosystem: str
    manifest_path: str
    match_confidence: str


class CveLookupOut(BaseModel):
    cve_id: str
    description: str
    published: str | None = None
    last_updated: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity: SeverityLevel
    affected_products: list[str]
    cwe: list[str]
    remediation_guidance: str
    references: list[str]
    data_source: str
    from_cache: bool
    is_confirmed_in_project: bool
    project_matches: list[DependencyMatchOut]
    applicability_note: str


# ── Security Learning Academy (Module H) ─────────────────────────────────────


class QuizQuestionOut(BaseModel):
    id: str
    prompt: str
    options: list[str]
    correct_index: int
    explanation: str


class AcademyModuleSummary(BaseModel):
    id: str
    category: str
    title: str
    difficulty: str
    estimated_minutes: int
    completed: bool = False
    quiz_score: int | None = None


class AcademyModuleDetail(AcademyModuleSummary):
    introduction: str
    simple_explanation: str
    technical_explanation: str
    diagram_mermaid: str
    practical_example: str
    knowledge_check: list[str]
    quiz: list[QuizQuestionOut]


class QuizSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    answers: dict[str, int]


class QuizResult(BaseModel):
    module_id: str
    score_pct: int
    correct_count: int
    total_questions: int
    passed: bool
    feedback: list[dict[str, Any]]


class TutorRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    question: str = Field(min_length=2, max_length=2000)
    language: ExplanationLanguage = ExplanationLanguage.ENGLISH
    level: ExplanationLevel = ExplanationLevel.BEGINNER
    allow_external_ai: bool = False


class TutorResponse(BaseModel):
    answer: str
    language: ExplanationLanguage
    level: ExplanationLevel
    key_takeaways: list[str]
    safe_example: str | None = None
    related_modules: list[str]
    provider: str


# ── Professional Report Generator (Module J) ─────────────────────────────────


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(min_length=1, max_length=64)
    audit_id: str | None = None
    style: ReportStyle = ReportStyle.TECHNICAL
    format: ReportFormat = ReportFormat.HTML
    title: str = Field(default="", max_length=160)


class ReportOut(BaseModel):
    id: str
    project_id: str
    audit_id: str | None = None
    title: str
    style: ReportStyle
    format: ReportFormat
    content_preview: str
    created_at: str


# ── Security History & Comparison (Module K) ─────────────────────────────────


class AuditComparisonOut(BaseModel):
    project_id: str
    baseline_audit_id: str
    current_audit_id: str
    scope_compatible: bool
    compatibility_warning: str | None = None
    newly_detected: list[FindingOut]
    resolved_findings: list[FindingOut]
    recurring_findings: list[FindingOut]
    dependency_delta: dict[str, list[str]]
    severity_delta: dict[str, int]


# ── Command Center & Notifications (Module A) ────────────────────────────────


class NotificationOut(BaseModel):
    id: str
    level: str
    title: str
    message: str
    read: bool
    created_at: str


class CommandCenterOut(BaseModel):
    has_demo_data: bool
    overview: dict[str, int]
    security_posture: dict[str, Any]
    recent_activity: list[dict[str, Any]]
    projects: list[ProjectOut]
    notifications: list[NotificationOut]
