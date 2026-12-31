import type {
  AcademyModuleDetail,
  AcademyModuleSummary,
  AuditComparison,
  AuditRun,
  AuthResponse,
  BlueAlert,
  BlueAnalysisOut,
  CommandCenterData,
  CveLookup,
  ExplanationLanguage,
  ExplanationLevel,
  ExplanationOut,
  Finding,
  FindingStatus,
  KnowledgeGraphData,
  OperatingMode,
  Project,
  QuizResult,
  Remediation,
  RemediationAuditEntry,
  RemediationDecision,
  ReportFormat,
  ReportMeta,
  ReportStyle,
  ScanResult,
  ScopePolicy,
  ScopeValidationResult,
  TutorResponse,
  User,
} from "./types";

const TOKEN_STORAGE_KEY = "aegislab.session.token";

export function getSavedToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function saveToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getSavedToken();
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(`/api/aegislab${path}`, { ...init, headers });
  const ctype = resp.headers.get("content-type") ?? "";
  if (!resp.ok) {
    let msg = `Request failed (${resp.status})`;
    if (ctype.includes("application/json")) {
      try {
        const err = (await resp.json()) as { detail?: string };
        if (err.detail) msg = err.detail;
      } catch {
        // keep default message
      }
    }
    throw new Error(msg);
  }
  if (!ctype.includes("application/json")) {
    throw new Error(
      "Local AegisLab Python backend is not running on this host. Run `aegislab serve` locally to use the live workbench, or explore the Interactive Product Experience on the homepage."
    );
  }
  return (await resp.json()) as T;
}

export const api = {
  login: (username: string, password: string) =>
    apiFetch<AuthResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  register: (username: string, display_name: string, password: string, role = "developer") =>
    apiFetch<AuthResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify({ username, display_name, password, role }),
    }),
  localWorkspaceLogin: () =>
    apiFetch<AuthResponse>("/auth/local-workspace", { method: "POST" }),
  me: () => apiFetch<User>("/auth/me"),

  dashboard: () => apiFetch<CommandCenterData>("/dashboard"),
  markNotificationRead: (id: string) =>
    apiFetch<{ read: boolean }>(`/notifications/${id}/read`, { method: "POST" }),
  seedDemo: () => apiFetch<Project>("/demo/seed", { method: "POST" }),

  listProjects: () => apiFetch<Project[]>("/projects"),
  createProject: (payload: {
    name: string;
    description: string;
    local_path: string;
    asset_type?: string;
  }) => apiFetch<Project>("/projects", { method: "POST", body: JSON.stringify(payload) }),

  runScan: (payload: {
    project_id: string;
    repo_path: string;
    run_external_tools: boolean;
    allow_external_ai: boolean;
  }) => apiFetch<ScanResult>("/scans", { method: "POST", body: JSON.stringify(payload) }),
  listAudits: (projectId?: string) =>
    apiFetch<AuditRun[]>(projectId ? `/audits?project_id=${encodeURIComponent(projectId)}` : "/audits"),
  exportAudit: (auditId: string, format: "json" | "sarif") =>
    apiFetch<unknown>(`/audits/${auditId}/export?format=${format}`),

  listFindings: (params: { project_id?: string; severity?: string; status?: string; search?: string } = {}) => {
    const qs = new URLSearchParams();
    if (params.project_id) qs.set("project_id", params.project_id);
    if (params.severity) qs.set("severity", params.severity);
    if (params.status) qs.set("status", params.status);
    if (params.search) qs.set("search", params.search);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<Finding[]>(`/findings${suffix}`);
  },
  updateFindingStatus: (findingId: string, status: FindingStatus, note: string) =>
    apiFetch<Finding>(`/findings/${findingId}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status, note }),
    }),
  explainFinding: (
    findingId: string,
    level: ExplanationLevel,
    language: ExplanationLanguage,
    allow_external_ai: boolean
  ) =>
    apiFetch<ExplanationOut>(`/findings/${findingId}/explain`, {
      method: "POST",
      body: JSON.stringify({ level, language, allow_external_ai }),
    }),

  proposeRemediation: (findingId: string) =>
    apiFetch<Remediation>(`/findings/${findingId}/remediate`, { method: "POST" }),
  listRemediations: (projectId?: string) =>
    apiFetch<Remediation[]>(
      projectId ? `/remediations?project_id=${encodeURIComponent(projectId)}` : "/remediations"
    ),
  decideRemediation: (id: string, decision: RemediationDecision, reviewer_note: string) =>
    apiFetch<Remediation>(`/remediations/${id}/decide`, {
      method: "POST",
      body: JSON.stringify({ decision, reviewer_note }),
    }),
  remediationHistory: () => apiFetch<RemediationAuditEntry[]>("/remediations/history"),

  blueSampleLogs: () => apiFetch<{ is_demo: boolean; raw_logs: string }>("/blue/sample-logs"),
  blueAnalyze: (payload: {
    project_id: string;
    source_name: string;
    raw_logs: string;
    is_demo: boolean;
  }) => apiFetch<BlueAnalysisOut>("/blue/analyze", { method: "POST", body: JSON.stringify(payload) }),
  blueAlerts: (projectId?: string) =>
    apiFetch<BlueAlert[]>(
      projectId ? `/blue/alerts?project_id=${encodeURIComponent(projectId)}` : "/blue/alerts"
    ),

  knowledgeGraph: (params: {
    project_id?: string;
    search?: string;
    node_kind?: string;
    min_severity?: string;
  }) => {
    const qs = new URLSearchParams();
    if (params.project_id) qs.set("project_id", params.project_id);
    if (params.search) qs.set("search", params.search);
    if (params.node_kind) qs.set("node_kind", params.node_kind);
    if (params.min_severity) qs.set("min_severity", params.min_severity);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiFetch<KnowledgeGraphData>(`/graph${suffix}`);
  },

  lookupCve: (cveId: string, allowNetwork: boolean) =>
    apiFetch<CveLookup>(`/cve/${encodeURIComponent(cveId)}?allow_network=${allowNetwork}`),

  listAcademyModules: () => apiFetch<AcademyModuleSummary[]>("/academy/modules"),
  getAcademyModule: (id: string) => apiFetch<AcademyModuleDetail>(`/academy/modules/${id}`),
  submitQuiz: (id: string, answers: Record<string, number>) =>
    apiFetch<QuizResult>(`/academy/modules/${id}/quiz`, {
      method: "POST",
      body: JSON.stringify({ answers }),
    }),
  askTutor: (
    question: string,
    language: ExplanationLanguage,
    level: ExplanationLevel,
    allow_external_ai: boolean
  ) =>
    apiFetch<TutorResponse>("/academy/tutor", {
      method: "POST",
      body: JSON.stringify({ question, language, level, allow_external_ai }),
    }),

  listScopes: (projectId?: string) =>
    apiFetch<ScopePolicy[]>(
      projectId ? `/scopes?project_id=${encodeURIComponent(projectId)}` : "/scopes"
    ),
  createScope: (payload: {
    project_id: string;
    authorized_by: string;
    owner_contact: string;
    authorization_reference: string;
    approved_scope: string[];
    excluded_assets: string[];
    approved_activities: string[];
    rules_of_engagement: string;
    operating_mode: OperatingMode;
    expires_at: string;
  }) => apiFetch<ScopePolicy>("/scopes", { method: "POST", body: JSON.stringify(payload) }),
  revokeScope: (id: string) => apiFetch<{ revoked: boolean }>(`/scopes/${id}/revoke`, { method: "POST" }),
  validateScope: (project_id: string, target: string, activity: string) =>
    apiFetch<ScopeValidationResult>("/scopes/validate", {
      method: "POST",
      body: JSON.stringify({ project_id, target, activity }),
    }),

  generateReport: (payload: {
    project_id: string;
    audit_id?: string | null;
    style: ReportStyle;
    format: ReportFormat;
    title: string;
  }) => apiFetch<ReportMeta>("/reports", { method: "POST", body: JSON.stringify(payload) }),
  listReports: (projectId?: string) =>
    apiFetch<ReportMeta[]>(
      projectId ? `/reports?project_id=${encodeURIComponent(projectId)}` : "/reports"
    ),
  async downloadReport(report: ReportMeta): Promise<void> {
    const token = getSavedToken();
    const resp = await fetch(`/api/aegislab/reports/${report.id}/download`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!resp.ok) throw new Error("Failed to download report.");
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const ext = report.format === "sarif" ? "sarif.json" : report.format;
    a.href = url;
    a.download = `aegislab-report-${report.id.slice(0, 8)}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  },

  compareAudits: (baseline_audit_id: string, current_audit_id: string) =>
    apiFetch<AuditComparison>(
      `/history/compare?baseline_audit_id=${encodeURIComponent(baseline_audit_id)}&current_audit_id=${encodeURIComponent(current_audit_id)}`
    ),
  auditLog: () => apiFetch<Array<Record<string, unknown>>>("/audit-log"),
};
