export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus = "open" | "in_review" | "resolved" | "accepted_risk" | "false_positive";
export type ExplanationLevel = "beginner" | "intermediate" | "advanced";
export type ExplanationLanguage = "english" | "hinglish" | "hindi";
export type RemediationDecision = "pending" | "accepted" | "rejected";
export type OperatingMode = "read_only" | "training_lab" | "authorized_assessment";
export type ReportStyle = "executive" | "technical";
export type ReportFormat = "pdf" | "html" | "json" | "sarif";

export type ScreenId =
  | "dashboard"
  | "workspace"
  | "repoguard"
  | "finding"
  | "explainer"
  | "remediation"
  | "blueteam"
  | "graph"
  | "cve"
  | "academy"
  | "reports"
  | "history"
  | "scope"
  | "settings";

export interface User {
  id: string;
  username: string;
  display_name: string;
  role: string;
  created_at: string;
}

export interface AuthResponse {
  token: string;
  expires_at: string;
  user: User;
}

export interface Project {
  id: string;
  name: string;
  description: string;
  local_path: string;
  asset_type: string;
  is_demo: boolean;
  created_at: string;
  updated_at: string;
}

export interface NotificationItem {
  id: string;
  level: string;
  title: string;
  message: string;
  read: boolean;
  created_at: string;
}

export interface RiskTrendPoint {
  audit_id: string;
  created_at: string;
  project_id: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  is_demo: boolean;
}

export interface CommandCenterData {
  has_demo_data: boolean;
  overview: Record<string, number>;
  security_posture: {
    posture_indicator: string;
    remediation_progress_pct: number;
    accepted_remediations: number;
    pending_remediations: number;
    findings_by_severity: Record<string, number>;
    findings_by_category: Record<string, number>;
    risk_trends: RiskTrendPoint[];
    recent_security_events: Array<{
      id: string;
      timestamp: string;
      severity: string;
      category: string;
      source: string;
      is_demo: boolean;
    }>;
  };
  recent_activity: Array<{
    type: string;
    timestamp: string;
    title: string;
    detail: string;
    is_demo: boolean;
  }>;
  projects: Project[];
  notifications: NotificationItem[];
}

export interface Finding {
  id: string;
  audit_id: string;
  project_id: string;
  fingerprint: string;
  title: string;
  category: string;
  cwe: string | null;
  file_path: string;
  line_start: number;
  line_end: number;
  code_snippet: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  evidence_type: string;
  explanation: string;
  potential_impact: string;
  recommended_correction: string;
  references: string[];
  verification_status: FindingStatus;
  scanner_source: string;
  is_demo: boolean;
  created_at: string;
}

export interface AuditRun {
  id: string;
  project_id: string;
  repo_path: string;
  methodology: string;
  scope_label: string;
  files_scanned: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  scanners_used: string[];
  external_ai_consented: boolean;
  is_demo: boolean;
  created_at: string;
}

export interface DependencyItem {
  id: string;
  audit_id: string;
  project_id: string;
  ecosystem: string;
  package_name: string;
  version_spec: string;
  manifest_path: string;
  known_cves: string[];
  is_demo: boolean;
}

export interface ScanResult {
  audit: AuditRun;
  findings: Finding[];
  dependencies: DependencyItem[];
}

export interface ExplanationOut {
  finding_id: string;
  level: ExplanationLevel;
  language: ExplanationLanguage;
  summary: string;
  what_it_means: string;
  why_risky: string;
  root_cause_practice: string;
  how_fix_works: string;
  how_to_verify: string;
  confirmed_evidence: string[];
  theoretical_considerations: string[];
  secure_code_example: { before: string; after: string };
  ai_provider_used: string;
  confidence_note: string;
}

export interface Remediation {
  id: string;
  finding_id: string;
  project_id: string;
  title: string;
  explanation: string;
  before_code: string;
  after_code: string;
  regression_test: string;
  checklist: string[];
  decision: RemediationDecision;
  reviewer_note: string;
  reviewed_by: string | null;
  reviewed_at: string | null;
  created_at: string;
}

export interface RemediationAuditEntry {
  id: string;
  remediation_id: string;
  finding_id: string;
  decision: RemediationDecision;
  actor: string;
  note: string;
  created_at: string;
}

export interface SigmaRule {
  id: string;
  title: string;
  status: string;
  level: string;
  logsource: Record<string, string>;
  detection: Record<string, unknown>;
  yaml_text: string;
}

export interface BlueEvent {
  id: string;
  timestamp: string;
  source: string;
  actor: string;
  action: string;
  outcome: string;
  severity: Severity;
  summary: string;
  suspicious: boolean;
}

export interface BlueAlert {
  id: string;
  import_id: string;
  project_id: string;
  timestamp: string;
  event_source: string;
  severity: Severity;
  category: string;
  related_evidence: string[];
  explanation: string;
  confidence: string;
  suggested_defensive_action: string;
  sigma_rule: SigmaRule | null;
  is_demo: boolean;
}

export interface BlueAnalysisOut {
  import_id: string;
  total_events: number;
  suspicious_events: number;
  alerts: BlueAlert[];
  timeline: BlueEvent[];
  correlations: string[];
  summary: string;
  is_demo: boolean;
}

export interface GraphNode {
  id: string;
  kind: string;
  label: string;
  severity: string | null;
  props: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  src: string;
  dst: string;
  kind: string;
  weight: number;
}

export interface KnowledgeGraphData {
  project_id: string | null;
  backend: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  stats: Record<string, unknown>;
}

export interface CveLookup {
  cve_id: string;
  description: string;
  published: string | null;
  last_updated: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  severity: Severity;
  affected_products: string[];
  cwe: string[];
  remediation_guidance: string;
  references: string[];
  data_source: string;
  from_cache: boolean;
  is_confirmed_in_project: boolean;
  project_matches: Array<{
    project_id: string;
    project_name: string;
    package_name: string;
    version_spec: string;
    ecosystem: string;
    manifest_path: string;
    match_confidence: string;
  }>;
  applicability_note: string;
}

export interface AcademyModuleSummary {
  id: string;
  category: string;
  title: string;
  difficulty: string;
  estimated_minutes: number;
  completed: boolean;
  quiz_score: number | null;
}

export interface QuizQuestion {
  id: string;
  prompt: string;
  options: string[];
  correct_index: number;
  explanation: string;
}

export interface AcademyModuleDetail extends AcademyModuleSummary {
  introduction: string;
  simple_explanation: string;
  technical_explanation: string;
  diagram_mermaid: string;
  practical_example: string;
  knowledge_check: string[];
  quiz: QuizQuestion[];
}

export interface QuizResult {
  module_id: string;
  score_pct: number;
  correct_count: number;
  total_questions: number;
  passed: boolean;
  feedback: Array<{
    question_id: string;
    chosen_index: number | null;
    correct_index: number;
    correct: boolean;
    explanation: string;
  }>;
}

export interface TutorResponse {
  answer: string;
  language: ExplanationLanguage;
  level: ExplanationLevel;
  key_takeaways: string[];
  safe_example: string | null;
  related_modules: string[];
  provider: string;
}

export interface ScopePolicy {
  id: string;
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
  revoked: boolean;
  created_at: string;
}

export interface ScopeValidationResult {
  allowed: boolean;
  reason: string;
  operating_mode: OperatingMode;
  policy_id: string | null;
  expires_at: string | null;
}

export interface ReportMeta {
  id: string;
  project_id: string;
  audit_id: string | null;
  title: string;
  style: ReportStyle;
  format: ReportFormat;
  content_preview: string;
  created_at: string;
}

export interface AuditComparison {
  project_id: string;
  baseline_audit_id: string;
  current_audit_id: string;
  scope_compatible: boolean;
  compatibility_warning: string | null;
  newly_detected: Finding[];
  resolved_findings: Finding[];
  recurring_findings: Finding[];
  dependency_delta: { added: string[]; removed: string[] };
  severity_delta: Record<string, number>;
}
