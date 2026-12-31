import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bell,
  BookOpen,
  CheckCircle2,
  Code2,
  Command,
  FileText,
  FolderGit2,
  GitCompare,
  GraduationCap,
  Home,
  Lock,
  Menu,
  Moon,
  Network,
  Radar,
  Search,
  Settings as SettingsIcon,
  Sparkles,
  Sun,
  Wrench,
} from "lucide-react";
import { api } from "../api";
import { AegisLogo } from "../components/AegisLogo";
import { KnowledgeGraphCanvas, RiskTrendChart, SeverityBarChart } from "../components/Charts";
import { CommandPalette, type PaletteCommand } from "../components/CommandPalette";
import type {
  AcademyModuleDetail,
  AcademyModuleSummary,
  AuditComparison,
  AuditRun,
  BlueAlert,
  BlueAnalysisOut,
  CommandCenterData,
  CveLookup,
  ExplanationLanguage,
  ExplanationLevel,
  ExplanationOut,
  Finding,
  FindingStatus,
  GraphNode,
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
  ScopePolicy,
  ScopeValidationResult,
  ScreenId,
  TutorResponse,
  User,
} from "../types";

const NAV_ITEMS: Array<{ id: ScreenId; label: string; group: string; icon: typeof Activity }> = [
  { id: "dashboard", label: "Overview", group: "Core", icon: Activity },
  { id: "workspace", label: "Projects", group: "Core", icon: FolderGit2 },
  { id: "repoguard", label: "RepoGuard AI", group: "Analysis", icon: Code2 },
  { id: "finding", label: "Vulnerability Explorer", group: "Analysis", icon: AlertTriangle },
  { id: "explainer", label: "AI Security Copilot", group: "Intelligence", icon: Sparkles },
  { id: "remediation", label: "Remediation Assistant", group: "Intelligence", icon: Wrench },
  { id: "blueteam", label: "Blue Team Intelligence", group: "Defense", icon: Radar },
  { id: "graph", label: "Knowledge Graph", group: "Defense", icon: Network },
  { id: "cve", label: "CVE Intelligence", group: "Defense", icon: Search },
  { id: "academy", label: "Learning Academy", group: "Education", icon: GraduationCap },
  { id: "reports", label: "Reports", group: "Governance", icon: FileText },
  { id: "history", label: "Security History", group: "Governance", icon: GitCompare },
  { id: "scope", label: "Assessment Scope", group: "Governance", icon: Lock },
  { id: "settings", label: "Settings", group: "System", icon: SettingsIcon },
];

export function WorkspaceApp({
  user,
  onSignOut,
  onBackHome,
}: {
  user: User;
  onSignOut: () => void;
  onBackHome: () => void;
}) {
  const [screen, setScreen] = useState<ScreenId>("dashboard");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [globalSearch, setGlobalSearch] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [dashboard, setDashboard] = useState<CommandCenterData | null>(null);
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("");
  const [audits, setAudits] = useState<AuditRun[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  const [newProjName, setNewProjName] = useState("");
  const [newProjDesc, setNewProjDesc] = useState("");
  const [newProjPath, setNewProjPath] = useState("");

  const [scanPath, setScanPath] = useState("");
  const [runExtTools, setRunExtTools] = useState(false);
  const [allowExtAi, setAllowExtAi] = useState(false);
  const [sevFilter, setSevFilter] = useState("");

  const [expLevel, setExpLevel] = useState<ExplanationLevel>("beginner");
  const [expLang, setExpLang] = useState<ExplanationLanguage>("english");
  const [explanation, setExplanation] = useState<ExplanationOut | null>(null);

  const [remediations, setRemediations] = useState<Remediation[]>([]);
  const [remHistory, setRemHistory] = useState<RemediationAuditEntry[]>([]);
  const [reviewerNote, setReviewerNote] = useState("");

  const [blueSource, setBlueSource] = useState("application-auth-logs");
  const [blueRawLogs, setBlueRawLogs] = useState("");
  const [blueAnalysis, setBlueAnalysis] = useState<BlueAnalysisOut | null>(null);
  const [blueAlerts, setBlueAlerts] = useState<BlueAlert[]>([]);

  const [graphData, setGraphData] = useState<KnowledgeGraphData | null>(null);
  const [graphZoom, setGraphZoom] = useState(1);
  const [graphSearch, setGraphSearch] = useState("");
  const [graphKind, setGraphKind] = useState("");
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);

  const [cveQuery, setCveQuery] = useState("CVE-2023-30861");
  const [cveOfflineOnly, setCveOfflineOnly] = useState(false);
  const [cveResult, setCveResult] = useState<CveLookup | null>(null);

  const [academyList, setAcademyList] = useState<AcademyModuleSummary[]>([]);
  const [activeModule, setActiveModule] = useState<AcademyModuleDetail | null>(null);
  const [academyTechMode, setAcademyTechMode] = useState(false);
  const [quizAnswers, setQuizAnswers] = useState<Record<string, number>>({});
  const [quizResult, setQuizResult] = useState<QuizResult | null>(null);
  const [tutorQuestion, setTutorQuestion] = useState("Explain SQL injection in Hinglish.");
  const [tutorLang, setTutorLang] = useState<ExplanationLanguage>("hinglish");
  const [tutorResp, setTutorResp] = useState<TutorResponse | null>(null);

  const [reports, setReports] = useState<ReportMeta[]>([]);
  const [reportStyle, setReportStyle] = useState<ReportStyle>("technical");
  const [reportFormat, setReportFormat] = useState<ReportFormat>("html");
  const [reportTitle, setReportTitle] = useState("");

  const [scopes, setScopes] = useState<ScopePolicy[]>([]);
  const [scopeAuthBy, setScopeAuthBy] = useState("");
  const [scopeOwner, setScopeOwner] = useState("");
  const [scopeRef, setScopeRef] = useState("");
  const [scopeTargets, setScopeTargets] = useState("");
  const [scopeExclusions, setScopeExclusions] = useState("");
  const [scopeRoe, setScopeRoe] = useState("Read-only static analysis and defensive telemetry review only.");
  const [scopeMode, setScopeMode] = useState<OperatingMode>("read_only");
  const [scopeDays, setScopeDays] = useState(14);
  const [valTarget, setValTarget] = useState("");
  const [valActivity, setValActivity] = useState("static_analysis");
  const [valResult, setValResult] = useState<ScopeValidationResult | null>(null);

  const [baseAuditId, setBaseAuditId] = useState("");
  const [currAuditId, setCurrAuditId] = useState("");
  const [comparison, setComparison] = useState<AuditComparison | null>(null);
  const [auditLog, setAuditLog] = useState<Array<Record<string, unknown>>>([]);

  useEffect(() => {
    document.documentElement.classList.toggle("light", theme === "light");
  }, [theme]);

  const loadWorkspace = useCallback(async () => {
    setErrorMsg(null);
    const [dash, projs, fnds, auds, rems, rHist, alerts, reps, scps, mods] = await Promise.all([
      api.dashboard(),
      api.listProjects(),
      api.listFindings(),
      api.listAudits(),
      api.listRemediations(),
      api.remediationHistory(),
      api.blueAlerts(),
      api.listReports(),
      api.listScopes(),
      api.listAcademyModules(),
    ]);
    setDashboard(dash);
    setProjects(projs);
    setFindings(fnds);
    setAudits(auds);
    setRemediations(rems);
    setRemHistory(rHist);
    setBlueAlerts(alerts);
    setReports(reps);
    setScopes(scps);
    setAcademyList(mods);

    if (projs.length > 0 && !selectedProjectId) {
      setSelectedProjectId(projs[0].id);
      if (projs[0].local_path) setScanPath(projs[0].local_path);
    }
    if (fnds.length > 0 && !selectedFinding) {
      setSelectedFinding(fnds[0]);
    }
    if (auds.length >= 2 && !baseAuditId && !currAuditId) {
      setCurrAuditId(auds[0].id);
      setBaseAuditId(auds[1].id);
    }
  }, [baseAuditId, currAuditId, selectedFinding, selectedProjectId]);

  useEffect(() => {
    void loadWorkspace().catch((err) => {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load workspace");
    });
  }, [loadWorkspace]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const refreshGraph = useCallback(async () => {
    try {
      const data = await api.knowledgeGraph({
        project_id: selectedProjectId || undefined,
        search: graphSearch || undefined,
        node_kind: graphKind || undefined,
      });
      setGraphData(data);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load graph");
    }
  }, [graphKind, graphSearch, selectedProjectId]);

  useEffect(() => {
    if (screen === "graph") void refreshGraph();
    if (screen === "settings") {
      api.auditLog().then(setAuditLog).catch(() => {});
    }
  }, [refreshGraph, screen]);

  const paletteCommands: PaletteCommand[] = useMemo(
    () => [
      ...NAV_ITEMS.map((item) => ({
        id: `nav-${item.id}`,
        label: `Go to ${item.label}`,
        category: item.group,
        screen: item.id,
        run: () => setScreen(item.id),
      })),
      ...findings.slice(0, 8).map((f) => ({
        id: `find-${f.id}`,
        label: `Inspect: ${f.title} (${f.file_path})`,
        category: f.severity.toUpperCase(),
        run: () => {
          setSelectedFinding(f);
          setScreen("finding");
        },
      })),
    ],
    [findings]
  );

  async function handleSeedDemo() {
    setBusy(true);
    setErrorMsg(null);
    try {
      const proj = await api.seedDemo();
      setSelectedProjectId(proj.id);
      setScanPath(proj.local_path);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to seed training lab");
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateProject(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const p = await api.createProject({ name: newProjName, description: newProjDesc, local_path: newProjPath });
      setSelectedProjectId(p.id);
      setScanPath(p.local_path);
      setNewProjName("");
      setNewProjDesc("");
      setNewProjPath("");
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Project creation failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleRunScan(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedProjectId) {
      setErrorMsg("Select or create a project first.");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await api.runScan({
        project_id: selectedProjectId,
        repo_path: scanPath,
        run_external_tools: runExtTools,
        allow_external_ai: allowExtAi,
      });
      if (res.findings.length > 0) setSelectedFinding(res.findings[0]);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleExplain(finding: Finding) {
    setBusy(true);
    setErrorMsg(null);
    try {
      const exp = await api.explainFinding(finding.id, expLevel, expLang, allowExtAi);
      setExplanation(exp);
      setScreen("explainer");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to generate explanation");
    } finally {
      setBusy(false);
    }
  }

  async function handleProposeRemediation(finding: Finding) {
    setBusy(true);
    setErrorMsg(null);
    try {
      await api.proposeRemediation(finding.id);
      await loadWorkspace();
      setScreen("remediation");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to propose remediation");
    } finally {
      setBusy(false);
    }
  }

  async function handleDecideRemediation(id: string, decision: RemediationDecision) {
    setBusy(true);
    setErrorMsg(null);
    try {
      await api.decideRemediation(id, decision, reviewerNote);
      setReviewerNote("");
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to record decision");
    } finally {
      setBusy(false);
    }
  }

  async function handleLoadSampleLogs() {
    const res = await api.blueSampleLogs();
    setBlueRawLogs(res.raw_logs);
    setBlueSource("synthetic-demo-telemetry");
  }

  async function handleBlueAnalyze(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedProjectId) {
      setErrorMsg("Select a project first.");
      return;
    }
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await api.blueAnalyze({
        project_id: selectedProjectId,
        source_name: blueSource,
        raw_logs: blueRawLogs,
        is_demo: blueSource.includes("demo"),
      });
      setBlueAnalysis(res);
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Log analysis failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleLookupCve(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      setCveResult(await api.lookupCve(cveQuery, !cveOfflineOnly));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "CVE lookup failed");
    } finally {
      setBusy(false);
    }
  }

  async function openAcademyModule(id: string) {
    setBusy(true);
    try {
      setActiveModule(await api.getAcademyModule(id));
      setQuizAnswers({});
      setQuizResult(null);
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitQuiz() {
    if (!activeModule) return;
    const res = await api.submitQuiz(activeModule.id, quizAnswers);
    setQuizResult(res);
    await loadWorkspace();
  }

  async function handleAskTutor(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      setTutorResp(await api.askTutor(tutorQuestion, tutorLang, "beginner", allowExtAi));
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerateReport(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedProjectId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await api.generateReport({
        project_id: selectedProjectId,
        style: reportStyle,
        format: reportFormat,
        title: reportTitle,
      });
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Report generation failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateScope(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedProjectId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const expires = new Date(Date.now() + scopeDays * 86_400_000).toISOString();
      await api.createScope({
        project_id: selectedProjectId,
        authorized_by: scopeAuthBy,
        owner_contact: scopeOwner,
        authorization_reference: scopeRef,
        approved_scope: scopeTargets.split(",").map((s) => s.trim()).filter(Boolean),
        excluded_assets: scopeExclusions.split(",").map((s) => s.trim()).filter(Boolean),
        approved_activities: ["static_analysis", "dependency_audit", "log_review", "cve_lookup"],
        rules_of_engagement: scopeRoe,
        operating_mode: scopeMode,
        expires_at: expires,
      });
      await loadWorkspace();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Scope policy rejected");
    } finally {
      setBusy(false);
    }
  }

  async function handleValidateScope() {
    if (!selectedProjectId) return;
    setValResult(await api.validateScope(selectedProjectId, valTarget, valActivity));
  }

  async function handleCompareAudits() {
    if (!baseAuditId || !currAuditId) return;
    setErrorMsg(null);
    try {
      setComparison(await api.compareAudits(baseAuditId, currAuditId));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Comparison failed");
    }
  }

  const filteredFindings = useMemo(() => {
    const q = globalSearch.trim().toLowerCase();
    return findings.filter((f) => {
      if (sevFilter && f.severity !== sevFilter) return false;
      if (q && !f.title.toLowerCase().includes(q) && !f.category.toLowerCase().includes(q) && !f.file_path.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [findings, globalSearch, sevFilter]);

  const unreadCount = dashboard?.notifications.filter((n) => !n.read).length ?? 0;
  const activeProject = projects.find((p) => p.id === selectedProjectId) ?? null;

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarCollapsed ? "collapsed" : ""}`}>
        <div className="brand-row">
          <div className="site-brand">
            <AegisLogo size={20} />
            {!sidebarCollapsed && <span>AegisLab</span>}
          </div>
          <button className="btn" style={{ padding: 6 }} onClick={() => setSidebarCollapsed((c) => !c)} aria-label="Toggle sidebar">
            <Menu size={15} />
          </button>
        </div>

        <div style={{ flex: 1, overflowY: "auto" }}>
          {NAV_ITEMS.map((item, idx) => {
            const Icon = item.icon;
            const prevGroup = idx > 0 ? NAV_ITEMS[idx - 1].group : "";
            return (
              <div key={item.id}>
                {!sidebarCollapsed && item.group !== prevGroup && (
                  <div className="nav-group-label">{item.group}</div>
                )}
                <button
                  className={`nav-btn ${screen === item.id ? "active" : ""}`}
                  onClick={() => setScreen(item.id)}
                  title={item.label}
                >
                  <Icon size={15} />
                  {!sidebarCollapsed && <span>{item.label}</span>}
                </button>
              </div>
            );
          })}
        </div>

        {!sidebarCollapsed && (
          <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 10, display: "flex", flexDirection: "column", gap: 6 }}>
            <button className="nav-btn" onClick={onBackHome}>
              <Home size={14} /> <span>Product Home</span>
            </button>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", padding: "0 8px" }}>
              Signed in as <strong style={{ color: "var(--text-primary)" }}>{user.username}</strong>
            </div>
          </div>
        )}
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="search-box">
            <Search size={14} color="var(--text-muted)" />
            <input
              placeholder="Search findings, files, categories..."
              value={globalSearch}
              onChange={(e) => setGlobalSearch(e.target.value)}
            />
          </div>

          <div className="topbar-actions">
            <button className="btn" onClick={() => setPaletteOpen(true)} title="Command Palette (Ctrl+K)">
              <Command size={13} /> <span className="mono">Ctrl+K</span>
            </button>
            <button className="btn" onClick={() => setNotifOpen((o) => !o)} aria-label="Notifications">
              <Bell size={14} /> <span className="mono">{unreadCount}</span>
            </button>
            <button className="btn" onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))} aria-label="Toggle theme">
              {theme === "dark" ? <Sun size={14} /> : <Moon size={14} />}
            </button>
            <button className="btn" onClick={onSignOut}>Sign Out</button>
          </div>
        </header>

        <main className="content">
          {dashboard?.has_demo_data && (
            <div className="demo-banner">
              <span>
                <strong>DEMONSTRATION DATA ACTIVE:</strong> One or more training lab projects contain synthetic sample findings and simulated telemetry.
              </span>
              <span className="pill pill-medium">DEMO LAB</span>
            </div>
          )}

          {errorMsg && <div className="alert-error">{errorMsg}</div>}

          {notifOpen && dashboard && (
            <div className="card">
              <div className="card-title">
                <span>Notification Center</span>
                <button className="btn" onClick={() => setNotifOpen(false)}>Close</button>
              </div>
              {dashboard.notifications.length === 0 ? (
                <div style={{ fontSize: 13, color: "var(--text-muted)" }}>No notifications yet.</div>
              ) : (
                dashboard.notifications.map((n) => (
                  <div key={n.id} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "8px 0", borderBottom: "1px solid var(--border-subtle)" }}>
                    <div>
                      <strong>{n.title}</strong>
                      <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{n.message}</div>
                    </div>
                    {!n.read && (
                      <button className="btn" onClick={() => api.markNotificationRead(n.id).then(() => loadWorkspace())}>
                        Mark Read
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          )}

          {screen === "dashboard" && dashboard && (
            <>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
                <div>
                  <h1 style={{ margin: 0, fontSize: 21, fontWeight: 600 }}>Security Command Center</h1>
                  <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                    Posture: <strong style={{ color: "var(--accent-hover)" }}>{dashboard.security_posture.posture_indicator}</strong>
                  </div>
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <button className="btn btn-primary" onClick={() => setScreen("repoguard")}>Analyze Repository</button>
                  <button className="btn" onClick={() => setScreen("blueteam")}>Import Security Logs</button>
                  <button className="btn" onClick={() => setScreen("reports")}>Reports</button>
                  <button className="btn btn-green" onClick={handleSeedDemo} disabled={busy}>Launch Demo Training Lab</button>
                </div>
              </div>

              <div className="grid-cards">
                <div className="card"><div className="metric-label">Analyzed Assets</div><div className="metric-value">{dashboard.overview.total_assets}</div></div>
                <div className="card"><div className="metric-label">Total Findings</div><div className="metric-value">{dashboard.overview.total_findings}</div></div>
                <div className="card"><div className="metric-label">Critical</div><div className="metric-value" style={{ color: "var(--sev-critical)" }}>{dashboard.overview.critical_findings}</div></div>
                <div className="card"><div className="metric-label">High</div><div className="metric-value" style={{ color: "var(--sev-high)" }}>{dashboard.overview.high_findings}</div></div>
                <div className="card"><div className="metric-label">Medium</div><div className="metric-value" style={{ color: "var(--sev-medium)" }}>{dashboard.overview.medium_findings}</div></div>
                <div className="card"><div className="metric-label">Low</div><div className="metric-value" style={{ color: "var(--sev-low)" }}>{dashboard.overview.low_findings}</div></div>
                <div className="card"><div className="metric-label">Resolved</div><div className="metric-value" style={{ color: "var(--sev-resolved)" }}>{dashboard.overview.resolved_findings}</div></div>
                <div className="card"><div className="metric-label">Unresolved</div><div className="metric-value">{dashboard.overview.unresolved_findings}</div></div>
              </div>

              <div className="grid-2">
                <div className="card">
                  <div className="card-title">
                    <span>Findings by Severity</span>
                    <span className="pill pill-resolved">{dashboard.security_posture.remediation_progress_pct}% Resolved</span>
                  </div>
                  <SeverityBarChart data={dashboard.security_posture.findings_by_severity} />
                </div>
                <div className="card">
                  <div className="card-title"><span>Audit Risk Trend</span></div>
                  <RiskTrendChart points={dashboard.security_posture.risk_trends} />
                </div>
              </div>

              <div className="grid-2">
                <div className="card">
                  <div className="card-title"><span>Findings by Category</span></div>
                  {Object.keys(dashboard.security_posture.findings_by_category).length === 0 ? (
                    <div style={{ color: "var(--text-muted)", fontSize: 13 }}>No categories recorded yet.</div>
                  ) : (
                    Object.entries(dashboard.security_posture.findings_by_category).map(([cat, cnt]) => (
                      <div key={cat} style={{ display: "flex", justifyContent: "space-between", padding: "6px 0", borderBottom: "1px solid var(--border-subtle)" }}>
                        <span>{cat}</span>
                        <strong className="mono">{cnt}</strong>
                      </div>
                    ))
                  )}
                </div>

                <div className="card">
                  <div className="card-title"><span>Recent Activity</span></div>
                  {dashboard.recent_activity.length === 0 ? (
                    <div style={{ color: "var(--text-muted)", fontSize: 13 }}>No recent activity recorded yet.</div>
                  ) : (
                    dashboard.recent_activity.map((act, idx) => (
                      <div key={idx} style={{ padding: "8px 0", borderBottom: "1px solid var(--border-subtle)" }}>
                        <div style={{ display: "flex", justifyContent: "space-between" }}>
                          <strong>{act.title}</strong>
                          {act.is_demo && <span className="pill pill-medium">DEMO</span>}
                        </div>
                        <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{act.detail}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </>
          )}

          {screen === "workspace" && (
            <div className="grid-2">
              <div className="card">
                <div className="card-title"><span>Create Project</span></div>
                <form onSubmit={handleCreateProject}>
                  <div className="field"><label>Project Name</label><input className="input" value={newProjName} onChange={(e) => setNewProjName(e.target.value)} required /></div>
                  <div className="field"><label>Description</label><input className="input" value={newProjDesc} onChange={(e) => setNewProjDesc(e.target.value)} /></div>
                  <div className="field"><label>Local Repository Path</label><input className="input" value={newProjPath} onChange={(e) => setNewProjPath(e.target.value)} placeholder="C:\path\to\repo" /></div>
                  <button className="btn btn-primary" disabled={busy}>Create Project</button>
                </form>
              </div>

              <div className="card">
                <div className="card-title"><span>Projects ({projects.length})</span></div>
                {projects.map((p) => (
                  <div
                    key={p.id}
                    style={{
                      padding: 10,
                      borderRadius: 4,
                      border: p.id === selectedProjectId ? "1px solid var(--accent)" : "1px solid var(--border-subtle)",
                      marginBottom: 8,
                      cursor: "pointer",
                    }}
                    onClick={() => {
                      setSelectedProjectId(p.id);
                      if (p.local_path) setScanPath(p.local_path);
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between" }}>
                      <strong>{p.name}</strong>
                      {p.is_demo && <span className="pill pill-medium">DEMO</span>}
                    </div>
                    <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>{p.local_path || "No local path configured"}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {screen === "history" && (
            <div className="card">
              <div className="card-title">
                <span>Security History &amp; Assessment Comparison</span>
              </div>
              <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "end" }}>
                <div className="field" style={{ flex: 1 }}>
                  <label>Baseline Audit</label>
                  <select className="select" value={baseAuditId} onChange={(e) => setBaseAuditId(e.target.value)}>
                    <option value="">Select baseline...</option>
                    {audits.map((a) => (
                      <option key={a.id} value={a.id}>{a.created_at.slice(0, 19)} ({a.total_findings} findings · {a.methodology})</option>
                    ))}
                  </select>
                </div>
                <div className="field" style={{ flex: 1 }}>
                  <label>Current Audit</label>
                  <select className="select" value={currAuditId} onChange={(e) => setCurrAuditId(e.target.value)}>
                    <option value="">Select current...</option>
                    {audits.map((a) => (
                      <option key={a.id} value={a.id}>{a.created_at.slice(0, 19)} ({a.total_findings} findings · {a.methodology})</option>
                    ))}
                  </select>
                </div>
                <button className="btn btn-primary" style={{ marginBottom: 12 }} onClick={handleCompareAudits}>Compare Assessments</button>
              </div>

              {comparison && (
                <div style={{ marginTop: 12 }}>
                  {comparison.compatibility_warning && (
                    <div className="demo-banner" style={{ marginBottom: 10 }}>{comparison.compatibility_warning}</div>
                  )}
                  <div className="grid-cards">
                    <div className="card"><div className="metric-label">Newly Detected</div><div className="metric-value" style={{ color: "var(--sev-critical)" }}>{comparison.newly_detected.length}</div></div>
                    <div className="card"><div className="metric-label">Resolved</div><div className="metric-value" style={{ color: "var(--sev-resolved)" }}>{comparison.resolved_findings.length}</div></div>
                    <div className="card"><div className="metric-label">Recurring</div><div className="metric-value">{comparison.recurring_findings.length}</div></div>
                  </div>
                </div>
              )}
            </div>
          )}

          {screen === "repoguard" && (
            <>
              <div className="card">
                <div className="card-title">
                  <span>RepoGuard AI — Read-Only Static &amp; SCA Analyzer</span>
                  {activeProject && <span className="pill pill-info">{activeProject.name}</span>}
                </div>
                <form onSubmit={handleRunScan}>
                  <div className="field">
                    <label>Local Repository Directory</label>
                    <input className="input" value={scanPath} onChange={(e) => setScanPath(e.target.value)} placeholder="C:\Users\...\my-repo" required />
                  </div>
                  <div style={{ display: "flex", gap: 18, flexWrap: "wrap", marginBottom: 12, fontSize: 13 }}>
                    <label><input type="checkbox" checked={runExtTools} onChange={(e) => setRunExtTools(e.target.checked)} /> Run installed Semgrep/Gitleaks if available</label>
                    <label><input type="checkbox" checked={allowExtAi} onChange={(e) => setAllowExtAi(e.target.checked)} /> Consent to optional external AI enrichment (off by default)</label>
                  </div>
                  <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
                    <button className="btn btn-primary" disabled={busy}>Run Read-Only Analysis</button>
                    {audits[0] && (
                      <button
                        type="button"
                        className="btn"
                        onClick={async () => {
                          const sarif = await api.exportAudit(audits[0].id, "sarif");
                          const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: "application/sarif+json" });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement("a");
                          a.href = url;
                          a.download = `repoguard-${audits[0].id.slice(0, 8)}.sarif.json`;
                          a.click();
                          URL.revokeObjectURL(url);
                        }}
                      >
                        Export Latest SARIF 2.1.0
                      </button>
                    )}
                  </div>
                </form>
              </div>

              <div className="card">
                <div className="card-title">
                  <span>Consolidated Findings ({filteredFindings.length})</span>
                  <select className="select" style={{ width: 160 }} value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
                    <option value="">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr><th>Severity</th><th>Title</th><th>Category</th><th>Location</th><th>Status</th><th>Actions</th></tr>
                    </thead>
                    <tbody>
                      {filteredFindings.map((f) => (
                        <tr key={f.id}>
                          <td><span className={`pill pill-${f.severity}`}>{f.severity}</span></td>
                          <td>{f.title}</td>
                          <td>{f.category} {f.cwe ? `(${f.cwe})` : ""}</td>
                          <td className="mono">{f.file_path}:{f.line_start}</td>
                          <td><span className="pill pill-info">{f.verification_status}</span></td>
                          <td style={{ display: "flex", gap: 6 }}>
                            <button className="btn" onClick={() => { setSelectedFinding(f); setScreen("finding"); }}>Inspect</button>
                            <button className="btn btn-primary" onClick={() => { setSelectedFinding(f); void handleExplain(f); }}>Explain</button>
                            <button className="btn btn-green" onClick={() => { setSelectedFinding(f); void handleProposeRemediation(f); }}>Remediate</button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}

          {screen === "finding" && (
            <div className="card">
              <div className="card-title"><span>Vulnerability Explorer</span></div>
              {!selectedFinding ? (
                <div style={{ color: "var(--text-muted)" }}>Select a finding in RepoGuard AI to inspect evidence.</div>
              ) : (
                <>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 12, flexWrap: "wrap" }}>
                    <span className={`pill pill-${selectedFinding.severity}`}>{selectedFinding.severity}</span>
                    <strong>{selectedFinding.title}</strong>
                    <span className="pill pill-info">Confidence: {selectedFinding.confidence}</span>
                    <span className="pill pill-info">{selectedFinding.cwe || selectedFinding.category}</span>
                  </div>
                  <div style={{ fontSize: 13, color: "var(--text-secondary)", marginBottom: 12 }}>
                    Location: <code>{selectedFinding.file_path}:{selectedFinding.line_start}-{selectedFinding.line_end}</code> | Scanner: <code>{selectedFinding.scanner_source}</code>
                  </div>
                  <pre className="code-block">{selectedFinding.code_snippet || "No snippet"}</pre>
                  <p><strong>Explanation:</strong> {selectedFinding.explanation}</p>
                  <p><strong>Potential Impact:</strong> {selectedFinding.potential_impact}</p>
                  <p><strong>Recommended Correction:</strong> {selectedFinding.recommended_correction}</p>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 14 }}>
                    <button className="btn btn-primary" onClick={() => handleExplain(selectedFinding)}>Explain This Finding</button>
                    <button className="btn btn-green" onClick={() => handleProposeRemediation(selectedFinding)}>Propose Remediation Patch</button>
                    {(["open", "in_review", "resolved", "false_positive"] as FindingStatus[]).map((st) => (
                      <button
                        key={st}
                        className="btn"
                        onClick={async () => {
                          const upd = await api.updateFindingStatus(selectedFinding.id, st, "Updated in UI");
                          setSelectedFinding(upd);
                          await loadWorkspace();
                        }}
                      >
                        Mark {st}
                      </button>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}

          {screen === "explainer" && (
            <div className="card">
              <div className="card-title">
                <span>AI Security Copilot — Vulnerability Explainer</span>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <select className="select" style={{ width: 160 }} value={expLevel} onChange={(e) => setExpLevel(e.target.value as ExplanationLevel)}>
                    <option value="beginner">Beginner Mode</option>
                    <option value="intermediate">Intermediate Mode</option>
                    <option value="advanced">Advanced Mode</option>
                  </select>
                  <select className="select" style={{ width: 130 }} value={expLang} onChange={(e) => setExpLang(e.target.value as ExplanationLanguage)}>
                    <option value="english">English</option>
                    <option value="hinglish">Hinglish</option>
                    <option value="hindi">Hindi</option>
                  </select>
                  {selectedFinding && (
                    <button className="btn btn-primary" onClick={() => handleExplain(selectedFinding)} disabled={busy}>
                      Regenerate
                    </button>
                  )}
                </div>
              </div>
              {!explanation ? (
                <div style={{ color: "var(--text-muted)" }}>Click "Explain" on any finding to view tailored educational analysis.</div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                  <div style={{ fontSize: 15.5, fontWeight: 600, color: "var(--accent-hover)" }}>{explanation.summary}</div>
                  <div><strong>1. What it means:</strong><p>{explanation.what_it_means}</p></div>
                  <div><strong>2. Why it creates risk:</strong><p>{explanation.why_risky}</p></div>
                  <div><strong>3. Practice that caused it:</strong><p>{explanation.root_cause_practice}</p></div>
                  <div><strong>4. How the secure fix works:</strong><p>{explanation.how_fix_works}</p></div>
                  <div><strong>5. How to verify:</strong><p>{explanation.how_to_verify}</p></div>
                  <div className="grid-2">
                    <div><strong>Insecure Pattern:</strong><pre className="code-block">{explanation.secure_code_example.before}</pre></div>
                    <div><strong>Secure Pattern:</strong><pre className="code-block">{explanation.secure_code_example.after}</pre></div>
                  </div>
                  <div className="grid-2">
                    <div className="card"><strong>Confirmed Evidence</strong><ul>{explanation.confirmed_evidence.map((e, i) => <li key={i}>{e}</li>)}</ul></div>
                    <div className="card"><strong>Theoretical Considerations</strong><ul>{explanation.theoretical_considerations.map((t, i) => <li key={i}>{t}</li>)}</ul></div>
                  </div>
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>Provider: {explanation.ai_provider_used} — {explanation.confidence_note}</div>
                </div>
              )}
            </div>
          )}

          {screen === "remediation" && (
            <>
              <div className="card">
                <div className="card-title"><span>Smart Remediation Assistant (Human Approval Required)</span></div>
                {remediations.length === 0 ? (
                  <div style={{ color: "var(--text-muted)" }}>No remediation proposals yet. Click "Remediate" on a finding.</div>
                ) : (
                  remediations.map((rem) => (
                    <div key={rem.id} style={{ border: "1px solid var(--border-subtle)", borderRadius: 4, padding: 16, marginBottom: 14 }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 }}>
                        <strong>{rem.title}</strong>
                        <span className={`pill ${rem.decision === "accepted" ? "pill-resolved" : rem.decision === "rejected" ? "pill-critical" : "pill-medium"}`}>
                          {rem.decision}
                        </span>
                      </div>
                      <p style={{ fontSize: 13, color: "var(--text-secondary)" }}>{rem.explanation}</p>
                      <div className="grid-2">
                        <div><strong>Before:</strong><pre className="code-block">{rem.before_code}</pre></div>
                        <div><strong>After (Recommended):</strong><pre className="code-block">{rem.after_code}</pre></div>
                      </div>
                      <div style={{ marginTop: 10 }}><strong>Suggested Regression Test:</strong><pre className="code-block">{rem.regression_test}</pre></div>
                      <div style={{ marginTop: 10 }}><strong>Checklist:</strong><ul>{rem.checklist.map((c, idx) => <li key={idx}>{c}</li>)}</ul></div>
                      <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 10, flexWrap: "wrap" }}>
                        <input
                          className="input"
                          style={{ flex: 1, minWidth: 220 }}
                          placeholder="Reviewer rationale / verification note..."
                          value={reviewerNote}
                          onChange={(e) => setReviewerNote(e.target.value)}
                        />
                        <button className="btn btn-green" onClick={() => handleDecideRemediation(rem.id, "accepted")}>
                          <CheckCircle2 size={14} /> Approve Recommendation
                        </button>
                        <button className="btn btn-danger" onClick={() => handleDecideRemediation(rem.id, "rejected")}>
                          Reject
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>

              <div className="card">
                <div className="card-title"><span>Remediation Decision Audit History</span></div>
                {remHistory.map((h) => (
                  <div key={h.id} style={{ padding: "8px 0", borderBottom: "1px solid var(--border-subtle)", fontSize: 13 }}>
                    <strong className="mono">{h.decision.toUpperCase()}</strong> by {h.actor} at {h.created_at} — {h.note || "No note"}
                  </div>
                ))}
              </div>
            </>
          )}

          {screen === "blueteam" && (
            <>
              <div className="card">
                <div className="card-title">
                  <span>Blue Team Intelligence — Log &amp; Event Analyzer</span>
                  <button className="btn" onClick={handleLoadSampleLogs}>Load Synthetic Sample Logs</button>
                </div>
                <form onSubmit={handleBlueAnalyze}>
                  <div className="field"><label>Event Source Name</label><input className="input" value={blueSource} onChange={(e) => setBlueSource(e.target.value)} required /></div>
                  <div className="field"><label>Sanitized JSON / JSONL / Syslog Records</label><textarea className="textarea" value={blueRawLogs} onChange={(e) => setBlueRawLogs(e.target.value)} placeholder="Paste JSONL or syslog event records..." required /></div>
                  <button className="btn btn-primary" disabled={busy}>Analyze Security Events</button>
                </form>
              </div>

              {blueAnalysis && (
                <div className="card">
                  <div className="card-title"><span>Analysis Summary</span></div>
                  <p>{blueAnalysis.summary}</p>
                  {blueAnalysis.correlations.map((c, i) => <div key={i} className="demo-banner" style={{ marginBottom: 6 }}>{c}</div>)}
                  <h4 style={{ marginTop: 14 }}>Timeline ({blueAnalysis.timeline.length} events)</h4>
                  <div className="table-wrap">
                    <table>
                      <thead><tr><th>Timestamp</th><th>Source</th><th>Actor</th><th>Severity</th><th>Summary</th></tr></thead>
                      <tbody>
                        {blueAnalysis.timeline.map((ev) => (
                          <tr key={ev.id}>
                            <td className="mono">{ev.timestamp}</td><td className="mono">{ev.source}</td><td className="mono">{ev.actor}</td>
                            <td><span className={`pill pill-${ev.severity}`}>{ev.severity}</span></td>
                            <td>{ev.summary}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="card">
                <div className="card-title"><span>Defensive Alerts &amp; Sigma Rule Recommendations ({blueAlerts.length})</span></div>
                {blueAlerts.map((al) => (
                  <div key={al.id} style={{ border: "1px solid var(--border-subtle)", borderRadius: 4, padding: 14, marginBottom: 12 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <strong>{al.category}</strong>
                      <div style={{ display: "flex", gap: 6 }}>
                        {al.is_demo && <span className="pill pill-medium">DEMO</span>}
                        <span className={`pill pill-${al.severity}`}>{al.severity}</span>
                      </div>
                    </div>
                    <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)", margin: "4px 0" }}>
                      {al.timestamp} | Source: {al.event_source} | Confidence: {al.confidence}
                    </div>
                    <p style={{ fontSize: 13 }}>{al.explanation}</p>
                    <p style={{ fontSize: 13, color: "var(--sev-resolved)" }}><strong>Defensive Action:</strong> {al.suggested_defensive_action}</p>
                    {al.sigma_rule && <pre className="code-block">{al.sigma_rule.yaml_text}</pre>}
                  </div>
                ))}
              </div>
            </>
          )}

          {screen === "graph" && (
            <div className="card">
              <div className="card-title">
                <span>Security Knowledge Graph</span>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  <input className="input" style={{ width: 180 }} placeholder="Filter nodes..." value={graphSearch} onChange={(e) => setGraphSearch(e.target.value)} />
                  <select className="select" style={{ width: 160 }} value={graphKind} onChange={(e) => setGraphKind(e.target.value)}>
                    <option value="">All Node Types</option>
                    <option value="Repository">Repository</option>
                    <option value="SourceFile">SourceFile</option>
                    <option value="Finding">Finding</option>
                    <option value="Weakness">Weakness</option>
                    <option value="Service">Dependency</option>
                    <option value="CVE">CVE</option>
                    <option value="Patch">Patch</option>
                    <option value="DefenseAction">Control</option>
                  </select>
                  <button className="btn" onClick={() => setGraphZoom((z) => Math.min(2, z + 0.2))}>Zoom +</button>
                  <button className="btn" onClick={() => setGraphZoom((z) => Math.max(0.5, z - 0.2))}>Zoom -</button>
                  <button className="btn btn-primary" onClick={() => void refreshGraph()}>Refresh</button>
                </div>
              </div>
              {graphData && (
                <>
                  <KnowledgeGraphCanvas
                    nodes={graphData.nodes}
                    edges={graphData.edges}
                    selectedId={selectedNode?.id ?? null}
                    onSelect={setSelectedNode}
                    zoom={graphZoom}
                  />
                  {selectedNode && (
                    <div className="card" style={{ marginTop: 12 }}>
                      <strong>Selected Node: {selectedNode.label}</strong> ({selectedNode.kind})
                      <pre className="code-block" style={{ marginTop: 8 }}>{JSON.stringify(selectedNode.props, null, 2)}</pre>
                    </div>
                  )}
                </>
              )}
            </div>
          )}

          {screen === "cve" && (
            <div className="card">
              <div className="card-title"><span>CVE Intelligence &amp; Dependency Applicability</span></div>
              <form onSubmit={handleLookupCve} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center", marginBottom: 14 }}>
                <input className="input" style={{ width: 220 }} value={cveQuery} onChange={(e) => setCveQuery(e.target.value)} placeholder="CVE-2023-30861" required />
                <label style={{ fontSize: 13 }}><input type="checkbox" checked={cveOfflineOnly} onChange={(e) => setCveOfflineOnly(e.target.checked)} /> Offline Cache Only</label>
                <button className="btn btn-primary" disabled={busy}>Lookup CVE</button>
              </form>
              {cveResult && (
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                    <strong className="mono" style={{ fontSize: 17 }}>{cveResult.cve_id}</strong>
                    <span className={`pill pill-${cveResult.severity}`}>{cveResult.severity}</span>
                    {cveResult.cvss_score !== null && <span className="pill pill-info">CVSS {cveResult.cvss_score}</span>}
                    <span className={`pill ${cveResult.is_confirmed_in_project ? "pill-critical" : "pill-resolved"}`}>
                      {cveResult.is_confirmed_in_project ? "Confirmed in Project Dependency" : "External Advisory Only"}
                    </span>
                  </div>
                  <p>{cveResult.description}</p>
                  <div className="demo-banner">{cveResult.applicability_note}</div>
                  <div><strong>Remediation Guidance:</strong> {cveResult.remediation_guidance}</div>
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    CWE: {cveResult.cwe.join(", ") || "N/A"} | Source: {cveResult.data_source} | Updated: {cveResult.last_updated}
                  </div>
                </div>
              )}
            </div>
          )}

          {screen === "academy" && (
            <div className="grid-2">
              <div className="card">
                <div className="card-title"><span><BookOpen size={15} /> Security Learning Academy (10 Tracks)</span></div>
                {academyList.map((m) => (
                  <div
                    key={m.id}
                    onClick={() => void openAcademyModule(m.id)}
                    style={{
                      padding: 10,
                      borderRadius: 4,
                      border: activeModule?.id === m.id ? "1px solid var(--accent)" : "1px solid var(--border-subtle)",
                      marginBottom: 8,
                      cursor: "pointer",
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                    }}
                  >
                    <div>
                      <strong>{m.category}</strong>
                      <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{m.title} ({m.estimated_minutes} min)</div>
                    </div>
                    <span className={`pill ${m.completed ? "pill-resolved" : "pill-info"}`}>
                      {m.completed ? `Done (${m.quiz_score ?? 100}%)` : m.difficulty}
                    </span>
                  </div>
                ))}

                <div style={{ borderTop: "1px solid var(--border-subtle)", marginTop: 16, paddingTop: 14 }}>
                  <div className="card-title"><span>Interactive AI Security Tutor</span></div>
                  <form onSubmit={handleAskTutor}>
                    <div className="field"><label>Ask a question (English / Hinglish / Hindi)</label><input className="input" value={tutorQuestion} onChange={(e) => setTutorQuestion(e.target.value)} /></div>
                    <div style={{ display: "flex", gap: 8, marginBottom: 10 }}>
                      <select className="select" value={tutorLang} onChange={(e) => setTutorLang(e.target.value as ExplanationLanguage)}>
                        <option value="english">English</option>
                        <option value="hinglish">Hinglish</option>
                        <option value="hindi">Hindi</option>
                      </select>
                      <button className="btn btn-primary" disabled={busy}>Ask Tutor</button>
                    </div>
                  </form>
                  {tutorResp && (
                    <div className="card" style={{ background: "var(--bg-elevated)" }}>
                      <p>{tutorResp.answer}</p>
                      {tutorResp.safe_example && <pre className="code-block">{tutorResp.safe_example}</pre>}
                    </div>
                  )}
                </div>
              </div>

              <div className="card">
                <div className="card-title">
                  <span>{activeModule ? activeModule.title : "Select a Learning Module"}</span>
                  {activeModule && (
                    <button className="btn" onClick={() => setAcademyTechMode((v) => !v)}>
                      {academyTechMode ? "Switch to Simple Mode" : "Switch to Technical Mode"}
                    </button>
                  )}
                </div>
                {activeModule ? (
                  <>
                    <p>{activeModule.introduction}</p>
                    <div className="card" style={{ background: "var(--bg-elevated)", marginBottom: 12 }}>
                      <strong>{academyTechMode ? "Technical Explanation" : "Simple Explanation"}</strong>
                      <p>{academyTechMode ? activeModule.technical_explanation : activeModule.simple_explanation}</p>
                    </div>
                    <strong>Architecture Diagram (Mermaid)</strong>
                    <pre className="code-block" style={{ marginBottom: 12 }}>{activeModule.diagram_mermaid}</pre>
                    <strong>Safe Practical Example</strong>
                    <p>{activeModule.practical_example}</p>
                    <strong>Quiz</strong>
                    {activeModule.quiz.map((q) => (
                      <div key={q.id} style={{ marginBottom: 12 }}>
                        <div style={{ fontWeight: 500, marginBottom: 6 }}>{q.prompt}</div>
                        {q.options.map((opt, idx) => (
                          <label key={idx} style={{ display: "block", fontSize: 13, marginBottom: 4 }}>
                            <input
                              type="radio"
                              name={`quiz-${q.id}`}
                              checked={quizAnswers[q.id] === idx}
                              onChange={() => setQuizAnswers((a) => ({ ...a, [q.id]: idx }))}
                            />{" "}
                            {opt}
                          </label>
                        ))}
                      </div>
                    ))}
                    <button className="btn btn-green" onClick={handleSubmitQuiz}>Submit Quiz &amp; Save Progress</button>
                    {quizResult && (
                      <div style={{ marginTop: 12 }} className="pill pill-resolved">
                        Score: {quizResult.score_pct}% ({quizResult.correct_count}/{quizResult.total_questions})
                      </div>
                    )}
                  </>
                ) : (
                  <div style={{ color: "var(--text-muted)" }}>Choose any of the 10 cybersecurity modules on the left to start learning.</div>
                )}
              </div>
            </div>
          )}

          {screen === "reports" && (
            <div className="card">
              <div className="card-title"><span>Professional Report Generator (Secrets Redacted)</span></div>
              <form onSubmit={handleGenerateReport} style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "end", marginBottom: 16 }}>
                <div className="field" style={{ flex: 1, minWidth: 200 }}>
                  <label>Report Title</label>
                  <input className="input" value={reportTitle} onChange={(e) => setReportTitle(e.target.value)} placeholder="Optional custom title" />
                </div>
                <div className="field">
                  <label>Style</label>
                  <select className="select" value={reportStyle} onChange={(e) => setReportStyle(e.target.value as ReportStyle)}>
                    <option value="executive">Executive Report</option>
                    <option value="technical">Technical Report</option>
                  </select>
                </div>
                <div className="field">
                  <label>Format</label>
                  <select className="select" value={reportFormat} onChange={(e) => setReportFormat(e.target.value as ReportFormat)}>
                    <option value="pdf">PDF</option>
                    <option value="html">HTML</option>
                    <option value="json">JSON</option>
                    <option value="sarif">SARIF 2.1.0</option>
                  </select>
                </div>
                <button className="btn btn-primary" style={{ marginBottom: 12 }} disabled={busy || !selectedProjectId}>Generate Report</button>
              </form>

              <div className="table-wrap">
                <table>
                  <thead><tr><th>Title</th><th>Style</th><th>Format</th><th>Created</th><th>Action</th></tr></thead>
                  <tbody>
                    {reports.map((r) => (
                      <tr key={r.id}>
                        <td>{r.title}</td>
                        <td>{r.style}</td>
                        <td><span className="pill pill-info">{r.format}</span></td>
                        <td className="mono">{r.created_at.slice(0, 19)}</td>
                        <td><button className="btn btn-green" onClick={() => void api.downloadReport(r)}>Download</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {screen === "scope" && (
            <div className="grid-2">
              <div className="card">
                <div className="card-title"><span>Authorization &amp; Scope Guardian</span></div>
                <form onSubmit={handleCreateScope}>
                  <div className="field"><label>Authorized By</label><input className="input" value={scopeAuthBy} onChange={(e) => setScopeAuthBy(e.target.value)} required /></div>
                  <div className="field"><label>Asset Owner Contact</label><input className="input" value={scopeOwner} onChange={(e) => setScopeOwner(e.target.value)} required /></div>
                  <div className="field"><label>Authorization Reference</label><input className="input" value={scopeRef} onChange={(e) => setScopeRef(e.target.value)} placeholder="AUTH-2026-001" required /></div>
                  <div className="field"><label>Approved Scope (comma-separated hosts/paths)</label><input className="input" value={scopeTargets} onChange={(e) => setScopeTargets(e.target.value)} placeholder="app.internal.local, C:\repos\demo" required /></div>
                  <div className="field"><label>Excluded Assets</label><input className="input" value={scopeExclusions} onChange={(e) => setScopeExclusions(e.target.value)} placeholder="prod-db.internal.local" /></div>
                  <div className="field"><label>Operating Mode</label>
                    <select className="select" value={scopeMode} onChange={(e) => setScopeMode(e.target.value as OperatingMode)}>
                      <option value="read_only">Read-Only (Default)</option>
                      <option value="training_lab">Isolated Training Lab</option>
                      <option value="authorized_assessment">Authorized Assessment</option>
                    </select>
                  </div>
                  <div className="field"><label>Expires In (Days)</label><input className="input" type="number" min={1} max={365} value={scopeDays} onChange={(e) => setScopeDays(Number(e.target.value))} /></div>
                  <div className="field"><label>Rules of Engagement</label><textarea className="textarea" value={scopeRoe} onChange={(e) => setScopeRoe(e.target.value)} required /></div>
                  <button className="btn btn-primary" disabled={busy || !selectedProjectId}>Register Scope Authorization</button>
                </form>
              </div>

              <div className="card">
                <div className="card-title"><span>Centralized Scope Validator &amp; Active Policies</span></div>
                <div style={{ display: "flex", gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
                  <input className="input" style={{ flex: 1 }} placeholder="Target host or path..." value={valTarget} onChange={(e) => setValTarget(e.target.value)} />
                  <input className="input" style={{ width: 150 }} value={valActivity} onChange={(e) => setValActivity(e.target.value)} />
                  <button className="btn btn-primary" onClick={handleValidateScope}>Validate</button>
                </div>
                {valResult && (
                  <div className={`pill ${valResult.allowed ? "pill-resolved" : "pill-critical"}`} style={{ marginBottom: 12 }}>
                    {valResult.allowed ? "ALLOWED" : "DENIED"}: {valResult.reason}
                  </div>
                )}
                {scopes.map((s) => (
                  <div key={s.id} style={{ padding: 10, border: "1px solid var(--border-subtle)", borderRadius: 4, marginBottom: 8 }}>
                    <div style={{ display: "flex", justifyContent: "space-between" }}>
                      <strong>{s.authorization_reference} ({s.operating_mode})</strong>
                      <span className={`pill ${s.revoked ? "pill-critical" : "pill-resolved"}`}>{s.revoked ? "Revoked" : "Active"}</span>
                    </div>
                    <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>Scope: {s.approved_scope.join(", ")} | Expires: {s.expires_at.slice(0, 10)}</div>
                    {!s.revoked && <button className="btn btn-danger" style={{ marginTop: 6 }} onClick={() => api.revokeScope(s.id).then(() => loadWorkspace())}>Revoke</button>}
                  </div>
                ))}
              </div>
            </div>
          )}

          {screen === "settings" && (
            <div className="grid-2">
              <div className="card">
                <div className="card-title"><span>Profile &amp; Platform Governance</span></div>
                <p><strong>User:</strong> {user.display_name} ({user.username})</p>
                <p><strong>Role:</strong> {user.role}</p>
                <p><strong>Theme:</strong> {theme}</p>
                <p><strong>Default Operating Mode:</strong> Read-Only &amp; Non-Invasive</p>
                <p><strong>External AI Upload Consent:</strong> Disabled by default (opt-in per action)</p>
                <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 12, fontSize: 12.5, color: "var(--text-secondary)" }}>
                  <strong>Upstream Attribution:</strong> AegisLab incorporates and extends{" "}
                  <code>BitterSecurity/Decepticon</code> under the Apache License 2.0.
                </div>
              </div>

              <div className="card">
                <div className="card-title"><span>Security Audit Log</span></div>
                <div style={{ maxHeight: 340, overflowY: "auto" }}>
                  {auditLog.map((entry, idx) => (
                    <div key={idx} style={{ fontSize: 12.5, padding: "6px 0", borderBottom: "1px solid var(--border-subtle)" }}>
                      <strong className="mono">{String(entry.action)}</strong> by {String(entry.actor)} — {String(entry.detail)}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </main>
      </div>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} commands={paletteCommands} />
    </div>
  );
}
