import { useState } from "react";
import { DEMO_FINDINGS, type DemoFinding } from "../data/demoWorkspace";

type DemoTab =
  | "overview"
  | "repoguard"
  | "scope"
  | "ai_analysis"
  | "findings"
  | "evidence"
  | "remediation"
  | "blue_team"
  | "cve"
  | "reports";

const TABS: Array<{ id: DemoTab; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "repoguard", label: "RepoGuard" },
  { id: "scope", label: "Scope" },
  { id: "ai_analysis", label: "AI Analysis" },
  { id: "findings", label: "Findings" },
  { id: "evidence", label: "Evidence" },
  { id: "remediation", label: "Remediation" },
  { id: "blue_team", label: "Blue Team" },
  { id: "cve", label: "CVE Intelligence" },
  { id: "reports", label: "Reports" },
];

export function InteractiveDemoWorkspace({ onEnterWorkspace }: { onEnterWorkspace: () => void }) {
  const [tab, setTab] = useState<DemoTab>("overview");
  const [selectedId, setSelectedId] = useState<string>(DEMO_FINDINGS[0].id);
  const [findingFilter, setFindingFilter] = useState<string>("all");
  const [aiLevel, setAiLevel] = useState<"beginner" | "intermediate" | "advanced">("beginner");
  const [aiLang, setAiLang] = useState<"english" | "hinglish" | "hindi">("english");
  const [demoDecisions, setDemoDecisions] = useState<Record<string, "pending" | "accepted" | "rejected">>({});
  const [reportKind, setReportKind] = useState<"executive" | "technical">("technical");
  const [selectedCve, setSelectedCve] = useState<"CVE-2020-14343" | "CVE-2023-30861" | "CVE-2021-44228">(
    "CVE-2020-14343"
  );

  const selected: DemoFinding =
    DEMO_FINDINGS.find((f) => f.id === selectedId) ?? DEMO_FINDINGS[0];

  const resolvedCount = DEMO_FINDINGS.filter(
    (f) => f.status === "resolved" || demoDecisions[f.id] === "accepted"
  ).length;

  const filteredFindings = DEMO_FINDINGS.filter((f) => {
    const isResolved = f.status === "resolved" || demoDecisions[f.id] === "accepted";
    if (findingFilter === "resolved") return isResolved;
    if (findingFilter === "unresolved") return !isResolved;
    if (["critical", "high", "medium", "low"].includes(findingFilter)) {
      return f.severity === findingFilter;
    }
    return true;
  });

  const currentDecision = demoDecisions[selected.id] ?? "pending";

  const cveRecords = {
    "CVE-2020-14343": {
      id: "CVE-2020-14343",
      cvss: "9.8",
      severity: "critical",
      cwe: "CWE-502",
      summary: "PyYAML prior to 5.4 allows arbitrary code execution via FullLoader when parsing untrusted YAML.",
      confirmed: true,
      matchDetail: "Matched in demo manifest requirements.txt (PyYAML==5.3.1)",
      fix: "Upgrade PyYAML to >=5.4 and enforce yaml.safe_load().",
    },
    "CVE-2023-30861": {
      id: "CVE-2023-30861",
      cvss: "7.5",
      severity: "high",
      cwe: "CWE-539",
      summary: "Flask prior to 2.3.2 may omit Vary: Cookie headers under specific session refresh configurations.",
      confirmed: false,
      matchDetail: "Synthetic advisory preview only — not present in demo project dependencies.",
      fix: "Upgrade Flask to >=2.3.2 and review reverse-proxy caching rules.",
    },
    "CVE-2021-44228": {
      id: "CVE-2021-44228",
      cvss: "10.0",
      severity: "critical",
      cwe: "CWE-917",
      summary: "Apache Log4j2 JNDI lookup feature failed to restrict untrusted LDAP/JNDI resolution.",
      confirmed: false,
      matchDetail: "Synthetic advisory preview only — no Java/Log4j manifest detected in demo repository.",
      fix: "Upgrade Log4j2 to >=2.17.1 or disable JNDI message lookups.",
    },
  }[selectedCve];

  return (
    <div className="workbench-frame" data-testid="interactive-demo-workspace">
      <div className="terminal-bar">
        <span>
          <span className="pill pill-info" style={{ marginRight: 8 }}>DEMONSTRATION DATA</span>
          Project: <strong style={{ color: "var(--text-primary)" }}>acme-ledger-api</strong> · Read-Only Sandbox Simulation
        </span>
        <button className="btn btn-primary" style={{ padding: "5px 10px", fontSize: 12 }} onClick={onEnterWorkspace}>
          Open Live Workbench →
        </button>
      </div>

      <div className="workbench-tabs" role="tablist" aria-label="Interactive product preview tabs">
        {TABS.map((item) => (
          <button
            key={item.id}
            role="tab"
            aria-selected={tab === item.id}
            className={`workbench-tab ${tab === item.id ? "active" : ""}`}
            onClick={() => setTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div className="workbench-body">
        {tab === "overview" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
            <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 12, alignItems: "center" }}>
              <div>
                <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>ASSESSMENT STATUS · SYNTHETIC DEMO</div>
                <div style={{ fontSize: 18, fontWeight: 600 }}>acme-ledger-api — Posture: Attention Required</div>
              </div>
              <span className="pill pill-medium">
                {resolvedCount}/{DEMO_FINDINGS.length} Resolved in Demo
              </span>
            </div>

            <div className="grid-cards">
              <div className="panel"><div className="metric-label">Total Findings</div><div className="metric-value">{DEMO_FINDINGS.length}</div></div>
              <div className="panel"><div className="metric-label">Critical</div><div className="metric-value" style={{ color: "var(--sev-critical)" }}>2</div></div>
              <div className="panel"><div className="metric-label">High</div><div className="metric-value" style={{ color: "var(--sev-high)" }}>2</div></div>
              <div className="panel"><div className="metric-label">Medium / Low</div><div className="metric-value" style={{ color: "var(--sev-medium)" }}>2</div></div>
            </div>

            <div className="editorial-grid-2">
              <div className="panel">
                <div style={{ fontWeight: 600, marginBottom: 10, fontSize: 13.5 }}>Risk Classification</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 13 }}>
                  <div style={{ display: "flex", justifyContent: "space-between" }}><span>Injection &amp; Command Execution (CWE-89, CWE-78)</span><span className="pill pill-critical">Critical</span></div>
                  <div style={{ display: "flex", justifyContent: "space-between" }}><span>DOM XSS &amp; Vulnerable Dependencies</span><span className="pill pill-high">High</span></div>
                  <div style={{ display: "flex", justifyContent: "space-between" }}><span>Weak Hashing &amp; Bounded Buffer Checks</span><span className="pill pill-medium">Medium/Low</span></div>
                </div>
              </div>
              <div className="panel">
                <div style={{ fontWeight: 600, marginBottom: 10, fontSize: 13.5 }}>Recent Activity (Simulated)</div>
                <div className="mono" style={{ fontSize: 12, color: "var(--text-secondary)", display: "flex", flexDirection: "column", gap: 6 }}>
                  <div>09:12:04 · RepoGuard read-only scan completed (18 files)</div>
                  <div>09:12:18 · Scope verified under DEMO-LAB-001 (read_only)</div>
                  <div>09:13:02 · AI Explainer generated Beginner/Hinglish brief</div>
                  <div>09:14:40 · Remediation CWE-328 marked resolved</div>
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "repoguard" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
              <div style={{ fontSize: 13.5 }}>
                <strong>Read-Only Static &amp; SCA Sweep</strong> · 18 files scanned · Python AST + Multi-Lang Rules + Manifest Parser
              </div>
              <span className="pill pill-resolved">Analysis Progress: 100%</span>
            </div>
            <div style={{ height: 6, background: "var(--bg-elevated)", borderRadius: 3, overflow: "hidden" }}>
              <div style={{ width: "100%", height: "100%", background: "var(--accent)" }} />
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>File</th><th>Line</th><th>Category</th><th>Severity</th><th>Confidence</th></tr>
                </thead>
                <tbody>
                  {DEMO_FINDINGS.map((f) => (
                    <tr key={f.id} style={{ cursor: "pointer" }} onClick={() => { setSelectedId(f.id); setTab("evidence"); }}>
                      <td className="mono">{f.file}</td>
                      <td className="mono">:{f.line}</td>
                      <td>{f.category} ({f.cwe})</td>
                      <td><span className={`pill pill-${f.severity}`}>{f.severity}</span></td>
                      <td className="mono">{f.confidence}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "scope" && (
          <div className="editorial-grid-2">
            <div className="panel">
              <div className="section-eyebrow">Scope Guardian · Fail-Closed</div>
              <p style={{ fontSize: 13.5, color: "var(--text-secondary)" }}>
                Assessments require explicit authorization, ownership metadata, approved scope, exclusions, and expiration. Default mode is read-only.
              </p>
              <pre className="code-block">{`authorization_ref : DEMO-LAB-001
authorized_by     : Engineering Security Lead
operating_mode    : read_only (non-invasive)
approved_scope    : ./acme-ledger-api
excluded_assets   : prod-payments-db.internal
approved_actions  : static_analysis, dependency_audit, log_review
expires_at        : 2027-01-30T00:00:00Z`}</pre>
            </div>
            <div className="panel">
              <div className="section-eyebrow">Policy Enforcement Checks</div>
              <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13 }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}><span>Target `./acme-ledger-api` (static_analysis)</span><span className="pill pill-resolved">ALLOWED</span></div>
                <div style={{ display: "flex", justifyContent: "space-between" }}><span>Target `prod-payments-db.internal`</span><span className="pill pill-critical">DENIED (EXCLUDED)</span></div>
                <div style={{ display: "flex", justifyContent: "space-between" }}><span>Activity `exploitation`</span><span className="pill pill-critical">BLOCKED BY POLICY</span></div>
                <div style={{ display: "flex", justifyContent: "space-between" }}><span>External AI Source Upload</span><span className="pill pill-info">OPT-IN CONSENT REQUIRED</span></div>
              </div>
            </div>
          </div>
        )}

        {tab === "ai_analysis" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
              <div>
                <span className={`pill pill-${selected.severity}`} style={{ marginRight: 8 }}>{selected.severity}</span>
                <strong>{selected.title}</strong>
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {(["beginner", "intermediate", "advanced"] as const).map((lvl) => (
                  <button key={lvl} className={`btn ${aiLevel === lvl ? "btn-primary" : ""}`} style={{ padding: "5px 10px", fontSize: 12 }} onClick={() => setAiLevel(lvl)}>
                    {lvl}
                  </button>
                ))}
                {(["english", "hinglish", "hindi"] as const).map((lng) => (
                  <button key={lng} className={`btn ${aiLang === lng ? "btn-primary" : ""}`} style={{ padding: "5px 10px", fontSize: 12 }} onClick={() => setAiLang(lng)}>
                    {lng}
                  </button>
                ))}
              </div>
            </div>
            <div className="panel">
              <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 6 }} className="mono">
                LEVEL: {aiLevel.toUpperCase()} · LANGUAGE: {aiLang.toUpperCase()} · GROUNDED IN CONFIRMED EVIDENCE
              </div>
              <p style={{ margin: "0 0 12px", fontSize: 14 }}>{selected.explanations[aiLevel][aiLang]}</p>
              <div className="editorial-grid-3">
                <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 10 }}>
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>Description</div>
                  <div style={{ fontSize: 13 }}>{selected.description}</div>
                </div>
                <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 10 }}>
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>Root Cause</div>
                  <div style={{ fontSize: 13 }}>{selected.rootCause}</div>
                </div>
                <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 10 }}>
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>Potential Impact</div>
                  <div style={{ fontSize: 13 }}>{selected.impact}</div>
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "findings" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {["all", "critical", "high", "medium", "low", "resolved", "unresolved"].map((flt) => (
                <button
                  key={flt}
                  className={`btn ${findingFilter === flt ? "btn-primary" : ""}`}
                  style={{ padding: "5px 10px", fontSize: 12, textTransform: "capitalize" }}
                  onClick={() => setFindingFilter(flt)}
                >
                  {flt}
                </button>
              ))}
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>ID</th><th>Severity</th><th>Title</th><th>Location</th><th>Status</th><th>Inspect</th></tr>
                </thead>
                <tbody>
                  {filteredFindings.map((f) => {
                    const isRes = f.status === "resolved" || demoDecisions[f.id] === "accepted";
                    return (
                      <tr key={f.id}>
                        <td className="mono">{f.id}</td>
                        <td><span className={`pill pill-${f.severity}`}>{f.severity}</span></td>
                        <td>{f.title}</td>
                        <td className="mono">{f.file}:{f.line}</td>
                        <td><span className={`pill ${isRes ? "pill-resolved" : "pill-info"}`}>{isRes ? "resolved" : "unresolved"}</span></td>
                        <td>
                          <button className="btn" style={{ padding: "4px 9px", fontSize: 12 }} onClick={() => { setSelectedId(f.id); setTab("evidence"); }}>
                            Evidence
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "evidence" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
              <div>
                <span className={`pill pill-${selected.severity}`} style={{ marginRight: 8 }}>{selected.severity}</span>
                <strong>{selected.title}</strong>
              </div>
              <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                {selected.file}:{selected.line} · {selected.scanner}
              </span>
            </div>
            <pre className="code-block">{`// Synthetic demonstration evidence (${selected.file}:${selected.line})\n${selected.snippet}`}</pre>
            <div className="editorial-grid-2">
              <div className="panel">
                <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 6 }}>Confirmed Observation</div>
                <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>{selected.description}</div>
              </div>
              <div className="panel">
                <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 6 }}>References</div>
                <div className="mono" style={{ fontSize: 12, color: "var(--accent-hover)" }}>
                  {selected.references.map((r) => <div key={r}>{r}</div>)}
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === "remediation" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
              <div>
                <strong>{selected.title}</strong>
                <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{selected.remediation.explanation}</div>
              </div>
              <span className={`pill ${currentDecision === "accepted" ? "pill-resolved" : currentDecision === "rejected" ? "pill-critical" : "pill-medium"}`}>
                Demo Status: {currentDecision}
              </span>
            </div>
            <div className="editorial-grid-2">
              <div>
                <div className="mono" style={{ fontSize: 11.5, color: "var(--sev-critical)", marginBottom: 6 }}>BEFORE (VULNERABLE)</div>
                <pre className="code-block">{selected.remediation.before}</pre>
              </div>
              <div>
                <div className="mono" style={{ fontSize: 11.5, color: "var(--sev-resolved)", marginBottom: 6 }}>AFTER (PROPOSED FIX)</div>
                <pre className="code-block">{selected.remediation.after}</pre>
              </div>
            </div>
            <div>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 6 }}>SUGGESTED REGRESSION TEST</div>
              <pre className="code-block">{selected.remediation.regressionTest}</pre>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
              <button
                className="btn btn-green"
                onClick={() => setDemoDecisions((d) => ({ ...d, [selected.id]: "accepted" }))}
              >
                Approve Fix (Demo State Only)
              </button>
              <button
                className="btn btn-danger"
                onClick={() => setDemoDecisions((d) => ({ ...d, [selected.id]: "rejected" }))}
              >
                Reject Proposal
              </button>
              <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
                Changes simulation state only — never commits or edits repository files.
              </span>
            </div>
          </div>
        )}

        {tab === "blue_team" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Timestamp (UTC)</th><th>Source</th><th>Severity</th><th>Classification</th><th>Suggested Defensive Action</th></tr>
                </thead>
                <tbody>
                  <tr>
                    <td className="mono">2026-12-30T09:14:15Z</td>
                    <td className="mono">auth-gateway</td>
                    <td><span className="pill pill-high">high</span></td>
                    <td>Repeated Failed Auth Probe</td>
                    <td>Review IP reputation and verify MFA + rate-limiting (non-destructive)</td>
                  </tr>
                  <tr>
                    <td className="mono">2026-12-30T09:15:40Z</td>
                    <td className="mono">web-waf</td>
                    <td><span className="pill pill-critical">critical</span></td>
                    <td>SQL Injection Probe Pattern</td>
                    <td>Audit `/api/items` parameterization in RepoGuard AI</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <pre className="code-block">{`# Generated Sigma Rule Recommendation (Demo)
title: AegisLab - SQL Injection Probe Pattern
status: experimental
logsource:
  product: application
  service: web-waf
detection:
  selection:
    message|contains: UNION SELECT
  condition: selection
level: critical`}</pre>
          </div>
        )}

        {tab === "cve" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {(["CVE-2020-14343", "CVE-2023-30861", "CVE-2021-44228"] as const).map((id) => (
                <button key={id} className={`btn ${selectedCve === id ? "btn-primary" : ""}`} style={{ padding: "5px 10px", fontSize: 12 }} onClick={() => setSelectedCve(id)}>
                  {id}
                </button>
              ))}
            </div>
            <div className="panel">
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
                <strong className="mono">{cveRecords.id}</strong>
                <span className={`pill pill-${cveRecords.severity}`}>CVSS {cveRecords.cvss}</span>
                <span className="pill pill-info">{cveRecords.cwe}</span>
                <span className={`pill ${cveRecords.confirmed ? "pill-critical" : "pill-resolved"}`}>
                  {cveRecords.confirmed ? "Demo Dependency Match" : "External Demo Advisory Only"}
                </span>
              </div>
              <p style={{ fontSize: 13.5, margin: "0 0 8px" }}>{cveRecords.summary}</p>
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)", marginBottom: 6 }}>
                <strong>Applicability:</strong> {cveRecords.matchDetail}
              </div>
              <div style={{ fontSize: 12.5, color: "var(--sev-resolved)" }}>
                <strong>Remediation:</strong> {cveRecords.fix}
              </div>
            </div>
          </div>
        )}

        {tab === "reports" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
              <div style={{ display: "flex", gap: 8 }}>
                <button className={`btn ${reportKind === "executive" ? "btn-primary" : ""}`} onClick={() => setReportKind("executive")}>
                  Executive Summary
                </button>
                <button className={`btn ${reportKind === "technical" ? "btn-primary" : ""}`} onClick={() => setReportKind("technical")}>
                  Technical Report
                </button>
              </div>
              <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                PDF · HTML · JSON · SARIF 2.1.0 · Secrets Auto-Redacted
              </span>
            </div>
            <pre className="code-block">
              {reportKind === "executive"
                ? `# AegisLab Executive Summary (Demonstration Data)
Project: acme-ledger-api | Mode: read_only
Findings: 6 total (2 Critical, 2 High, 1 Medium, 1 Low) | Resolved: ${resolvedCount}

Key Priorities:
1. Eliminate dynamic SQL string formatting in services/ledger/queries.py (CWE-89).
2. Remove shell=True from diagnostic ping command in services/diagnostics/netcheck.py (CWE-78).
3. Upgrade PyYAML 5.3.1 -> >=6.0.2 and replace innerHTML with textContent.`
                : `# AegisLab Technical Security Report (Demonstration Data)
Methodology: repoguard-static-v1 | Scope: DEMO-LAB-001

[CRITICAL] CWE-89 — services/ledger/queries.py:42
  Evidence : cursor.execute(f"SELECT id, balance FROM accounts WHERE owner = '{username}'")
  Fix      : cursor.execute("SELECT id, balance FROM accounts WHERE owner = ?", (username,))
  Status   : ${demoDecisions["AGL-DEMO-01"] ?? "open"}

[CRITICAL] CWE-78 — services/diagnostics/netcheck.py:19
  Evidence : subprocess.run(f"ping -c 1 {target_host}", shell=True, check=False)
  Fix      : Validate IP via ipaddress.ip_address() and pass argv array with shell=False.`}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
