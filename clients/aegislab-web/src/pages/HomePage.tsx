import { useState } from "react";
import { motion } from "motion/react";
import {
  ArrowRight,
  ArrowUpRight,
  ChevronDown,
  Menu,
  X,
} from "lucide-react";
import { AegisLogo } from "../components/AegisLogo";
import { GuidedTourSection } from "../components/GuidedTourSection";
import { InteractiveDemoWorkspace } from "../components/InteractiveDemoWorkspace";
import { DEMO_FINDINGS, FAQ_ITEMS } from "../data/demoWorkspace";

const REPOGUARD_SAMPLES: Record<string, { file: string; rule: string; code: string; summary: string }> = {
  Python: {
    file: "services/ledger/queries.py",
    rule: "CWE-89 · AST Dynamic Query",
    code: 'def fetch_account(cursor, username):\n    query = f"SELECT id, balance FROM accounts WHERE owner = \'{username}\'"\n    return cursor.execute(query).fetchall()',
    summary: "AST inspection catches f-string / + / % SQL formatting, shell=True, pickle, yaml.load, and verify=False.",
  },
  "JavaScript / TS": {
    file: "web/components/CommentCard.tsx",
    rule: "CWE-79 · DOM XSS Sink",
    code: "export function renderComment(el: HTMLElement, body: string) {\n  el.innerHTML = body;\n}",
    summary: "Detects DOM sinks (innerHTML, dangerouslySetInnerHTML), eval/new Function, child_process.exec, and npm advisories.",
  },
  Java: {
    file: "src/main/java/SessionLoader.java",
    rule: "CWE-502 · Unsafe Deserialization",
    code: "ObjectInputStream in = new ObjectInputStream(socket.getInputStream());\nObject payload = in.readObject();",
    summary: "Flags ObjectInputStream deserialization, Runtime.exec command risks, and dynamic JDBC query strings.",
  },
  "C / C++": {
    file: "native/parser/frame.c",
    rule: "CWE-120 · Unbounded Copy",
    code: "void copy_label(char *dst, const char *src) {\n  strcpy(dst, src);\n}",
    summary: "Identifies unbounded buffer operations (strcpy, gets, sprintf) and shell command invocation.",
  },
  PHP: {
    file: "api/legacy_search.php",
    rule: "CWE-89 · Query Concatenation",
    code: '$res = mysqli_query($conn, "SELECT * FROM users WHERE q=" . $_GET["q"]);',
    summary: "Detects dynamic SQL queries, shell_exec/passthru sinks, eval(), and unsafe unserialize() calls.",
  },
  Go: {
    file: "internal/auth/token.go",
    rule: "CWE-328 · Weak RNG / Digest",
    code: 'import "math/rand"\nfunc nextToken() int { return rand.Int() }',
    summary: "Identifies non-cryptographic math/rand usage in security contexts, SQL query concat, and go.mod parsing.",
  },
};

const DOC_TOPICS: Record<string, { title: string; body: string }> = {
  documentation: {
    title: "AegisLab Documentation",
    body: "AegisLab organizes defensive workflows into 11 integrated modules: Command Center, RepoGuard AI, AI Explainer, Smart Remediation Assistant, Blue Team Intelligence, Security Knowledge Graph, CVE Intelligence, Security Learning Academy, Authorization & Scope Guardian, Report Generator, and Security History. Read docs/AEGISLAB_ARCHITECTURE.md and docs/FEATURES.md in the repository for full technical specifications.",
  },
  installation: {
    title: "Installation (Local Python + Vite)",
    body: "1. uv sync --dev --extra mcp\n2. npm ci && npm run build --workspace=@aegislab/web\n3. uv run aegislab serve --host 127.0.0.1 --port 8740\n\nOpen http://127.0.0.1:8740 to view the product homepage or enter the interactive workbench.",
  },
  roadmap: {
    title: "AegisLab Roadmap",
    body: "Delivered in 0.1.0: Local SQLite workbench store, RepoGuard AI (8 languages + SCA + SARIF), 3x3 AI Explainer, Human-in-the-loop Remediation ledger, Blue Team log correlation + Sigma export, Knowledge Graph, CVE lookup, 10-track Learning Academy, Scope Guardian, PDF/HTML/JSON/SARIF reporting, and Audit History Comparison.\n\nNext milestones: PostgreSQL adapter parity, live Neo4j sync, and expanded interactive lab exercises.",
  },
  security: {
    title: "Security & Privacy Policy",
    body: "Default operating mode is read-only and non-invasive. Repository source code is never uploaded to external AI providers without explicit user consent. Detected secrets are redacted prior to persistence, prompt wrapping, audit logs, and exported reports. Remediation proposals always require explicit human approval.",
  },
};

export function HomePage({
  onEnterWorkspace,
  onSignIn,
}: {
  onEnterWorkspace: () => void;
  onSignIn: () => void;
}) {
  const [mobileMenu, setMobileMenu] = useState(false);
  const [repoLang, setRepoLang] = useState<string>("Python");
  const [copilotLevel, setCopilotLevel] = useState<"beginner" | "intermediate" | "advanced">("beginner");
  const [copilotLang, setCopilotLang] = useState<"english" | "hinglish" | "hindi">("hinglish");
  const [academyAnswer, setAcademyAnswer] = useState<number | null>(null);
  const [openFaq, setOpenFaq] = useState<number | null>(0);
  const [docModal, setDocModal] = useState<keyof typeof DOC_TOPICS | null>(null);

  const sqliFinding = DEMO_FINDINGS[0];
  const langSample = REPOGUARD_SAMPLES[repoLang];

  return (
    <div>
      {/* SECTION A: NAVIGATION */}
      <header className="site-header">
        <nav className="site-nav" aria-label="Primary navigation">
          <a href="#top" className="site-brand">
            <AegisLogo size={24} />
            <span>AegisLab</span>
          </a>

          <div className="site-nav-links">
            <a href="#interactive-experience" className="site-nav-link">Product</a>
            <a href="#repoguard" className="site-nav-link">Capabilities</a>
            <a href="#intelligence" className="site-nav-link">Intelligence</a>
            <a href="#academy" className="site-nav-link">Learning</a>
            <button className="site-nav-link" onClick={() => setDocModal("documentation")}>Documentation</button>
          </div>

          <div className="site-nav-actions">
            <a
              href="https://github.com/prajapathitesh037-alt/AI-SEQURITY-CHECKER"
              target="_blank"
              rel="noreferrer"
              className="btn desktop-only"
              style={{ padding: "6px 11px", fontSize: 12.5 }}
            >
              GitHub <ArrowUpRight size={13} />
            </a>
            <button className="btn desktop-only" style={{ padding: "6px 11px", fontSize: 12.5 }} onClick={onSignIn}>
              Sign In
            </button>
            <button className="btn btn-primary" style={{ padding: "6px 12px", fontSize: 12.5 }} onClick={onEnterWorkspace}>
              Enter Workspace
            </button>
            <button
              className="btn mobile-menu-btn"
              style={{ padding: 6 }}
              onClick={() => setMobileMenu((m) => !m)}
              aria-label="Toggle menu"
            >
              {mobileMenu ? <X size={17} /> : <Menu size={17} />}
            </button>
          </div>
        </nav>

        {mobileMenu && (
          <div style={{ padding: "12px 24px 18px", borderTop: "1px solid var(--border-subtle)", display: "flex", flexDirection: "column", gap: 10 }}>
            <a href="#interactive-experience" className="site-nav-link" onClick={() => setMobileMenu(false)}>Product</a>
            <a href="#repoguard" className="site-nav-link" onClick={() => setMobileMenu(false)}>Capabilities</a>
            <a href="#intelligence" className="site-nav-link" onClick={() => setMobileMenu(false)}>Intelligence</a>
            <a href="#academy" className="site-nav-link" onClick={() => setMobileMenu(false)}>Learning</a>
            <button className="site-nav-link" style={{ textAlign: "left" }} onClick={() => { setDocModal("documentation"); setMobileMenu(false); }}>Documentation</button>
            <div style={{ display: "flex", gap: 8, paddingTop: 6 }}>
              <button className="btn" onClick={onSignIn}>Sign In</button>
              <a href="https://github.com/prajapathitesh037-alt/AI-SEQURITY-CHECKER" target="_blank" rel="noreferrer" className="btn">GitHub ↗</a>
            </div>
          </div>
        )}
      </header>

      {/* SECTION B: HERO EXPERIENCE */}
      <section className="hero-section" id="top">
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.35 }}
        >
          <div className="section-eyebrow">AegisLab Security Workbench · Tagline: Security Intelligence. Under Your Control.</div>
          <h1 className="hero-title">
            Security intelligence.
            <br />
            Under your command.
          </h1>
          <p className="hero-sub">
            A unified AI-powered security workbench to discover vulnerabilities, understand risk, strengthen applications and build safer software.
          </p>

          <div className="hero-ctas">
            <a href="#interactive-experience" className="btn btn-primary" style={{ padding: "10px 18px", fontSize: 14 }}>
              Explore the Experience <ArrowRight size={15} />
            </a>
            <a
              href="https://github.com/prajapathitesh037-alt/AI-SEQURITY-CHECKER"
              target="_blank"
              rel="noreferrer"
              className="btn"
              style={{ padding: "10px 18px", fontSize: 14 }}
            >
              View on GitHub <ArrowUpRight size={15} />
            </a>
          </div>
        </motion.div>

        <div className="hero-preview-shell">
          <div className="terminal-bar">
            <span>aegislab-workbench · repo: acme-ledger-api · mode: read_only (demonstration preview)</span>
            <span className="mono">Python · JS/TS · Java · C/C++ · PHP · Go</span>
          </div>
          <div className="editorial-grid-2" style={{ padding: 18 }}>
            <div>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 8 }}>
                STATIC ANALYSIS &amp; REMEDIATION PIPELINE
              </div>
              <pre className="code-block">{`$ aegislab scan ./acme-ledger-api --format summary
[ScopeGuardian] Policy DEMO-LAB-001 active · mode=read_only
[RepoGuard]     18 files scanned · 6 consolidated findings
  - [CRITICAL]  CWE-89  services/ledger/queries.py:42
  - [CRITICAL]  CWE-78  services/diagnostics/netcheck.py:19
  - [HIGH]      CWE-79  web/components/CommentCard.tsx:28
  - [HIGH]      CWE-502 requirements.txt (PyYAML==5.3.1)`}</pre>
            </div>
            <div>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 8 }}>
                EVENT TIMELINE &amp; HUMAN APPROVAL GATE
              </div>
              <div className="panel" style={{ padding: 14, display: "flex", flexDirection: "column", gap: 8, fontSize: 12.5 }}>
                <div style={{ display: "flex", justifyContent: "space-between" }}><span className="mono">09:12:04</span><span>RepoGuard AST + SCA pass completed</span><span className="pill pill-info">Verified</span></div>
                <div style={{ display: "flex", justifyContent: "space-between" }}><span className="mono">09:13:02</span><span>Explainer generated Beginner/Hinglish brief</span><span className="pill pill-info">Local</span></div>
                <div style={{ display: "flex", justifyContent: "space-between" }}><span className="mono">09:14:15</span><span>Blue Team correlated auth + WAF alerts</span><span className="pill pill-high">Sigma</span></div>
                <div style={{ display: "flex", justifyContent: "space-between" }}><span className="mono">09:15:00</span><span>Patch proposal awaiting reviewer sign-off</span><span className="pill pill-medium">HITL Gate</span></div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION C: INTERACTIVE PRODUCT EXPERIENCE */}
      <section className="site-section" id="interactive-experience">
        <div className="section-eyebrow">Interactive Product Experience · Demonstration Workspace</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 10px", letterSpacing: "-0.02em" }}>
          Explore the workbench before you launch.
        </h2>
        <p style={{ margin: "0 0 26px", color: "var(--text-secondary)", maxWidth: 680 }}>
          Switch tabs below to inspect how AegisLab connects static findings, scope policies, multilingual explanations, human-reviewed patches, Blue Team logs, CVE applicability, and reports using synthetic demonstration data.
        </p>
        <InteractiveDemoWorkspace onEnterWorkspace={onEnterWorkspace} />
      </section>

      {/* SECTION D: GUIDED PRODUCT TOUR */}
      <GuidedTourSection />

      {/* SECTION E: REPOGUARD AI */}
      <section className="site-section" id="repoguard">
        <div className="section-eyebrow">RepoGuard AI</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 10px", letterSpacing: "-0.02em" }}>
          Know what is hiding in your code.
        </h2>
        <p style={{ margin: "0 0 26px", color: "var(--text-secondary)", maxWidth: 680 }}>
          Read-only local source and dependency analysis across eight languages, with optional host-installed Semgrep and Gitleaks integration, fingerprint deduplication, and automatic secret redaction.
        </p>

        <div className="editorial-grid-2">
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
              {Object.keys(REPOGUARD_SAMPLES).map((lang) => (
                <button
                  key={lang}
                  className={`btn ${repoLang === lang ? "btn-primary" : ""}`}
                  style={{ padding: "6px 11px", fontSize: 12.5 }}
                  onClick={() => setRepoLang(lang)}
                >
                  {lang}
                </button>
              ))}
            </div>
            <div className="panel">
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
                <span className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>{langSample.file}</span>
                <span className="pill pill-high">{langSample.rule}</span>
              </div>
              <pre className="code-block">{langSample.code}</pre>
              <p style={{ margin: "12px 0 0", fontSize: 13, color: "var(--text-secondary)" }}>{langSample.summary}</p>
            </div>
          </div>

          <div className="panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ fontWeight: 600, fontSize: 14 }}>Analysis Capabilities</div>
            <div style={{ fontSize: 13.5, color: "var(--text-secondary)", display: "flex", flexDirection: "column", gap: 10 }}>
              <div><strong style={{ color: "var(--text-primary)" }}>Multi-Language Static Analysis:</strong> Python AST traversal plus deterministic static rules for JavaScript, TypeScript, Java, C, C++, PHP, and Go.</div>
              <div><strong style={{ color: "var(--text-primary)" }}>Optional External Scanners:</strong> Orchestrates host-installed Semgrep or Gitleaks in read-only SARIF mode and merges findings cleanly.</div>
              <div><strong style={{ color: "var(--text-primary)" }}>Dependency Manifest SCA:</strong> Parses <code>requirements.txt</code>, <code>package.json</code>, <code>go.mod</code>, and <code>composer.json</code>.</div>
              <div><strong style={{ color: "var(--text-primary)" }}>Secret Hygiene:</strong> Detects hardcoded keys and masks secret literals before persisting snippets or exporting reports.</div>
              <div><strong style={{ color: "var(--text-primary)" }}>Standards Export:</strong> Emits structured JSON and OASIS SARIF 2.1.0 for engineering workflows.</div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION F: AI SECURITY COPILOT */}
      <section className="site-section" id="copilot">
        <div className="section-eyebrow">AI Security Copilot</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 10px", letterSpacing: "-0.02em" }}>
          Security knowledge, without the learning curve.
        </h2>
        <p style={{ margin: "0 0 24px", color: "var(--text-secondary)", maxWidth: 680 }}>
          Every finding adapts to your experience level and preferred language—separating verified code evidence from theoretical considerations.
        </p>

        <div className="workbench-frame">
          <div className="terminal-bar" style={{ flexWrap: "wrap", gap: 8 }}>
            <div style={{ display: "flex", gap: 6 }}>
              {(["beginner", "intermediate", "advanced"] as const).map((lvl) => (
                <button key={lvl} className={`btn ${copilotLevel === lvl ? "btn-primary" : ""}`} style={{ padding: "4px 10px", fontSize: 12, textTransform: "uppercase" }} onClick={() => setCopilotLevel(lvl)}>
                  {lvl}
                </button>
              ))}
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              {(["english", "hinglish", "hindi"] as const).map((lng) => (
                <button key={lng} className={`btn ${copilotLang === lng ? "btn-primary" : ""}`} style={{ padding: "4px 10px", fontSize: 12, textTransform: "capitalize" }} onClick={() => setCopilotLang(lng)}>
                  {lng}
                </button>
              ))}
            </div>
          </div>
          <div className="workbench-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="panel" style={{ background: "var(--bg-elevated)" }}>
              <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 4 }}>DEVELOPER PROMPT (SYNTHETIC EXAMPLE)</div>
              <div style={{ fontSize: 13.5 }}>
                {copilotLang === "hinglish"
                  ? "Explain why CWE-89 in queries.py is dangerous and how parameterized queries fix it."
                  : copilotLang === "hindi"
                  ? "queries.py में CWE-89 जोखिम क्यों है और पैरामीटराइज्ड क्वेरी इसे कैसे ठीक करती है?"
                  : "Why was cursor.execute(...) flagged in queries.py and how do I fix it safely?"}
              </div>
            </div>
            <div className="panel">
              <div className="mono" style={{ fontSize: 11.5, color: "var(--accent)", marginBottom: 6 }}>
                AEGISLAB COPILOT · {copilotLevel.toUpperCase()} · {copilotLang.toUpperCase()}
              </div>
              <p style={{ margin: "0 0 10px", fontSize: 14 }}>{sqliFinding.explanations[copilotLevel][copilotLang]}</p>
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                <strong>Confirmed Evidence:</strong> <code>{sqliFinding.file}:{sqliFinding.line}</code> — <code>{sqliFinding.snippet}</code>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION G: SMART REMEDIATION */}
      <section className="site-section" id="remediation">
        <div className="section-eyebrow">Smart Remediation Assistant</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 10px", letterSpacing: "-0.02em" }}>
          Find the issue. Understand the fix.
        </h2>
        <p style={{ margin: "0 0 24px", color: "var(--text-secondary)", maxWidth: 680 }}>
          Side-by-side vulnerable and corrected implementations paired with regression tests and an immutable human decision audit trail.
        </p>

        <div className="editorial-grid-2">
          <div className="panel">
            <div className="mono" style={{ fontSize: 11.5, color: "var(--sev-critical)", marginBottom: 8 }}>VULNERABLE IMPLEMENTATION</div>
            <pre className="code-block">{sqliFinding.remediation.before}</pre>
            <div className="mono" style={{ fontSize: 11.5, color: "var(--sev-resolved)", margin: "14px 0 8px" }}>SUGGESTED SECURE IMPLEMENTATION</div>
            <pre className="code-block">{sqliFinding.remediation.after}</pre>
          </div>
          <div className="panel" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ fontWeight: 600, fontSize: 14 }}>Code Review &amp; Verification Guidance</div>
            <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>{sqliFinding.remediation.explanation}</p>
            <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>REGRESSION TEST RECOMMENDATION</div>
            <pre className="code-block">{sqliFinding.remediation.regressionTest}</pre>
            <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
              Human Approval Policy: AegisLab never auto-commits, pushes, or alters production environments.
            </div>
          </div>
        </div>
      </section>

      {/* SECTION H: BLUE TEAM INTELLIGENCE */}
      <section className="site-section" id="blueteam">
        <div className="section-eyebrow">Blue Team Intelligence</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 10px", letterSpacing: "-0.02em" }}>
          Defend with clarity.
        </h2>
        <p style={{ margin: "0 0 24px", color: "var(--text-secondary)", maxWidth: 680 }}>
          Import sanitized security logs to reconstruct event timelines, correlate multi-stage suspicious actors, classify alerts, and export portable Sigma rules—without destructive automated actions.
        </p>

        <div className="editorial-grid-2">
          <div className="panel">
            <div style={{ fontWeight: 600, marginBottom: 10, fontSize: 14 }}>Sample Event Investigation (Synthetic Telemetry)</div>
            <div className="mono" style={{ fontSize: 12, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ borderLeft: "2px solid var(--sev-high)", paddingLeft: 10 }}>
                <div>09:14:02Z · auth-gateway · 198.51.100.42</div>
                <div style={{ color: "var(--text-secondary)" }}>3x failed SSH logins within 13s (admin, root, deploy)</div>
              </div>
              <div style={{ borderLeft: "2px solid var(--sev-critical)", paddingLeft: 10 }}>
                <div>09:15:40Z · web-waf · 203.0.113.77</div>
                <div style={{ color: "var(--text-secondary)" }}>GET /api/items?q=' UNION SELECT ... flagged</div>
              </div>
              <div style={{ borderLeft: "2px solid var(--sev-critical)", paddingLeft: 10 }}>
                <div>09:16:10Z · endpoint-audit · svc-web</div>
                <div style={{ color: "var(--text-secondary)" }}>Unexpected /bin/sh -c subprocess observed</div>
              </div>
            </div>
          </div>
          <div className="panel">
            <div style={{ fontWeight: 600, marginBottom: 10, fontSize: 14 }}>Defensive Capabilities &amp; Sigma Output</div>
            <pre className="code-block">{`title: AegisLab - Authentication Failure Signal
status: experimental
logsource:
  product: application
  service: security-telemetry
detection:
  selection:
    message|contains: Failed password
  condition: selection
level: high`}</pre>
          </div>
        </div>
      </section>

      {/* SECTION I: SECURITY INTELLIGENCE */}
      <section className="site-section" id="intelligence">
        <div className="section-eyebrow">Security Intelligence</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 24px", letterSpacing: "-0.02em" }}>
          Connect advisories, architecture, and risk.
        </h2>

        <div className="editorial-grid-3">
          <div className="panel">
            <div className="mono" style={{ fontSize: 11.5, color: "var(--accent)", marginBottom: 8 }}>01 · CVE INTELLIGENCE</div>
            <h3 style={{ margin: "0 0 8px", fontSize: 17 }}>Affected-Version Correlation</h3>
            <p style={{ margin: "0 0 12px", fontSize: 13.5, color: "var(--text-secondary)" }}>
              Queries NVD, OSV, and EPSS via cached lookups and distinguishes general external advisories from CVEs confirmed in your project manifests.
            </p>
            <pre className="code-block">{`CVE-2020-14343 · CVSS 9.8
Status: CONFIRMED (PyYAML==5.3.1)`}</pre>
          </div>

          <div className="panel">
            <div className="mono" style={{ fontSize: 11.5, color: "var(--accent)", marginBottom: 8 }}>02 · KNOWLEDGE GRAPH</div>
            <h3 style={{ margin: "0 0 8px", fontSize: 17 }}>Traceable Security Relationships</h3>
            <p style={{ margin: "0 0 12px", fontSize: 13.5, color: "var(--text-secondary)" }}>
              Maps Projects, Source Files, Dependencies, Findings, CWEs, Patches, and Controls on top of Decepticon's typed KnowledgeGraph schema.
            </p>
            <svg viewBox="0 0 280 96" style={{ width: "100%", height: 96, background: "var(--bg-code)", borderRadius: 4, border: "1px solid var(--border-subtle)" }}>
              <line x1="44" y1="48" x2="112" y2="28" stroke="rgba(148,163,184,0.4)" />
              <line x1="44" y1="48" x2="112" y2="70" stroke="rgba(148,163,184,0.4)" />
              <line x1="112" y1="28" x2="188" y2="28" stroke="rgba(148,163,184,0.4)" />
              <line x1="188" y1="28" x2="242" y2="54" stroke="rgba(59,130,246,0.6)" />
              <circle cx="44" cy="48" r="8" fill="#3b82f6" />
              <circle cx="112" cy="28" r="8" fill="#ef4444" />
              <circle cx="112" cy="70" r="8" fill="#eab308" />
              <circle cx="188" cy="28" r="8" fill="#f97316" />
              <circle cx="242" cy="54" r="8" fill="#22c55e" />
              <text x="44" y="70" fill="#9aa4b2" fontSize="9" textAnchor="middle">Repo</text>
              <text x="112" y="14" fill="#9aa4b2" fontSize="9" textAnchor="middle">Finding</text>
              <text x="112" y="88" fill="#9aa4b2" fontSize="9" textAnchor="middle">Dep</text>
              <text x="188" y="14" fill="#9aa4b2" fontSize="9" textAnchor="middle">CWE</text>
              <text x="242" y="76" fill="#9aa4b2" fontSize="9" textAnchor="middle">Patch</text>
            </svg>
          </div>

          <div className="panel">
            <div className="mono" style={{ fontSize: 11.5, color: "var(--accent)", marginBottom: 8 }}>03 · RISK PRIORITIZATION</div>
            <h3 style={{ margin: "0 0 8px", fontSize: 17 }}>Evidence-First Triage</h3>
            <p style={{ margin: "0 0 12px", fontSize: 13.5, color: "var(--text-secondary)" }}>
              Ranks findings by severity, analyzer corroboration, and confirmed manifest matches—never arbitrary synthetic scores.
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 12.5 }}>
              <div style={{ display: "flex", justifyContent: "space-between" }}><span>1. Confirmed High-Confidence Critical</span><span className="pill pill-critical">P0</span></div>
              <div style={{ display: "flex", justifyContent: "space-between" }}><span>2. Matched Vulnerable Dependency</span><span className="pill pill-high">P1</span></div>
              <div style={{ display: "flex", justifyContent: "space-between" }}><span>3. Hardening &amp; Hygiene</span><span className="pill pill-medium">P2</span></div>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION J: CYBERSECURITY LEARNING ACADEMY */}
      <section className="site-section" id="academy">
        <div className="section-eyebrow">Cybersecurity Learning Academy</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 10px", letterSpacing: "-0.02em" }}>
          Learn security by understanding security.
        </h2>
        <p style={{ margin: "0 0 26px", color: "var(--text-secondary)", maxWidth: 680 }}>
          Ten structured curriculum tracks covering OWASP Top 10, Secure Coding, Networking, Linux Security, CVE Fundamentals, and MITRE ATT&amp;CK—complete with diagrams, quizzes, progress tracking, and an interactive bilingual AI tutor.
        </p>

        <div className="editorial-grid-2">
          <div className="panel">
            <div style={{ fontWeight: 600, marginBottom: 12, fontSize: 14 }}>10-Track Curriculum</div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: 8, fontSize: 13 }}>
              {[
                "Cybersecurity Fundamentals",
                "Networking Fundamentals",
                "Linux Security",
                "Web Application Security",
                "OWASP Top 10",
                "Secure Coding",
                "Vulnerability Management",
                "Defensive Security",
                "Security Monitoring",
                "MITRE ATT&CK Fundamentals",
              ].map((topic, idx) => (
                <div key={topic} style={{ padding: "8px 10px", background: "var(--bg-elevated)", borderRadius: 4, border: "1px solid var(--border-subtle)" }}>
                  <span className="mono" style={{ color: "var(--text-muted)", marginRight: 6 }}>{String(idx + 1).padStart(2, "0")}</span>
                  {topic}
                </div>
              ))}
            </div>
          </div>

          <div className="panel">
            <div className="mono" style={{ fontSize: 11.5, color: "var(--accent)", marginBottom: 6 }}>INTERACTIVE LESSON PREVIEW · OWASP A03</div>
            <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 10 }}>
              Quick Check: Why do parameterized queries prevent SQL injection?
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
              {[
                "They encrypt the SQL table automatically",
                "They separate SQL command structure from user data values",
                "They disable database logging",
              ].map((opt, idx) => (
                <button
                  key={opt}
                  className="btn"
                  style={{
                    justifyContent: "flex-start",
                    borderColor: academyAnswer === idx ? (idx === 1 ? "var(--sev-resolved)" : "var(--sev-critical)") : undefined,
                  }}
                  onClick={() => setAcademyAnswer(idx)}
                >
                  {opt}
                </button>
              ))}
            </div>
            {academyAnswer !== null && (
              <div style={{ marginTop: 10, fontSize: 12.5, color: academyAnswer === 1 ? "var(--sev-resolved)" : "var(--sev-critical)" }}>
                {academyAnswer === 1
                  ? "Correct. Parameter binding ensures user input is treated strictly as data, never SQL syntax."
                  : "Not quite—parameterized queries keep SQL grammar isolated from user-supplied values."}
              </div>
            )}
          </div>
        </div>
      </section>

      {/* SECTION K: PRODUCT TRUST */}
      <section className="site-section" id="trust">
        <div className="section-eyebrow">Engineering Philosophy</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 24px", letterSpacing: "-0.02em" }}>
          Built for transparency and human control.
        </h2>
        <div className="editorial-grid-3">
          {[
            { title: "Human-Controlled Workflows", body: "Remediation patches never auto-commit, push, or alter production systems without explicit reviewer approval." },
            { title: "Authorized Assessment Scope", body: "Centralized fail-closed Scope Guardian checks ownership, exclusions, and expiration before non-local checks." },
            { title: "Transparent Findings", body: "Every reported metric and finding traces back to stored file locations, snippets, or imported event records." },
            { title: "Evidence-Based Guidance", body: "AI explanations explicitly separate observed static evidence from theoretical runtime possibilities." },
            { title: "Privacy-Conscious Analysis", body: "Code stays local by default; external AI calls require opt-in consent and automatic secret redaction runs before export." },
            { title: "Open-Source Development", body: "Licensed under Apache-2.0, extending BitterSecurity/Decepticon with full architectural documentation and tests." },
          ].map((item) => (
            <div key={item.title} className="panel">
              <h3 style={{ margin: "0 0 8px", fontSize: 15.5 }}>{item.title}</h3>
              <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>{item.body}</p>
            </div>
          ))}
        </div>
      </section>

      {/* SECTION L: FAQ */}
      <section className="site-section" id="faq">
        <div className="section-eyebrow">Frequently Asked Questions</div>
        <h2 style={{ fontSize: "clamp(26px, 3.2vw, 38px)", margin: "0 0 20px", letterSpacing: "-0.02em" }}>
          Technical details, answered clearly.
        </h2>
        <div>
          {FAQ_ITEMS.map((item, idx) => {
            const isOpen = openFaq === idx;
            return (
              <div key={item.q} className="faq-item">
                <button className="faq-trigger" aria-expanded={isOpen} onClick={() => setOpenFaq(isOpen ? null : idx)}>
                  <span>{item.q}</span>
                  <ChevronDown size={16} style={{ transform: isOpen ? "rotate(180deg)" : "none", transition: "transform 160ms ease" }} />
                </button>
                {isOpen && (
                  <p style={{ margin: "0 0 18px", fontSize: 14, color: "var(--text-secondary)", maxWidth: 780 }}>
                    {item.a}
                  </p>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* SECTION M: FOOTER */}
      <footer className="site-footer">
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 24, marginBottom: 28 }}>
          <div>
            <div className="site-brand" style={{ marginBottom: 8 }}>
              <AegisLogo size={22} />
              <span>AegisLab</span>
            </div>
            <div style={{ fontSize: 13.5, color: "var(--text-secondary)" }}>
              Understand Security. Build Stronger Systems.
            </div>
          </div>
          <div style={{ display: "flex", gap: 18, flexWrap: "wrap", fontSize: 13, color: "var(--text-secondary)" }}>
            <a href="https://github.com/prajapathitesh037-alt/AI-SEQURITY-CHECKER" target="_blank" rel="noreferrer">GitHub</a>
            <button className="site-nav-link" onClick={() => setDocModal("documentation")}>Documentation</button>
            <button className="site-nav-link" onClick={() => setDocModal("installation")}>Installation</button>
            <a href="#interactive-experience" className="site-nav-link">Features</a>
            <button className="site-nav-link" onClick={() => setDocModal("roadmap")}>Roadmap</button>
            <button className="site-nav-link" onClick={() => setDocModal("documentation")}>Contributing</button>
            <button className="site-nav-link" onClick={() => setDocModal("security")}>Security Policy</button>
            <button className="site-nav-link" onClick={() => setDocModal("security")}>Privacy</button>
          </div>
        </div>
        <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 18, fontSize: 12.5, color: "var(--text-muted)" }}>
          Apache License 2.0 · AegisLab is a derivative cybersecurity workbench incorporating and extending{" "}
          <a href="https://github.com/BitterSecurity/Decepticon" target="_blank" rel="noreferrer" style={{ textDecoration: "underline" }}>
            BitterSecurity/Decepticon
          </a>
          .
        </div>
      </footer>

      {docModal && (
        <div className="modal-backdrop" onClick={() => setDocModal(null)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
              <h3 style={{ margin: 0 }}>{DOC_TOPICS[docModal].title}</h3>
              <button className="btn" onClick={() => setDocModal(null)}>Close</button>
            </div>
            <pre className="code-block" style={{ whiteSpace: "pre-wrap" }}>{DOC_TOPICS[docModal].body}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
