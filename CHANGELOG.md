# Changelog

All notable changes to **AegisLab** are documented in this file.
Upstream Decepticon release history remains preserved in [CHAGELOG.md](CHAGELOG.md).

## [0.1.0] - 2026-12-31

### Added
- **Architecture & Audit**: Deep repository audit and architectural specification in [docs/AEGISLAB_ARCHITECTURE.md](docs/AEGISLAB_ARCHITECTURE.md).
- **Aegis Security Command Center**: Real-data posture overview, severity/category breakdowns, audit risk trends, activity feed, notifications, and isolated demo lab launcher.
- **RepoGuard AI**: Read-only local code & SCA analyzer (Python AST + JS/TS/Java/C/C++/PHP/Go rules), redacted secret detection, optional Semgrep/Gitleaks orchestration, finding deduplication, JSON & SARIF 2.1.0 export.
- **AI Vulnerability Explainer**: Beginner / Intermediate / Advanced explanations in English, Hinglish, and Hindi, grounded in confirmed evidence vs theoretical considerations.
- **Smart Remediation Assistant**: Before/after code diffs, regression tests, checklists, and human-in-the-loop approval audit ledger.
- **Blue Team Intelligence**: JSON/JSONL/syslog event import, timeline, actor correlation, Sigma YAML rule generation, and synthetic sample telemetry.
- **Security Knowledge Graph**: Interactive graph projection built on `decepticon_core.types.kg.KnowledgeGraph`.
- **CVE Intelligence**: NVD/OSV/EPSS lookup reusing `decepticon.tools.research.cve` with strict separation between external advisories and project-confirmed dependencies.
- **Security Learning Academy**: 10 structured curriculum modules, Mermaid diagrams, interactive quizzes with persisted scores, and an English/Hinglish/Hindi AI Tutor.
- **Authorization & Scope Guardian**: Centralized fail-closed scope validation built on `decepticon_core.types.roe`.
- **Professional Report Generator**: Executive & Technical reports in PDF 1.4, HTML, JSON, and SARIF 2.1.0 with automatic secret redaction.
- **Security History & Comparison**: Audit baseline vs current deltas with scope/methodology compatibility warnings.
- **Web Workbench UI**: React 19 + TypeScript + Vite interface (`clients/aegislab-web`) with dark graphite/navy/cyan/green theme, light mode toggle, collapsible sidebar, and `Ctrl+K` command palette.
