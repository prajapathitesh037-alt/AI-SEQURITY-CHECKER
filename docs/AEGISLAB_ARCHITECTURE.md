# AegisLab Architecture & Repository Audit

**Product Name:** AegisLab  
**Tagline:** *"Understand Security. Eliminate Risk. Build Stronger Systems."*  
**Category:** AI-Powered Cybersecurity and Security Intelligence Platform  
**Derivative Attribution:** AegisLab is built upon and extends [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon) (Apache-2.0). All upstream copyright notices, license terms, and existing agent/runtime packages are preserved intact.

---

## 1. Deep Repository Audit (Upstream Decepticon Baseline)

Before designing or writing AegisLab code, the upstream repository was audited across its Python packages (`packages/*`), TypeScript/React clients (`clients/*`), Go launcher (`clients/launcher`), Rust runtime (`runtime/quantum-agent`), configuration (`config/`), containers (`containers/`), documentation (`docs/`), and tests (`packages/*/tests`).

### 1.1 Capability Status Matrix

| Upstream Component | Location | Status | Audit Assessment & AegisLab Disposition |
| --- | --- | --- | --- |
| Core contracts, KG types, RoE evaluator | `packages/decepticon-core/decepticon_core/` | **Operational** | `KnowledgeGraph`, `NodeKind`, `EdgeKind`, `Severity`, `MachineEnforcement`, `ScopeRule`, `RoleRegistry`, `plugin_loader` are well-tested (382 core tests pass). **Reused directly** by AegisLab's Scope Guardian and Security Knowledge Graph. |
| Operator RoE validator | `packages/decepticon/decepticon/authorization.py` | **Operational** | Fail-closed JSON/schema validation (`validate_operator_roe`, 1 MiB bound). **Reused directly** by Scope Guardian. |
| CVE/OSV/EPSS intelligence | `packages/decepticon/decepticon/tools/research/cve.py` | **Operational** | Async NVD + OSV + EPSS fusion with bounded LRU JSON cache (`Exploitability`). **Reused** by Module G (CVE Intelligence) with clear distinction between external advisories and project-confirmed dependencies. |
| SARIF ingestion, enhanced export, dedupe | `packages/decepticon/decepticon/tools/research/sarif.py`, `sarif_export.py`, `dedupe.py`, `tools/reporting/sarif_enhanced.py` | **Operational** | Universal SARIF 2.1.0 ingestion/export, CWE-to-STRIDE mapping, fingerprints, deterministic + semantic deduplication. **Reused** by RepoGuard AI and Report Generator. |
| Prompt Injection Shield | `packages/decepticon/decepticon/middleware/prompt_injection_shield.py` | **Operational** | Regex injection detection, special token neutralization, `<untrusted>` boundary markers. **Reused** to wrap untrusted code snippets, logs, and docs before AI analysis. |
| LiteLLM Provider Factory | `packages/decepticon/decepticon/llm/factory.py` | **Operational** | Tier/profile/credentials-aware routing and fallback chains via LiteLLM proxy or direct env credentials. **Reused** when live LLM inference is consented and configured. |
| FastAPI Server & Extension Seam | `packages/decepticon/decepticon/server/plugins_api.py`, `operator_contracts.py` | **Operational** | Exposes `/_decepticon/*` routes and host-integration extension points. **Extended** by mounting AegisLab routes cleanly alongside existing contracts. |
| Local Engagement Viewer | `packages/decepticon/decepticon/tools/reporting/viewer.py`, `cli/view.py` | **Operational (Minimal)** | Stdlib JSON-only HTTP server (`/api/findings`, `/api/status`) with no web UI. **Superseded for AegisLab UX** by AegisLab's FastAPI workbench API + React SPA, while keeping `decepticon-cli view` intact. |
| Regex Source/Sink & Secret Scanners | `packages/decepticon/decepticon/tools/research/scanner_tools.py`, `secret_scanner.py` | **Operational (Offensive-leaning)** | `scanner_tools` provides regex prefilters; `secret_scanner` performs outbound HTTP live-key probing. **Not expanded for live probing**; RepoGuard AI uses safe, read-only local detection + redaction. |
| Blue Cell & SIEM Adapters | `packages/decepticon/decepticon/tools/defense/blue_cell.py`, `splunk.py`, `edr.py`, `elastic.py`, `sentinel.py` | **Partially Implemented** | `blue_cell.py` requires external `bs-autobot` (absent in tree); `splunk.py` implements Sigma-to-SPL translation; `edr/elastic/sentinel` require external SIEM ConOps. **Complemented** by AegisLab Blue Team Intelligence (standalone local log/event ingestion, correlation, timeline, Sigma generation). |
| Desktop Tauri Shell | `clients/desktop/` | **Partially Implemented** | React 19 + Vite + Tauri v2 shell currently provides an intake chat preview (`sessionStorage`/Tauri IPC) without security dashboards, scanners, KG explorer, CVE lookup, or academy UI. **Preserved untouched**; AegisLab adds `clients/aegislab-web` in the npm workspace. |
| Docker Compose Stack & Rust Quantum | `docker-compose.yml`, `runtime/quantum-agent/` | **Operational (Container/Rust)** | Source Compose runs Quantum Agent + Postgres + Neo4j + LiteLLM + Kali sandbox. Requires Docker/Cargo. AegisLab runs standalone in Python + Node without Docker while remaining compatible with PostgreSQL and Neo4j. |
| Offensive Agents & C2 | `agents/standard/exploit.py`, `phisher.py`, `postexploit.py`, `tools/c2/` | **Operational / Experimental (Offensive)** | Preserved for upstream compatibility; **strictly excluded from AegisLab expansion** per defensive & educational mandate. |
| Offensive Vaccine Loop | `docs/offensive-vaccine.md` | **Proposed (Upstream Doc Only)** | Conceptual attack-defend-verify loop; not implemented as an end-to-end OSS workbench. |

---

## 2. Proposed & Implemented AegisLab Architecture

AegisLab transforms the platform into a **defensive-first, education-centric Security Intelligence Workbench** built on top of Decepticon's core contracts without deleting or breaking existing workflows.

### 2.1 High-Level Component Diagram

```text
+-----------------------------------------------------------------------------+
|                    AegisLab Web Workbench (clients/aegislab-web)            |
|  React 19 + TypeScript + Vite | Dark Graphite / Deep Navy / Cyan / Green    |
|  - Command Center (A)    - RepoGuard AI (B)       - AI Explainer (C)        |
|  - Remediation HITL (D)  - Blue Team Intel (E)    - Knowledge Graph (F)     |
|  - CVE Intelligence (G)  - Learning Academy (H)   - Scope Guardian (I)      |
|  - Report Generator (J)  - Security History (K)   - Auth & Settings         |
+--------------------------------------+--------------------------------------+
                                       | HTTPS / Local Loopback REST + Bearer Token
                                       v
+-----------------------------------------------------------------------------+
|                AegisLab FastAPI Control Plane (decepticon.aegislab)         |
|  Mounted standalone (`aegislab-server`) & via `decepticon.server.plugins_api`|
|                                                                             |
|  +-----------------------+  +--------------------+  +--------------------+  |
|  | Scope Guardian (I)    |  | Prompt Shield &    |  | Secret Redactor &  |  |
|  | - MachineEnforcement  |  | AI Router (Reuse)  |  | Audit Logger       |  |
|  | - Authorization Gate  |  | - LLMFactory       |  | - Never leaks keys |  |
|  +-----------+-----------+  +---------+----------+  +---------+----------+  |
|              |                        |                       |             |
|  +-----------v------------------------v-----------------------v----------+  |
|  | Domain Services                                                       |  |
|  |  - RepoGuard Scanner (SAST / SCA / Secrets / Semgrep / Bandit / OSV)  |  |
|  |  - Vulnerability Explainer (Beginner/Int/Adv x English/Hinglish/Hindi)|  |
|  |  - Remediation Assistant (Diff + Tests + Checklist + Approval Ledger) |  |
|  |  - Blue Team Engine (Log Parser, Correlation, Timeline, Sigma Rules)  |  |
|  |  - Knowledge Graph Adapter (decepticon_core.types.kg + Neo4j bridge)  |  |
|  |  - CVE Intelligence Service (reuses research.cve + Dependency Match)  |  |
|  |  - Learning Academy & AI Tutor (10 Tracks, Diagrams, Quizzes, Progress)|  |
|  |  - Report Exporter (Executive & Technical: PDF, HTML, JSON, SARIF)    |  |
|  |  - History & Comparison (Baseline vs Current Delta & Posture Trends)  |  |
|  +-----------------------------------+-----------------------------------+  |
|                                      |                                      |
|  +-----------------------------------v-----------------------------------+  |
|  | Workbench Persistence Layer (SQLite Local / PostgreSQL-Compatible)    |  |
|  | Users, Auth Sessions, Projects, Assets, Scopes, Audits, Findings,     |  |
|  | Remediations, AuditTrail, BlueEvents, Reports, AcademyProgress, Alerts|  |
|  +-----------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------+
```

### 2.2 Reused Upstream Modules

1. **`decepticon_core.types.kg`**: `KnowledgeGraph`, `Node`, `Edge`, `NodeKind`, `EdgeKind`, `Severity` form the canonical graph model for projects, source files, findings, CVEs, controls, and patches.
2. **`decepticon_core.types.roe` & `decepticon.authorization`**: `MachineEnforcement`, `ScopeRule`, `evaluate_target`, and `validate_operator_roe` power centralized scope validation and expiration checks.
3. **`decepticon.tools.research.cve`**: `Exploitability`, `fetch_cve`, `fetch_osv`, `fetch_epss` (with cache path outside scanned workspaces) power live CVE/OSV/EPSS enrichment when online, with graceful offline fallback.
4. **`decepticon.tools.research.sarif` & `reporting.sarif_enhanced`**: SARIF 2.1.0 ingestion, CWE-to-STRIDE mapping, and deterministic fingerprinting.
5. **`decepticon.middleware._injection_detector` / `prompt_injection_shield`**: Sanitizes untrusted repository files, comments, and imported log lines before any LLM prompt construction.
6. **`decepticon.llm.factory`**: Reused optionally when an operator configures provider credentials and explicitly consents to sending sanitized snippets to an AI provider.

### 2.3 Newly Developed Modules (`packages/decepticon/decepticon/aegislab/`)

| Module | Responsibility |
| --- | --- |
| `models.py` | Strictly typed Pydantic v2 schemas for all 11 modules, validation bounds, and API envelopes. |
| `security.py` | PBKDF2 password hashing, HMAC-signed session tokens, RBAC helpers, secret redaction (`redact_secrets`), path traversal guards, and untrusted-input prompt shielding. |
| `storage.py` | Relational SQLite store (with schema migrations and PostgreSQL-compatible SQL dialect conventions) for users, projects, scopes, audits, findings, evidence, remediation decisions, blue alerts, reports, academy progress, notifications, and audit logs. |
| `scope_guardian.py` | Centralized authorization & scope registry; enforces read-only default mode, expiration checks, out-of-scope denials, and local isolated training lab seeding. |
| `repoguard.py` | Read-only local repository analyzer supporting Python, JS/TS, Java, C/C++, PHP, and Go via multi-language AST/pattern rules, secret detection (with automatic redaction), manifest SCA parsing, and optional Semgrep/Bandit/Gitleaks/Trivy/OSV-Scanner execution when present on host; deduplicates findings and exports JSON + SARIF 2.1.0. |
| `explainer.py` | Multi-level (`beginner`, `intermediate`, `advanced`) and multi-lingual (`english`, `hinglish`, `hindi`) pedagogical vulnerability explainer grounded in confirmed evidence, with optional LLM augmentation gated by user consent. |
| `remediation.py` | Before/after secure code generator, regression test suggestions, verification checklists, and strict human-in-the-loop approval ledger (never auto-commits, pushes, or modifies files on disk without explicit local preview/approval). |
| `blue_team.py` | Defensive event/log importer (JSON/JSONL/syslog/auth logs), correlation engine, timeline builder, alert classifier, Sigma rule generator, and synthetic training datasets (strictly non-destructive actions). |
| `knowledge_graph.py` | Projects stored findings, assets, dependencies, CWEs, controls, and remediations into `decepticon_core.types.kg.KnowledgeGraph` (and optional Neo4j `KGStore`), exposing zoom/filter/search graph payloads. |
| `cve_intel.py` | Bridges `decepticon.tools.research.cve` with RepoGuard dependency inventories so external CVE advisories are strictly distinguished from project-confirmed vulnerable versions. |
| `academy.py` | 10-track cybersecurity curriculum with structured lessons (simple + technical), visual SVG/Mermaid diagrams, safe code examples, interactive quizzes, progress persistence, and an English/Hinglish/Hindi AI Tutor. |
| `reports.py` | Executive & Technical report renderer producing sanitized HTML, JSON, SARIF 2.1.0, and valid PDF 1.4 documents with secret redaction enforced prior to serialization. |
| `history.py` | Snapshot comparator tracking newly introduced, resolved, recurring findings, dependency deltas, and scope/methodology compatibility warnings across audits. |
| `api.py` & `cli.py` | FastAPI router/app (`/_aegislab/*` + `/api/aegislab/*`), static SPA serving, and `aegislab` CLI entrypoint. |

---

## 3. Data Flow & Security Boundaries

1. **Untrusted Input Boundary**: Target repositories, imported security logs, and third-party advisories are treated as untrusted data. File reads reject symlink escapes outside the validated repository root, bound file sizes, redact secrets before persistence/display, and wrap text in `<untrusted_data>` tags with special-token neutralization before any LLM call.
2. **External AI Consent Gate**: Source code is **never** uploaded to an external LLM provider by default. RepoGuard scanning, local explanations, remediation templates, and Blue Team correlation operate 100% locally unless the user explicitly sets `allow_external_ai=true` on a request and configures provider keys via existing Decepticon `.env` / LiteLLM settings.
3. **Human-in-the-Loop Remediation Gate**: Remediation patches are stored as proposals (`pending` -> `accepted` / `rejected` with reviewer notes and timestamp). No automated `git commit`, `git push`, or remote deployment exists.
4. **Scope Guardian Gate**: Any assessment referencing a non-local or external asset requires an active, non-expired authorization record (`owner`, `authorization_reference`, `in_scope`, `excluded_assets`, `expires_at`, `rules_of_engagement`, `approved_activities`). Default operating mode is `read_only`.
5. **Authentication & Least Privilege**: Local workbench endpoints (aside from health/auth) authenticate via salted session tokens (`Authorization: Bearer ...`), enforce project ownership/role checks, and omit secrets/API keys from all responses, logs, and exported reports.

---

## 4. Phased Implementation Roadmap

1. **Phase 1 — Foundation**: Deep audit, `feature/aegislab-security-workbench` branch, `AEGISLAB_ARCHITECTURE.md`, core schemas, security/redaction utilities, SQLite relational store.
2. **Phase 2 — Core Vertical Slice (RepoGuard + Dashboard + Scope Guardian)**: Read-only multi-language static/SCA/secret scanner, Scope Guardian validation, Command Center real-data API.
3. **Phase 3 — Intelligence & Remediation**: AI Vulnerability Explainer (3 levels x 3 languages), Smart Remediation Assistant with HITL audit ledger, CVE Intelligence with dependency confirmation.
4. **Phase 4 — Defensive Intelligence & Graph**: Blue Team log ingestion, correlation, Sigma rule generation, Security Knowledge Graph projection.
5. **Phase 5 — Education & Reporting**: 10-module Security Learning Academy, interactive Hinglish/Hindi/English AI Tutor, PDF/HTML/JSON/SARIF Report Generator, History & Comparison engine.
6. **Phase 6 — Enterprise Web UI**: Dark-graphite/navy/cyan/green React SPA (`clients/aegislab-web`) covering all 14 screens, global search, command palette (`Ctrl/Cmd+K`), notification center, and light/dark theme toggle.
7. **Phase 7 — Quality & Open-Source Readiness**: Comprehensive unit, integration, security regression, permission, scope, redaction, and UI tests; updated documentation, GitHub templates, and CI checks.
