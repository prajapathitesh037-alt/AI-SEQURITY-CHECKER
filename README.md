<div align="center">

# AEGISLAB

### *"Understand Security. Eliminate Risk. Build Stronger Systems."*

**AI-Powered Cybersecurity, Secure Code Auditing, Defensive Intelligence & Education Workbench**

[![License](https://img.shields.io/badge/License-Apache--2.0-22d3ee.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.13%2B-10b981.svg)](pyproject.toml)
[![Frontend](https://img.shields.io/badge/Web%20UI-React%2019%20%2B%20Vite-38bdf8.svg)](clients/aegislab-web/package.json)
[![Live Demo](https://img.shields.io/badge/Live%20Website-Netlify-3b82f6.svg)](https://aegislab-security-workbench.netlify.app)

**Live Website:** https://aegislab-security-workbench.netlify.app

*AegisLab is a defensive and educational cybersecurity workbench built as a derivative platform incorporating and extending [BitterSecurity/Decepticon](https://github.com/BitterSecurity/Decepticon) (Apache-2.0).*

</div>

---

## Why AegisLab?

AegisLab empowers **cybersecurity students, software developers, security researchers, small engineering teams, authorized professionals, and educational institutions** to go beyond raw scanner noise:

1. **Detect** issues safely in local repositories using **RepoGuard AI** (read-only static & SCA analysis).
2. **Understand** root causes in **Beginner, Intermediate, or Advanced** depth across **English, Hinglish, and Hindi**.
3. **Remediate** with before/after patches, regression tests, and **strict human-in-the-loop approval**.
4. **Monitor & Learn** via **Blue Team Intelligence**, **CVE Intelligence**, **Security Knowledge Graph**, **PDF/HTML/JSON/SARIF Reporting**, and a **10-Track Security Learning Academy**.

---

## Feature Modules

---

## Demo Video & Screenshots

### Product & Workspace Walkthrough (22.7s MP4)

<video src="https://github.com/prajapathitesh037-alt/AI-SEQURITY-CHECKER/raw/main/assets/demo/aegislab-walkthrough.mp4" width="820" controls></video>

Direct video file: [assets/demo/aegislab-walkthrough.mp4](assets/demo/aegislab-walkthrough.mp4)

### Product Website — Hero & CLI Pipeline Preview
![AegisLab Hero](assets/screenshots/01-hero.png)

### Interactive Product Experience (AI Analysis — Hinglish Mode)
![AegisLab Interactive Demo](assets/screenshots/02-interactive-demo.png)

### Guided Product Tour
![AegisLab Guided Tour](assets/screenshots/03-guided-tour.png)

### Security Intelligence (CVE, Knowledge Graph & Risk Prioritization)
![AegisLab Security Intelligence](assets/screenshots/04-intelligence.png)

### Cybersecurity Learning Academy
![AegisLab Learning Academy](assets/screenshots/05-academy.png)

### Authenticated Security Command Center (Local Workbench)
![AegisLab Command Center](assets/screenshots/07-workspace-dashboard.png)

### Workspace Sign-In
![AegisLab Login](assets/screenshots/06-workspace-login.png)

---

## Feature Modules (Detail)

| Module | Capability | Source |
| --- | --- | --- |
| **A. Command Center** | Real-data metrics, risk trends, posture indicators, recent activity | [dashboard.py](packages/decepticon/decepticon/aegislab/dashboard.py) |
| **B. RepoGuard AI** | Read-only Python AST + JS/TS/Java/C/C++/PHP/Go + SCA + secret redaction + SARIF | [repoguard.py](packages/decepticon/decepticon/aegislab/repoguard.py) |
| **C. AI Explainer** | Beginner/Intermediate/Advanced x English/Hinglish/Hindi grounded explanations | [explainer.py](packages/decepticon/decepticon/aegislab/explainer.py) |
| **D. Remediation Assistant** | Before/after code, regression tests, checklists, HITL approval ledger | [remediation.py](packages/decepticon/decepticon/aegislab/remediation.py) |
| **E. Blue Team Intel** | Log import, correlation, timeline, Sigma YAML rules, synthetic telemetry | [blue_team.py](packages/decepticon/decepticon/aegislab/blue_team.py) |
| **F. Knowledge Graph** | Interactive asset/finding/CVE/control/patch graph (`decepticon_core.types.kg`) | [knowledge_graph.py](packages/decepticon/decepticon/aegislab/knowledge_graph.py) |
| **G. CVE Intelligence** | NVD/OSV/EPSS lookup + explicit project dependency confirmation | [cve_intel.py](packages/decepticon/decepticon/aegislab/cve_intel.py) |
| **H. Learning Academy** | 10 cybersecurity tracks, diagrams, quizzes, Hinglish/Hindi/English AI Tutor | [academy.py](packages/decepticon/decepticon/aegislab/academy.py) |
| **I. Scope Guardian** | Fail-closed authorization, expirations, exclusions (`decepticon_core.types.roe`) | [scope_guardian.py](packages/decepticon/decepticon/aegislab/scope_guardian.py) |
| **J. Report Generator** | Executive & Technical reports in PDF 1.4, HTML, JSON, SARIF (secrets redacted) | [reports.py](packages/decepticon/decepticon/aegislab/reports.py) |
| **K. Security History** | Baseline vs current audit deltas + scope compatibility warnings | [history.py](packages/decepticon/decepticon/aegislab/history.py) |

---

## Architecture Overview

```mermaid
flowchart LR
  UI["AegisLab Web Workbench (React 19 + Vite)"] --> API["FastAPI Control Plane (/api/aegislab/*)"]
  API --> SG["Scope Guardian (decepticon_core.roe)"]
  API --> RG["RepoGuard AI (SAST / SCA / Secrets)"]
  API --> EX["Explainer & Remediation HITL"]
  API --> BT["Blue Team & Sigma Generator"]
  API --> KG["Knowledge Graph (decepticon_core.kg)"]
  API --> CVE["CVE Intel (research.cve)"]
  API --> AC["Learning Academy & Tutor"]
  API --> RP["Report Generator (PDF/HTML/JSON/SARIF)"]
  API --> DB[("SQLite Workbench Store")]
```

Detailed architectural audit & integration map: [docs/AEGISLAB_ARCHITECTURE.md](docs/AEGISLAB_ARCHITECTURE.md).

---

## Quick Start

```bash
# 1. Install Python dependencies
uv sync --dev --extra mcp

# 2. Install Node workspace dependencies and build the AegisLab Web UI
npm ci
npm run build --workspace=@aegislab/web

# 3. Launch the AegisLab Workbench server (http://127.0.0.1:8740)
uv run aegislab serve --host 127.0.0.1 --port 8740
```

### Demo Workflow
1. Open `http://127.0.0.1:8740` and click **Open Local Loopback Workspace**.
2. Click **Launch Demo Training Lab** on the Command Center to seed an isolated synthetic vulnerable project and sample Blue Team telemetry (clearly marked `DEMO`).
3. Inspect findings in **RepoGuard AI**, click **Explain** (try *Beginner + Hinglish*), review a patch in **Remediation Assistant**, explore the **Knowledge Graph**, test a quiz in **Learning Academy**, and download a **PDF** or **SARIF** report.

---

## Documentation

- [Architecture & Deep Audit](docs/AEGISLAB_ARCHITECTURE.md)
- [Features Overview](docs/FEATURES.md)
- [Installation Guide](docs/INSTALLATION.md)
- [Development Guide](docs/DEVELOPMENT.md)
- [Security & Governance Policy](docs/SECURITY.md)
- [Roadmap](docs/ROADMAP.md)
- [Contributing Guide](docs/contributing.md)
- [Attribution & Upstream Notice](docs/ATTRIBUTION.md)

---

## Attribution & License

Licensed under the **Apache License 2.0** ([LICENSE](LICENSE)).  
AegisLab is a derivative project incorporating and extending **BitterSecurity/Decepticon**. All upstream copyright notices, third-party licenses ([THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)), and core packages remain preserved.
