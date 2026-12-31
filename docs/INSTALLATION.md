# AegisLab Installation Guide

## Prerequisites

- **Python** `>= 3.13` and **uv** (`>= 0.13.14`)
- **Node.js** `>= 20` and **npm**
- Optional: **Docker** + Compose v2 (only needed for the upstream containerized stack)
- Optional: `semgrep` or `gitleaks` on `PATH` for external static analyzer orchestration in RepoGuard AI

## Local Setup (Without Docker)

```bash
# 1. Install Python workspace dependencies
uv sync --dev --extra mcp

# 2. Install Node workspace dependencies and build the AegisLab Web UI
npm ci
npm run build --workspace=@aegislab/web
```

## Launch AegisLab Workbench

```bash
# Start the AegisLab FastAPI server + Web UI on http://127.0.0.1:8740
uv run aegislab serve --host 127.0.0.1 --port 8740
```

Open `http://127.0.0.1:8740` in your browser and click **Open Local Loopback Workspace** (or register an account), then click **Launch Demo Training Lab** to explore the isolated synthetic sample project.

## CLI Usage

```bash
# Scan a local directory in read-only mode
uv run aegislab scan ./my-repo --explain --language hinglish --level beginner

# Export SARIF 2.1.0
uv run aegislab scan ./my-repo --format sarif > results.sarif.json

# Look up CVE intelligence (with optional --offline flag)
uv run aegislab cve CVE-2023-30861 --offline
```
