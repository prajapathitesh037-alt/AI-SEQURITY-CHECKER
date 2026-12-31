# AegisLab Development Guide

## Workspace Layout

- `packages/decepticon-core/`: Shared upstream contracts (`kg`, `roe`, `engagement`, `llm`).
- `packages/decepticon/decepticon/aegislab/`: AegisLab backend modules (`api.py`, `storage.py`, `repoguard.py`, `explainer.py`, `remediation.py`, `blue_team.py`, `knowledge_graph.py`, `cve_intel.py`, `academy.py`, `scope_guardian.py`, `reports.py`, `history.py`, `dashboard.py`, `cli.py`).
- `clients/aegislab-web/`: React 19 + TypeScript + Vite web interface.
- `packages/decepticon/tests/unit/aegislab/`: Unit, security regression, and API integration tests.

## Running Dev Servers

Terminal 1 (Backend API):
```bash
uv run aegislab serve --host 127.0.0.1 --port 8740
```

Terminal 2 (Frontend Vite HMR):
```bash
npm run dev --workspace=@aegislab/web
```

## Quality & Verification Commands

```bash
uv run ruff check .
uv run basedpyright packages/decepticon/decepticon/aegislab
uv run pytest packages/decepticon/tests/unit/aegislab -q
uv run pytest packages/decepticon-core/tests -q -m "not slow"
npm run build --workspace=@aegislab/web
```
