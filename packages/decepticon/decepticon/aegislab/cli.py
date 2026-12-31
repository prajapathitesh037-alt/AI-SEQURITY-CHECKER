"""CLI entrypoint for AegisLab (`aegislab serve`, `aegislab scan`, `aegislab seed-demo`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import uvicorn

from decepticon.aegislab import AEGISLAB_NAME, AEGISLAB_TAGLINE, AEGISLAB_VERSION
from decepticon.aegislab.api import create_aegislab_app
from decepticon.aegislab.cve_intel import lookup_cve_intelligence
from decepticon.aegislab.explainer import explain_finding
from decepticon.aegislab.models import ExplanationLanguage, ExplanationLevel
from decepticon.aegislab.repoguard import findings_to_sarif, scan_repository
from decepticon.aegislab.scope_guardian import ensure_training_lab_fixture
from decepticon.aegislab.storage import AegisStore


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="aegislab",
        description=f"{AEGISLAB_NAME} — {AEGISLAB_TAGLINE}",
    )
    p.add_argument("--version", action="version", version=f"{AEGISLAB_NAME} {AEGISLAB_VERSION}")
    sub = p.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Start the AegisLab Web Workbench & API server.")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8740)

    scan_p = sub.add_parser("scan", help="Run a read-only RepoGuard AI scan on a local directory.")
    scan_p.add_argument("path", help="Local repository directory path")
    scan_p.add_argument("--project", default="cli-project", help="Project name")
    scan_p.add_argument("--format", choices=["json", "sarif", "summary"], default="summary")
    scan_p.add_argument("--external-tools", action="store_true", help="Invoke installed Semgrep/Gitleaks if available")
    scan_p.add_argument("--explain", action="store_true", help="Print Beginner/Hinglish/English explanation for first finding")
    scan_p.add_argument("--language", choices=["english", "hinglish", "hindi"], default="english")
    scan_p.add_argument("--level", choices=["beginner", "intermediate", "advanced"], default="beginner")

    cve_p = sub.add_parser("cve", help="Look up CVE intelligence and check local project dependency matches.")
    cve_p.add_argument("cve_id", help="CVE identifier (e.g. CVE-2023-30861)")
    cve_p.add_argument("--offline", action="store_true", help="Disable outbound NVD/EPSS network calls")

    sub.add_parser("seed-demo", help="Create the isolated synthetic Training Lab project in local storage.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command in {None, "serve"}:
        host = getattr(args, "host", "127.0.0.1")
        port = getattr(args, "port", 8740)
        print(f"{AEGISLAB_NAME} v{AEGISLAB_VERSION} — {AEGISLAB_TAGLINE}")
        print(f"Serving workbench on http://{host}:{port}")
        app = create_aegislab_app()
        uvicorn.run(app, host=host, port=port, log_level="info")
        return 0

    store = AegisStore()
    owner = store.ensure_default_user()

    if args.command == "scan":
        project = store.create_project(
            owner_id=owner.id,
            name=args.project,
            local_path=str(Path(args.path).expanduser().resolve()),
        )
        res = scan_repository(
            project_id=project.id,
            repo_path=args.path,
            run_external_tools=args.external_tools,
        )
        store.save_scan_run(res.audit, res.findings, res.dependencies)
        if args.format == "sarif":
            print(json.dumps(findings_to_sarif(res.audit, res.findings), indent=2))
        elif args.format == "json":
            print(res.model_dump_json(indent=2))
        else:
            print(
                f"[AegisLab RepoGuard] Scanned {res.audit.files_scanned} files -> "
                f"{res.audit.total_findings} findings "
                f"(C:{res.audit.critical_count} H:{res.audit.high_count} "
                f"M:{res.audit.medium_count} L:{res.audit.low_count})"
            )
            for f in res.findings:
                print(f"  - [{f.severity.value.upper()}] {f.title} ({f.file_path}:{f.line_start})")
            if args.explain and res.findings:
                exp = explain_finding(
                    res.findings[0],
                    level=ExplanationLevel(args.level),
                    language=ExplanationLanguage(args.language),
                )
                print(f"\n[Explainer] {exp.summary}\n{exp.what_it_means}")
        return 0

    if args.command == "cve":
        info = asyncio.run(
            lookup_cve_intelligence(store, args.cve_id, allow_network=not args.offline)
        )
        print(info.model_dump_json(indent=2))
        return 0

    if args.command == "seed-demo":
        lab_dir = ensure_training_lab_fixture(store.db_path.parent)
        project = store.create_project(
            owner_id=owner.id,
            name="AegisLab Training Lab (Demo)",
            description="Synthetic vulnerable training project",
            local_path=str(lab_dir),
            asset_type="training_lab",
            is_demo=True,
        )
        res = scan_repository(
            project_id=project.id,
            repo_path=str(lab_dir),
            scope_label="training_lab",
            is_demo=True,
        )
        store.save_scan_run(res.audit, res.findings, res.dependencies)
        print(f"Seeded demo project {project.id} at {lab_dir} ({res.audit.total_findings} findings)")
        return 0

    print("Unknown command.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
