"""Module A: Aegis Security Command Center — aggregated real-data telemetry."""

from __future__ import annotations

from collections import Counter
from typing import Any

from decepticon.aegislab.models import CommandCenterOut, FindingStatus, SeverityLevel
from decepticon.aegislab.storage import AegisStore


def build_command_center(store: AegisStore, *, user_id: str) -> CommandCenterOut:
    """Compute Command Center metrics strictly from stored database records."""
    projects = store.list_projects()
    findings = store.list_findings()
    audits = store.list_audits(limit=20)
    blue_alerts = store.list_blue_alerts(limit=15)
    reports = store.list_reports()
    remediations = store.list_remediations()
    notifications = store.list_notifications(user_id)

    has_demo = any(p.is_demo for p in projects) or any(f.is_demo for f in findings)

    sev_counts = Counter(f.severity.value for f in findings)
    cat_counts = Counter(f.category for f in findings)
    resolved_count = sum(1 for f in findings if f.verification_status == FindingStatus.RESOLVED)
    unresolved_count = len(findings) - resolved_count

    overview = {
        "total_assets": len(projects),
        "total_findings": len(findings),
        "critical_findings": sev_counts[SeverityLevel.CRITICAL.value],
        "high_findings": sev_counts[SeverityLevel.HIGH.value],
        "medium_findings": sev_counts[SeverityLevel.MEDIUM.value],
        "low_findings": sev_counts[SeverityLevel.LOW.value],
        "resolved_findings": resolved_count,
        "unresolved_findings": unresolved_count,
    }

    remediation_pct = round((resolved_count / len(findings)) * 100) if findings else 100
    if sev_counts[SeverityLevel.CRITICAL.value] > 0:
        posture_label = "Attention Required (Critical Findings Present)"
    elif unresolved_count > 0:
        posture_label = "Moderate Risk (Open Findings Under Review)"
    elif audits:
        posture_label = "Healthy (No Unresolved Findings)"
    else:
        posture_label = "Awaiting First Assessment"

    risk_trends = [
        {
            "audit_id": a.id,
            "created_at": a.created_at,
            "project_id": a.project_id,
            "total": a.total_findings,
            "critical": a.critical_count,
            "high": a.high_count,
            "medium": a.medium_count,
            "low": a.low_count,
            "is_demo": a.is_demo,
        }
        for a in reversed(audits[:10])
    ]

    security_posture: dict[str, Any] = {
        "posture_indicator": posture_label,
        "remediation_progress_pct": remediation_pct,
        "accepted_remediations": sum(1 for r in remediations if r.decision.value == "accepted"),
        "pending_remediations": sum(1 for r in remediations if r.decision.value == "pending"),
        "findings_by_severity": {
            "critical": sev_counts[SeverityLevel.CRITICAL.value],
            "high": sev_counts[SeverityLevel.HIGH.value],
            "medium": sev_counts[SeverityLevel.MEDIUM.value],
            "low": sev_counts[SeverityLevel.LOW.value],
            "info": sev_counts[SeverityLevel.INFO.value],
        },
        "findings_by_category": dict(cat_counts.most_common(8)),
        "risk_trends": risk_trends,
        "recent_security_events": [
            {
                "id": al.id,
                "timestamp": al.timestamp,
                "severity": al.severity.value,
                "category": al.category,
                "source": al.event_source,
                "is_demo": al.is_demo,
            }
            for al in blue_alerts[:6]
        ],
    }

    recent_activity: list[dict[str, Any]] = []
    for a in audits[:5]:
        recent_activity.append(
            {
                "type": "audit",
                "timestamp": a.created_at,
                "title": f"Repository audit completed ({a.total_findings} findings)",
                "detail": f"{a.repo_path} — {a.files_scanned} files scanned",
                "is_demo": a.is_demo,
            }
        )
    for r in reports[:5]:
        recent_activity.append(
            {
                "type": "report",
                "timestamp": r.created_at,
                "title": f"Report generated ({r.format.value.upper()} / {r.style.value})",
                "detail": r.title,
                "is_demo": False,
            }
        )
    for entry in store.list_remediation_history(limit=5):
        recent_activity.append(
            {
                "type": "remediation_decision",
                "timestamp": entry.created_at,
                "title": f"Remediation {entry.decision.value}",
                "detail": f"Reviewed by {entry.actor}: {entry.note or 'No note'}",
                "is_demo": False,
            }
        )
    recent_activity.sort(key=lambda item: str(item["timestamp"]), reverse=True)

    return CommandCenterOut(
        has_demo_data=has_demo,
        overview=overview,
        security_posture=security_posture,
        recent_activity=recent_activity[:12],
        projects=projects,
        notifications=notifications,
    )
