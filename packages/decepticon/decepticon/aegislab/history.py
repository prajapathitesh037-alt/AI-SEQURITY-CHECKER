"""Module K: Security History & Assessment Comparison."""

from __future__ import annotations

from decepticon.aegislab.models import AuditComparisonOut, AuditRunOut, SeverityLevel
from decepticon.aegislab.storage import AegisStore


def compare_audits(
    store: AegisStore,
    *,
    baseline: AuditRunOut,
    current: AuditRunOut,
) -> AuditComparisonOut:
    """Compare two stored audits for new, resolved, recurring, and dependency changes."""
    if baseline.project_id != current.project_id:
        raise ValueError("Cannot compare audits belonging to different projects.")

    scope_compatible = (
        baseline.methodology == current.methodology
        and baseline.scope_label == current.scope_label
    )
    warning: str | None = None
    if not scope_compatible:
        warning = (
            f"Incompatible assessment parameters: baseline used methodology='{baseline.methodology}', "
            f"scope='{baseline.scope_label}' whereas current used methodology='{current.methodology}', "
            f"scope='{current.scope_label}'. Interpret deltas with caution."
        )

    base_findings = store.list_findings(audit_id=baseline.id)
    curr_findings = store.list_findings(audit_id=current.id)

    base_by_fp = {f.fingerprint: f for f in base_findings}
    curr_by_fp = {f.fingerprint: f for f in curr_findings}

    newly_detected = [f for fp, f in curr_by_fp.items() if fp not in base_by_fp]
    resolved = [f for fp, f in base_by_fp.items() if fp not in curr_by_fp]
    recurring = [f for fp, f in curr_by_fp.items() if fp in base_by_fp]

    base_deps = {
        f"{d.ecosystem}:{d.package_name}@{d.version_spec}"
        for d in store.list_dependencies(audit_id=baseline.id)
    }
    curr_deps = {
        f"{d.ecosystem}:{d.package_name}@{d.version_spec}"
        for d in store.list_dependencies(audit_id=current.id)
    }

    sev_delta: dict[str, int] = {}
    for sev in (SeverityLevel.CRITICAL, SeverityLevel.HIGH, SeverityLevel.MEDIUM, SeverityLevel.LOW):
        b_cnt = sum(1 for f in base_findings if f.severity == sev)
        c_cnt = sum(1 for f in curr_findings if f.severity == sev)
        sev_delta[sev.value] = c_cnt - b_cnt

    return AuditComparisonOut(
        project_id=current.project_id,
        baseline_audit_id=baseline.id,
        current_audit_id=current.id,
        scope_compatible=scope_compatible,
        compatibility_warning=warning,
        newly_detected=newly_detected,
        resolved_findings=resolved,
        recurring_findings=recurring,
        dependency_delta={
            "added": sorted(curr_deps - base_deps),
            "removed": sorted(base_deps - curr_deps),
        },
        severity_delta=sev_delta,
    )
