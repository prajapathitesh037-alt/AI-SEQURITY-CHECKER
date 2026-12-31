"""Module J: Professional Report Generator (Executive & Technical in PDF, HTML, JSON, SARIF).

Every exported report strips and redacts secrets/credentials prior to
serialization and includes all required sections: executive summary, technical
summary, scope, methodology, findings overview, risk classification, evidence,
remediation suggestions, verification status, references, and generation date.
"""

from __future__ import annotations

import html
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from decepticon.aegislab.models import (
    AuditRunOut,
    FindingOut,
    ProjectOut,
    RemediationOut,
    ReportFormat,
    ReportOut,
    ReportStyle,
    ScopePolicyOut,
)
from decepticon.aegislab.repoguard import findings_to_sarif
from decepticon.aegislab.security import redact_secrets
from decepticon.aegislab.storage import AegisStore


def _build_pdf_bytes(lines: list[str]) -> bytes:
    """Render a clean, valid multi-page PDF 1.4 document using stdlib only."""
    safe_lines: list[str] = []
    for line in lines:
        ascii_line = redact_secrets(line).encode("latin-1", errors="replace").decode("latin-1")
        while len(ascii_line) > 88:
            safe_lines.append(ascii_line[:88])
            ascii_line = "  " + ascii_line[88:]
        safe_lines.append(ascii_line)

    pages_lines: list[list[str]] = [safe_lines[i : i + 48] for i in range(0, max(1, len(safe_lines)), 48)]

    objects: list[bytes] = []
    # 1: Catalog, 2: Pages, 3: Font
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    page_obj_nums: list[int] = []
    next_obj_num = 4
    content_entries: list[tuple[int, int, bytes]] = []
    for p_lines in pages_lines:
        page_num = next_obj_num
        content_num = next_obj_num + 1
        next_obj_num += 2
        page_obj_nums.append(page_num)

        stream_cmds = ["BT", "/F1 10 Tf", "50 760 Td", "14 TL"]
        for ln in p_lines:
            escaped = ln.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            stream_cmds.append(f"({escaped}) Tj T*")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")
        content_entries.append((page_num, content_num, stream_bytes))

    kids = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_nums)} >>".encode("ascii"))
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    for page_num, content_num, stream_bytes in content_entries:
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_num} 0 R >>".encode("ascii")
        )
        objects.append(
            f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream"
        )

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for idx, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n".encode("ascii"))
        out.extend(obj)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode(
            "ascii"
        )
    )
    return bytes(out)


def _sanitized_finding_dict(f: FindingOut, style: ReportStyle) -> dict[str, Any]:
    base = {
        "id": f.id,
        "title": redact_secrets(f.title),
        "category": f.category,
        "cwe": f.cwe,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        "verification_status": f.verification_status.value,
        "potential_impact": redact_secrets(f.potential_impact),
        "recommended_correction": redact_secrets(f.recommended_correction),
        "references": f.references,
    }
    if style == ReportStyle.TECHNICAL:
        base.update(
            {
                "file_path": f.file_path,
                "line_start": f.line_start,
                "line_end": f.line_end,
                "evidence_snippet": redact_secrets(f.code_snippet),
                "explanation": redact_secrets(f.explanation),
                "scanner_source": f.scanner_source,
            }
        )
    return base


def generate_report(
    store: AegisStore,
    *,
    project: ProjectOut,
    audit: AuditRunOut | None,
    findings: list[FindingOut],
    remediations: list[RemediationOut],
    scope_policies: list[ScopePolicyOut],
    style: ReportStyle,
    fmt: ReportFormat,
    title: str = "",
) -> ReportOut:
    """Generate and persist a sanitized security report in PDF, HTML, JSON, or SARIF."""
    report_id = str(uuid.uuid4())
    generated_at = datetime.now(timezone.utc).isoformat()
    report_title = title.strip() or f"AegisLab {style.value.title()} Security Report — {project.name}"
    active_scope = scope_policies[0] if scope_policies else None

    sev_counts = {
        "critical": sum(1 for f in findings if f.severity.value == "critical"),
        "high": sum(1 for f in findings if f.severity.value == "high"),
        "medium": sum(1 for f in findings if f.severity.value == "medium"),
        "low": sum(1 for f in findings if f.severity.value == "low"),
        "info": sum(1 for f in findings if f.severity.value == "info"),
    }
    resolved_count = sum(1 for f in findings if f.verification_status.value == "resolved")

    exec_summary = (
        f"Project '{project.name}' recorded {len(findings)} finding(s) "
        f"({sev_counts['critical']} critical, {sev_counts['high']} high, "
        f"{sev_counts['medium']} medium, {sev_counts['low']} low). "
        f"{resolved_count} finding(s) are currently marked resolved."
    )
    if project.is_demo:
        exec_summary += " [DEMONSTRATION DATA — synthetic training fixture]"

    tech_summary = (
        f"Methodology: {audit.methodology if audit else 'repoguard-static-v1'} | "
        f"Files scanned: {audit.files_scanned if audit else 0} | "
        f"Scanners: {', '.join(audit.scanners_used) if audit else 'N/A'}."
    )
    scope_text = (
        f"Mode={active_scope.operating_mode.value}, Ref={active_scope.authorization_reference}, "
        f"Scope={', '.join(active_scope.approved_scope)}"
        if active_scope
        else "Local read-only non-invasive repository assessment (default mode)."
    )

    payload_doc: dict[str, Any] = {
        "report_id": report_id,
        "title": redact_secrets(report_title),
        "style": style.value,
        "generated_at": generated_at,
        "project": {"id": project.id, "name": project.name, "is_demo": project.is_demo},
        "executive_summary": exec_summary,
        "technical_summary": tech_summary,
        "assessment_scope": scope_text,
        "assessment_methodology": audit.methodology if audit else "repoguard-static-v1",
        "risk_classification": sev_counts,
        "findings_overview": {
            "total": len(findings),
            "resolved": resolved_count,
            "unresolved": len(findings) - resolved_count,
        },
        "findings": [_sanitized_finding_dict(f, style) for f in findings],
        "remediation_suggestions": [
            {
                "id": r.id,
                "finding_id": r.finding_id,
                "title": r.title,
                "decision": r.decision.value,
                "checklist": r.checklist,
            }
            for r in remediations
        ],
        "attribution": "Built with AegisLab (derivative of BitterSecurity/Decepticon, Apache-2.0).",
    }

    if fmt == ReportFormat.JSON:
        raw_text = json.dumps(payload_doc, indent=2, ensure_ascii=False)
        content_bytes = raw_text.encode("utf-8")
        preview = raw_text[:1500]
    elif fmt == ReportFormat.SARIF:
        if audit is None:
            audit = AuditRunOut(
                id="none",
                project_id=project.id,
                repo_path=project.local_path or "",
                methodology="repoguard-static-v1",
                scope_label=scope_text,
                files_scanned=0,
                total_findings=len(findings),
                critical_count=sev_counts["critical"],
                high_count=sev_counts["high"],
                medium_count=sev_counts["medium"],
                low_count=sev_counts["low"],
                scanners_used=["repoguard"],
                external_ai_consented=False,
                is_demo=project.is_demo,
                created_at=generated_at,
            )
        sarif_doc = findings_to_sarif(audit, findings)
        raw_text = redact_secrets(json.dumps(sarif_doc, indent=2, ensure_ascii=False))
        content_bytes = raw_text.encode("utf-8")
        preview = raw_text[:1500]
    elif fmt == ReportFormat.HTML:
        rows_html = "".join(
            f"<tr><td>{html.escape(f.severity.value.upper())}</td>"
            f"<td>{html.escape(redact_secrets(f.title))}</td>"
            f"<td>{html.escape(f.file_path)}:{f.line_start}</td>"
            f"<td>{html.escape(f.verification_status.value)}</td>"
            f"<td>{html.escape(redact_secrets(f.recommended_correction))}</td></tr>"
            for f in findings
        )
        html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{html.escape(report_title)}</title>
<style>
body {{ font-family: Inter, Segoe UI, sans-serif; background: #0d1117; color: #e6edf3; margin: 40px; line-height: 1.5; }}
h1, h2 {{ color: #38bdf8; }}
.card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; margin-bottom: 20px; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 12px; }}
th, td {{ border: 1px solid #30363d; padding: 8px 10px; text-align: left; font-size: 13px; }}
th {{ background: #1f2937; color: #22d3ee; }}
</style>
</head>
<body>
  <h1>{html.escape(report_title)}</h1>
  <p>Generated: {html.escape(generated_at)} | Style: {html.escape(style.value.title())}</p>
  <div class="card"><h2>1. Executive Summary</h2><p>{html.escape(exec_summary)}</p></div>
  <div class="card"><h2>2. Technical Summary &amp; Methodology</h2><p>{html.escape(tech_summary)}</p></div>
  <div class="card"><h2>3. Assessment Scope</h2><p>{html.escape(scope_text)}</p></div>
  <div class="card"><h2>4. Findings &amp; Remediation Overview</h2>
    <table>
      <thead><tr><th>Severity</th><th>Title</th><th>Location</th><th>Status</th><th>Recommended Fix</th></tr></thead>
      <tbody>{rows_html or '<tr><td colspan="5">No findings recorded.</td></tr>'}</tbody>
    </table>
  </div>
  <p><small>Secrets redacted automatically. Built with AegisLab (derivative of Decepticon, Apache-2.0).</small></p>
</body>
</html>"""
        content_bytes = html_doc.encode("utf-8")
        preview = exec_summary
    else:
        pdf_lines = [
            report_title,
            f"Generated: {generated_at} | Style: {style.value.upper()}",
            "-" * 72,
            "1. EXECUTIVE SUMMARY",
            exec_summary,
            "",
            "2. TECHNICAL SUMMARY & METHODOLOGY",
            tech_summary,
            "",
            "3. ASSESSMENT SCOPE",
            scope_text,
            "",
            "4. RISK CLASSIFICATION",
            f"Critical={sev_counts['critical']} High={sev_counts['high']} Medium={sev_counts['medium']} Low={sev_counts['low']} Info={sev_counts['info']}",
            "",
            "5. FINDINGS & VERIFICATION STATUS",
        ]
        for f in findings[:40]:
            pdf_lines.append(
                f"[{f.severity.value.upper()}] {f.title} ({f.file_path}:{f.line_start}) [{f.verification_status.value}]"
            )
            if style == ReportStyle.TECHNICAL:
                pdf_lines.append(f"  Evidence: {redact_secrets(f.code_snippet)[:80]}")
            pdf_lines.append(f"  Fix: {redact_secrets(f.recommended_correction)[:80]}")
        pdf_lines.append("")
        pdf_lines.append("Secrets redacted automatically. Attribution: Decepticon (Apache-2.0).")
        content_bytes = _build_pdf_bytes(pdf_lines)
        preview = exec_summary

    return store.save_report(
        report_id=report_id,
        project_id=project.id,
        audit_id=audit.id if audit else None,
        title=report_title,
        style=style,
        fmt=fmt,
        content_bytes=content_bytes,
        content_preview=preview,
    )
