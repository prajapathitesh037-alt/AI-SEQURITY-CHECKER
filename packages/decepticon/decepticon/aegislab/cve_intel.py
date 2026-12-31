"""Module G: CVE Intelligence — NVD/OSV/EPSS lookup + project dependency correlation.

Reuses ``decepticon.tools.research.cve.lookup_cve`` and its cache while strictly
distinguishing external vulnerability intelligence from confirmed matches in the
user's stored project dependencies.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from decepticon.aegislab.models import (
    CveLookupOut,
    DependencyMatchOut,
    SeverityLevel,
)
from decepticon.aegislab.storage import AegisStore
from decepticon.tools.research.cve import Exploitability, _Cache, lookup_cve

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

# Small curated offline reference catalog so standard educational / training CVEs
# still display verifiable guidance when offline or when NVD is unreachable.
_OFFLINE_ADVISORY_FALLBACK: dict[str, dict[str, Any]] = {
    "CVE-2023-30861": {
        "description": "Flask before 2.3.2 may set `Vary: Cookie` inadequately when `SESSION_REFRESH_EACH_REQUEST` is enabled.",
        "published": "2023-05-02T00:00:00Z",
        "cvss": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": ["CWE-539"],
        "affected_products": ["pallets:flask (<2.3.2)"],
        "remediation": "Upgrade Flask to 2.3.2 or later and audit reverse-proxy cache headers.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-30861"],
    },
    "CVE-2023-32681": {
        "description": "Python `requests` prior to 2.31.0 leaked Proxy-Authorization headers to destination servers on HTTP redirects.",
        "published": "2023-05-26T00:00:00Z",
        "cvss": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N",
        "cwe": ["CWE-200"],
        "affected_products": ["psf:requests (<2.31.0)"],
        "remediation": "Upgrade `requests` to >=2.31.0.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-32681"],
    },
    "CVE-2020-14343": {
        "description": "PyYAML before 5.4 allows arbitrary code execution via `yaml.load()` full_load/FullLoader.",
        "published": "2021-02-09T00:00:00Z",
        "cvss": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": ["CWE-20"],
        "affected_products": ["yaml:pyyaml (<5.4)"],
        "remediation": "Upgrade PyYAML to >=5.4 and use `yaml.safe_load()`.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2020-14343"],
    },
    "CVE-2021-44228": {
        "description": "Apache Log4j2 JNDI lookup feature did not protect against attacker-controlled LDAP/JNDI endpoints (Log4Shell).",
        "published": "2021-12-10T00:00:00Z",
        "cvss": 10.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe": ["CWE-917", "CWE-502"],
        "affected_products": ["apache:log4j (2.0-beta9 through 2.14.1)"],
        "remediation": "Upgrade Apache Log4j2 to 2.17.1+ (Java 8) or disable JNDI message lookups.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
    },
}


def _cvss_to_severity(score: float | None) -> SeverityLevel:
    if score is None:
        return SeverityLevel.INFO
    if score >= 9.0:
        return SeverityLevel.CRITICAL
    if score >= 7.0:
        return SeverityLevel.HIGH
    if score >= 4.0:
        return SeverityLevel.MEDIUM
    if score > 0.0:
        return SeverityLevel.LOW
    return SeverityLevel.INFO


def _find_project_matches(store: AegisStore, cve_id: str) -> list[DependencyMatchOut]:
    matches: list[DependencyMatchOut] = []
    projects = {p.id: p.name for p in store.list_projects()}
    for dep in store.list_dependencies():
        if cve_id in dep.known_cves:
            matches.append(
                DependencyMatchOut(
                    project_id=dep.project_id,
                    project_name=projects.get(dep.project_id, dep.project_id),
                    package_name=dep.package_name,
                    version_spec=dep.version_spec,
                    ecosystem=dep.ecosystem,
                    manifest_path=dep.manifest_path,
                    match_confidence="manifest-version-match",
                )
            )
    return matches


async def lookup_cve_intelligence(
    store: AegisStore,
    cve_id: str,
    *,
    allow_network: bool = True,
    client: httpx.AsyncClient | None = None,
    cache: _Cache | None = None,
) -> CveLookupOut:
    """Look up a CVE from cache/NVD/EPSS and correlate against stored project dependencies."""
    norm_id = cve_id.strip().upper()
    if not _CVE_RE.match(norm_id):
        raise ValueError(f"Invalid CVE identifier format: {cve_id!r}. Expected CVE-YYYY-NNNN.")

    cve_cache = cache or _Cache()
    was_cached = cve_cache.get(f"cve:{norm_id}") is not None

    exp: Exploitability | None = None
    if allow_network or was_cached:
        if client is not None or allow_network:
            exp = await lookup_cve(norm_id, client=client, cache=cve_cache)
        else:
            cached = cve_cache.get(f"cve:{norm_id}")
            if cached:
                exp = Exploitability(**{k: v for k, v in cached.items() if k != "score"})

    affected: list[str] = []
    remediation = "Review vendor security advisories and upgrade affected dependencies to patched versions."
    data_source = "nvd+epss"
    summary = exp.summary if exp else ""
    cvss = exp.cvss if exp else None
    cvss_vector = exp.cvss_vector if exp else None
    cwe = list(exp.cwe) if exp else []
    published = exp.published if exp else None
    references = list(exp.references) if exp else []
    fetched_ts = exp.fetched_at if exp else time.time()

    if (not summary and cvss is None) and norm_id in _OFFLINE_ADVISORY_FALLBACK:
        fb = _OFFLINE_ADVISORY_FALLBACK[norm_id]
        summary = fb["description"]
        cvss = fb["cvss"]
        cvss_vector = fb["cvss_vector"]
        cwe = list(fb["cwe"])
        published = fb["published"]
        affected = list(fb["affected_products"])
        remediation = fb["remediation"]
        references = list(fb["references"])
        data_source = "aegislab-offline-advisory-cache"
    elif not summary and cvss is None:
        summary = (
            f"No live NVD response available for {norm_id} (offline or rate-limited). "
            "Verify against NVD / OSV when outbound connectivity is enabled."
        )
        references = [f"https://nvd.nist.gov/vuln/detail/{norm_id}"]
        data_source = "unavailable-offline"

    project_matches = _find_project_matches(store, norm_id)
    is_confirmed = len(project_matches) > 0
    if is_confirmed:
        applicability_note = (
            f"Confirmed dependency match in {len(project_matches)} stored project manifest(s). "
            "Inspect exact runtime usage and upgrade to a patched release."
        )
    else:
        applicability_note = (
            "External vulnerability advisory only: no scanned project dependency manifest currently "
            "confirms this CVE in your workspace."
        )

    last_updated = datetime.fromtimestamp(fetched_ts, tz=timezone.utc).isoformat()

    return CveLookupOut(
        cve_id=norm_id,
        description=summary,
        published=published,
        last_updated=last_updated,
        cvss_score=cvss,
        cvss_vector=cvss_vector,
        severity=_cvss_to_severity(cvss),
        affected_products=affected,
        cwe=cwe,
        remediation_guidance=remediation,
        references=references,
        data_source=data_source,
        from_cache=was_cached,
        is_confirmed_in_project=is_confirmed,
        project_matches=project_matches,
        applicability_note=applicability_note,
    )
