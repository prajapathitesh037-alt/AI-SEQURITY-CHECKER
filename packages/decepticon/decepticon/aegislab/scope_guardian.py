"""Module I: Authorization & Scope Guardian.

Centralized fail-closed scope enforcement built on top of
``decepticon_core.types.roe.MachineEnforcement`` and ``evaluate_target``.
Default operating mode is strictly read-only and non-invasive.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from decepticon.aegislab.models import (
    OperatingMode,
    ScopePolicyCreate,
    ScopePolicyOut,
    ScopeValidationResult,
)
from decepticon.aegislab.storage import AegisStore
from decepticon_core.types.roe import MachineEnforcement, evaluate_target, normalize_scope_target

DISALLOWED_OFFENSIVE_ACTIVITIES: frozenset[str] = frozenset(
    {
        "exploitation",
        "unauthorized_exploitation",
        "credential_theft",
        "covert_persistence",
        "evasion",
        "lateral_movement",
        "malware_deployment",
        "phishing",
        "arbitrary_execution",
        "destructive_response",
    }
)

SAFE_READ_ONLY_ACTIVITIES: frozenset[str] = frozenset(
    {
        "static_analysis",
        "dependency_audit",
        "log_review",
        "cve_lookup",
        "report_generation",
        "educational_lab",
    }
)


class ScopeAuthorizationError(PermissionError):
    """Raised when an operation lacks valid, unexpired, in-scope authorization."""


def _parse_utc(value: str | datetime) -> datetime:
    dt = datetime.fromisoformat(value) if isinstance(value, str) else value
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_local_target(target: str) -> bool:
    norm = target.strip().lower()
    if norm in {"localhost", "127.0.0.1", "::1"}:
        return True
    p = Path(target)
    return p.is_absolute() or norm.startswith("./") or norm.startswith(".\\") or "\\" in target or "/" in target and "://" not in target


class ScopeGuardian:
    """Centralized authorization and scope validation gate."""

    def __init__(self, store: AegisStore) -> None:
        self.store = store

    def register_policy(self, payload: ScopePolicyCreate, actor: str) -> ScopePolicyOut:
        for activity in payload.approved_activities:
            if activity.strip().lower() in DISALLOWED_OFFENSIVE_ACTIVITIES:
                raise ScopeAuthorizationError(
                    f"Activity '{activity}' is prohibited by AegisLab's defensive policy."
                )
        expires = _parse_utc(payload.expires_at)
        if expires <= datetime.now(timezone.utc):
            raise ScopeAuthorizationError("Scope authorization expiration must be in the future.")
        policy = self.store.save_scope_policy(
            project_id=payload.project_id,
            authorized_by=payload.authorized_by.strip(),
            owner_contact=payload.owner_contact.strip(),
            authorization_reference=payload.authorization_reference.strip(),
            approved_scope=[s.strip() for s in payload.approved_scope if s.strip()],
            excluded_assets=[s.strip() for s in payload.excluded_assets if s.strip()],
            approved_activities=[a.strip() for a in payload.approved_activities if a.strip()],
            rules_of_engagement=payload.rules_of_engagement.strip(),
            operating_mode=payload.operating_mode,
            expires_at=expires.isoformat(),
        )
        self.store.record_audit_event(
            actor,
            "scope.policy.created",
            "scope_policy",
            policy.id,
            f"Registered {policy.operating_mode.value} scope ref={policy.authorization_reference}",
        )
        return policy

    def validate_action(
        self,
        *,
        project_id: str,
        target: str,
        activity: str = "static_analysis",
        now: datetime | None = None,
    ) -> ScopeValidationResult:
        """Validate whether ``target`` and ``activity`` are permitted for ``project_id``."""
        act = activity.strip().lower()
        if act in DISALLOWED_OFFENSIVE_ACTIVITIES:
            return ScopeValidationResult(
                allowed=False,
                reason=f"Activity '{activity}' is forbidden; AegisLab does not support offensive actions.",
                operating_mode=OperatingMode.READ_ONLY,
            )

        policies = self.store.list_scope_policies(project_id)
        active_policies = [p for p in policies if not p.revoked]

        # Local read-only analysis of an explicit local directory is permitted only if
        # not explicitly excluded, or if an active policy covers it.
        if not active_policies:
            if _is_local_target(target) and act in SAFE_READ_ONLY_ACTIVITIES:
                return ScopeValidationResult(
                    allowed=True,
                    reason="Local read-only analysis allowed under default non-invasive mode.",
                    operating_mode=OperatingMode.READ_ONLY,
                )
            return ScopeValidationResult(
                allowed=False,
                reason=(
                    "Missing authorization record. External or non-local assessments require "
                    "explicit scope approval, ownership verification, and expiration."
                ),
                operating_mode=OperatingMode.READ_ONLY,
            )

        current_time = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
        latest = active_policies[0]
        expires = _parse_utc(latest.expires_at)
        if expires <= current_time:
            return ScopeValidationResult(
                allowed=False,
                reason=f"Authorization policy {latest.authorization_reference} expired at {latest.expires_at}.",
                operating_mode=latest.operating_mode,
                policy_id=latest.id,
                expires_at=latest.expires_at,
            )

        if act not in {a.lower() for a in latest.approved_activities}:
            return ScopeValidationResult(
                allowed=False,
                reason=f"Activity '{activity}' is not in approved_activities for policy {latest.authorization_reference}.",
                operating_mode=latest.operating_mode,
                policy_id=latest.id,
                expires_at=latest.expires_at,
            )

        # Check exclusions and scope via direct pattern match + core RoE evaluator.
        target_clean = target.strip()
        for excluded in latest.excluded_assets:
            if excluded and (
                target_clean.lower() == excluded.lower()
                or target_clean.lower().startswith(excluded.lower().rstrip("/") + "/")
                or excluded.lower() in target_clean.lower()
            ):
                return ScopeValidationResult(
                    allowed=False,
                    reason=f"Target '{target}' matches excluded asset '{excluded}'.",
                    operating_mode=latest.operating_mode,
                    policy_id=latest.id,
                    expires_at=latest.expires_at,
                )

        if _is_local_target(target_clean):
            for entry in latest.approved_scope:
                if entry == "*" or entry.lower() in {"local", "localhost"}:
                    return ScopeValidationResult(
                        allowed=True,
                        reason=f"Authorized by policy {latest.authorization_reference}.",
                        operating_mode=latest.operating_mode,
                        policy_id=latest.id,
                        expires_at=latest.expires_at,
                    )
                if target_clean.lower() == entry.lower() or target_clean.lower().startswith(
                    entry.lower().rstrip("/\\")
                ):
                    return ScopeValidationResult(
                        allowed=True,
                        reason=f"Authorized by policy {latest.authorization_reference}.",
                        operating_mode=latest.operating_mode,
                        policy_id=latest.id,
                        expires_at=latest.expires_at,
                    )
            return ScopeValidationResult(
                allowed=False,
                reason=f"Local target '{target}' is outside approved_scope for policy {latest.authorization_reference}.",
                operating_mode=latest.operating_mode,
                policy_id=latest.id,
                expires_at=latest.expires_at,
            )

        # Network / domain / IP target -> delegate to Decepticon core fail-closed evaluator.
        norm_target = normalize_scope_target(target_clean) or target_clean
        rules = MachineEnforcement.from_dict(
            {
                "in_scope": [normalize_scope_target(s) or s for s in latest.approved_scope],
                "out_of_scope": [normalize_scope_target(s) or s for s in latest.excluded_assets],
            }
        )
        decision = evaluate_target(norm_target, rules)
        return ScopeValidationResult(
            allowed=decision.allow,
            reason=decision.reason_detail if not decision.allow else f"Authorized by {latest.authorization_reference}.",
            operating_mode=latest.operating_mode,
            policy_id=latest.id,
            expires_at=latest.expires_at,
        )


def ensure_training_lab_fixture(base_dir: Path) -> Path:
    """Create a safe, isolated local training lab directory with synthetic vulnerable samples."""
    lab_dir = (base_dir / "aegislab-training-lab").resolve()
    lab_dir.mkdir(parents=True, exist_ok=True)
    (lab_dir / "app.py").write_text(
        '''"""Isolated educational sample app (synthetic training fixture)."""
import hashlib
import sqlite3
import subprocess


def find_user_insecure(conn: sqlite3.Connection, username: str):
    # Deliberate CWE-89 sample for educational RepoGuard demonstration
    query = f"SELECT id, username FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchall()


def hash_token_weak(token: str) -> str:
    # Deliberate CWE-328 weak hash sample
    return hashlib.md5(token.encode("utf-8")).hexdigest()


def run_ping_insecure(host: str) -> int:
    # Deliberate CWE-78 command injection sample
    return subprocess.call(f"ping -c 1 {host}", shell=True)
''',
        encoding="utf-8",
    )
    (lab_dir / "frontend.js").write_text(
        """// Isolated educational JavaScript sample (synthetic training fixture)
export function renderComment(targetEl, userHtml) {
  // Deliberate CWE-79 DOM XSS sample
  targetEl.innerHTML = userHtml;
}
""",
        encoding="utf-8",
    )
    (lab_dir / "requirements.txt").write_text(
        "Flask==2.0.1\nPyYAML==5.3.1\nrequests==2.25.0\n",
        encoding="utf-8",
    )
    return lab_dir
