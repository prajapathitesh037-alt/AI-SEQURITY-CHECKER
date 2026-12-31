"""Security primitives: password hashing, signed tokens, secret redaction, path guards."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any

from decepticon.middleware._injection_detector import detect_injection, neutralize_special_tokens

# Ephemeral fallback secret when AEGISLAB_SESSION_SECRET is not configured.
# Never hardcode a static credential in source code.
_RUNTIME_EPHEMERAL_SECRET = secrets.token_bytes(32)

# Patterns for secrets that must be redacted before storage, UI display, AI calls, or reports.
_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "aws_key",
        re.compile(r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"),
    ),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{30,}")),
    ("openai_key", re.compile(r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}")),
    ("google_key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("stripe_key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,64}")),
    ("bearer_token", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{16,}")),
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "kv_secret",
        re.compile(
            r"""(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b(\s*[:=]\s*['"]?)([^'"\s,;]{4,})(['"]?)"""
        ),
    ),
    (
        "dsn_password",
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s]+:)([^@/\s]{3,})(@)"),
    ),
)

_FORBIDDEN_SYSTEM_PREFIXES: tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "C:\\Windows",
    "C:\\Program Files",
)


def _session_secret() -> bytes:
    env_secret = os.environ.get("AEGISLAB_SESSION_SECRET", "").strip()
    if env_secret:
        return hashlib.sha256(env_secret.encode("utf-8")).digest()
    return _RUNTIME_EPHEMERAL_SECRET


def hash_password(password: str, *, iterations: int = 200_000) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a PBKDF2-HMAC-SHA256 password hash."""
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(candidate, expected)


def create_session_token(
    user_id: str,
    username: str,
    role: str,
    *,
    ttl_seconds: int = 86_400,
) -> tuple[str, int]:
    """Create an HMAC-SHA256 signed session token and return (token, exp_unix)."""
    exp = int(time.time()) + ttl_seconds
    payload = {
        "sub": user_id,
        "usr": username,
        "role": role,
        "exp": exp,
        "jti": secrets.token_hex(8),
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(_session_secret(), body.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{body}.{sig_b64}", exp


def verify_session_token(token: str) -> dict[str, Any] | None:
    """Verify signature and expiry of a session token."""
    if not token or "." not in token:
        return None
    body, _, sig_b64 = token.partition(".")
    if not body or not sig_b64:
        return None
    expected_sig = hmac.new(_session_secret(), body.encode("ascii"), hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).decode("ascii").rstrip("=")
    if not hmac.compare_digest(sig_b64, expected_b64):
        return None
    padded = body + "=" * (-len(body) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        return None
    return payload


def redact_secrets(text: str) -> str:
    """Mask secret tokens, passwords, private keys, and DSN credentials in text."""
    if not text:
        return text
    out = text
    for name, pattern in _REDACTION_PATTERNS:
        if name == "bearer_token":
            out = pattern.sub(r"\1[REDACTED]", out)
        elif name == "kv_secret":
            out = pattern.sub(r"\1\2[REDACTED]\4", out)
        elif name == "dsn_password":
            out = pattern.sub(r"\1[REDACTED]\3", out)
        else:
            out = pattern.sub("[REDACTED_SECRET]", out)
    return out


def sanitize_untrusted_text(text: str, *, max_chars: int = 8_000) -> tuple[str, dict[str, Any]]:
    """Defang chat-template tokens and flag prompt-injection signals in untrusted input."""
    clipped = text[:max_chars]
    redacted = redact_secrets(clipped)
    defanged = neutralize_special_tokens(redacted)
    verdict = detect_injection(defanged)
    meta = {
        "injection_risk": verdict.risk,
        "injection_categories": sorted(c.value for c in verdict.categories),
        "truncated": len(text) > max_chars,
    }
    return f"<untrusted_data risk=\"{verdict.risk}\">\n{defanged}\n</untrusted_data>", meta


def validate_local_repo_path(repo_path: str) -> Path:
    """Validate that a supplied local repository path exists, is a directory, and is safe."""
    raw = repo_path.strip()
    if not raw or "\x00" in raw:
        raise ValueError("Repository path must be a non-empty valid path.")
    candidate = Path(raw).expanduser()
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"Repository directory does not exist or is inaccessible: {raw}") from exc
    if not resolved.is_dir():
        raise ValueError(f"Repository path is not a directory: {resolved}")
    resolved_str = str(resolved)
    for prefix in _FORBIDDEN_SYSTEM_PREFIXES:
        if resolved_str.lower() == prefix.lower() or resolved_str.lower().startswith(
            prefix.lower() + os.sep
        ):
            raise ValueError(f"Scanning OS system directories is not permitted: {resolved}")
    return resolved


def safe_resolve_child(root: Path, relative_or_child: Path) -> Path | None:
    """Ensure a file inside a repo resolves strictly inside ``root`` (blocks symlink escape)."""
    try:
        resolved_root = root.resolve(strict=True)
        resolved_child = relative_or_child.resolve(strict=True)
        resolved_child.relative_to(resolved_root)
    except (OSError, ValueError):
        return None
    return resolved_child
