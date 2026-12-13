"""Check MCP010: literal credential material in server configuration."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterator

from .models import Check, Finding, ServerConfig, Severity, make_finding

CHECK_LITERAL_SECRET = Check(
    check_id="MCP010",
    severity=Severity.HIGH,
    title="Literal secret in configuration",
    rationale=(
        "Literal token material gets copied into backups and dotfiles; "
        "configurations should reference the user's environment instead."
    ),
    remediation="Replace the literal with a ${VAR_NAME} expansion supplied at runtime.",
)

CHECKS: tuple[Check, ...] = (CHECK_LITERAL_SECRET,)

TOKEN_PREFIXES: tuple[str, ...] = (
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AKIA",
    "ASIA",
    "AIza",
)
MIN_RANDOM_LENGTH = 24
ENTROPY_THRESHOLD = 3.9

_TOKEN_CHARS = re.compile(r"[A-Za-z0-9_+/.-]+")
_REFERENCE = re.compile(r"\$\{[^}]+\}|^\$[A-Za-z_][A-Za-z0-9_]*$|^%[A-Za-z_][A-Za-z0-9_]*%$")


def shannon_entropy(text: str) -> float:
    """Shannon entropy of the string, in bits per character."""
    if not text:
        return 0.0
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in Counter(text).values())


def audit_secrets(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP010: credential-looking literals in env values and arguments."""
    for key, value in server.env.items():
        reason = _reason(value)
        if reason:
            yield make_finding(
                CHECK_LITERAL_SECRET,
                source=source,
                server=server.name,
                message=f"literal credential-looking value in env[{key!r}] ({reason})",
                evidence=f"env[{key}]={_mask(value)}",
            )
    for arg in server.args:
        reason = _reason(arg)
        if reason:
            yield make_finding(
                CHECK_LITERAL_SECRET,
                source=source,
                server=server.name,
                message=f"literal credential-looking value passed as an argument ({reason})",
                evidence=_mask(arg),
            )


def _reason(value: str) -> str | None:
    """Return why the value looks like a secret, or None when it seems benign."""
    if _REFERENCE.search(value):
        return None
    for prefix in TOKEN_PREFIXES:
        if value.startswith(prefix) and len(value) >= len(prefix) + 10:
            return f"credential prefix {prefix!r}"
    if (
        len(value) >= MIN_RANDOM_LENGTH
        and bool(_TOKEN_CHARS.fullmatch(value))
        and shannon_entropy(value) >= ENTROPY_THRESHOLD
    ):
        return "high-entropy literal token"
    return None


def _mask(value: str) -> str:
    """Show enough of the value to recognise it, never the whole secret."""
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-2:]} ({len(value)} chars)"
