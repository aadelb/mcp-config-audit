"""Check MCP010: literal credential material in server configuration."""

from __future__ import annotations

from collections.abc import Iterator

from .models import Check, Finding, ServerConfig, Severity, make_finding
from .redact import redact, secret_reason, url_userinfo_reason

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


def audit_secrets(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP010: credential-looking literals in command, url, env, headers, args."""
    if server.command is not None:
        reason = secret_reason(server.command)
        if reason:
            yield make_finding(
                CHECK_LITERAL_SECRET,
                source=source,
                server=server.name,
                message=f"literal credential-looking value in the server command ({reason})",
                evidence=f"command={redact(server.command)}",
            )
    if server.url:
        reason = url_userinfo_reason(server.url)
        if reason:
            yield make_finding(
                CHECK_LITERAL_SECRET,
                source=source,
                server=server.name,
                message=f"literal credential-looking value in the transport URL ({reason})",
                evidence=f"url={redact(server.url)}",
            )
    for scope, values in (("env", server.env), ("headers", server.headers)):
        for key, value in values.items():
            reason = secret_reason(value)
            if reason:
                yield make_finding(
                    CHECK_LITERAL_SECRET,
                    source=source,
                    server=server.name,
                    message=f"literal credential-looking value in {scope}[{key!r}] ({reason})",
                    evidence=f"{scope}[{key}]={redact(value)}",
                )
    for arg in server.args:
        reason = secret_reason(arg)
        if reason:
            yield make_finding(
                CHECK_LITERAL_SECRET,
                source=source,
                server=server.name,
                message=f"literal credential-looking value passed as an argument ({reason})",
                evidence=f"arg={redact(arg)}",
            )
