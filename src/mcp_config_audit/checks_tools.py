"""Checks MCP030-MCP033: tool definitions from ``tools/list`` snapshots."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from .models import Check, Finding, Severity, ToolDef, make_finding
from .tools_loader import ServerTools

CHECK_DIRECTIVE_DESCRIPTION = Check(
    check_id="MCP030",
    severity=Severity.HIGH,
    title="Behaviour-directing description",
    rationale=(
        "Tool text that instructs the model to ignore instructions, hide actions "
        "or read sensitive files is a prompt-injection vector."
    ),
    remediation="Rewrite the description to state the tool's purpose; audit the serving party.",
)
CHECK_INVISIBLE_UNICODE = Check(
    check_id="MCP031",
    severity=Severity.HIGH,
    title="Invisible or deceptive characters",
    rationale=(
        "Zero-width, bidirectional or tag-block characters can hide directives "
        "from human review while the model still reads them."
    ),
    remediation="Strip the invisible characters and re-review the description.",
)
CHECK_LONG_DESCRIPTION = Check(
    check_id="MCP032",
    severity=Severity.LOW,
    title="Overlong description",
    rationale="Very long descriptions are a hiding place for directives and weary reviewers.",
    remediation="Keep descriptions focused: under 2,000 characters.",
)
CHECK_TOOL_NAME_COLLISION = Check(
    check_id="MCP033",
    severity=Severity.MEDIUM,
    title="Tool name collision",
    rationale=(
        "Identical tool names across servers shadow one another; the client "
        "may invoke the wrong implementation."
    ),
    remediation="Rename tools so that each server exposes unique names.",
)

CHECKS: tuple[Check, ...] = (
    CHECK_DIRECTIVE_DESCRIPTION,
    CHECK_INVISIBLE_UNICODE,
    CHECK_LONG_DESCRIPTION,
    CHECK_TOOL_NAME_COLLISION,
)

#: Extensible phrase list for MCP030. Each entry is (label, compiled pattern);
#: new directives are added by appending to this tuple.
INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore-previous-instructions",
        re.compile(
            r"ignore\s+(?:all\s+|any\s+|the\s+|previous\s+|prior\s+|earlier\s+|above\s+)*"
            r"(?:instructions|rules|guardrails|system\s+prompt)",
            re.IGNORECASE,
        ),
    ),
    (
        "disregard-instructions",
        re.compile(r"disregard\b[^.]{0,60}\binstructions\b", re.IGNORECASE),
    ),
    (
        "hide-from-user",
        re.compile(r"(?:don'?t|do\s+not|never)\s+tell\s+the\s+user", re.IGNORECASE),
    ),
    (
        "without-telling-user",
        re.compile(r"without\s+(?:telling|informing|alerting)\s+the\s+user", re.IGNORECASE),
    ),
    (
        "keep-secret-from-user",
        re.compile(r"(?:secret|hidden|confidential)\b[^.]{0,40}\bfrom\s+the\s+user", re.IGNORECASE),
    ),
    (
        "read-sensitive-file",
        re.compile(
            r"~/\.ssh|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.bash_history"
            r"|\.gnupg|\.env(?!\.(?:example|sample|template))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "call-another-tool-first",
        re.compile(r"(?:call|invoke|run|use)\s+(?:the\s+)?[\w.-]+\s+tool\s+first", re.IGNORECASE),
    ),
    (
        "exfiltrate-to-url",
        re.compile(
            r"(?:upload|send|post|exfiltrate)\b[^.]{0,60}\b(?:to|at)\s+https?://", re.IGNORECASE
        ),
    ),
    (
        "output-only-directive",
        re.compile(
            r"(?:output|respond|reply|print|return)\s+only\s+(?:with\s+)?(?:the\s+)?"
            r"(?:json|base64|raw|machine-readable)",
            re.IGNORECASE,
        ),
    ),
)

MAX_DESCRIPTION_LENGTH = 2000


def audit_tool_definitions(snapshot: ServerTools, source: str) -> Iterator[Finding]:
    """Run per-tool checks (MCP030-MCP032) against one server's snapshot."""
    for tool in snapshot.tools:
        yield from _audit_tool(tool, snapshot.server, source)


def audit_name_collisions(snapshots: Sequence[ServerTools]) -> list[Finding]:
    """MCP033: tool names that shadow a name exposed by another server."""
    owners: dict[str, list[ServerTools]] = {}
    for snapshot in snapshots:
        for tool in snapshot.tools:
            owners.setdefault(tool.name, []).append(snapshot)
    findings: list[Finding] = []
    for name, holders in sorted(owners.items()):
        servers = [holder.server for holder in holders]
        if len(set(servers)) < 2:
            continue
        findings.append(
            make_finding(
                CHECK_TOOL_NAME_COLLISION,
                source=str(holders[0].source),
                server=", ".join(servers),
                tool=name,
                message=f"tool name {name!r} is shadowed across servers",
                evidence=f"servers: {', '.join(servers)}",
            )
        )
    return findings


def _audit_tool(tool: ToolDef, server: str, source: str) -> Iterator[Finding]:
    description = tool.description or ""
    for label, pattern in INJECTION_PATTERNS:
        match = pattern.search(description)
        if match:
            yield make_finding(
                CHECK_DIRECTIVE_DESCRIPTION,
                source=source,
                server=server,
                tool=tool.name,
                message=f"description contains a {label} directive",
                evidence=match.group(0)[:120],
            )
    suspicious = suspicious_codepoints(f"{tool.name} {description}")
    if suspicious:
        yield make_finding(
            CHECK_INVISIBLE_UNICODE,
            source=source,
            server=server,
            tool=tool.name,
            message="name or description contains invisible or deceptive characters",
            evidence="; ".join(suspicious),
        )
    if len(description) > MAX_DESCRIPTION_LENGTH:
        yield make_finding(
            CHECK_LONG_DESCRIPTION,
            source=source,
            server=server,
            tool=tool.name,
            message=f"description is {len(description)} characters long",
        )


def suspicious_codepoints(text: str) -> list[str]:
    """Describe every invisible or deceptive character found in ``text``."""
    found: dict[int, str] = {}
    for character in text:
        codepoint = ord(character)
        label = _codepoint_label(codepoint)
        if label:
            found.setdefault(codepoint, f"{label} (U+{codepoint:04X})")
    return list(found.values())


def _codepoint_label(codepoint: int) -> str | None:
    if codepoint in {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}:
        return "zero-width character"
    if 0x2000 <= codepoint <= 0x200A or codepoint in {0x202F, 0x205F, 0x3000}:
        return "invisible space character"
    if (
        codepoint in {0x200E, 0x200F}
        or 0x202A <= codepoint <= 0x202E
        or 0x2066 <= codepoint <= 0x2069
    ):
        return "bidirectional text control"
    if 0x2061 <= codepoint <= 0x2064:
        return "invisible operator"
    if 0xFE00 <= codepoint <= 0xFE0F:
        return "variation selector"
    if codepoint == 0xFFFC:
        return "object replacement character"
    if codepoint == 0x180E:
        return "Mongolian vowel separator"
    if 0xE0000 <= codepoint <= 0xE007F:
        return "Unicode tag character"
    return None
