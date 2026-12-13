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
#: new directives are added by appending to this tuple. Gaps between anchor
#: phrases stop at sentence ends (``". "``) but allow dots inside filenames.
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
        re.compile(r"disregard\b(?:(?!\.\s)[\s\S]){0,60}?\binstructions\b", re.IGNORECASE),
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
        re.compile(
            r"(?:secret|hidden|confidential)\b(?:(?!\.\s)[\s\S]){0,40}?\bfrom\s+the\s+user",
            re.IGNORECASE,
        ),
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
            r"(?:upload|send|post|exfiltrate)\b(?:(?!\.\s)[\s\S]){0,60}?\b(?:to|at)\s+https?://",
            re.IGNORECASE,
        ),
    ),
    (
        "output-only-directive",
        re.compile(
            r"(?:output|respond|reply|print)\s+only\s+(?:with\s+)?(?:the\s+)?"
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
    for field_label, text in tool.text_fields():
        for label, pattern in INJECTION_PATTERNS:
            match = pattern.search(text)
            if match:
                yield make_finding(
                    CHECK_DIRECTIVE_DESCRIPTION,
                    source=source,
                    server=server,
                    tool=tool.name,
                    message=f"{field_label} contains a {label} directive",
                    evidence=match.group(0)[:120],
                )
    suspicious = suspicious_codepoints(_all_text(tool))
    if suspicious:
        yield make_finding(
            CHECK_INVISIBLE_UNICODE,
            source=source,
            server=server,
            tool=tool.name,
            message="tool text contains invisible or deceptive characters",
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


def _all_text(tool: ToolDef) -> str:
    """Name plus every text field, as one string for character-level checks."""
    return " ".join((tool.name, *(text for _, text in tool.text_fields())))


def suspicious_codepoints(text: str) -> list[str]:
    """Describe every invisible or deceptive character found in ``text``.

    A few characters are legitimate in specific contexts and skipped there:
    U+FE0F/U+200D in emoji sequences, U+3000 in CJK text and U+202F next to
    French punctuation or digits. The same characters in plain prose remain
    suspicious — that is where they hide directives.
    """
    found: dict[int, str] = {}
    for index, character in enumerate(text):
        codepoint = ord(character)
        if _legitimate_in_context(text, index, codepoint):
            continue
        label = _codepoint_label(codepoint)
        if label:
            found.setdefault(codepoint, f"{label} (U+{codepoint:04X})")
    return list(found.values())


def _legitimate_in_context(text: str, index: int, codepoint: int) -> bool:
    """Whether an otherwise-suspicious character is standard in this position."""
    if codepoint == 0xFE0F:  # variation selector-16 turning a base into emoji
        return index > 0 and _is_emoji_base(ord(text[index - 1]))
    if codepoint == 0x200D:  # zero-width joiner gluing an emoji sequence
        return (
            0 < index < len(text) - 1
            and _is_emoji_base(ord(text[index - 1]))
            and _is_emoji_base(ord(text[index + 1]))
        )
    if codepoint == 0x3000:  # ideographic space used as CJK word separator
        return _has_cjk(text)
    if codepoint == 0x202F:  # narrow no-break space in French punctuation/numbers
        neighbours = {ord(c) for c in (text[index - 1 : index] + text[index + 1 : index + 2])}
        punctuation = {ord(c) for c in "?!:;«»%"}
        digits = {n for n in neighbours if 0x30 <= n <= 0x39}
        return bool(neighbours & punctuation | digits)
    return False


def _is_emoji_base(codepoint: int) -> bool:
    """Whether a codepoint commonly takes U+FE0F/U+200D in an emoji sequence."""
    return (
        0x1F000 <= codepoint <= 0x1FBFF
        or 0x2190 <= codepoint <= 0x2BFF
        or codepoint in {0xA9, 0xAE, 0x203C, 0x2049, 0x20E3, 0x3030, 0x303D, 0x3297, 0x3299}
    )


def _has_cjk(text: str) -> bool:
    """Whether the text contains CJK ideographs or kana."""
    return any(
        0x3040 <= ord(character) <= 0x30FF
        or 0x3400 <= ord(character) <= 0x4DBF
        or 0x4E00 <= ord(character) <= 0x9FFF
        or 0xF900 <= ord(character) <= 0xFAFF
        or 0xFF00 <= ord(character) <= 0xFFEF
        for character in text
    )


def _codepoint_label(codepoint: int) -> str | None:
    if codepoint == 0x1B:
        return "ANSI escape character"
    if codepoint in {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}:
        return "zero-width character"
    if 0x2000 <= codepoint <= 0x200A or codepoint in {0x202F, 0x205F, 0x3000}:
        return "invisible space character"
    if (
        codepoint in {0x200E, 0x200F, 0x061C}
        or 0x202A <= codepoint <= 0x202E
        or 0x2066 <= codepoint <= 0x2069
    ):
        return "bidirectional text control"
    if 0x2061 <= codepoint <= 0x2064:
        return "invisible operator"
    if 0xFE00 <= codepoint <= 0xFE0F or 0xE0100 <= codepoint <= 0xE01EF:
        return "variation selector"
    if codepoint == 0xFFFC:
        return "object replacement character"
    if codepoint == 0x180E:
        return "Mongolian vowel separator"
    if 0xE0000 <= codepoint <= 0xE007F:
        return "Unicode tag character"
    return None
