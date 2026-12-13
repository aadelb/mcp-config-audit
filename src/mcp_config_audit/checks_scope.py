"""Checks MCP020/MCP021: over-broad server scope."""

from __future__ import annotations

import os
from collections.abc import Iterator

from .models import Check, Finding, ServerConfig, Severity, make_finding

CHECK_WIDE_FILESYSTEM_ROOT = Check(
    check_id="MCP020",
    severity=Severity.HIGH,
    title="Whole-disk filesystem scope",
    rationale=(
        "Filesystem roots of /, ~ or the whole home directory let the server "
        "read every user file, including credentials."
    ),
    remediation="List explicit, minimal directories as the server's allowed roots.",
)
CHECK_ARBITRARY_EXEC = Check(
    check_id="MCP021",
    severity=Severity.HIGH,
    title="Arbitrary command execution",
    rationale=(
        "Servers that wrap a shell, terminal or remote login run whatever a "
        "caller asks, defeating every other scope restriction."
    ),
    remediation="Remove the server or replace it with purpose-built tools.",
)

CHECKS: tuple[Check, ...] = (CHECK_WIDE_FILESYSTEM_ROOT, CHECK_ARBITRARY_EXEC)

_FILESYSTEM_MARKER = "filesystem"
_EXEC_MARKERS: tuple[str, ...] = ("shell", "terminal", "desktop-commander", "computer-use", "ssh")


def audit_scope(server: ServerConfig, source: str) -> Iterator[Finding]:
    """Run both scope checks against one server."""
    yield from check_filesystem_roots(server, source)
    yield from check_arbitrary_exec(server, source)


def check_filesystem_roots(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP020: filesystem servers whose allowed roots cover /, ~ or the home directory."""
    tokens = _tokens(server)
    if not any(_FILESYSTEM_MARKER in token.lower() for token in tokens):
        return
    for root in _positional_roots(server.args):
        if _is_wide_root(root):
            yield make_finding(
                CHECK_WIDE_FILESYSTEM_ROOT,
                source=source,
                server=server.name,
                message=f"filesystem server root grants access to {root!r}",
                evidence=f"root: {root}",
            )


def check_arbitrary_exec(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP021: servers that look like arbitrary command execution wrappers."""
    for token in _tokens(server):
        lowered = token.lower()
        for marker in _EXEC_MARKERS:
            if marker in lowered:
                yield make_finding(
                    CHECK_ARBITRARY_EXEC,
                    source=source,
                    server=server.name,
                    message=(
                        f"server appears to expose arbitrary command execution (matched {marker!r})"
                    ),
                    evidence=token,
                )
                return


def _tokens(server: ServerConfig) -> tuple[str, ...]:
    command = server.command or ""
    return (command, *server.args)


def _positional_roots(args: tuple[str, ...]) -> Iterator[str]:
    """Candidate allowed roots: non-flag arguments other than the package spec."""
    for arg in args:
        if arg.startswith("-"):
            continue
        if _FILESYSTEM_MARKER in arg.lower():
            continue
        yield arg


def _is_wide_root(root: str) -> bool:
    if root in {"/", "~", "$HOME", "~/"}:
        return True
    try:
        home = os.path.expanduser("~")
        return bool(root) and os.path.abspath(os.path.expanduser(root)) == os.path.abspath(home)
    except RuntimeError:  # home directory cannot be determined
        return False
