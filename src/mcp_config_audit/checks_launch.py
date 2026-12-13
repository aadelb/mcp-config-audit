"""Checks MCP001, MCP002, MCP004 and MCP005: how servers are launched and reached.

The docker check (MCP003) lives in :mod:`mcp_config_audit.checks_docker`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from urllib.parse import urlparse

from .checks_docker import CHECKS as DOCKER_CHECKS
from .checks_docker import check_docker
from .models import Check, Finding, ServerConfig, Severity, make_finding
from .paths import command_basename

CHECK_UNPINNED_RUNNER = Check(
    check_id="MCP001",
    severity=Severity.HIGH,
    title="Unpinned package runner",
    rationale=(
        "Package runners resolve whatever the registry serves at install time, "
        "so an unpinned reference executes unreviewed, possibly typosquatted, code."
    ),
    remediation="Pin an exact version, e.g. npx package@1.2.3 or uvx package==1.2.3.",
)
CHECK_NPX_AUTO_INSTALL = Check(
    check_id="MCP002",
    severity=Severity.MEDIUM,
    title="npx auto-install",
    rationale="npx -y/--yes installs and executes the requested package without any prompt.",
    remediation="Remove -y/--yes and pin the package to an exact version.",
)
CHECK_PLAIN_HTTP_TRANSPORT = Check(
    check_id="MCP004",
    severity=Severity.MEDIUM,
    title="Plain-text transport",
    rationale=(
        "Plain http/ws transport exposes prompts, tool output and credentials to interception."
    ),
    remediation="Use https:// or wss:// for remote servers.",
)
CHECK_SHELL_WRAPPER = Check(
    check_id="MCP005",
    severity=Severity.MEDIUM,
    title="Shell wrapper launcher",
    rationale="sh -c / bash -c wrappers hide the real command line from review and static checks.",
    remediation="Invoke the server binary directly with explicit arguments.",
)

CHECKS: tuple[Check, ...] = (
    CHECK_UNPINNED_RUNNER,
    CHECK_NPX_AUTO_INSTALL,
    *DOCKER_CHECKS,
    CHECK_PLAIN_HTTP_TRANSPORT,
    CHECK_SHELL_WRAPPER,
)

_RUNNER_BASES = frozenset({"npx", "bunx", "uvx"})
_VALUE_FLAGS = frozenset({"-p", "--package", "--from", "--spec"})
_SHELLS = frozenset(
    {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "cmd", "pwsh", "powershell"}
)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
#: An exact npm pin is name@x.y.z with an optional prerelease/build suffix.
_NPM_EXACT = re.compile(r"@\d+\.\d+\.\d+(?:[-+][\w.]+)?$")
#: An exact pip/uv pin is name==x.y.z (PEP 440: ==1.2 pins exactly 1.2, ==1.* floats).
_PY_EXACT = re.compile(r"==\d+(\.\d+){0,2}$")
#: -c and shell-combined spellings (-lc, -ec) plus cmd's /c.
_COMMAND_FLAG = re.compile(r"\A(?:-[A-Za-z]*c|/c)\Z")


def audit_launch(server: ServerConfig, source: str) -> Iterator[Finding]:
    """Run every launch-related check against one server."""
    for check in (
        check_unpinned_runner,
        check_npx_auto_install,
        check_docker,
        check_plain_http_transport,
        check_shell_wrapper,
    ):
        yield from check(server, source)


def check_unpinned_runner(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP001: package runners that launch an unpinned package."""
    if server.command is None:
        return
    base = command_basename(server.command)
    runner, args = base, server.args
    if base == "pipx":
        if not args or args[0] != "run":
            return
        runner, args = "pipx run", args[1:]
    elif base not in _RUNNER_BASES:
        return
    if _runner_pinned(runner, args):
        return
    spec = package_spec(args) or "<unresolved>"
    yield make_finding(
        CHECK_UNPINNED_RUNNER,
        source=source,
        server=server.name,
        message=f"'{runner}' launches unpinned package '{spec}'",
        evidence=" ".join((server.command, *server.args)),
    )


def check_npx_auto_install(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP002: npx -y/--yes auto-install."""
    if server.command is None or command_basename(server.command) != "npx":
        return
    if not any(arg in {"-y", "--yes"} for arg in server.args):
        return
    yield make_finding(
        CHECK_NPX_AUTO_INSTALL,
        source=source,
        server=server.name,
        message="npx runs with -y/--yes, auto-installing without a prompt",
        evidence=" ".join((server.command, *server.args)),
    )


def check_plain_http_transport(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP004: remote transport URLs using plain http or ws."""
    if not server.url:
        return
    parsed = urlparse(server.url)
    host = parsed.hostname or ""
    if parsed.scheme not in {"http", "ws"} or host in _LOCAL_HOSTS:
        return
    yield make_finding(
        CHECK_PLAIN_HTTP_TRANSPORT,
        source=source,
        server=server.name,
        message=f"remote transport URL uses plain {parsed.scheme} ({host})",
        evidence=server.url,
    )


def check_shell_wrapper(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP005: shell interpreters used as the launch command."""
    if server.command is None or command_basename(server.command) not in _SHELLS:
        return
    flag = next((arg for arg in server.args if _COMMAND_FLAG.fullmatch(arg)), None)
    if flag is None:
        return
    yield make_finding(
        CHECK_SHELL_WRAPPER,
        source=source,
        server=server.name,
        message=(
            f"server launched through a shell wrapper ({command_basename(server.command)} {flag})"
        ),
        evidence=server.args[-1] if server.args else "",
    )


def _runner_pinned(runner: str, args: Sequence[str]) -> bool:
    spec = package_spec(args)
    if spec is None:
        return False
    if runner in {"npx", "bunx"}:
        return _npm_spec_pinned(spec)
    return bool(_PY_EXACT.search(spec)) or _npm_spec_pinned(spec)  # uvx / pipx run


def _npm_spec_pinned(spec: str) -> bool:
    stripped = spec[1:] if spec.startswith("@") else spec  # drop a scope sigil, not a version
    return bool(_NPM_EXACT.search(stripped))


def package_spec(args: Sequence[str]) -> str | None:
    """The package a runner would execute; honours -p/--package/--from/--spec and positionals.

    Other ``--flag=value`` arguments are configuration, not the package spec.
    """
    pending_value = False
    for arg in args:
        if pending_value:
            pending_value = False
            return arg
        if arg.startswith("--") and "=" in arg:
            if arg.split("=", 1)[0] in _VALUE_FLAGS:
                return arg.split("=", 1)[1]
            continue
        if arg in _VALUE_FLAGS:
            pending_value = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None
