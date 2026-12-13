"""Checks MCP001-MCP005: how servers are launched and reached."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Sequence
from pathlib import PurePath
from urllib.parse import urlparse

from .models import Check, Finding, ServerConfig, Severity, make_finding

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
CHECK_DOCKER_ESCAPE = Check(
    check_id="MCP003",
    severity=Severity.HIGH,
    title="Docker escape surface",
    rationale=(
        "docker run with privileged mode, host networking, the Docker socket or a "
        "root/home bind mount can escape container isolation."
    ),
    remediation=(
        "Drop --privileged and host networking; do not mount /var/run/docker.sock, "
        "/ or the home directory into the container."
    ),
)
CHECK_PLAIN_HTTP_TRANSPORT = Check(
    check_id="MCP004",
    severity=Severity.MEDIUM,
    title="Plain-text transport",
    rationale="Plain http transport exposes prompts, tool output and credentials to interception.",
    remediation="Use https:// for remote servers.",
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
    CHECK_DOCKER_ESCAPE,
    CHECK_PLAIN_HTTP_TRANSPORT,
    CHECK_SHELL_WRAPPER,
)

_RUNNER_BASES = frozenset({"npx", "bunx", "uvx"})
_VALUE_FLAGS = frozenset({"-p", "--package", "--from", "--spec"})
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "fish"})
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_DOCKER_SOCK = "/var/run/docker.sock"
_NPM_VERSION = re.compile(r"@\d+(\.\d+)*([-+.\w]+)?$")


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
    base = _basename(server.command)
    runner, args = base, server.args
    if base == "pipx":
        if not args or args[0] != "run":
            return
        runner, args = "pipx run", args[1:]
    elif base not in _RUNNER_BASES:
        return
    if _runner_pinned(runner, args):
        return
    spec = _package_spec(args) or "<unresolved>"
    yield make_finding(
        CHECK_UNPINNED_RUNNER,
        source=source,
        server=server.name,
        message=f"'{runner}' launches unpinned package '{spec}'",
        evidence=" ".join((server.command, *args)),
    )


def check_npx_auto_install(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP002: npx -y/--yes auto-install."""
    if server.command is None or _basename(server.command) != "npx":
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


def check_docker(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP003: docker run flags and mounts that widen the container's reach."""
    if server.command is None or _basename(server.command) != "docker":
        return
    args = server.args
    if "run" not in args[:2]:
        return
    if "--privileged" in args:
        yield make_finding(
            CHECK_DOCKER_ESCAPE,
            source=source,
            server=server.name,
            message="--privileged grants the container full device access",
        )
    if _host_network(args):
        yield make_finding(
            CHECK_DOCKER_ESCAPE,
            source=source,
            server=server.name,
            message="docker run shares the host network stack",
        )
    if any(_DOCKER_SOCK in arg for arg in args):
        yield make_finding(
            CHECK_DOCKER_ESCAPE,
            source=source,
            server=server.name,
            message="the Docker socket is mounted, enabling container escape",
        )
    for host in _mount_sources(args):
        if host.startswith(("/", "~", "$")) and _is_wide_host_mount(host):
            yield make_finding(
                CHECK_DOCKER_ESCAPE,
                source=source,
                server=server.name,
                message=f"bind mount exposes host path {host!r}",
            )


def check_plain_http_transport(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP004: remote transport URLs using plain http."""
    if not server.url:
        return
    parsed = urlparse(server.url)
    host = parsed.hostname or ""
    if parsed.scheme != "http" or host in _LOCAL_HOSTS:
        return
    yield make_finding(
        CHECK_PLAIN_HTTP_TRANSPORT,
        source=source,
        server=server.name,
        message=f"remote transport URL uses plain http ({host})",
        evidence=server.url,
    )


def check_shell_wrapper(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP005: shell interpreters used as the launch command."""
    if server.command is None or _basename(server.command) not in _SHELLS:
        return
    if "-c" not in server.args:
        return
    yield make_finding(
        CHECK_SHELL_WRAPPER,
        source=source,
        server=server.name,
        message=f"server launched through a shell wrapper ({_basename(server.command)} -c)",
        evidence=server.args[-1] if server.args else "",
    )


def _basename(command: str) -> str:
    name = PurePath(command).name
    return name.removesuffix(".cmd").removesuffix(".exe")


def _runner_pinned(runner: str, args: Sequence[str]) -> bool:
    if runner in {"npx", "bunx"}:
        spec = _package_spec(args)
        return spec is not None and _npm_spec_pinned(spec)
    # uvx / pipx run: any `pkg==version` (or npm-style `pkg@1.2.3`) argument pins the run
    return any("==" in arg or _npm_spec_pinned(arg) for arg in args)


def _npm_spec_pinned(spec: str) -> bool:
    stripped = spec[1:] if spec.startswith("@") else spec  # drop a scope sigil, not a version
    return bool(_NPM_VERSION.search(stripped))


def _package_spec(args: Sequence[str]) -> str | None:
    """First package-looking argument; honours --flag=value and -p value forms."""
    pending_value = False
    for arg in args:
        if pending_value:
            pending_value = False
            return arg
        if arg.startswith("--") and "=" in arg:
            return arg.split("=", 1)[1]
        if arg in _VALUE_FLAGS:
            pending_value = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _host_network(args: Sequence[str]) -> bool:
    for index, arg in enumerate(args):
        if arg in {"--network", "--net"} and index + 1 < len(args) and args[index + 1] == "host":
            return True
        if arg in {"--network=host", "--net=host"}:
            return True
    return False


def _mount_sources(args: Sequence[str]) -> Iterator[str]:
    """Yield host-side paths from -v/--volume and --mount arguments."""
    for index, arg in enumerate(args):
        if arg in {"-v", "--volume"} and index + 1 < len(args):
            yield args[index + 1].split(":", 1)[0]
        elif arg.startswith("--volume="):
            yield arg.split("=", 1)[1].split(":", 1)[0]
        elif arg == "--mount" and index + 1 < len(args):
            yield from _mount_source_value(args[index + 1])
        elif arg.startswith("--mount="):
            yield from _mount_source_value(arg.split("=", 1)[1])


def _mount_source_value(value: str) -> Iterator[str]:
    match = re.search(r"(?:source|src)=([^,]+)", value)
    if match:
        yield match.group(1)


def _is_wide_host_mount(host: str) -> bool:
    if host in {"/", "~", "$HOME"}:
        return True
    try:
        return bool(host) and os.path.expanduser(host) == os.path.expanduser("~")
    except RuntimeError:  # home directory cannot be determined
        return False
