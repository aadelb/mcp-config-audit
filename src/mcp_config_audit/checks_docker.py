"""Check MCP003: docker run flags and mounts that widen the container's reach."""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence

from .models import Check, Finding, ServerConfig, Severity, make_finding
from .paths import command_basename, normalize_host_path, wide_host_path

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

CHECKS: tuple[Check, ...] = (CHECK_DOCKER_ESCAPE,)

#: /var/run is a symlink to /run on modern hosts; both spellings name the same socket.
_DOCKER_SOCKETS = frozenset({"/var/run/docker.sock", "/run/docker.sock"})


def check_docker(server: ServerConfig, source: str) -> Iterator[Finding]:
    """MCP003: docker run flags and mounts that widen the container's reach."""
    if server.command is None or command_basename(server.command) != "docker":
        return
    if "run" not in server.args:  # global flags (docker -H ... run ...) may precede it
        return
    args = server.args[server.args.index("run") + 1 :]
    if any(arg == "--privileged" or arg.startswith("--privileged=") for arg in args):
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
    for host in _mount_sources(args):
        if normalize_host_path(host) in _DOCKER_SOCKETS:
            yield make_finding(
                CHECK_DOCKER_ESCAPE,
                source=source,
                server=server.name,
                message="the Docker socket is mounted, enabling container escape",
            )
        elif host.startswith(("/", "~", "$")) and wide_host_path(host):
            yield make_finding(
                CHECK_DOCKER_ESCAPE,
                source=source,
                server=server.name,
                message=f"bind mount exposes host path {host!r}",
            )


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
        elif arg.startswith("-v") and not arg.startswith("--"):  # attached form: -v/:/host
            yield arg[2:].split(":", 1)[0]
        elif arg == "--mount" and index + 1 < len(args):
            yield from _mount_source_value(args[index + 1])
        elif arg.startswith("--mount="):
            yield from _mount_source_value(arg.split("=", 1)[1])


def _mount_source_value(value: str) -> Iterator[str]:
    match = re.search(r"(?:source|src)=([^,]+)", value)
    if match:
        yield match.group(1)
