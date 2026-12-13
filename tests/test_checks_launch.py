"""Unit tests for launch checks MCP001-MCP005."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_config_audit.checks_launch import (
    check_docker,
    check_npx_auto_install,
    check_plain_http_transport,
    check_shell_wrapper,
    check_unpinned_runner,
)
from mcp_config_audit.models import ServerConfig
from util import mk_server

SOURCE = "cfg.json"


def ids(server: ServerConfig) -> list[str]:
    findings = []
    findings.extend(check_unpinned_runner(server, SOURCE))
    findings.extend(check_npx_auto_install(server, SOURCE))
    findings.extend(check_docker(server, SOURCE))
    findings.extend(check_plain_http_transport(server, SOURCE))
    findings.extend(check_shell_wrapper(server, SOURCE))
    return [finding.check_id for finding in findings]


# ---------------------------------------------------------------- MCP001


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        ("npx", ("pkg",), True),
        ("npx", ("-y", "@scope/pkg"), True),
        ("bunx", ("pkg",), True),
        ("uvx", ("mcp-server",), True),
        ("pipx", ("run", "pycowsay"), True),
        ("npx", ("pkg@1.2.3", "/data"), False),
        ("npx", ("@scope/pkg@2.0.0", "/data"), False),
        ("bunx", ("--package", "pkg@3.1.4"), False),
        ("npx", ("--package=pkg@3.1.4", "bin"), False),
        ("uvx", ("--from", "pkg==1.0.0", "tool"), False),
        ("uvx", ("pkg==1.4.2", "--token", "t"), False),
        ("pipx", ("run", "pkg==0.9.1"), False),
        ("/usr/bin/npx", ("pkg@1.0.0",), False),
        ("/usr/bin/npx", ("pkg",), True),
        ("python", ("-m", "server"), False),
        ("pipx", ("install", "pkg"), False),
    ],
)
def test_unpinned_runner(command: str, args: tuple[str, ...], expected: bool) -> None:
    findings = list(check_unpinned_runner(mk_server(command=command, args=args), SOURCE))
    assert bool(findings) is expected
    if expected:
        assert findings[0].check_id == "MCP001"
        assert findings[0].severity.value == "high"


def test_scoped_package_without_version_is_unpinned() -> None:
    # A leading @scope is not a version pin; only @scope/pkg@1.2.3 is pinned.
    findings = list(check_unpinned_runner(mk_server(command="npx", args=("@scope/pkg",)), SOURCE))
    assert findings and "unpinned" in findings[0].message


def test_server_without_command_is_skipped() -> None:
    assert list(check_unpinned_runner(mk_server(command=None, url="https://x"), SOURCE)) == []


# ---------------------------------------------------------------- MCP002


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        ("npx", ("-y", "pkg"), True),
        ("npx", ("--yes", "pkg"), True),
        ("npx", ("pkg",), False),
        ("uvx", ("-y", "pkg"), False),
    ],
)
def test_npx_auto_install(command: str, args: tuple[str, ...], expected: bool) -> None:
    findings = list(check_npx_auto_install(mk_server(command=command, args=args), SOURCE))
    assert bool(findings) is expected
    if expected:
        assert findings[0].check_id == "MCP002"
        assert findings[0].severity.value == "medium"


# ---------------------------------------------------------------- MCP003


def test_docker_privileged() -> None:
    findings = list(
        check_docker(mk_server(command="docker", args=("run", "--privileged", "img")), SOURCE)
    )
    assert [f.message for f in findings if "privileged" in f.message]


def test_docker_host_network_forms() -> None:
    for args in (
        ("run", "--network", "host", "img"),
        ("run", "--net=host", "img"),
        ("run", "--network=host", "img"),
    ):
        findings = list(check_docker(mk_server(command="docker", args=args), SOURCE))
        assert any("host network" in f.message for f in findings), args


@pytest.mark.parametrize(
    "mount",
    [
        ("-v", "/var/run/docker.sock:/var/run/docker.sock"),
        ("--volume=/var/run/docker.sock:/var/run/docker.sock",),
        ("--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock"),
        ("--mount=source=/var/run/docker.sock,target=/x",),
    ],
)
def test_docker_socket_mount(mount: tuple[str, ...]) -> None:
    findings = list(check_docker(mk_server(command="docker", args=("run", *mount, "img")), SOURCE))
    assert any("Docker socket" in f.message for f in findings), mount


@pytest.mark.parametrize(
    "host",
    ["/", "~", "$HOME"],
)
def test_docker_wide_host_mounts(host: str) -> None:
    findings = list(
        check_docker(
            mk_server(command="docker", args=("run", "-v", f"{host}:/host", "img")), SOURCE
        )
    )
    assert any("bind mount" in f.message for f in findings), host


def test_docker_actual_home_mount() -> None:
    home = str(Path.home())
    findings = list(
        check_docker(
            mk_server(command="docker", args=("run", "-v", f"{home}:/host", "img")), SOURCE
        )
    )
    assert any("bind mount" in f.message for f in findings)


@pytest.mark.parametrize(
    "mount",
    [
        ("-v", "/data:/data"),
        ("-v", "~/projects:/work"),
        ("-v", "named-volume:/data"),
        ("--mount", "type=volume,source=myvol,target=/data"),
    ],
)
def test_docker_benign_mounts(mount: tuple[str, ...]) -> None:
    findings = list(check_docker(mk_server(command="docker", args=("run", *mount, "img")), SOURCE))
    assert findings == []


def test_docker_benign_run() -> None:
    args = ("run", "--rm", "-i", "-v", "/data:/data", "image:2.0")
    assert list(check_docker(mk_server(command="docker", args=args), SOURCE)) == []


def test_docker_other_subcommands_ignored() -> None:
    assert (
        list(check_docker(mk_server(command="docker", args=("build", "."), url=None), SOURCE)) == []
    )


# ---------------------------------------------------------------- MCP004


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://mcp.example.org/sse", True),
        ("https://mcp.example.org/sse", False),
        ("http://localhost:3333/mcp", False),
        ("http://127.0.0.1:8080", False),
    ],
)
def test_plain_http_transport(url: str, expected: bool) -> None:
    findings = list(check_plain_http_transport(mk_server(command=None, url=url), SOURCE))
    assert bool(findings) is expected
    if expected:
        assert findings[0].check_id == "MCP004"


# ---------------------------------------------------------------- MCP005


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        ("/bin/bash", ("-c", "uvx server"), True),
        ("sh", ("-c", "echo hi"), True),
        ("zsh", ("-c", "x"), True),
        ("npx.exe", ("-c", "x"), False),
        ("bash", ("-lc", "x"), False),
        ("python", ("-c", "print(1)"), False),
    ],
)
def test_shell_wrapper(command: str, args: tuple[str, ...], expected: bool) -> None:
    findings = list(check_shell_wrapper(mk_server(command=command, args=args), SOURCE))
    assert bool(findings) is expected
    if expected:
        assert findings[0].check_id == "MCP005"


def test_risky_fixture_aggregate() -> None:
    server = mk_server(command="npx", args=("-y", "pkg"), env={"T": "ghp_" + "a" * 36})
    assert "MCP001" in ids(server)
    assert "MCP002" in ids(server)
    assert "MCP010" not in ids(server)  # secrets live in their own module
