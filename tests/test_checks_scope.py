"""Unit tests for scope checks MCP020/MCP021."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_config_audit.checks_scope import audit_scope
from util import mk_server

SOURCE = "cfg.json"


def check_ids(command: str | None, args: tuple[str, ...], **kwargs: object) -> list[str]:
    server = mk_server(command=command, args=args, **kwargs)  # type: ignore[arg-type]
    return [finding.check_id for finding in audit_scope(server, SOURCE)]


FS = ("@modelcontextprotocol/server-filesystem@2025.11.25",)


@pytest.mark.parametrize("root", ["/", "~", "$HOME", "~/", "${HOME}"])
def test_wide_filesystem_roots_flagged(root: str) -> None:
    ids = check_ids("npx", (*FS, root))
    assert "MCP020" in ids


@pytest.mark.parametrize("root", ["/.", "//", "/srv/..", "/home/someone-else"])
def test_redundant_wide_root_spellings_flagged(root: str) -> None:
    ids = check_ids("npx", (*FS, root))
    assert "MCP020" in ids, root


def test_actual_home_directory_root_flagged() -> None:
    ids = check_ids("npx", (*FS, str(Path.home())))
    assert "MCP020" in ids


@pytest.mark.parametrize(
    "root", ["/data/projects", "~/projects", "/srv/docs", "/srv/.", "/home", "/homepage"]
)
def test_narrow_filesystem_roots_pass(root: str) -> None:
    ids = check_ids("npx", (*FS, root))
    assert "MCP020" not in ids


def test_marker_required_for_filesystem_check() -> None:
    # "~" as an argument alone does not make a server a filesystem server.
    assert check_ids("uvx", ("some-server==1.0", "~")) == []


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("uvx", ("mcp-shell",)),
        ("terminal-server", ()),
        ("npx", ("@example/server-ssh",)),
        ("uvx", ("desktop-commander",)),
    ],
)
def test_arbitrary_exec_markers_flagged(command: str, args: tuple[str, ...]) -> None:
    ids = check_ids(command, args)
    assert "MCP021" in ids


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("uvx", ("weather==1.2",)),
        ("npx", ("@modelcontextprotocol/server-filesystem@2025.11.25", "/data")),
        ("docker", ("run", "--rm", "nginx:1.27")),
    ],
)
def test_benign_servers_not_flagged(command: str, args: tuple[str, ...]) -> None:
    assert check_ids(command, args) == []


def test_marker_in_a_data_path_is_not_the_servers_identity() -> None:
    # A filesystem server pointed at a directory whose name merely contains a
    # marker is not itself an execution wrapper.
    ids = check_ids("npx", (*FS, "/srv/terminal-docs"))
    assert "MCP021" not in ids


def test_marker_in_package_spec_is_flagged() -> None:
    ids = check_ids("npx", ("mcp-server-ssh", "/srv/docs"))
    assert "MCP021" in ids


def test_one_finding_per_server_for_exec() -> None:
    # Multiple markers in one server produce a single MCP021 finding.
    ids = check_ids("uvx", ("mcp-shell-terminal",))
    assert ids.count("MCP021") == 1
