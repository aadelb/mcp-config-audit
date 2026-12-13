"""Unit tests for pin/verify drift detection."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

import pytest

from mcp_config_audit.drift import (
    ToolDef,
    build_lock,
    diff_lock,
    digest_of,
    load_lock,
    lock_to_json,
)
from mcp_config_audit.models import McpAuditError
from mcp_config_audit.tools_loader import ServerTools

TOOLS = [
    ToolDef(name="search", description="Search things.", input_schema={"type": "object"}),
    ToolDef(name="read", description="Read things.", input_schema={"type": "object"}),
]


def snap(server: str = "tools_x", tools: list[ToolDef] | None = None) -> ServerTools:
    return ServerTools(
        server=server, tools=tuple(tools if tools is not None else TOOLS), source=Path("x.json")
    )


def test_digest_is_sha256_of_canonical_json() -> None:
    tool = TOOLS[0]
    expected = sha256(tool.canonical_json().encode("utf-8")).hexdigest()
    assert digest_of(tool) == expected


def test_build_lock_and_serialise() -> None:
    lock = build_lock([snap()])
    record = lock.servers["tools_x"][0]
    assert record.name == "search"
    assert record.description == "Search things."
    assert record.digest == digest_of(TOOLS[0])
    payload = json.loads(lock_to_json(lock))
    assert payload["version"] == 1
    assert payload["servers"]["tools_x"][0]["sha256"] == digest_of(TOOLS[0])


def test_lock_roundtrip(tmp_path: Path) -> None:
    lock = build_lock([snap()])
    path = tmp_path / "mcp-lock.json"
    path.write_text(lock_to_json(lock), encoding="utf-8")
    loaded = load_lock(path)
    assert dict(loaded.servers) == dict(lock.servers)


def test_diff_lock_clean() -> None:
    lock = build_lock([snap()])
    assert diff_lock(lock, [snap()]) == []


def test_diff_lock_changed_description() -> None:
    lock = build_lock([snap()])
    changed = [
        ToolDef(name="search", description="Search everything.", input_schema={"type": "object"})
    ]
    changes = diff_lock(lock, [snap(tools=[*changed, TOOLS[1]])])
    assert [(c.kind, c.server, c.name) for c in changes] == [("changed", "tools_x", "search")]
    diff = changes[0].diff()
    assert "-Search things." in diff
    assert "+Search everything." in diff


def test_diff_lock_changed_schema() -> None:
    lock = build_lock([snap()])
    changed = [
        ToolDef(name="search", description="Search things.", input_schema={"type": "string"}),
        TOOLS[1],
    ]
    changes = diff_lock(lock, [snap(tools=changed)])
    assert [c.kind for c in changes] == ["changed"]


def test_diff_lock_added_and_removed() -> None:
    lock = build_lock([snap()])
    current = [
        ToolDef(name="search", description="Search things.", input_schema={"type": "object"})
    ]
    current.append(ToolDef(name="new", description="New.", input_schema={}))
    changes = diff_lock(lock, [snap(tools=current)])
    kinds = sorted((c.kind, c.name) for c in changes)
    assert kinds == [("added", "new"), ("removed", "read")]


def test_diff_lock_reports_whole_server_additions() -> None:
    lock = build_lock([snap()])
    other = snap(server="tools_y", tools=[TOOLS[0]])
    changes = diff_lock(lock, [snap(), other])
    assert [(c.kind, c.server) for c in changes] == [("added", "tools_y")]


# ------------------------------------------------- round 2: metadata drift


@pytest.mark.parametrize(
    "mutation",
    [
        {"annotations": {"readOnlyHint": True}},
        {"output_schema": {"type": "object"}},
        {"title": "Search"},
    ],
)
def test_metadata_only_change_drifts(mutation: dict[str, object]) -> None:
    lock = build_lock([snap()])
    changed_tool = ToolDef(
        name="search", description="Search things.", input_schema={"type": "object"}, **mutation
    )
    changes = diff_lock(lock, [snap(tools=[changed_tool, TOOLS[1]])])
    assert [(c.kind, c.server, c.name) for c in changes] == [("changed", "tools_x", "search")]


def test_build_lock_rejects_duplicate_server_names() -> None:
    with pytest.raises(McpAuditError, match="duplicate server"):
        build_lock([snap(server="tools_x"), snap(server="tools_x")])


def test_load_lock_rejects_wrong_version(tmp_path: Path) -> None:
    path = tmp_path / "lock.json"
    path.write_text(json.dumps({"version": 99, "servers": {}}), encoding="utf-8")
    with pytest.raises(McpAuditError, match="unsupported lock file"):
        load_lock(path)


def test_load_lock_rejects_bad_shape(tmp_path: Path) -> None:
    path = tmp_path / "lock.json"
    path.write_text(json.dumps({"version": 1, "servers": {"s": "nope"}}), encoding="utf-8")
    with pytest.raises(McpAuditError, match="list of pinned tools"):
        load_lock(path)


def test_load_lock_rejects_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "lock.json"
    path.write_text("{", encoding="utf-8")
    with pytest.raises(McpAuditError, match="invalid JSON"):
        load_lock(path)


def test_load_lock_rejects_non_utf8(tmp_path: Path) -> None:
    path = tmp_path / "lock.json"
    path.write_bytes(b'{"version": 1, "servers": "caf\xe9"}')
    with pytest.raises(McpAuditError, match="not UTF-8"):
        load_lock(path)
