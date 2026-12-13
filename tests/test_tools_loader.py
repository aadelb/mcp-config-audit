"""Unit tests for tool snapshot loading."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcp_config_audit.models import McpAuditError
from mcp_config_audit.tools_loader import load_tools
from util import FIXTURES


def test_load_array_snapshot_named_after_stem() -> None:
    snapshots = load_tools(FIXTURES / "tools_benign.json")
    assert len(snapshots) == 1
    assert snapshots[0].server == "tools_benign"
    assert [tool.name for tool in snapshots[0].tools] == ["search", "read_page"]


def test_load_tools_object_wrapping(tmp_path: Path) -> None:
    wrapped = tmp_path / "wrapped.json"
    payload = {"tools": json.loads((FIXTURES / "tools_benign.json").read_text(encoding="utf-8"))}
    wrapped.write_text(json.dumps(payload), encoding="utf-8")
    snapshots = load_tools(wrapped)
    assert len(snapshots) == 1
    assert snapshots[0].server == "wrapped"
    assert len(snapshots[0].tools) == 2


def test_load_server_mapping_keeps_names() -> None:
    snapshots = load_tools(FIXTURES / "tools_map.json")
    assert [snapshot.server for snapshot in snapshots] == ["alpha", "beta"]
    assert all(len(snapshot.tools) == 1 for snapshot in snapshots)


def test_load_directory_of_snapshots(tmp_path: Path) -> None:
    (tmp_path / "alpha.json").write_text(
        json.dumps([{"name": "a", "description": "d", "inputSchema": {}}]), encoding="utf-8"
    )
    snapshots = load_tools(tmp_path)
    assert [snapshot.server for snapshot in snapshots] == ["alpha"]


def test_null_description_loads_as_empty(tmp_path: Path) -> None:
    nulls = tmp_path / "nulls.json"
    nulls.write_text(
        json.dumps([{"name": "t", "description": None, "inputSchema": {}}]), encoding="utf-8"
    )
    snapshots = load_tools(nulls)
    assert snapshots[0].tools[0].description == ""


def test_empty_tools_directory_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(McpAuditError, match="no tool snapshot"):
        load_tools(tmp_path)


def test_missing_path_is_rejected() -> None:
    with pytest.raises(McpAuditError, match="does not exist"):
        load_tools(FIXTURES / "nope.json")


def test_unexpected_payload_shape_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps("just a string"), encoding="utf-8")
    with pytest.raises(McpAuditError, match="expected a JSON array"):
        load_tools(bad)


def test_empty_mapping_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "empty.json"
    bad.write_text("{}", encoding="utf-8")
    with pytest.raises(McpAuditError, match="no tool entries"):
        load_tools(bad)


def test_tool_without_name_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "noname.json"
    bad.write_text(json.dumps([{"description": "d"}]), encoding="utf-8")
    with pytest.raises(McpAuditError, match="'name'"):
        load_tools(bad)


def test_non_list_mapping_entry_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "badmap.json"
    bad.write_text(json.dumps({"alpha": {"name": "a"}}), encoding="utf-8")
    with pytest.raises(McpAuditError, match="must be a list"):
        load_tools(bad)


def test_invalid_json_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "broken.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(McpAuditError, match="invalid JSON"):
        load_tools(bad)
