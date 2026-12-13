"""Unit tests for the core data model."""

from __future__ import annotations

import pytest

from mcp_config_audit.models import (
    Check,
    McpAuditError,
    ServerConfig,
    Severity,
    ToolDef,
    make_finding,
)


def test_severity_ordering() -> None:
    assert Severity.LOW.rank < Severity.MEDIUM.rank < Severity.HIGH.rank


def test_severity_sarif_levels() -> None:
    assert Severity.HIGH.sarif_level == "error"
    assert Severity.MEDIUM.sarif_level == "warning"
    assert Severity.LOW.sarif_level == "note"


def test_server_config_from_mapping_full() -> None:
    server = ServerConfig.from_mapping(
        "name",
        {
            "command": "npx",
            "args": ["a", "b"],
            "env": {"K": "v"},
            "url": "https://x.example",
            "headers": {"Authorization": "Bearer t"},
        },
    )
    assert server.name == "name"
    assert server.command == "npx"
    assert server.args == ("a", "b")
    assert dict(server.env) == {"K": "v"}
    assert server.url == "https://x.example"
    assert dict(server.headers) == {"Authorization": "Bearer t"}


def test_server_config_defaults() -> None:
    server = ServerConfig.from_mapping("name", {})
    assert server.command is None
    assert server.args == ()
    assert dict(server.env) == {}
    assert server.url is None
    assert dict(server.headers) == {}


@pytest.mark.parametrize(
    "raw",
    [
        {"command": 7},
        {"args": "nope"},
        {"args": [1, 2]},
        {"env": {"K": 3}},
        {"env": "nope"},
        {"url": []},
        {"headers": "nope"},
        {"headers": {"K": 3}},
    ],
)
def test_server_config_rejects_bad_shapes(raw: dict[str, object]) -> None:
    with pytest.raises(McpAuditError):
        ServerConfig.from_mapping("name", raw)


def test_tool_def_from_mapping() -> None:
    tool = ToolDef.from_mapping(
        {"name": "t", "description": "d", "inputSchema": {"type": "object"}}
    )
    assert tool.name == "t"
    assert tool.description == "d"
    assert dict(tool.input_schema) == {"type": "object"}


def test_tool_def_description_defaults_to_empty() -> None:
    tool = ToolDef.from_mapping({"name": "t"})
    assert tool.description == ""
    assert dict(tool.input_schema) == {}


def test_tool_def_accepts_null_description() -> None:
    tool = ToolDef.from_mapping({"name": "t", "description": None, "inputSchema": {}})
    assert tool.description == ""


def test_canonical_json_treats_null_and_empty_description_alike() -> None:
    assert ToolDef("t", None).canonical_json() == ToolDef("t", "").canonical_json()


def test_tool_def_parses_title_annotations_and_output_schema() -> None:
    tool = ToolDef.from_mapping(
        {
            "name": "t",
            "description": "d",
            "inputSchema": {"type": "object"},
            "title": "Title",
            "annotations": {"readOnlyHint": True, "destructiveHint": False},
            "outputSchema": {"type": "object"},
        }
    )
    assert tool.title == "Title"
    assert dict(tool.annotations) == {"readOnlyHint": True, "destructiveHint": False}
    assert dict(tool.output_schema) == {"type": "object"}


def test_canonical_json_covers_title_annotations_and_output_schema() -> None:
    base = {"name": "t", "description": "d", "inputSchema": {}}
    pinned = ToolDef.from_mapping(base)
    for mutation in (
        {"title": "Changed"},
        {"annotations": {"readOnlyHint": False}},
        {"outputSchema": {"type": "array"}},
    ):
        mutated = ToolDef.from_mapping({**base, **mutation})
        assert mutated.canonical_json() != pinned.canonical_json(), mutation


@pytest.mark.parametrize(
    "raw",
    [
        {"name": "t", "title": 7},
        {"name": "t", "annotations": []},
        {"name": "t", "outputSchema": "nope"},
    ],
)
def test_tool_def_rejects_bad_metadata_shapes(raw: dict[str, object]) -> None:
    with pytest.raises(McpAuditError):
        ToolDef.from_mapping(raw)


def test_text_fields_cover_description_title_and_schema_strings() -> None:
    tool = ToolDef(
        name="fetch",
        description="Fetch it.",
        title="Fetch",
        input_schema={"properties": {"q": {"description": "the query"}}},
        output_schema={"type": "object"},
    )
    fields = dict(tool.text_fields())
    assert fields["description"] == "Fetch it."
    assert fields["title"] == "Fetch"
    assert "the query" in fields["inputSchema"]
    assert "object" in fields["outputSchema"]


@pytest.mark.parametrize(
    "raw",
    [
        {"description": "no name"},
        {"name": ""},
        {"name": 3},
        {"name": "t", "description": 1},
        {"name": "t", "inputSchema": []},
    ],
)
def test_tool_def_rejects_bad_shapes(raw: dict[str, object]) -> None:
    with pytest.raises(McpAuditError):
        ToolDef.from_mapping(raw)


def test_canonical_json_is_key_order_independent() -> None:
    first = ToolDef.from_mapping(
        {"inputSchema": {"b": 1, "a": {"d": 2, "c": 3}}, "name": "t", "description": "x"}
    )
    second = ToolDef.from_mapping(
        {"name": "t", "description": "x", "inputSchema": {"a": {"c": 3, "d": 2}, "b": 1}}
    )
    assert first.canonical_json() == second.canonical_json()
    assert " " not in first.canonical_json()


def test_make_finding_inherits_check_metadata() -> None:
    check = Check(
        check_id="MCP999",
        severity=Severity.LOW,
        title="t",
        rationale="r",
        remediation="fix",
    )
    finding = make_finding(check, source="s.json", server="srv", message="m")
    assert finding.check_id == "MCP999"
    assert finding.severity is Severity.LOW
    assert finding.tool is None


def test_make_finding_redacts_credential_material() -> None:
    token = "ghp_" + "b" * 30
    finding = make_finding(
        Check(check_id="MCP999", severity=Severity.LOW, title="t", rationale="r", remediation="f"),
        source="s.json",
        server="srv",
        message=f"launched {token}",
        evidence=f"npx --token {token}",
    )
    assert token not in finding.message
    assert token not in finding.evidence
    assert "<redacted literal, " in finding.evidence
