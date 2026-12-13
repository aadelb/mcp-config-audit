"""Unit tests for report rendering: table, JSON, summary and fail-on logic."""

from __future__ import annotations

import io
import json

from rich.console import Console

from mcp_config_audit.checks import audit_config
from mcp_config_audit.config_loader import load_config
from mcp_config_audit.models import Severity
from mcp_config_audit.report import breaches, render_json, render_table, summarise
from util import FIXTURES


def make_findings():
    return audit_config(load_config(FIXTURES / "risky_config.json"))


def make_console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=200, force_terminal=False), buffer


def test_summarise_counts() -> None:
    counts = summarise(make_findings())
    assert counts["high"] == 10
    assert counts["medium"] == 3
    assert counts["low"] == 0
    assert counts["total"] == 13


def test_breaches_thresholds() -> None:
    findings = make_findings()
    assert breaches(findings, Severity.HIGH)
    assert breaches(findings, Severity.LOW)
    assert not breaches([], Severity.LOW)


def test_breaches_low_only_findings() -> None:
    from mcp_config_audit.models import Finding

    low = [
        Finding(
            check_id="MCP032",
            severity=Severity.LOW,
            source="x",
            server="s",
            message="m",
        )
    ]
    assert not breaches(low, Severity.HIGH)
    assert breaches(low, Severity.MEDIUM) is False
    assert breaches(low, Severity.LOW)


def test_render_table_lists_checks() -> None:
    console, buffer = make_console()
    render_table(make_findings(), console)
    text = buffer.getvalue()
    for check_id in (
        "MCP001",
        "MCP002",
        "MCP003",
        "MCP004",
        "MCP005",
        "MCP010",
        "MCP020",
        "MCP021",
    ):
        assert check_id in text
    assert "Total: 13 finding(s)" in text


def test_render_table_empty() -> None:
    console, buffer = make_console()
    render_table([], console)
    assert "No findings." in buffer.getvalue()
    assert "Total: 0 finding(s)" in buffer.getvalue()


def test_render_json_structure() -> None:
    payload = json.loads(
        render_json(make_findings(), scanned={"config": "x.json", "servers": ["a"]})
    )
    assert payload["tool"] == "mcp-config-audit"
    assert payload["summary"]["total"] == 13
    assert payload["scanned"] == {"config": "x.json", "servers": ["a"]}
    first = payload["findings"][0]
    for key in (
        "id",
        "severity",
        "server",
        "tool",
        "message",
        "evidence",
        "rationale",
        "remediation",
        "source",
    ):
        assert key in first
    assert {finding["id"] for finding in payload["findings"]} >= {"MCP001", "MCP010", "MCP021"}


def test_render_json_escapes_no_secret_literals() -> None:
    payload = render_json(make_findings(), scanned={})
    assert "ghp_0123456789abcdefghij" not in payload
    assert "xoxb-0123456789" not in payload
