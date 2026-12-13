"""Rendering findings: a rich table, JSON, severity summary and fail-on logic."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .checks import CHECK_BY_ID
from .models import Finding, Severity

_SEVERITY_STYLE = {
    Severity.HIGH: "[red]high[/red]",
    Severity.MEDIUM: "[yellow]medium[/yellow]",
    Severity.LOW: "[cyan]low[/cyan]",
}


def summarise(findings: Sequence[Finding]) -> dict[str, int]:
    """Count findings per severity plus a total."""
    counts: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity.value] += 1
    counts["total"] = len(findings)
    return counts


def breaches(findings: Sequence[Finding], fail_on: Severity) -> bool:
    """Whether any finding is at or above the ``fail_on`` severity."""
    return any(finding.severity.rank >= fail_on.rank for finding in findings)


def render_table(findings: Sequence[Finding], console: Console) -> None:
    """Render findings as a rich table, or a clean bill when there are none."""
    if findings:
        table = Table(title="mcp-config-audit findings")
        table.add_column("Check", style="bold", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Location")
        table.add_column("Finding")
        table.add_column("Fix", max_width=38)
        for finding in findings:
            table.add_row(
                finding.check_id,
                _SEVERITY_STYLE[finding.severity],
                _location(finding),
                _finding_text(finding),
                escape(CHECK_BY_ID[finding.check_id].remediation),
            )
        console.print(table)
    else:
        console.print("[green]No findings.[/green]")
    counts = summarise(findings)
    console.print(
        f"Total: {counts['total']} finding(s) "
        f"(high={counts['high']}, medium={counts['medium']}, low={counts['low']})"
    )


def render_json(findings: Sequence[Finding], scanned: Mapping[str, Any]) -> str:
    """Render findings and scan metadata as a JSON document."""
    payload: dict[str, Any] = {
        "tool": "mcp-config-audit",
        "version": __version__,
        "summary": summarise(findings),
        "scanned": dict(scanned),
        "findings": [_finding_dict(finding) for finding in findings],
    }
    return json.dumps(payload, indent=2)


def _finding_dict(finding: Finding) -> dict[str, Any]:
    check = CHECK_BY_ID[finding.check_id]
    return {
        "id": finding.check_id,
        "severity": finding.severity.value,
        "server": finding.server,
        "tool": finding.tool,
        "message": finding.message,
        "evidence": finding.evidence,
        "rationale": check.rationale,
        "remediation": check.remediation,
        "source": finding.source,
    }


def _location(finding: Finding) -> str:
    location = escape(finding.server)
    if finding.tool:
        location += f"/{escape(finding.tool)}"
    return location


def _finding_text(finding: Finding) -> str:
    text = escape(finding.message)
    if finding.evidence:
        text += f"\n[dim]{escape(finding.evidence)}[/dim]"
    return text
