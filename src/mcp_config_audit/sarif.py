"""SARIF 2.1.0 output for CI integration."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .checks import CHECK_BY_ID, REGISTRY
from .models import Finding

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def render_sarif(findings: Sequence[Finding]) -> str:
    """Render findings as a SARIF 2.1.0 log with one rule per check."""
    sarif: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "mcp-config-audit",
                        "version": __version__,
                        "rules": [_rule(check.check_id) for check in REGISTRY],
                    }
                },
                "results": [_result(finding) for finding in findings],
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def _rule(check_id: str) -> dict[str, Any]:
    check = CHECK_BY_ID[check_id]
    return {
        "id": check.check_id,
        "name": _rule_name(check.check_id, check.title),
        "shortDescription": {"text": check.title},
        "fullDescription": {"text": check.rationale},
        "help": {"text": check.remediation},
        "defaultConfiguration": {"level": check.severity.sarif_level},
    }


def _result(finding: Finding) -> dict[str, Any]:
    check = CHECK_BY_ID[finding.check_id]
    message = f"{check.title}: {finding.message}"
    if finding.evidence:
        message += f" (evidence: {finding.evidence})"
    location: dict[str, Any] = {"logicalLocations": [{"name": finding.server, "kind": "resource"}]}
    if finding.tool:
        location["logicalLocations"].append({"name": finding.tool, "kind": "resource"})
    if finding.source:
        location["physicalLocation"] = {"artifactLocation": {"uri": _artifact_uri(finding.source)}}
    return {
        "ruleId": finding.check_id,
        "level": finding.severity.sarif_level,
        "message": {"text": message},
        "locations": [location],
        "properties": {"remediation": check.remediation},
    }


def _artifact_uri(source: str) -> str:
    """A spec-valid file URI for an artifact location (never a bare OS path)."""
    return Path(source).absolute().as_uri()


def _rule_name(check_id: str, title: str) -> str:
    words = re.findall(r"[A-Za-z0-9]+", title)
    return check_id + "".join(word.capitalize() for word in words)
