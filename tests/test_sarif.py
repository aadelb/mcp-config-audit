"""Structure validation for SARIF 2.1.0 output."""

from __future__ import annotations

import json

from mcp_config_audit.checks import REGISTRY, audit_config, audit_tools
from mcp_config_audit.config_loader import load_config
from mcp_config_audit.sarif import render_sarif
from mcp_config_audit.tools_loader import load_tools
from util import FIXTURES


def make_findings():
    findings = audit_config(load_config(FIXTURES / "risky_config.json"))
    findings.extend(
        audit_tools(
            load_tools(FIXTURES / "tools_risky.json")
            + load_tools(FIXTURES / "tools_alpha.json")
            + load_tools(FIXTURES / "tools_beta.json")
        )
    )
    return findings


def sarif() -> dict[str, object]:
    return json.loads(render_sarif(make_findings()))


def test_sarif_version_and_schema() -> None:
    log = sarif()
    assert log["version"] == "2.1.0"
    assert "sarif-2.1.0" in str(log["$schema"])


def test_sarif_driver_metadata() -> None:
    driver = sarif()["runs"][0]["tool"]["driver"]  # type: ignore[index]
    assert driver["name"] == "mcp-config-audit"
    assert driver["version"]
    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert rule_ids == [check.check_id for check in REGISTRY]


def test_sarif_rules_declare_levels_and_help() -> None:
    rules = sarif()["runs"][0]["tool"]["driver"]["rules"]  # type: ignore[index]
    by_id = {rule["id"]: rule for rule in rules}
    assert by_id["MCP001"]["defaultConfiguration"]["level"] == "error"
    assert by_id["MCP004"]["defaultConfiguration"]["level"] == "warning"
    assert by_id["MCP032"]["defaultConfiguration"]["level"] == "note"
    assert "Pin" in by_id["MCP001"]["help"]["text"]


def test_sarif_results_reference_declared_rules() -> None:
    log = sarif()
    run = log["runs"][0]  # type: ignore[index]
    declared = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    results = run["results"]
    assert results
    for result in results:
        assert result["ruleId"] in declared
        assert result["message"]["text"]
        assert result["locations"][0]["logicalLocations"][0]["name"]
        assert result["level"] in {"error", "warning", "note"}


def test_sarif_result_carries_artifact_and_remediation() -> None:
    log = sarif()
    results = log["runs"][0]["results"]  # type: ignore[index]
    with_artifact = [r for r in results if "physicalLocation" in r["locations"][0]]
    assert with_artifact
    assert all("remediation" in r["properties"] for r in results)


def test_sarif_levels_match_severities() -> None:
    results = sarif()["runs"][0]["results"]  # type: ignore[index]
    levels = {r["ruleId"]: r["level"] for r in results}
    assert levels["MCP001"] == "error"
    assert levels["MCP002"] == "warning"
    assert levels["MCP033"] == "warning"


def test_sarif_artifacts_are_file_uris() -> None:
    results = sarif()["runs"][0]["results"]  # type: ignore[index]
    uris = [
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in results
        if "physicalLocation" in r["locations"][0]
    ]
    assert uris
    assert all(uri.startswith("file:///") for uri in uris), uris


def test_sarif_directory_scan_cites_each_file_not_the_directory() -> None:
    findings = audit_config(load_config(FIXTURES))
    log = json.loads(render_sarif(findings))
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in log["runs"][0]["results"]  # type: ignore[index]
        if "physicalLocation" in r["locations"][0]
    }
    assert any(uri.endswith("/risky_config.json") for uri in uris)
    # every finding cites a file; none cites the scanned directory itself
    assert not any(uri.rstrip("/").endswith("/fixtures") for uri in uris)
