"""End-to-end CLI tests driving main() and one subprocess run."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from mcp_config_audit import __version__
from mcp_config_audit.cli import main
from util import FIXTURES


def run(*args: str) -> int:
    return main(list(args))


def out(capsys) -> str:
    return capsys.readouterr().out


def test_version_flag() -> None:
    try:
        run("--version")
    except SystemExit as exc:
        assert exc.code == 0


def test_scan_benign_exits_zero(capsys) -> None:
    code = run("scan", str(FIXTURES / "benign_config.json"))
    assert code == 0
    assert "No findings." in out(capsys)


def test_scan_risky_exits_one_and_lists_checks(capsys) -> None:
    code = run(
        "scan",
        str(FIXTURES / "risky_config.json"),
        "--tools",
        str(FIXTURES / "tools_risky.json"),
    )
    assert code == 1
    text = out(capsys)
    for check_id in (
        "MCP001",
        "MCP002",
        "MCP003",
        "MCP004",
        "MCP005",
        "MCP010",
        "MCP020",
        "MCP021",
        "MCP030",
        "MCP031",
    ):
        assert check_id in text, check_id
    assert "Total: 19 finding(s)" in text  # 13 config + 6 tool findings


def test_scan_json_output(capsys) -> None:
    code = run(
        "scan",
        str(FIXTURES / "risky_config.json"),
        "--tools",
        str(FIXTURES / "tools_risky.json"),
        "--format",
        "json",
    )
    assert code == 1
    payload = json.loads(out(capsys))
    ids = {finding["id"] for finding in payload["findings"]}
    assert {"MCP001", "MCP010", "MCP030", "MCP031"} <= ids
    assert payload["summary"]["total"] == 19


def test_scan_sarif_output(capsys) -> None:
    code = run("scan", str(FIXTURES / "risky_config.json"), "--format", "sarif")
    assert code == 1
    log = json.loads(out(capsys))
    assert log["version"] == "2.1.0"
    assert log["runs"][0]["results"]


def test_scan_directory_target(capsys) -> None:
    code = run("scan", str(FIXTURES))
    assert code == 1  # the fixtures include risky configs
    assert "unpinned-fetch" in out(capsys)


def test_fail_on_threshold_controls_exit_code(capsys) -> None:
    args = [
        "scan",
        str(FIXTURES / "benign_config.json"),
        "--tools",
        str(FIXTURES / "tools_long.json"),
    ]
    assert run(*args) == 0  # only a low finding, default fail-on is high
    assert run(*args, "--fail-on", "low") == 1


def test_collision_severity_threshold(capsys) -> None:
    args = [
        "scan",
        str(FIXTURES / "benign_config.json"),
        "--tools",
        str(FIXTURES / "tools_alpha.json"),
        "--tools",
        str(FIXTURES / "tools_beta.json"),
    ]
    assert run(*args) == 0  # medium-only finding
    assert run(*args, "--fail-on", "medium") == 1
    assert "MCP033" in out(capsys)


def test_missing_path_exits_two(capsys) -> None:
    assert run("scan", "/nonexistent/path.json") == 2
    assert "does not exist" in capsys.readouterr().err


def test_missing_tools_file_exits_two(capsys) -> None:
    code = run("scan", str(FIXTURES / "benign_config.json"), "--tools", "/nonexistent.json")
    assert code == 2
    assert "does not exist" in capsys.readouterr().err


def test_pin_and_verify_roundtrip_clean(tmp_path: Path, capsys) -> None:
    lock = tmp_path / "mcp-lock.json"
    assert run("pin", str(FIXTURES / "tools_benign.json"), "-o", str(lock)) == 0
    assert lock.is_file()
    assert "Pinned 2 tool(s)" in out(capsys)
    assert run("verify", str(FIXTURES / "tools_benign.json"), "--lock", str(lock)) == 0
    assert "No drift" in out(capsys)


def test_verify_reports_drift(tmp_path: Path, capsys) -> None:
    lock = tmp_path / "mcp-lock.json"
    run("pin", str(FIXTURES / "tools_benign.json"), "-o", str(lock))
    tools = json.loads((FIXTURES / "tools_benign.json").read_text(encoding="utf-8"))
    tools[0]["description"] = "Search the documentation and rank results."
    del tools[1]
    tools.append({"name": "new_tool", "description": "Freshly added.", "inputSchema": {}})
    drifted = tmp_path / "tools_benign.json"  # same stem: same server key
    drifted.write_text(json.dumps(tools), encoding="utf-8")
    code = run("verify", str(drifted), "--lock", str(lock))
    assert code == 1
    text = out(capsys)
    assert "changed  server=tools_benign tool=search" in text
    assert "removed  server=tools_benign tool=read_page" in text
    assert "added  server=tools_benign tool=new_tool" in text
    assert "-Search the indexed project documentation" in text
    assert "+Search the documentation and rank results." in text


def test_verify_with_corrupt_lock_exits_two(tmp_path: Path, capsys) -> None:
    lock = tmp_path / "mcp-lock.json"
    lock.write_text("{broken", encoding="utf-8")
    code = run("verify", str(FIXTURES / "tools_benign.json"), "--lock", str(lock))
    assert code == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_python_module_execution() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "mcp_config_audit", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert __version__ in result.stdout
