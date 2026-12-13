"""Unit tests for configuration loading."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from mcp_config_audit.config_loader import load_config
from mcp_config_audit.models import McpAuditError
from util import FIXTURES


def test_load_single_file() -> None:
    config = load_config(FIXTURES / "risky_config.json")
    assert config.path == FIXTURES / "risky_config.json"
    assert [server.name for server in config.servers] == [
        "unpinned-fetch",
        "docker-everything",
        "insecure-remote",
        "shell-wrapped",
        "whole-home-files",
        "arbitrary-exec",
        "token-argument",
    ]


def test_file_without_mcp_servers_is_rejected(tmp_path: Path) -> None:
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps({"settings": {}}), encoding="utf-8")
    with pytest.raises(McpAuditError, match="mcpServers"):
        load_config(plain)


def test_missing_path_is_rejected() -> None:
    with pytest.raises(McpAuditError, match="does not exist"):
        load_config(FIXTURES / "nope.json")


def test_invalid_json_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(McpAuditError, match="invalid JSON"):
        load_config(bad)


def test_non_object_top_level_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "list.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(McpAuditError, match="top-level"):
        load_config(bad)


def test_mcp_servers_wrong_type_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "wrong.json"
    bad.write_text(json.dumps({"mcpServers": []}), encoding="utf-8")
    with pytest.raises(McpAuditError, match="'mcpServers' must be an object"):
        load_config(bad)


def test_server_entry_wrong_type_is_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "server.json"
    bad.write_text(json.dumps({"mcpServers": {"s": "nope"}}), encoding="utf-8")
    with pytest.raises(McpAuditError, match="must be an object"):
        load_config(bad)


def test_directory_search_finds_nested_configs() -> None:
    config = load_config(FIXTURES)
    names = {server.name for server in config.servers}
    assert "docs-filesystem" in names
    assert "unpinned-fetch" in names
    assert "editor-helper" in names  # nested under project/editor/


def test_directory_scan_records_each_servers_file() -> None:
    config = load_config(FIXTURES)
    assert len(config.sources) == len(config.servers)
    by_server = dict(zip((server.name for server in config.servers), config.sources, strict=True))
    assert by_server["unpinned-fetch"].name == "risky_config.json"
    assert by_server["docs-filesystem"].name == "benign_config.json"
    assert by_server["editor-helper"].name == "mcp.json"
    assert all(file != config.path for file in config.sources)


def test_single_file_sources_repeat_the_file() -> None:
    config = load_config(FIXTURES / "risky_config.json")
    assert config.sources == tuple([FIXTURES / "risky_config.json"] * len(config.servers))


def test_non_utf8_config_is_rejected(tmp_path: Path) -> None:
    latin = tmp_path / "latin.json"
    latin.write_bytes(b'{"mcpServers": {"s": "caf\xe9"}}')  # latin-1 bytes
    with pytest.raises(McpAuditError, match="not UTF-8"):
        load_config(latin)


def test_directory_skips_unparsable_files_with_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    (tmp_path / "broken.json").write_text("{oops", encoding="utf-8")
    (tmp_path / "good.json").write_text(
        json.dumps({"mcpServers": {"ok": {"command": "npx", "args": ["pkg@1.0.0"]}}}),
        encoding="utf-8",
    )
    with caplog.at_level(logging.WARNING):
        config = load_config(tmp_path)
    assert [server.name for server in config.servers] == ["ok"]
    assert any("broken.json" in record.message for record in caplog.records)


def test_empty_directory_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(McpAuditError, match="no usable"):
        load_config(tmp_path)


def test_directory_without_config_files_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "plain.json").write_text(json.dumps({"other": 1}), encoding="utf-8")
    with pytest.raises(McpAuditError, match="no usable"):
        load_config(tmp_path)
