"""Unit tests for the literal-secret check MCP010."""

from __future__ import annotations

import pytest

from mcp_config_audit.checks_secrets import audit_secrets, shannon_entropy
from mcp_config_audit.models import ServerConfig
from util import mk_server

SOURCE = "cfg.json"

UNIFORM_HEX_32 = "0123456789abcdef0123456789abcdef"


def find(server: ServerConfig) -> list[tuple[str, str]]:
    return [(finding.message, finding.evidence) for finding in audit_secrets(server, SOURCE)]


@pytest.mark.parametrize(
    "value",
    [
        "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
        "sk-proj-0123456789abcdefghijklmnopqrstuvwxyz",
        "xoxb-0123456789-0123456789-0123456789abcdef",
        "AKIA0123456789ABCDEF",
        "AIzaSyA0123456789abcdefghijklmnopqrstuvwxyz",
        UNIFORM_HEX_32,
    ],
)
def test_secret_literals_flagged(value: str) -> None:
    results = find(mk_server(env={"TOKEN": value}))
    assert len(results) == 1
    assert "MCP010" not in results[0][0]  # the id is on the finding, not the message
    assert value not in results[0][1]  # the secret itself is never echoed


@pytest.mark.parametrize(
    "value",
    [
        "${MY_TOKEN}",
        "$MY_TOKEN",
        "%MY_TOKEN%",
        "debug",
        "https://api.example.org/v1",
        "some-package-name",
        "/usr/local/share",
        "TLSv1.3",
        "mcp-weather-server",
        "0123456789abcdef",
    ],
)
def test_benign_values_not_flagged(value: str) -> None:
    assert find(mk_server(env={"SETTING": value})) == []


def test_secret_in_arguments_flagged() -> None:
    results = find(mk_server(command="uvx", args=("api==1.0", "--token", "ghp_" + "b" * 36)))
    assert len(results) == 1
    assert "argument" in results[0][0]


def test_masked_evidence_shape() -> None:
    value = "ghp_" + "c" * 36
    results = find(mk_server(env={"K": value}))
    assert results[0][1].startswith("env[K]=ghp_")
    assert value not in results[0][1]


def test_shannon_entropy_uniform_and_skewed() -> None:
    assert shannon_entropy(UNIFORM_HEX_32) == pytest.approx(4.0)
    assert shannon_entropy("aaaaaaaaaaaaaaaa") == pytest.approx(0.0)
    assert shannon_entropy("") == 0.0


def test_low_entropy_long_token_not_flagged() -> None:
    assert find(mk_server(env={"V": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})) == []
