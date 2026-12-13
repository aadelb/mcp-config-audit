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


NEW_TOKEN_PREFIXES = [
    ("sk-ant-", "sk-ant-" + "a" * 20),
    ("glpat-", "glpat-" + "a" * 20),
    ("hf_", "hf_" + "a" * 22),
    ("npm_", "npm_" + "a" * 21),
    ("pypi-", "pypi-" + "a" * 20),
    ("SG.", "SG." + "a" * 20),
    ("sq0atp-", "sq0atp-" + "a" * 20),
]


@pytest.mark.parametrize(("prefix", "value"), NEW_TOKEN_PREFIXES)
def test_extended_token_prefixes_flagged(prefix: str, value: str) -> None:
    results = find(mk_server(env={"TOKEN": value}))
    assert len(results) == 1
    assert f"credential prefix {prefix!r}" in results[0][0]
    assert value not in results[0][1]


@pytest.mark.parametrize(
    "value",
    [
        "--header=Authorization: Bearer $API_TOKEN",
        "https://${REGISTRY_HOST}/v1/widgets",
        "--mode=%RUN_MODE%",
        "ghp_" + "b" * 30 + "$EXTRA",
        "ghp_" + "b" * 30 + "%MODE%",
    ],
)
def test_environment_reference_anywhere_is_not_a_credential(value: str) -> None:
    assert find(mk_server(env={"SETTING": value})) == []


def test_secret_in_command_flagged() -> None:
    results = find(mk_server(command="ghp_" + "c" * 36, args=(), env={}))
    assert len(results) == 1
    assert "server command" in results[0][0]


def test_benign_command_not_flagged() -> None:
    assert find(mk_server(command="npx")) == []


def test_masked_evidence_shows_only_type_and_length() -> None:
    value = "ghp_" + "c" * 38
    results = find(mk_server(env={"K": value}))
    evidence = results[0][1]
    assert evidence.startswith("env[K]=<")
    assert str(len(value)) in evidence
    assert value not in evidence
    assert value[:4] not in evidence  # the leading characters of the secret never appear
    assert value[-2:] not in evidence  # nor the trailing characters


def test_shannon_entropy_uniform_and_skewed() -> None:
    assert shannon_entropy(UNIFORM_HEX_32) == pytest.approx(4.0)
    assert shannon_entropy("aaaaaaaaaaaaaaaa") == pytest.approx(0.0)
    assert shannon_entropy("") == 0.0


def test_low_entropy_long_token_not_flagged() -> None:
    assert find(mk_server(env={"V": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})) == []
