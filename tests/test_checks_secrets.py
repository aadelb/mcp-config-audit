"""Unit tests for the literal-secret check MCP010."""

from __future__ import annotations

import pytest

from mcp_config_audit.checks_secrets import audit_secrets
from mcp_config_audit.models import ServerConfig
from mcp_config_audit.redact import shannon_entropy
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


# ------------------------------------------------- round 2: detection gaps


@pytest.mark.parametrize(
    "value",
    [
        "--token=ghp_" + "b" * 30,
        "Bearer sk-ant-" + "a" * 20,
        "Authorization: Bearer xoxb-0123456789-0123456789-0123456789abcdef",
    ],
)
def test_prefixed_token_anywhere_in_value_flagged(value: str) -> None:
    results = find(mk_server(env={"AUTH": value}))
    assert len(results) == 1
    assert "credential prefix" in results[0][0]
    assert value not in results[0][1]


def test_base64_padded_literal_flagged() -> None:
    value = "dGhpcy1pcy1hLXNlY3JldC10b2tlbg=="  # 'this-is-a-secret-token', padded
    results = find(mk_server(env={"KEY": value}))
    assert len(results) == 1
    assert "high-entropy literal token" in results[0][0]
    assert value not in results[0][1]


def test_transport_url_userinfo_flagged() -> None:
    token = "ghp_" + "b" * 30
    results = find(mk_server(command=None, url=f"https://ci:{token}@mcp.example.org/sse"))
    assert len(results) == 1
    assert "transport URL" in results[0][0]
    assert "URL userinfo" in results[0][0]
    assert token not in results[0][1]
    assert "<redacted userinfo>" in results[0][1]


def test_transport_url_with_env_references_not_flagged() -> None:
    url = "https://${MCP_USER}:${MCP_PASS}@mcp.example.org/sse"
    assert find(mk_server(command=None, url=url)) == []


def test_secret_in_headers_flagged() -> None:
    value = "Bearer sk-ant-" + "a" * 20
    results = find(mk_server(command="mcp-remote", headers={"Authorization": value}))
    assert len(results) == 1
    assert "headers['Authorization']" in results[0][0]
    assert value not in results[0][1]


def test_unix_path_with_high_entropy_not_flagged() -> None:
    # '/usr/local/share/mcp-server/bin/run-index.js' has entropy 4.10 but is a path.
    assert find(mk_server(env={"PATH_TOOL": "/usr/local/share/mcp-server/bin/run-index.js"})) == []
