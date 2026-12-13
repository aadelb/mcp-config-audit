"""Unit tests for credential redaction shared by all finding evidence."""

from __future__ import annotations

from mcp_config_audit.redact import mask, redact, secret_reason, url_userinfo_reason


def test_redact_masks_prefixed_token_inside_a_command_line() -> None:
    token = "ghp_" + "b" * 36
    assert redact(f"npx -y my-mcp --api-key {token}") == (
        f"npx -y my-mcp --api-key <redacted literal, {len(token)} chars>"
    )


def test_redact_masks_bearer_and_equals_forms() -> None:
    token = "sk-ant-" + "a" * 24
    assert redact(f"Authorization: Bearer {token}") == (
        f"Authorization: Bearer <redacted literal, {len(token)} chars>"
    )
    assert redact(f"--token={token}") == f"--token=<redacted literal, {len(token)} chars>"


def test_redact_masks_url_userinfo() -> None:
    assert redact("http://ci:secretpw@mcp.example.org/sse") == (
        "http://<redacted userinfo>@mcp.example.org/sse"
    )


def test_redact_masks_high_entropy_runs_without_slashes() -> None:
    blob = "dGhpcy1pcy1hLXNlY3JldC10b2tlbg=="
    assert redact(f"auth: {blob}") == f"auth: <redacted literal, {len(blob)} chars>"


def test_redact_leaves_paths_and_packages_untouched() -> None:
    evidence = "npx -y @modelcontextprotocol/server-filesystem /srv/wiki/index.md"
    assert redact(evidence) == evidence
    path = "/usr/local/share/mcp-server/bin/run-index.js"
    assert redact(path) == path


def test_redact_is_idempotent_on_masked_evidence() -> None:
    masked = redact("--token=" + "ghp_" + "b" * 30)
    assert redact(masked) == masked


def test_secret_reason_skips_env_references() -> None:
    assert secret_reason("--header=Authorization: Bearer $API_TOKEN") is None


def test_url_userinfo_reason_detects_and_exempts_references() -> None:
    assert url_userinfo_reason("https://ci:pw@mcp.example.org") == "URL userinfo credential"
    assert url_userinfo_reason("https://${U}:${P}@mcp.example.org") is None
    assert url_userinfo_reason("https://mcp.example.org/sse") is None


def test_mask_shows_only_the_length() -> None:
    assert mask("ghp_" + "b" * 38) == "<redacted literal, 42 chars>"


def test_redact_masks_empty_username_url_userinfo() -> None:
    assert redact("https://:my-secret-pass@mcp.example.org/sse") == (
        "https://<redacted userinfo>@mcp.example.org/sse"
    )


def test_redact_leaves_host_port_urls_alone() -> None:
    assert redact("http://mcp.example.org:8080/sse") == "http://mcp.example.org:8080/sse"
