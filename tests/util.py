"""Shared test helpers."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from mcp_config_audit.models import ServerConfig

FIXTURES = Path(__file__).parent / "fixtures"


def mk_server(
    name: str = "srv",
    command: str | None = "npx",
    args: tuple[str, ...] = (),
    env: Mapping[str, str] | None = None,
    url: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> ServerConfig:
    """Build a ServerConfig quickly for check-level tests."""
    return ServerConfig(
        name=name,
        command=command,
        args=args,
        env=dict(env or {}),
        url=url,
        headers=dict(headers or {}),
    )
