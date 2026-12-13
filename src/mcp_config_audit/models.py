"""Core data model: severities, check metadata, findings, servers and tools."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .redact import redact


class McpAuditError(Exception):
    """Raised for invalid or unreadable input; the CLI reports it and exits with code 2."""


class Severity(StrEnum):
    """Finding severity, comparable through ``rank`` (LOW < MEDIUM < HIGH)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        values = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3}
        return values[self]

    @property
    def sarif_level(self) -> str:
        values = {Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}
        return values[self]


@dataclass(frozen=True)
class Check:
    """Static metadata for one check: identity, severity and guidance."""

    check_id: str
    severity: Severity
    title: str
    rationale: str
    remediation: str


@dataclass(frozen=True)
class Finding:
    """One concrete instance of a check firing against a server or tool."""

    check_id: str
    severity: Severity
    source: str
    server: str
    message: str
    evidence: str = ""
    tool: str | None = None


def make_finding(
    check: Check,
    *,
    source: str,
    server: str,
    message: str,
    evidence: str = "",
    tool: str | None = None,
) -> Finding:
    """Build a finding that inherits identity and severity from its check.

    Message and evidence pass through :func:`mcp_config_audit.redact.redact`,
    the single choke point that keeps credential material out of every output
    format.
    """
    return Finding(
        check_id=check.check_id,
        severity=check.severity,
        source=source,
        server=server,
        message=redact(message),
        evidence=redact(evidence),
        tool=tool,
    )


@dataclass(frozen=True)
class ServerConfig:
    """One entry of an MCP client's ``mcpServers`` mapping."""

    name: str
    command: str | None = None
    args: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, name: str, raw: Mapping[str, Any]) -> ServerConfig:
        command = _optional_str(raw.get("command"), f"server {name!r}: 'command'")
        url = _optional_str(raw.get("url"), f"server {name!r}: 'url'")
        args = tuple(_str_list(raw.get("args", []), f"server {name!r}: 'args'"))
        env = _str_dict(raw.get("env", {}), f"server {name!r}: 'env'")
        headers = _str_dict(raw.get("headers", {}), f"server {name!r}: 'headers'")
        return cls(name=name, command=command, args=args, env=env, url=url, headers=headers)


@dataclass(frozen=True)
class ToolDef:
    """One tool from a ``tools/list`` snapshot."""

    name: str
    description: str | None = ""
    input_schema: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ToolDef:
        name = raw.get("name")
        if not isinstance(name, str) or not name:
            raise McpAuditError("tool entry must have a non-empty string 'name'")
        description = raw.get("description")
        if description is None:
            description = ""
        elif not isinstance(description, str):
            raise McpAuditError(f"description of tool {name!r} must be a string")
        schema = raw.get("inputSchema", {})
        if not isinstance(schema, dict):
            raise McpAuditError(f"inputSchema of tool {name!r} must be an object")
        return cls(name=name, description=description, input_schema=schema)

    def canonical_json(self) -> str:
        """Deterministic JSON form used for pinning: sorted keys, no whitespace."""
        payload: dict[str, Any] = {
            "name": self.name,
            "description": self.description or "",
            "inputSchema": dict(self.input_schema),
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _optional_str(value: Any, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise McpAuditError(f"{what} must be a string")
    return value


def _str_list(value: Any, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise McpAuditError(f"{what} must be a list of strings")
    return list(value)


def _str_dict(value: Any, what: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise McpAuditError(f"{what} must be a mapping of string to string")
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise McpAuditError(f"{what} must be a mapping of string to string")
    return dict(value)
