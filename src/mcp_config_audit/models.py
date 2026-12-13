"""Core data model: severities, check metadata, findings, servers and tools."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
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
    title: str | None = None
    annotations: Mapping[str, Any] = field(default_factory=dict)
    output_schema: Mapping[str, Any] = field(default_factory=dict)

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
        title = raw.get("title")
        if title is not None and not isinstance(title, str):
            raise McpAuditError(f"title of tool {name!r} must be a string")
        schema = raw.get("inputSchema", {})
        if not isinstance(schema, dict):
            raise McpAuditError(f"inputSchema of tool {name!r} must be an object")
        annotations = raw.get("annotations", {})
        if not isinstance(annotations, dict):
            raise McpAuditError(f"annotations of tool {name!r} must be an object")
        output_schema = raw.get("outputSchema", {})
        if not isinstance(output_schema, dict):
            raise McpAuditError(f"outputSchema of tool {name!r} must be an object")
        return cls(
            name=name,
            description=description,
            input_schema=schema,
            title=title,
            annotations=annotations,
            output_schema=output_schema,
        )

    def canonical_json(self) -> str:
        """Deterministic JSON form used for pinning: sorted keys, no whitespace."""
        payload: dict[str, Any] = {
            "name": self.name,
            "description": self.description or "",
            "inputSchema": dict(self.input_schema),
            "title": self.title or "",
            "annotations": dict(self.annotations),
            "outputSchema": dict(self.output_schema),
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def text_fields(self) -> tuple[tuple[str, str], ...]:
        """(label, text) pairs for every human/model-readable text surface of the tool.

        Covers the description, the title and every string inside the input and
        output schemas (property names, descriptions, defaults, enum values), so
        directive and hidden-character checks see the whole tool definition.
        """
        fields = [
            ("description", self.description or ""),
            ("title", self.title or ""),
        ]
        for label, schema in (
            ("inputSchema", self.input_schema),
            ("outputSchema", self.output_schema),
        ):
            strings = list(_collect_strings(schema))
            if strings:
                fields.append((label, " ".join(strings)))
        return tuple((label, text) for label, text in fields if text)


def _optional_str(value: Any, what: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise McpAuditError(f"{what} must be a string")
    return value


def _collect_strings(node: Any) -> Iterator[str]:
    """Every string inside a JSON value: mappings yield keys and values too."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from _collect_strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _collect_strings(value)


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
