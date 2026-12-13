"""Loading ``tools/list`` snapshots: arrays, ``{"tools": [...]}`` or server mappings."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import McpAuditError, ToolDef

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ServerTools:
    """The tool snapshot of one server."""

    server: str
    tools: tuple[ToolDef, ...]
    source: Path


def load_tools(path: Path) -> tuple[ServerTools, ...]:
    """Load tool snapshots from a file or from every ``*.json`` file under a directory.

    A bare JSON array (or a ``{"tools": [...]}`` object) is treated as a single
    server's snapshot named after the file stem; an object mapping server names
    to arrays keeps those names. Collisions can therefore only be detected when
    multiple servers are known.
    """
    if path.is_dir():
        snapshots: list[ServerTools] = []
        for candidate in sorted(path.rglob("*.json")):
            snapshots.extend(_load_file(candidate))
        if not snapshots:
            raise McpAuditError(f"no tool snapshot JSON files found under {path}")
        logger.info("tools_dir_scanned root=%s files=%d", path, len(snapshots))
        return tuple(snapshots)
    return _load_file(path)


def _load_file(path: Path) -> tuple[ServerTools, ...]:
    if not path.is_file():
        raise McpAuditError(f"tools path does not exist or is not a file: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise McpAuditError(f"invalid JSON in {path}: {exc.msg} at line {exc.lineno}") from exc
    except OSError as exc:
        raise McpAuditError(f"cannot read {path}: {exc.strerror}") from exc
    snapshots = _interpret(raw, path)
    logger.info("tools_loaded path=%s servers=%d", path, len(snapshots))
    return snapshots


def _interpret(raw: Any, path: Path) -> tuple[ServerTools, ...]:
    """Interpret the parsed JSON payload as one or more server snapshots."""
    if isinstance(raw, list):
        return (ServerTools(server=path.stem, tools=_tool_tuple(raw, path), source=path),)
    if isinstance(raw, dict):
        inner = raw.get("tools")
        if isinstance(inner, list):
            return (ServerTools(server=path.stem, tools=_tool_tuple(inner, path), source=path),)
        if not raw:
            raise McpAuditError(f"{path}: object carries no tool entries")
        snapshots = [
            ServerTools(server=name, tools=_tool_tuple(value, path), source=path)
            for name, value in raw.items()
            if _expect_list(value, name, path)
        ]
        return tuple(snapshots)
    raise McpAuditError(
        f'{path}: expected a JSON array of tools, a {{"tools": [...]}} object, '
        "or a mapping of server names to arrays"
    )


def _expect_list(value: Any, name: str, path: Path) -> bool:
    if not isinstance(value, list):
        raise McpAuditError(f"{path}: entry {name!r} must be a list of tool objects")
    return True


def _tool_tuple(raw: list[Any], path: Path) -> tuple[ToolDef, ...]:
    tools: list[ToolDef] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise McpAuditError(f"{path}: every tool entry must be an object")
        tools.append(ToolDef.from_mapping(entry))
    return tuple(tools)
