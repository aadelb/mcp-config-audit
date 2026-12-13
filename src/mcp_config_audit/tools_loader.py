"""Loading ``tools/list`` snapshots: arrays, ``{"tools": [...]}`` or server mappings."""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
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

    A bare JSON array (or a ``{"tools": [...]}`` object whose sole key is
    ``tools``) is treated as a single server's snapshot named after the file
    stem; an object mapping server names to arrays keeps those names — a
    mapping that also contains a server named ``tools`` is therefore read as
    servers, not as a wrapper. Duplicate server names are rejected: they would
    otherwise silently overwrite each other in pins and verification.
    """
    if path.is_dir():
        collected: list[ServerTools] = []
        for candidate in sorted(path.rglob("*.json")):
            collected.extend(_load_file(candidate))
        snapshots = merge_snapshots(collected)
        if not snapshots:
            raise McpAuditError(f"no tool snapshot JSON files found under {path}")
        logger.info("tools_dir_scanned root=%s files=%d", path, len(snapshots))
        return snapshots
    return merge_snapshots(_load_file(path))


def merge_snapshots(snapshots: Sequence[ServerTools]) -> tuple[ServerTools, ...]:
    """Combine snapshots, refusing duplicate server names.

    Two files whose stems collide (``a/tools.json`` and ``b/tools.json``) would
    otherwise overwrite each other everywhere servers are keyed by name.
    """
    seen: dict[str, Path] = {}
    for snapshot in snapshots:
        first = seen.get(snapshot.server)
        if first is not None:
            raise McpAuditError(
                f"server {snapshot.server!r} appears in both {first} and {snapshot.source}"
            )
        seen[snapshot.server] = snapshot.source
    return tuple(snapshots)


def _load_file(path: Path) -> tuple[ServerTools, ...]:
    if not path.is_file():
        raise McpAuditError(f"tools path does not exist or is not a file: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise McpAuditError(f"invalid JSON in {path}: {exc.msg} at line {exc.lineno}") from exc
    except UnicodeDecodeError as exc:
        raise McpAuditError(f"{path}: not UTF-8 text ({exc.reason})") from exc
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
        if isinstance(inner, list) and set(raw) == {"tools"}:
            # A sole "tools" key wraps one server's snapshot; alongside other
            # keys it is a server named "tools" in a server mapping.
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
