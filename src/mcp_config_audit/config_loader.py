"""Loading MCP client configuration files: a single file or a directory to search."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import McpAuditError, ServerConfig

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class LoadedConfig:
    """The servers parsed from one scan target.

    ``sources`` is parallel to ``servers``: the file each server was parsed
    from, so findings in a directory scan point at the actual file instead of
    the directory root.
    """

    path: Path
    servers: tuple[ServerConfig, ...]
    sources: tuple[Path, ...] = ()


def load_config(path: Path) -> LoadedConfig:
    """Load servers from a config file, or from every config file under a directory.

    In directory mode every ``*.json`` file is tried; files that fail to parse or
    carry no ``mcpServers`` object are skipped with a warning. In file mode the
    file must contain an ``mcpServers`` object.
    """
    if path.is_dir():
        servers: list[ServerConfig] = []
        sources: list[Path] = []
        found = 0
        for candidate in sorted(path.rglob("*.json")):
            try:
                loaded = _load_file(candidate, required=False)
            except McpAuditError as exc:
                logger.warning("skipping file=%s reason=%s", candidate, exc)
                continue
            if loaded:
                found += 1
                servers.extend(loaded)
                sources.extend([candidate] * len(loaded))
        if not found:
            raise McpAuditError(f"no usable MCP configuration files found under {path}")
        logger.info("config_dir_scanned root=%s files=%d servers=%d", path, found, len(servers))
        return LoadedConfig(path=path, servers=tuple(servers), sources=tuple(sources))
    if not path.is_file():
        raise McpAuditError(f"path does not exist or is not a file: {path}")
    servers = _load_file(path, required=True)
    logger.info("config_loaded path=%s servers=%d", path, len(servers))
    return LoadedConfig(path=path, servers=tuple(servers), sources=tuple([path] * len(servers)))


def _load_file(path: Path, required: bool) -> list[ServerConfig]:
    """Parse one JSON file into servers; returns [] when it lacks mcpServers."""
    payload = _parse(path)
    if payload is None:
        if required:
            raise McpAuditError(f"{path}: missing required 'mcpServers' object")
        return []
    servers: list[ServerConfig] = []
    for name, raw in payload.items():
        if not isinstance(raw, dict):
            raise McpAuditError(f"{path}: server {name!r} must be an object")
        servers.append(ServerConfig.from_mapping(name, raw))
    return servers


def _parse(path: Path) -> dict[str, Any] | None:
    """Return the ``mcpServers`` mapping, or None when the key is absent."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise McpAuditError(f"invalid JSON in {path}: {exc.msg} at line {exc.lineno}") from exc
    except UnicodeDecodeError as exc:
        raise McpAuditError(f"{path}: not UTF-8 text ({exc.reason})") from exc
    except OSError as exc:
        raise McpAuditError(f"cannot read {path}: {exc.strerror}") from exc
    if not isinstance(raw, dict):
        raise McpAuditError(f"{path}: top-level value must be a JSON object")
    servers = raw.get("mcpServers")
    if servers is None:
        return None
    if not isinstance(servers, dict):
        raise McpAuditError(f"{path}: 'mcpServers' must be an object")
    return servers
