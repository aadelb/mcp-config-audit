"""Pin and verify: detect drift between tool snapshots and a lock file."""

from __future__ import annotations

import difflib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from .models import McpAuditError, ToolDef
from .tools_loader import ServerTools

LOCK_VERSION = 1


@dataclass(frozen=True)
class ToolRecord:
    """A pinned tool: its name, its description at pin time and its digest."""

    name: str
    description: str
    digest: str


@dataclass(frozen=True)
class Lock:
    """The pinned state of every server snapshot."""

    generated_at: str
    servers: Mapping[str, tuple[ToolRecord, ...]]


@dataclass(frozen=True)
class ToolChange:
    """One added, removed or changed tool found by :func:`diff_lock`."""

    kind: str  # "added" | "removed" | "changed"
    server: str
    name: str
    old_description: str | None
    new_description: str | None

    def diff(self) -> str:
        """A unified diff between the pinned and current description."""
        old = (self.old_description or "").splitlines() or [""]
        new = (self.new_description or "").splitlines() or [""]
        return "\n".join(
            difflib.unified_diff(old, new, fromfile="pinned", tofile="current", lineterm="")
        )


def digest_of(tool: ToolDef) -> str:
    """sha256 of the tool's canonical JSON form."""
    return sha256(tool.canonical_json().encode("utf-8")).hexdigest()


def build_lock(snapshots: Sequence[ServerTools]) -> Lock:
    """Build a lock from one or more tool snapshots.

    Duplicate server names are rejected: keying by name would otherwise let a
    colliding file stem silently overwrite an earlier server's pinned tools.
    """
    servers: dict[str, tuple[ToolRecord, ...]] = {}
    for snapshot in snapshots:
        if snapshot.server in servers:
            raise McpAuditError(f"duplicate server {snapshot.server!r} in snapshots to pin")
        servers[snapshot.server] = tuple(
            ToolRecord(name=tool.name, description=tool.description or "", digest=digest_of(tool))
            for tool in snapshot.tools
        )
    return Lock(generated_at=datetime.now(UTC).isoformat(timespec="seconds"), servers=servers)


def lock_to_json(lock: Lock) -> str:
    """Serialise a lock to the on-disk JSON format (deterministic key order)."""
    payload: dict[str, Any] = {
        "version": LOCK_VERSION,
        "generated_at": lock.generated_at,
        "servers": {
            server: [
                {"name": record.name, "sha256": record.digest, "description": record.description}
                for record in records
            ]
            for server, records in lock.servers.items()
        },
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def load_lock(path: Path) -> Lock:
    """Read and validate a lock file written by ``mcp-audit pin``."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise McpAuditError(
            f"invalid JSON in lock file {path}: {exc.msg} at line {exc.lineno}"
        ) from exc
    except UnicodeDecodeError as exc:
        raise McpAuditError(f"lock file {path}: not UTF-8 text ({exc.reason})") from exc
    except OSError as exc:
        raise McpAuditError(f"cannot read lock file {path}: {exc.strerror}") from exc
    if not isinstance(raw, dict) or raw.get("version") != LOCK_VERSION:
        raise McpAuditError(f"{path}: unsupported lock file (expected version {LOCK_VERSION})")
    servers_raw = raw.get("servers")
    if not isinstance(servers_raw, dict):
        raise McpAuditError(f"{path}: lock file must contain a 'servers' object")
    servers: dict[str, tuple[ToolRecord, ...]] = {}
    for server, records in servers_raw.items():
        if not isinstance(records, list):
            raise McpAuditError(f"{path}: server {server!r} must hold a list of pinned tools")
        parsed = tuple(_record(entry, server, path) for entry in records)
        servers[server] = parsed
    generated_at = raw.get("generated_at", "")
    if not isinstance(generated_at, str):
        raise McpAuditError(f"{path}: 'generated_at' must be a string")
    return Lock(generated_at=generated_at, servers=servers)


def diff_lock(lock: Lock, snapshots: Sequence[ServerTools]) -> list[ToolChange]:
    """Compare a lock against current snapshots, reporting every difference."""
    current: dict[str, dict[str, ToolDef]] = {
        snapshot.server: {tool.name: tool for tool in snapshot.tools} for snapshot in snapshots
    }
    pinned: dict[str, dict[str, ToolRecord]] = {
        server: {record.name: record for record in records}
        for server, records in lock.servers.items()
    }
    changes: list[ToolChange] = []
    for server in sorted(set(pinned) | set(current)):
        old, new = pinned.get(server, {}), current.get(server, {})
        for name in sorted(set(old) - set(new)):
            changes.append(
                ToolChange(
                    "removed",
                    server,
                    name,
                    old_description=old[name].description,
                    new_description=None,
                )
            )
        for name in sorted(set(new) - set(old)):
            changes.append(
                ToolChange(
                    "added",
                    server,
                    name,
                    old_description=None,
                    new_description=new[name].description,
                )
            )
        for name in sorted(set(old) & set(new)):
            if digest_of(new[name]) != old[name].digest:
                changes.append(
                    ToolChange(
                        "changed",
                        server,
                        name,
                        old_description=old[name].description,
                        new_description=new[name].description,
                    )
                )
    return changes


def _record(entry: Any, server: str, path: Path) -> ToolRecord:
    if not isinstance(entry, dict):
        raise McpAuditError(f"{path}: pinned tool of server {server!r} must be an object")
    name = entry.get("name")
    digest = entry.get("sha256")
    description = entry.get("description", "")
    if not isinstance(name, str) or not isinstance(digest, str) or not isinstance(description, str):
        raise McpAuditError(f"{path}: pinned tools need string 'name', 'sha256' and 'description'")
    return ToolRecord(name=name, description=description, digest=digest)
