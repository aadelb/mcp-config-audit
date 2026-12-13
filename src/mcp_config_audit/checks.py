"""Check registry and orchestration across all check modules."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType

from .checks_launch import CHECKS as LAUNCH_CHECKS
from .checks_launch import audit_launch
from .checks_scope import CHECKS as SCOPE_CHECKS
from .checks_scope import audit_scope
from .checks_secrets import CHECKS as SECRET_CHECKS
from .checks_secrets import audit_secrets
from .checks_tools import CHECKS as TOOL_CHECKS
from .checks_tools import audit_name_collisions, audit_tool_definitions
from .config_loader import LoadedConfig
from .models import Check, Finding
from .tools_loader import ServerTools

#: Every check the tool knows about, in identifier order per group.
REGISTRY: tuple[Check, ...] = LAUNCH_CHECKS + SECRET_CHECKS + SCOPE_CHECKS + TOOL_CHECKS

CHECK_BY_ID: Mapping[str, Check] = MappingProxyType({check.check_id: check for check in REGISTRY})


def audit_config(config: LoadedConfig) -> list[Finding]:
    """Run every configuration-level check against all servers in the config.

    In a directory scan each finding cites the file its server came from, not
    the directory root.
    """
    findings: list[Finding] = []
    sources = config.sources or tuple([config.path] * len(config.servers))
    for server, file in zip(config.servers, sources, strict=True):
        source = str(file)
        findings.extend(audit_launch(server, source))
        findings.extend(audit_secrets(server, source))
        findings.extend(audit_scope(server, source))
    return findings


def audit_tools(snapshots: Sequence[ServerTools]) -> list[Finding]:
    """Run tool-definition checks plus cross-server name collision detection."""
    findings: list[Finding] = []
    for snapshot in snapshots:
        findings.extend(audit_tool_definitions(snapshot, str(snapshot.source)))
    findings.extend(audit_name_collisions(snapshots))
    return findings
