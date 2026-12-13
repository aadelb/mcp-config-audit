"""Command line interface: ``scan``, ``pin`` and ``verify`` subcommands."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from rich.console import Console

from . import __version__
from .checks import audit_config, audit_tools
from .config_loader import load_config
from .drift import build_lock, diff_lock, load_lock, lock_to_json
from .models import McpAuditError, Severity
from .report import breaches, render_json, render_table, summarise
from .sarif import render_sarif
from .tools_loader import ServerTools, load_tools, merge_snapshots

logger = logging.getLogger(__name__)

_HANDLER_STYLE = {"added": "yellow", "removed": "red", "changed": "cyan"}
_SCHEMA_ONLY_NOTE = (
    "description unchanged; the drift is in the tool's schema or metadata "
    "(the pinned digest covers inputSchema, outputSchema, title and annotations)"
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for all subcommands."""
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Read-only static checks for MCP client configurations and tool snapshots.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-v", "--verbose", action="store_true", help="log debug detail to stderr")
    parser.add_argument("-q", "--quiet", action="store_true", help="only log warnings and errors")
    subcommands = parser.add_subparsers(dest="command", required=True)

    scan = subcommands.add_parser(
        "scan", help="audit configuration files and optional tool snapshots"
    )
    scan.add_argument("path", type=Path, help="configuration file, or a directory to search")
    scan.add_argument(
        "--tools",
        type=Path,
        action="append",
        default=None,
        metavar="TOOLS_JSON",
        help="tool snapshot file or directory; repeatable",
    )
    scan.add_argument("--format", choices=("table", "json", "sarif"), default="table")
    scan.add_argument(
        "--fail-on",
        choices=[severity.value for severity in Severity],
        default="high",
        help="exit 1 when findings reach this severity (default: high)",
    )

    pin = subcommands.add_parser("pin", help="record tool digests in a lock file")
    pin.add_argument(
        "tools", type=Path, metavar="TOOLS_JSON", help="tool snapshot file or directory"
    )
    pin.add_argument("-o", "--output", type=Path, required=True, help="lock file to write")

    verify = subcommands.add_parser("verify", help="report drift between snapshots and a lock file")
    verify.add_argument(
        "tools", type=Path, metavar="TOOLS_JSON", help="tool snapshot file or directory"
    )
    verify.add_argument("--lock", type=Path, required=True, help="lock file written by pin")
    return parser


def cmd_scan(args: argparse.Namespace) -> int:
    """Run all checks and render the results in the requested format."""
    console = Console()
    config = load_config(args.path)
    findings = audit_config(config)
    snapshots = _load_all_tools(args.tools)
    findings.extend(audit_tools(snapshots))
    findings.sort(key=lambda f: (-f.severity.rank, f.check_id, f.server, f.tool or ""))
    scanned = {
        "config": str(args.path),
        "servers": [server.name for server in config.servers],
        "tools_files": [str(path) for path in (args.tools or [])],
    }
    if args.format == "json":
        sys.stdout.write(render_json(findings, scanned) + "\n")
    elif args.format == "sarif":
        sys.stdout.write(render_sarif(findings) + "\n")
    else:
        render_table(findings, console)
    fail_on = Severity(args.fail_on)
    summary = summarise(findings)
    logger.info(
        "scan_complete servers=%d tools=%d findings=%d high=%d medium=%d low=%d",
        len(config.servers),
        sum(len(snapshot.tools) for snapshot in snapshots),
        summary["total"],
        summary["high"],
        summary["medium"],
        summary["low"],
    )
    if breaches(findings, fail_on):
        logger.warning("failing: findings at or above severity=%s", fail_on.value)
        return 1
    return 0


def cmd_pin(args: argparse.Namespace) -> int:
    """Write a lock file recording each tool's digest and description."""
    console = Console()
    snapshots = _load_all_tools([args.tools])
    lock = build_lock(snapshots)
    args.output.write_text(lock_to_json(lock), encoding="utf-8")
    total = sum(len(snapshot.tools) for snapshot in snapshots)
    console.print(
        f"Pinned {total} tool(s) across {len(snapshots)} server(s) to {args.output}", markup=False
    )
    logger.info("pin_complete tools=%d servers=%d output=%s", total, len(snapshots), args.output)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Report added, removed and changed tools against the lock file."""
    console = Console()
    snapshots = _load_all_tools([args.tools])
    lock = load_lock(args.lock)
    changes = diff_lock(lock, snapshots)
    if not changes:
        total = sum(len(snapshot.tools) for snapshot in snapshots)
        console.print(f"No drift: {total} tool(s) match the lock file.", markup=False)
        return 0
    for change in changes:
        console.print(
            f"{change.kind:>7}  server={change.server} tool={change.name}",
            markup=False,
            style=_HANDLER_STYLE[change.kind],
        )
        if change.kind == "changed":
            diff = change.diff()
            console.print(diff if diff.strip() else _SCHEMA_ONLY_NOTE, markup=False)
    kinds = [change.kind for change in changes]
    logger.info(
        "verify_complete added=%d removed=%d changed=%d",
        kinds.count("added"),
        kinds.count("removed"),
        kinds.count("changed"),
    )
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point: dispatch a subcommand and map input errors to exit code 2."""
    args = build_parser().parse_args(argv)
    _configure_logging(args.verbose, args.quiet)
    handlers: dict[str, Callable[[argparse.Namespace], int]] = {
        "scan": cmd_scan,
        "pin": cmd_pin,
        "verify": cmd_verify,
    }
    try:
        return handlers[args.command](args)
    except McpAuditError as exc:
        logger.error("input_error command=%s detail=%s", args.command, exc)
        return 2
    except OSError as exc:
        logger.error("io_error command=%s detail=%s", args.command, exc)
        return 2


def _load_all_tools(paths: Sequence[Path] | None) -> tuple[ServerTools, ...]:
    snapshots: list[ServerTools] = []
    for path in paths or ():
        snapshots.extend(load_tools(path))
    return merge_snapshots(snapshots)


def _configure_logging(verbose: bool, quiet: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING if quiet else logging.INFO
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s", "%H:%M:%S")
    )
    logging.basicConfig(level=level, handlers=[handler], force=True)
