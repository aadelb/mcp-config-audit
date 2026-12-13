"""Allow running the tool with ``python -m mcp_config_audit``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
