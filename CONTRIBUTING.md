# Contributing to mcp-config-audit

Thanks for your interest in improving the tool. This project is small on
purpose; please keep it that way.

## Getting set up

```console
$ python3 -m venv .venv
$ . .venv/bin/activate
$ pip install -e ".[dev]"
```

## Before opening a pull request

Run all four gates locally; CI runs exactly the same ones:

```console
$ ruff check .
$ ruff format --check .
$ mypy src
$ python -m pytest --cov
```

Everything must pass, and coverage must stay at or above 85%.

## Guidance

- **New checks** get an ID (`MCPxxx`), a severity, a one-line rationale and a
  remediation string, plus unit tests for both a positive and a negative case,
  and a fixture entry if useful. Extending the MCP030 phrase list is just
  appending a `(label, compiled regex)` pair to `INJECTION_PATTERNS` in
  `src/mcp_config_audit/checks_tools.py`.
- **Keep modules under 300 lines and functions under 50.** Split a module when
  it approaches the limit rather than after.
- **Type hints everywhere**, `mypy --strict` clean, no global mutable state.
  Diagnostics go through `logging`, never `print`; user-facing output goes
  through the renderers.
- **Tests must not touch the network.** Use the fixtures under `tests/fixtures`
  or write to `tmp_path`.
- Bug reports and check ideas are welcome as issues; please include the
  configuration or tool snapshot (redacted) that triggers the behaviour.
