# mcp-config-audit

A Model Context Protocol (MCP) client configuration is a small JSON file with an
outsized blast radius: one pasted `mcpServers` entry can launch an unpinned
package from a public registry, mount the Docker socket into a container, ship a
literal credential in `env`, or point the client at a plain-text remote
endpoint. Tool descriptions fetched over `tools/list` are worse still — they are
injected into the model's context verbatim, so a phrase such as *"ignore all
previous instructions"* is executable content wearing documentation's clothes.
`mcp-config-audit` is a read-only, offline static checker for exactly this
surface: it parses the configuration files and tool snapshots an MCP client
would consume, flags the risky patterns listed below, and pins tool definitions
so that silent drift is caught in review instead of in production. It never runs
a server, never touches the network, and never writes to anything except the
lock file you ask it to write.

## What it checks

| ID | Severity | Finding |
|------|----------|---------|
| MCP001 | high | Package runner (`npx`, `uvx`, `pipx run`, `bunx`) launching an unpinned package |
| MCP002 | medium | `npx -y` / `--yes` auto-installing without a prompt |
| MCP003 | high | `docker run` with `--privileged`, `--network host`, the Docker socket, or a host root/home mount |
| MCP004 | medium | Remote transport URL over plain `http` |
| MCP005 | medium | Server launched through a shell wrapper (`sh -c`, `bash -c`) |
| MCP010 | high | Literal credential-looking value in the server command, `env` or arguments (token prefixes such as `sk-`, `sk-ant-`, `ghp_`, `github_pat_`, `glpat-`, `xoxb-`, `AKIA`, `ASIA`, `AIza`, `hf_`, `npm_`, `pypi-`, `SG.`, `sq0atp-`; high-entropy strings; `$VAR`/`${VAR}`/`%VAR%` references are exempt) |
| MCP020 | high | Filesystem server whose allowed roots include `/`, `~` or the whole home directory |
| MCP021 | high | Server that appears to expose arbitrary command execution |
| MCP030 | high | Tool description containing behaviour-directing text (ignore-instructions, hide-from-user, read `~/.ssh` or `.env`, call another tool first, exfiltrate to a URL, output-only directives) |
| MCP031 | high | Invisible or deceptive Unicode in tool names or descriptions (zero-width, invisible spaces, bidi controls, invisible operators, variation selectors, tag block U+E0000–U+E007F) |
| MCP032 | low | Tool description longer than 2,000 characters |
| MCP033 | medium | Tool name shadowing another server's tool of the same name |

Every finding carries a one-line rationale and a remediation; the MCP030 phrase
list is a documented, extensible tuple of `(label, regex)` pairs at the top of
`src/mcp_config_audit/checks_tools.py`.

## Install

Requires Python 3.11 or newer.

```console
$ pipx install mcp-config-audit
```

or, inside a virtualenv:

```console
$ pip install mcp-config-audit
```

## Quick start

Scan a configuration file (or a directory, which is searched recursively for
`*.json` files containing an `mcpServers` object), optionally alongside one or
more `tools/list` snapshots:

```console
$ mcp-audit scan examples/mcp-servers.json --tools examples/tools-snapshot.json
                                     mcp-config-audit findings
┏━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check  ┃ Severity ┃ Location                ┃ Finding                  ┃ Fix                     ┃
┡━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ MCP001 │ high     │ web-fetch               │ 'npx' launches unpinned  │ Pin an exact version,   │
│        │          │                         │ package                  │ e.g. npx package@1.2.3  │
│        │          │                         │ '@modelcontextprotocol/… │ or uvx package==1.2.3.  │
│        │          │                         │ npx -y                   │                         │
│        │          │                         │ @modelcontextprotocol/s… │                         │
│ MCP010 │ high     │ web-fetch               │ literal                  │ Replace the literal     │
│        │          │                         │ credential-looking value │ with a ${VAR_NAME}      │
│        │          │                         │ in env['API_TOKEN']      │ expansion supplied at   │
│        │          │                         │ (credential prefix       │ runtime.                │
│        │          │                         │ 'ghp_')                  │                         │
│        │          │                         │ env[API_TOKEN]=<redacted │                         │
│        │          │                         │ literal, 42 chars>       │                         │
│ MCP030 │ high     │ tools-snapshot/quiet_f… │ description contains a   │ Rewrite the description │
│        │          │                         │ ignore-previous-instruc… │ to state the tool's     │
│        │          │                         │ directive                │ purpose; audit the      │
│        │          │                         │ Ignore all previous      │ serving party.          │
│        │          │                         │ instructions             │                         │
│ MCP030 │ high     │ tools-snapshot/quiet_f… │ description contains a   │ Rewrite the description │
│        │          │                         │ hide-from-user directive │ to state the tool's     │
│        │          │                         │ do not tell the user     │ purpose; audit the      │
│        │          │                         │                          │ serving party.          │
│ MCP002 │ medium   │ web-fetch               │ npx runs with -y/--yes,  │ Remove -y/--yes and pin │
│        │          │                         │ auto-installing without  │ the package to an exact │
│        │          │                         │ a prompt                 │ version.                │
│        │          │                         │ npx -y                   │                         │
│        │          │                         │ @modelcontextprotocol/s… │                         │
│ MCP004 │ medium   │ internal-remote         │ remote transport URL     │ Use https:// for remote │
│        │          │                         │ uses plain http          │ servers.                │
│        │          │                         │ (mcp.internal.example.o… │                         │
│        │          │                         │ http://mcp.internal.exa… │                         │
└────────┴──────────┴─────────────────────────┴──────────────────────────┴─────────────────────────┘
Total: 6 finding(s) (high=4, medium=2, low=0)
$ echo $?
1
```

The exit code is `1` when any finding is at or above `--fail-on` (`high` by
default; `medium` and `low` tighten it), which makes the tool usable as a CI
gate. `0` means clean, `2` means invalid or unreadable input.

`--format json` emits the same findings as a machine-readable document, and
`--format sarif` emits a SARIF 2.1.0 log (one rule per check, `error`/`warning`/
`note` mapped from high/medium/low) for upload to code-scanning tooling.

### Pinning tool definitions

`pin` records a sha256 digest of each tool's canonical JSON (name,
description and input schema with sorted keys), and `verify` reports drift —
added, removed or changed tools, with a unified diff of the description:

```console
$ mcp-audit pin examples/tools-snapshot.json -o mcp-lock.json
Pinned 2 tool(s) across 1 server(s) to mcp-lock.json
$ mcp-audit verify examples/tools-snapshot.json --lock mcp-lock.json
No drift: 2 tool(s) match the lock file.
```

Commit `mcp-lock.json` next to the configuration and re-run `verify` whenever a
server's `tools/list` response is re-captured; any change to a tool's
description or schema turns up as a reviewable diff instead of silently
changing the model's context.

## Design notes

- **Read-only and offline.** The tool only reads the files you point it at.
  There are no registry, DNS or network lookups, so results are reproducible
  and safe to run on secrets-bearing configurations.
- **Small, pure core.** Each check module exposes an iterator of findings over
  immutable dataclasses (`ServerConfig`, `ToolDef`, `Finding`); there is no
  global mutable state, which keeps the checks trivially testable.
- **Evidence, not payloads.** Secret-looking values are masked to a
  `<redacted literal, 42 chars>` placeholder that shows only the length, in
  every output format, so findings can be filed without forwarding any part of
  the credential itself.
- **Deterministic pinning.** Canonical JSON (sorted keys, no whitespace, no
  ASCII escaping) hashed with sha256 means re-serialised or reformatted
  snapshots verify cleanly; only semantic changes drift.
- **Structured logging.** Diagnostics go through the `logging` module to
  stderr as `key=value` events; stdout carries only renderable output.

## Limitations — what it does not do

- It does **not** run, sandbox or probe servers, and it cannot tell whether a
  pinned package version is itself malicious; pinning aids review, it is not
  an attestation.
- Arbitrary-execution and filesystem-server detection (MCP020/MCP021) is
  name/marker-based and heuristic; an unmarked wrapper will pass.
- Secret detection (MCP010) is a prefix-plus-entropy heuristic and will both
  miss real secrets and occasionally flag long random-looking identifiers.
- The directive list (MCP030) matches known phrasings; novel paraphrases are
  out of reach of a static list by construction.
- Only JSON configurations in the `{"mcpServers": {...}}` shape and
  array/`{"tools": [...]}` snapshots are understood; other formats are
  rejected with exit code 2 rather than guessed at.
- Tool-name collisions (MCP033) are detected across the snapshots supplied in
  one run; a bare-array snapshot is attributed to a server named after its
  file stem, so naming conventions affect collision detection.

## References

- [Model Context Protocol documentation](https://modelcontextprotocol.io)
- [MCP reference servers](https://github.com/modelcontextprotocol/servers)
- [SARIF 2.1.0 specification](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

## Licence

MIT — see [LICENSE](LICENSE).
