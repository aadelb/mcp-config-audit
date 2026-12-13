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
| MCP001 | high | Package runner (`npx`, `uvx`, `pipx run`, `bunx`) launching an unpinned package (exact pins only: `pkg@1.2.3`, `pkg==1.2.3`) |
| MCP002 | medium | `npx -y` / `--yes` auto-installing without a prompt |
| MCP003 | high | `docker run` with `--privileged`, `--network host`, the Docker socket (`/var/run/docker.sock` or `/run/docker.sock`), or a host root/home mount (any user's home, including `/.`, `//` or `/srv/..` spellings) |
| MCP004 | medium | Remote transport URL over plain `http` or `ws` |
| MCP005 | medium | Server launched through a shell wrapper (`sh -c`, `bash -lc`, `cmd /c`) |
| MCP010 | high | Literal credential-looking value in the server command, transport URL userinfo, `env`, `headers` or arguments — token prefixes anywhere in the value (`--token=ghp_…`, `Bearer sk-ant-…`) such as `sk-`, `sk-ant-`, `ghp_`, `github_pat_`, `glpat-`, `xoxb-`, `AKIA`, `ASIA`, `AIza`, `hf_`, `npm_`, `pypi-`, `SG.`, `sq0atp-`; base64-padded and other high-entropy strings; `$VAR`/`${VAR}`/`%VAR%` references are exempt |
| MCP020 | high | Filesystem server whose allowed roots include `/`, `~` or a whole home directory (any user's, plus redundant spellings such as `/.`, `//`, `/srv/..`, `${HOME}`) |
| MCP021 | high | Server that appears to expose arbitrary command execution |
| MCP030 | high | Tool text containing behaviour-directing words (ignore-instructions, hide-from-user, read `~/.ssh` or `.env`, call another tool first, exfiltrate to a URL, output-only directives) — in the description, title, or any string inside `inputSchema`/`outputSchema` (property descriptions, defaults, enum values) |
| MCP031 | high | Invisible or deceptive Unicode in tool names or text (zero-width, invisible spaces, bidi controls including U+061C, invisible operators, variation selectors incl. the supplementary block U+E0100–U+E01EF, ANSI escapes, tag block U+E0000–U+E007F); standard emoji sequences, CJK ideographic spaces and French narrow no-break spaces are recognised as benign |
| MCP032 | low | Tool description longer than 2,000 characters |
| MCP033 | medium | Tool name shadowing another server's tool of the same name |

Every finding carries a remediation in all three output formats, plus a
one-line rationale in the JSON and SARIF outputs; the MCP030 phrase list is a
documented, extensible tuple of `(label, regex)` pairs at the top of
`src/mcp_config_audit/checks_tools.py`.

## Install

Requires Python 3.11 or newer. From a checkout of this repository:

```console
$ pipx install .
```

or, inside a virtualenv:

```console
$ pip install .
```

## Quick start

Scan a configuration file (or a directory, which is searched recursively for
`*.json` files containing an `mcpServers` object), optionally alongside one or
more `tools/list` snapshots:

```console
$ mcp-audit scan examples/mcp-servers.json --tools examples/tools-snapshot.json
                                          mcp-config-audit findings
┏━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check  ┃ Severity ┃ Location                   ┃ Finding                     ┃ Fix                         ┃
┡━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ MCP001 │ high     │ web-fetch                  │ 'npx' launches unpinned     │ Pin an exact version, e.g.  │
│        │          │                            │ package                     │ npx package@1.2.3 or uvx    │
│        │          │                            │ '@modelcontextprotocol/ser… │ package==1.2.3.            │
│        │          │                            │ npx -y                      │                             │
│        │          │                            │ @modelcontextprotocol/serv… │                             │
│ MCP010 │ high     │ web-fetch                  │ literal credential-looking  │ Replace the literal with a  │
│        │          │                            │ value in env['API_TOKEN']   │ ${VAR_NAME} expansion       │
│        │          │                            │ (credential prefix 'ghp_')  │ supplied at runtime.        │
│        │          │                            │ env[API_TOKEN]=<redacted    │                             │
│        │          │                            │ literal, 42 chars>          │                             │
│ MCP030 │ high     │ tools-snapshot/quiet_fetch │ description contains a      │ Rewrite the description to  │
│        │          │                            │ ignore-previous-instructio… │ state the tool's purpose;   │
│        │          │                            │ directive                   │ audit the serving party.    │
│        │          │                            │ Ignore all previous         │                             │
│        │          │                            │ instructions                │                             │
│ MCP030 │ high     │ tools-snapshot/quiet_fetch │ description contains a      │ Rewrite the description to  │
│        │          │                            │ hide-from-user directive    │ state the tool's purpose;   │
│        │          │                            │ do not tell the user        │ audit the serving party.    │
│ MCP002 │ medium   │ web-fetch                  │ npx runs with -y/--yes,     │ Remove -y/--yes and pin the │
│        │          │                            │ auto-installing without a   │ package to an exact         │
│        │          │                            │ prompt                      │ version.                    │
│        │          │                            │ npx -y                      │                             │
│        │          │                            │ @modelcontextprotocol/serv… │                             │
│ MCP004 │ medium   │ internal-remote            │ remote transport URL uses   │ Use https:// or wss:// for  │
│        │          │                            │ plain http                  │ remote servers.             │
│        │          │                            │ (mcp.internal.example.org)  │                             │
│        │          │                            │ http://mcp.internal.exampl… │                             │
└────────┴──────────┴────────────────────────────┴─────────────────────────────┴─────────────────────────────┘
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

`pin` records a sha256 digest of each tool's canonical JSON (name, title,
description, annotations, and the input and output schemas with sorted keys),
and `verify` reports drift — added, removed or changed tools, with a unified
diff of the description:

```console
$ mcp-audit pin examples/tools-snapshot.json -o mcp-lock.json
Pinned 2 tool(s) across 1 server(s) to mcp-lock.json
$ mcp-audit verify examples/tools-snapshot.json --lock mcp-lock.json
No drift: 2 tool(s) match the lock file.
```

Commit `mcp-lock.json` next to the configuration and re-run `verify` whenever a
server's `tools/list` response is re-captured. A changed description prints a
reviewable diff; a change that leaves the description untouched (schema,
title or annotations) is called out with an explicit note instead of an empty
diff, so nothing drifts silently into the model's context.

## Design notes

- **Read-only and offline.** The tool only reads the files you point it at.
  There are no registry, DNS or network lookups, so results are reproducible
  and safe to run on secrets-bearing configurations.
- **Small, pure core.** Each check module exposes an iterator of findings over
  frozen dataclasses (`ServerConfig`, `ToolDef`, `Finding`) and never mutates
  its inputs; there is no global mutable state, which keeps the checks
  trivially testable.
- **Evidence, not payloads.** Every finding's message and evidence pass a
  redaction step that masks credential-looking values (token prefixes, URL
  userinfo, high-entropy runs) to a `<redacted literal, 42 chars>` placeholder
  showing only the length — in every output format — so findings can be filed
  without forwarding any part of the credential itself.
- **Deterministic pinning.** Canonical JSON (sorted keys, no whitespace, no
  ASCII escaping) hashed with sha256 means re-serialised or reformatted
  snapshots verify cleanly; only semantic changes drift. Snapshot files whose
  server names collide are rejected rather than silently merged.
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
  Tokens containing `/` (paths, and standard-base64 secrets that happen to
  include it) are deliberately out of the entropy heuristic's reach.
- The directive list (MCP030) matches known phrasings; novel paraphrases are
  out of reach of a static list by construction. Description length (MCP032)
  is measured on the description only — large but benign schemas are not
  flagged for their size.
- Only JSON configurations in the `{"mcpServers": {...}}` shape and snapshots
  in the three supported shapes — a bare array, `{"tools": [...]}` (sole key)
  and a `{"serverName": [...]}` mapping — are understood; other formats are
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
