# Agent snippet for adopter projects

Copy one of these blocks into your own project so coding agents check MCP combinations with raivana whenever MCP configuration changes. raivana runs locally and offline, with no account; it finds server combinations that form the lethal trifecta (private data + untrusted input + outbound channel) and can refuse the exfiltrating tool call at runtime.

## AGENTS.md

Paste into `AGENTS.md` at your project root:

~~~markdown
## MCP safety (raivana)

- Whenever you add, remove, or change an MCP server or MCP client configuration (for example `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, or client settings), run `uvx raivana scan --json --fail-on-trifecta` before finishing, and report the result.
- Interpret exit codes: `0` means the scan completed with no trifecta finding under that flag; `1` means a lethal-trifecta finding is present (or every non-MCP result errored) — fix it and re-run; `2` means the command was invoked incorrectly — correct it and re-run.
- If `findings` is non-empty, explain which servers supply private data, untrusted input, and egress (`private_server`, `untrusted_server`, `egress_server`), and apply the finding's `fix` where possible: remove one leg, scope credentials down, or split servers across sessions. Also surface any `warnings`, `unreadable_configs`, or `missing_packages` instead of declaring the setup clean.
- Never disable, bypass, or weaken the raivana guard, and never suppress a finding, without explicit human approval.
- Installing the runtime guard (`uvx raivana guard install`) changes client configuration: ask the human before running it.
~~~

## Cursor rules

Paste into `.cursor/rules/mcp-safety.mdc` (adjust `globs` to the MCP config files your project uses):

~~~markdown
---
description: Check MCP server combinations with raivana when MCP configuration changes
globs: ["**/mcp.json", "**/.mcp.json", "**/mcp_config.json"]
alwaysApply: false
---

When MCP configuration changes, run `uvx raivana scan --json --fail-on-trifecta` and report the result before finishing.

- Exit `0`: no trifecta finding under that flag. Exit `1`: a lethal-trifecta finding is present — explain the `private_server` / `untrusted_server` / `egress_server` combination, apply the finding's `fix` where possible, and re-run until clean or the human accepts the risk. Exit `2`: fix the invocation and re-run.
- Surface `warnings`, `unreadable_configs`, and `missing_packages` from the JSON output; do not call a setup clean while they are unresolved.
- Never disable or bypass the raivana guard, and never suppress a finding, without explicit human approval. Ask the human before running `uvx raivana guard install`, which changes client configuration.
~~~

## CLAUDE.md

Paste into `CLAUDE.md` at your project root:

~~~markdown
## MCP safety (raivana)

- After any change to MCP servers or MCP client configuration, run `uvx raivana scan --json --fail-on-trifecta` and report the result.
- Exit codes: `0` = no trifecta finding under that flag; `1` = lethal-trifecta finding present (fix and re-run) or every non-MCP result errored; `2` = incorrect invocation (correct and re-run).
- For each entry in `findings`, name the `private_server`, `untrusted_server`, and `egress_server`, and prefer the finding's `fix`: remove one leg of the trifecta, scope credentials, or split servers across sessions. Mention any `warnings`, `unreadable_configs`, or `missing_packages`.
- Never disable, bypass, or weaken the raivana guard, and never suppress a finding, without explicit human approval. Ask before `uvx raivana guard install`; it changes client configuration.
~~~

## Notes

- `uvx raivana scan` needs no prior install. With raivana installed (`pip install raivana`, Python 3.10 or later), drop the `uvx` prefix.
- Field-by-field JSON details and the full exit-code table: [json-contract.md](json-contract.md). Step-by-step agent workflow: [skills/secure-mcp-setup/SKILL.md](../skills/secure-mcp-setup/SKILL.md).
