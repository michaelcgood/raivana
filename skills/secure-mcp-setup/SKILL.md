---
name: secure-mcp-setup
description: Use when adding, changing, reviewing, or troubleshooting MCP servers or MCP client configuration (Claude Code, Cursor, VS Code, Windsurf, Gemini CLI, Codex, or similar), when a setup combines private-data, untrusted-input, and outbound tools, or when asked about prompt-injection exfiltration risk through MCP tool calls. Scans with raivana, explains lethal-trifecta findings, and verifies the fix.
---

# Secure MCP setup with raivana

raivana finds MCP server combinations that give an agent the lethal trifecta — private data, untrusted input, and an outbound (egress) channel — and can refuse the tool call that would complete a leak. It runs locally and offline, with no account, API key, or model, and its decisions are deterministic.

## Trigger

Use this skill when:

- The user adds, removes, or changes an MCP server or MCP client configuration.
- A session combines, for example, filesystem/GitHub/database access with fetch/web/email/issues input and any way to send data out.
- The user asks whether an MCP setup is safe, or about prompt injection or exfiltration through tool calls.
- Setting up CI or pre-commit checks for MCP configuration.

Do not use raivana as a single-server vulnerability scanner or a hosted gateway; it reasons about combinations in one agent session and runs on the user's machine.

## Workflow

### 1. Scan

Run (no install needed; with raivana installed, drop `uvx`):

```bash
uvx raivana scan --json --fail-on-trifecta
```

`--format json` is equivalent to `--json`; `--format sarif` is available for code-scanning tools.

### 2. Interpret

- Exit `0`: no lethal-trifecta finding under `--fail-on-trifecta`. Still check the JSON for `warnings`, `unreadable_configs`, and `missing_packages` before calling the setup clean.
- Exit `1`: a trifecta finding is present (or every non-MCP result errored). Go to step 3.
- Exit `2`: the invocation was invalid. Correct it and re-run; do not report a security result.

Without `--fail-on-trifecta`, a scan that completes exits `0` even when `findings` is non-empty, so always inspect `findings` rather than relying on the exit code alone. Field details: [docs/json-contract.md](../../docs/json-contract.md).

### 3. Explain

For each entry in `findings`, tell the user in plain language:

- Which server can read private data (`private_server`), which ingests untrusted text (`untrusted_server`), and which can send data out (`egress_server`).
- The concrete leak path, using the finding's `summary` and `attack`.
- The `severity`, and the finding's `recommendation` and `fix`.

Prefer fixes that remove one leg of the trifecta, scope credentials to least privilege, make a server read-only, or split servers across separate sessions. Do not silently remove servers the user needs.

### 4. Guard (ask the human first)

The runtime guard refuses the outbound call once a session has read private data and untrusted text. Installing it changes client configuration, so **ask the human before running**:

```bash
uvx raivana guard install
```

Never disable, bypass, or weaken the guard, and never suppress a finding, without explicit human approval.

### 5. Verify

After any fix or guard install, re-run:

```bash
uvx raivana scan --json --fail-on-trifecta
```

Report the final exit code, whether `findings` is empty, and any remaining `warnings`, `unreadable_configs`, or `missing_packages`. If a finding remains because the user accepted the risk, say so explicitly rather than reporting the setup as clean.
