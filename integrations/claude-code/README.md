# Raivana for Claude Code

A Claude Code plugin that blocks the **lethal trifecta** in MCP tool calls. Once a session has read private data (a database, your files, a private repo) *and* taken in content an outsider can write (a web page, an issue, a message), it refuses any MCP tool call that can send data out. The model is told why, and the call never runs.

- **Deterministic:** a `PreToolUse` hook decides each call in code, not in the prompt.
- **Local:** no network calls, no account, no telemetry. It is standard-library Python, so it does not need `raivana` installed.
- **Fail-closed:** an error in the hook blocks the call. So does a timeout or a missing interpreter (`"onFailure": "block"`, Claude Code 2.1.295 or later).
- **Annotation-skeptical:** what each tool can do comes from Raivana's reviewed capability manifests, not from the server's own self-description.
- **Cross-server:** a private read through one server plus untrusted input from a second blocks egress through a third.

## Install

In Claude Code:

```text
/plugin install raivana --marketplace michaelcgood/raivana
```

Or from a terminal:

```bash
claude plugin marketplace add michaelcgood/raivana
claude plugin install raivana@raivana
```

The hook needs Python 3.9 or later outside the project. It takes the system's own first, then a `python3` on your `PATH`. One in
the project could replace the guard, so it is skipped.

## What it covers

Out of the box, the plugin covers every MCP server that has a bundled capability manifest. It matches each server by its configured command, package or URL, not just its name:

`atlassian`, `azure-devops`, `brave-search`, `chrome-devtools`, `context7`, `dbhub`, `desktop-commander`, `exa`,
`fetch`, `figma`, `filesystem`, `firecrawl`, `git`, `github`, `gitlab`, `google-workspace`, `grafana`, `kubernetes`,
`memory`, `mysql`, `notion`, `obsidian`, `playwright`, `postgres`, `postgres-mcp`, `slack`, `supabase`, `tavily`, `telegram`,
`whatsapp`.

To cover your other servers, install Raivana (see [Commands](#commands)) and sync once:

```bash
raivana hook sync
```

This writes `~/.raivana/claude-code-hook-table.json` with what `raivana scan` concludes about every Claude Code server you have configured, heuristics included. Run it again after adding or renaming a server. A server that neither the manifests nor the synced table classify is not governed. Its calls run, and they add nothing to the session.

## Commands

- `/raivana:scan [path]` runs `raivana scan` and explains each finding.
- `/raivana:sync` runs `raivana hook sync` (after asking) so the hook covers servers without a manifest.

Both need the `raivana` command, which the plugin doesn't install. Install it with `uv tool install raivana`, `pipx install raivana` or `brew install michaelcgood/tap/raivana`. When you update the plugin, upgrade it too: `uv tool upgrade raivana`, `pipx upgrade raivana` or `brew upgrade raivana`. The hook itself doesn't need it.

## What a block looks like

```text
Blocked by raivana (manifest:fetch): this session already holds private data (from mcp__postgres__query) and
untrusted input (from mcp__fetch__fetch), and mcp__fetch__fetch can send data out. Policy: no egress once a
session holds both (lethal trifecta). Start a new session for this step, or ask the user to change the policy.
```

## How it decides

- Each session starts clean. Its state is a small file in `~/.raivana/state/` (or `RAIVANA_HOOK_STATE_DIR`), readable only by you. It is kept, because a session can be resumed. If that folder cannot be written, MCP calls are refused until it can or `RAIVANA_HOOK_STATE_DIR` names another.
- Allowed calls add their legs to the session: **P** (reads private data) and **U** (takes in untrusted input).
- A call that can send data out (**E**) is denied when the session already holds P and U. A call that itself reads private data counts its own P.
- Every decision is logged to `decisions.jsonl` next to the state files: the tool name, legs, decision and rule, never the arguments. Each line is chained to the previous one with SHA-256.

## For organizations

Force-enable the plugin in managed settings. Plugin hooks enabled this way still run under `allowManagedHooksOnly`, which blocks user and project hooks:

```json
{
  "extraKnownMarketplaces": {
    "raivana": { "source": { "source": "github", "repo": "michaelcgood/raivana" } }
  },
  "enabledPlugins": { "raivana@raivana": true },
  "allowManagedHooksOnly": true
}
```

To avoid fetching from GitHub, mirror the repository internally and point `extraKnownMarketplaces` at your copy.

## Limits

- A server without a bundled manifest or a `raivana hook sync` entry is allowed. To refuse those until you label them, run `raivana guard strict on`.
- It sees MCP tool calls, not what a server does inside one call. It does not model Bash. Built-in tools count only once you list a folder, as described below. To count every `Read` as private data and every `WebFetch` as untrusted input, use `raivana hook export --include-builtins`, which writes a hook compiled for your machine.
- Anyone who can edit your Claude Code settings can disable it. So can an agent with a shell or file-write tool, or one that edits the session state file. For an organization, deploy it through managed settings as shown above.
- Files count as private data, not as untrusted input. For folders with cloned code or downloads, run `raivana guard untrusted add <folder>`; the plugin then counts what the filesystem and git servers, `Read`, `Grep` and `Glob` read there as both, and also refuses `WebFetch` afterwards. Shell commands, and files Claude Code loads by itself such as `CLAUDE.md`, are not counted.
- It tracks one Claude Code session at a time. Data that crosses sessions, for example through files, is not followed.

## Source

The hook script is generated from Raivana's capability manifests by `scripts/build_claude_plugin.py` in [michaelcgood/raivana](https://github.com/michaelcgood/raivana). Apache-2.0.
