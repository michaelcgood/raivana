# raivana

<!-- mcp-name: io.github.michaelcgood/raivana -->

[![CI](https://github.com/michaelcgood/raivana/actions/workflows/ci.yml/badge.svg)](https://github.com/michaelcgood/raivana/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/raivana.svg)](https://pypi.org/project/raivana/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![raivana MCP server](https://glama.ai/mcp/servers/michaelcgood/raivana/badges/score.svg)](https://glama.ai/mcp/servers/michaelcgood/raivana)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/michaelcgood/raivana/badge)](https://scorecard.dev/viewer/?uri=github.com/michaelcgood/raivana)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18498/badge)](https://www.bestpractices.dev/projects/18498)
[![Raivana — listed on Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/io-github-michaelcgood-raivana?utm_source=badge)

raivana refuses the MCP tool calls that would let a hijacked AI agent leak your data.

If one agent session can read private data, read text that someone else wrote, and send data out, that text can
tell the agent to send your data to whoever wrote it. Simon Willison calls this the
[lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/). Researchers have used it against the
GitHub and Supabase MCP servers, and a similar chain through the git server ran code on the developer's machine. The
[exploit gallery](examples/exploit_gallery/) replays those attacks against raivana and shows which calls it refuses
and the one case it misses.

- `raivana scan` reads your MCP configs and reports which combinations of servers make the trifecta.
- `raivana guard install` adds a pre-tool hook to Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot and Devin
  Desktop. Once a session has read private data and untrusted text, the hook refuses the next call that could
  send data out, and tells the agent why.

It runs locally and offline, with no account, API key or model. Decisions come from fixed rules, so the same
calls always get the same answer. It can also write Cedar and Rego policies for a policy engine you already run.

<p align="center"><img src="https://raw.githubusercontent.com/michaelcgood/raivana/main/docs/assets/raivana-demo.gif" alt="uvx raivana scan finds a trifecta; the exported hook allows, allows, denies" width="860"></p>

[Watch a 5-minute demo](https://youtu.be/E3xUihEazH8): a scripted agent reads customer records, then a web page with
hidden instructions, and Cedar denies the call that would send the records out. The agent and the tools are fake; the
Cedar engine is real.

## Getting started

```bash
uvx raivana scan
```


Or `npx raivana scan` (needs uv or pipx), or `brew install michaelcgood/tap/raivana`, or `mise use pipx:raivana` (mise skips releases under 24 hours old; add `@` and a version to get a newer one), or `nix run github:michaelcgood/raivana -- scan` (needs the `nix-command` and `flakes` features turned on; not for Intel Macs), or `pip install raivana` and then `raivana scan` (Python 3.10 or later),
or Docker: `docker run --rm -v "$PWD:/work" ghcr.io/michaelcgood/raivana scan /work`.

To try it without installing anything, paste a config into the
[in-browser checker](https://raivana.dev/check/). It runs the same code in your browser, and nothing
you paste leaves the page.

raivana looks for configs from Claude Code (user and project), Claude Desktop, Cursor, VS Code, Copilot CLI,
Windsurf, Gemini CLI, Codex, opencode, Goose, Cline, Kilo Code, Continue, Zed, Kiro, Amazon Q Developer, JetBrains
Junie, Qwen Code, Crush, Amp, LM Studio and LibreChat, plus a `.mcp.json` in the current directory. It doesn't start the servers or
connect to them. Secrets found in the configs are redacted in all output.

Example output:

```console
$ uvx raivana scan
  RVN-D35E78CE  cross-server lethal trifecta  Claude Code (user-level, every project)
    servers: fetch + filesystem
    P private data    filesystem: read_text_file, read_multiple_files, ...
    U untrusted input fetch: fetch
    E egress          fetch: fetch; filesystem: write_file, edit_file, ...
    fix: raivana hook export --finding RVN-D35E78CE --install --scope user
```

Here the filesystem server can read your files, and the fetch server can both load a page an attacker controls and
send data to any URL. Either server alone is fine. Loaded together in Claude Code, they make the chain.

**Using Raivana?** It collects no usage data, so please
[tell us](https://github.com/michaelcgood/raivana/issues/new?template=using-raivana.yml). It takes a minute.

## Blocking a finding

In Claude Code, install the suggested hook:

```bash
raivana hook export --finding RVN-D35E78CE --install --scope user
```

The hook is a single Python file that uses only the standard library. It tracks what the session has done. Once
the session has read private data and taken in untrusted input, the hook refuses the next call that would send
data out:

```console
$ raivana hook simulate --scope user mcp__filesystem__read_text_file mcp__fetch__fetch mcp__fetch__fetch
  1. allowed  mcp__filesystem__read_text_file
  2. allowed  mcp__fetch__fetch
  3. denied   mcp__fetch__fetch  (exit 2)
```

The hook exits with status 2 on a deny and on any internal error. Its settings entry uses `"onFailure": "block"`, so a
crash or timeout blocks the call. `raivana doctor --claude-code` checks that your Claude Code version enforces it.
The limits of what a client-side hook can protect against are listed in [src/raivana/hooks.py](src/raivana/hooks.py).

For other coding clients, see [Every coding client](#every-coding-client) below. To enforce the rule somewhere
else, export the policy instead:

```bash
raivana scan --export-evidence raivana-evidence
```

This writes the hook, equivalent Cedar and Rego policies, and a summary mapped to the OWASP Agentic and NHI Top 10.

### Claude Code plugin

The plugin skips the scan-and-export step. It recognizes servers that have a bundled capability manifest by their
command, package or URL, wherever they are configured, and applies the same fail-closed rule to every MCP tool
call:

```text
/plugin install raivana --marketplace michaelcgood/raivana
```

`raivana hook sync` (or `/raivana:sync` in a session) extends it to every other server the scan can classify.
Organizations can force-enable it through managed settings, and it keeps running under `allowManagedHooksOnly`.
See [the plugin's README](integrations/claude-code/README.md).

### Every coding client

`raivana guard install` puts the same runtime check into every AI coding client it finds in your home folder:

```bash
uvx raivana guard install                    # or: --client cursor, codex, gemini, copilot, devin, claude
uvx raivana guard install --scope project    # config files in this repository, to commit for the whole team
raivana guard status
raivana guard log                            # what it refused, and what the session had read by then
raivana guard log --summary                  # only counts for the last 7 days, with no names: safe to share
```

| Client | Hook it uses | On a guard error |
|---|---|---|
| Claude Code | `PreToolUse` in `~/.claude/settings.json` | blocks (`onFailure: block`) |
| OpenAI Codex | `PreToolUse` in `~/.codex/hooks.json` (trust it once in `/hooks`) | blocks |
| Cursor | `beforeMCPExecution` in `~/.cursor/hooks.json` | blocks (`failClosed`) |
| Gemini CLI | `BeforeTool` in `~/.gemini/settings.json` | blocks |
| GitHub Copilot (CLI, VS Code agent mode, cloud agent) | `preToolUse` in `~/.copilot/hooks/` | blocks; a timeout lets the call run |
| Devin Desktop (Windsurf) | `PreToolUse` in `~/.config/devin/config.json` | blocks |

It is one standard-library Python file, [integrations/guard/raivana_guard.py](integrations/guard/raivana_guard.py),
called with `--client <name>` so it reads that client's payload and answers in its format. It needs Python 3.9 or
later: `install` picks one outside virtual environments. If that Python is removed later, the guard cannot start, and
Codex and Gemini CLI then let calls run; `raivana guard status` shows it. Configs are backed up before they are
changed, other hooks are left alone, and `raivana guard uninstall` removes only its own entries. Like the plugin, it covers servers with a bundled manifest out of the box, and
`raivana hook sync` adds the rest.

Gemini CLI users can install it as an extension instead:

```bash
gemini extensions install https://github.com/michaelcgood/raivana
```

The extension adds the hook and a `/raivana:scan` command.

## Running in CI

raivana is also a GitHub Action. It scans the MCP configs committed to a repository, uploads the results to code
scanning, and fails the check on high or critical findings:

```yaml
name: raivana
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  raivana:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: michaelcgood/raivana@v0.3.23
```

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Folder or config file to scan. Folders are searched for `.mcp.json`, `.cursor/mcp.json` and `.vscode/mcp.json`. |
| `fail-on` | `high` | Lowest severity that fails the step: `none`, `low`, `medium`, `high` or `critical`. |
| `sarif-file` | `raivana.sarif` | Where to write the SARIF 2.1.0 report. |
| `upload-sarif` | `true` | Upload to code scanning. Without `security-events: write`, or on pull requests from forks, it prints a warning and continues. |
| `version` | the action's release | raivana version to install from PyPI, or `latest`. |

Outputs: `findings-count`, `sarif-file` and `trifecta-found`.

| Rule | Severity | Meaning |
|---|---|---|
| `RVN001` | critical | Lethal trifecta. Every server involved is described by a capability manifest. |
| `RVN002` | high | Likely lethal trifecta. At least one server's capabilities were guessed from its name and arguments. |
| `RVN003` | high | Plaintext secret in an MCP config. Only the location and kind are reported. |
| `RVN004` | medium | Remote MCP server over plain `http://`. |
| `RVN005` | low | MCP server package with no pinned version. |
| `RVN006` | high | MCP server package that does not exist on npm or PyPI. Only with `--check-packages`, which sends the package names to those registries. |
| `RVN007` | medium | MCP config file that exists but can't be parsed, so its servers were not checked. |

To accept a finding you have reviewed, add it to `.raivana-ignore.yml` at the repository root, with the reason:

```yaml
ignore:
  - rule: RVN001
    servers: [playwright]
    reason: Browser automation for e2e tests; the runtime guard blocks egress.
    expires: 2027-06-30 # optional
```

An accepted finding no longer fails `--fail-on` and leaves the text output. In SARIF it stays, marked as suppressed
with the reason, so code scanning shows it as accepted. Entries match on the rule, the exact set of servers and,
optionally, the client. Expired entries, and entries that match nothing, are reported as warnings.
`raivana scan --help-ignore` prints the format.

Other CI systems can run the same check. Passing a path skips user-level configs:

```bash
uvx raivana scan . --sarif raivana.sarif --fail-on high
```

The SARIF file can also be imported into tools that read SARIF, such as DefectDojo.

To check before each commit, add this to `.pre-commit-config.yaml`
([pre-commit](https://pre-commit.com)):

```yaml
repos:
  - repo: https://github.com/michaelcgood/raivana
    rev: v0.3.23
    hooks:
      - id: raivana-scan
```

It runs when a commit changes `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` or `.gemini/settings.json`, and
fails at high severity or above.

With [MegaLinter](https://megalinter.io), add the plugin to `.mega-linter.yml`. It adds the `REPOSITORY_RAIVANA`
linter, which runs only in repositories that have one of those files:

```yaml
PLUGINS:
  - https://raw.githubusercontent.com/michaelcgood/raivana/main/integrations/megalinter/mega-linter-plugin-raivana/raivana.megalinter-descriptor.yml
```

See [integrations/megalinter](integrations/megalinter/README.md) for its settings and SARIF upload.

## How servers are classified

Each tool gets up to three labels: reads private data, takes in untrusted input, or sends data out (which includes
writes). For well-known servers the labels come from hand-written
[capability manifests](src/raivana/data/manifests/), each checked against a pinned version of the server:
filesystem, fetch, git, GitHub, GitLab, Azure DevOps, Atlassian (Jira and Confluence), Notion, Google Workspace,
Slack, WhatsApp, Telegram, Playwright, Chrome DevTools, Context7, Supabase, Brave Search, Exa, Firecrawl, Tavily,
PostgreSQL, Postgres MCP Pro, MySQL, DBHub, Kubernetes, Grafana, Desktop Commander, memory, Obsidian and Figma
(Framelink). For other servers raivana guesses from the
package name and arguments and marks the finding as `RVN002`. The [server catalog](https://raivana.dev/servers/)
shows them tool by tool. New manifests are the most useful contribution: see [CONTRIBUTING.md](CONTRIBUTING.md), or
[request one](https://github.com/michaelcgood/raivana/issues/new?template=request-a-manifest.yml).

### Strict mode

The guard allows an MCP server it knows nothing about. To refuse those until you have looked at them:

```bash
raivana guard strict on                      # also lists the servers it will refuse
raivana guard label crm --private --sends    # what the server can do; or --untrusted, or --none
```

It is off by default, because each server without a manifest needs a label first. A label covers all of a server's
tools and works without strict mode too. It goes by the server's name, so another project's server with the same name
gets it as well. In the same way, a server configured under a well-known server's name counts as that server, and your
label adds to what its manifest says. A server counts as well known when its package, program, address or configured
name says so. If only a folder in its path or a longer shell command does, strict mode asks for a label. With the
plugin, a server that is in no config file, such as a claude.ai connector, needs a label even if it is well known. For
such a server, a tool name with two underscores in a row can be read in two ways, so the guard may ask you to label a
longer name too. A server in your config files keeps such calls: a label for `crm` also covers a `crm__prod` that the
guard finds in no config file. A server that `raivana hook sync` classified counts as known, even where that was a guess. Strict
mode covers MCP servers only, not a client's own tools or its shell. Don't use the guard, strict or not, for an
agent that controls a machine: it could refuse the call that stops it. In Copilot and older Gemini CLI versions, a server that
is not in your config files can look like a built-in tool, or like a known server with a shorter name, and is then not
refused. If you installed the guard before this version, run
`raivana guard install` again.

### Local edits

Writes count as sending data out, because a file can be synced, shared or run later. The guard looks closer at the
official filesystem and git servers: writing an ordinary file on this machine, `git_add` and `git_commit` stay
allowed. It still refuses deletes, checkouts and merges, and any path with a hidden file or folder, such as
`.git/config` or `.claude/settings.json`, or in a system folder such as
`~/Library`, because those can run commands. Synced folders are refused when the path shows it
(Dropbox, OneDrive, iCloud Drive), but a synced Desktop or Documents folder looks like any other. Nor can the guard tell
whether you will later run or publish what was written: review it first. The scan does not see paths, so it still
reports these servers.

### Folders with other people's files

The guard counts local files as private data, not as text an outsider wrote. It can't tell your own notes from a
README in a repository you just cloned, so by default instructions hidden in such a file are not caught. List the
folders that hold cloned code, downloads or attachments:

```bash
raivana guard untrusted add ~/Downloads ~/src/forks
raivana guard untrusted list
```

What the official filesystem and git servers read there then counts as both. After one such read, the session can't
send data out: every web fetch is refused until you start a new session. That is strict, so list only folders that need
it. If a server runs in a container or on another machine, its paths can't be matched, so with a list every read
through it counts.

In Claude Code the list also covers its own `Read`, `Grep` and `Glob`, and after such a read its `WebFetch` is refused
too, as it is once MCP servers have brought both into the session. Without a list, these tools are not checked. The
hook runs before each of them either way, which adds about a tenth of a second. **The shell is not covered in any client:** `cat` on a listed file is
not counted, and `curl` is not refused. Nor are files that Claude Code loads by itself, such as a `CLAUDE.md` or a file
you mention with `@`. In other clients the list covers MCP servers only. If you installed the guard before this
version, run `raivana guard install` again.

### Browsers

Playwright and Chrome DevTools keep a browser profile that may be signed in, so what a page shows counts as private
data. After the first page, the guard refuses the next visit or click. If the agent's browser needs no login, start
it signed out, and it can browse freely until the session reads private data somewhere else:

```json
{"mcpServers": {
  "playwright": {"command": "npx", "args": ["-y", "@playwright/mcp@latest", "--isolated"]},
  "chrome-devtools": {"command": "npx",
    "args": ["-y", "chrome-devtools-mcp@latest", "--isolated", "--fileNavigations=false"],
    "env": {"CHROME_DEVTOOLS_MCP_NO_CONFIG_DISCOVERY": "1"}}
}}
```

This needs Playwright MCP 0.0.55 or Chrome DevTools MCP 1.11.0, or later. An option that could load a login or a
profile, or one raivana does not know, makes the browser count as signed in. Raivana does not see a sign-in during
the session, or that a page is on your internal network: keep the default if the agent will do either.

## Using it with a gateway or agent framework

The same rule can run outside the client. `raivana serve-authzen` is a decision point that implements the
[OpenID AuthZEN](https://openid.net/specs/authorization-api-1_0.html) Authorization API for MCP tool calls. The
gateway sends the session's state with each request, so the server itself keeps none. It can evaluate with its
built-in engine, Rego or Cedar. See the [AuthZEN guide](https://raivana.dev/authzen/) and the
[test vectors](examples/authzen/).

| Where | How |
|---|---|
| Kong | Plugin in [integrations/kong-authzen](integrations/kong-authzen/) |
| agentgateway | `extAuthz` config and a small session-state process in [integrations/agentgateway](integrations/agentgateway/) |
| LiteLLM proxy | `pip install "raivana[litellm]"`, then `guardrail: raivana.litellm_guardrail.RaivanaGuardrail` with `mode: post_call` |
| LangChain agents | `pip install "raivana[langchain]"`, then `RaivanaMiddleware` in `create_agent(...)`. See [docs/langchain.md](docs/langchain.md) |
| OpenAI Agents SDK | `pip install "raivana[openai-agents]"`, then `tool_input_guardrails=[raivana_guardrail(...)]` on tools and MCP servers. See [docs/openai-agents.md](docs/openai-agents.md) |
| Google ADK | `pip install "raivana[adk]"`, then `App(..., plugins=[RaivanaPlugin(...)])`. See [docs/adk.md](docs/adk.md) |
| CrewAI | `pip install raivana "crewai>=1.15.30"`, then `RaivanaCrewGuard(...).install()`. See [docs/crewai.md](docs/crewai.md) |
| Pydantic AI agents | `pip install "raivana[pydantic-ai]"`, then `Agent(..., capabilities=[RaivanaCapability(...)])`. See [docs/pydantic-ai.md](docs/pydantic-ai.md) |
| Agno agents and teams | `pip install "raivana[agno]"`, then `Agent(..., tool_hooks=[raivana_tool_hook(...)])`. See [docs/agno.md](docs/agno.md) |
| smolagents | `pip install "raivana[smolagents]"`, then `ToolCallingAgent(tools=RaivanaGuard(...).wrap(tools))` (or `CodeAgent`). See [docs/smolagents.md](docs/smolagents.md) |
| LlamaIndex agents | `pip install "raivana[llama-index]"`, then `FunctionAgent(tools=RaivanaGuard(...).wrap(tools))`. See [docs/llama-index.md](docs/llama-index.md) |
| Strands Agents | `pip install "raivana[strands]"`, then `Agent(..., interventions=[RaivanaIntervention(...)])`. See [docs/strands.md](docs/strands.md) |
| FastMCP servers and proxies | `pip install "raivana[fastmcp]"`, then `add_middleware(RaivanaMiddleware(...))`. See [docs/fastmcp.md](docs/fastmcp.md) |
| Dify | Agent strategy plugin in [integrations/dify](integrations/dify/) |
| Vercel AI SDK | `raivana hook ai-sdk` writes a Rego policy for `@ai-sdk/policy-opa`'s `opaPolicy()`. See [docs/vercel-ai-sdk.md](docs/vercel-ai-sdk.md) |

The Kong, agentgateway, LangChain, OpenAI Agents SDK, Google ADK, CrewAI, Pydantic AI, Agno, smolagents, LlamaIndex, Strands, FastMCP and Dify integrations refuse a call when they can't get a decision. The LiteLLM
guardrail decides inside the proxy and blocks by default (`enforcement: log` only records).

## Other commands

raivana started as a policy compiler, and that part is still here:

- `raivana translate -f policy.txt -o out` turns access rules written in English into Rego, Cedar, XACML 3.0 and
  NGAC. `raivana check` reports conflicting or unreachable rules, and `raivana verify` runs the generated Rego and
  Cedar through OPA and Cedar and compares their decisions. Cedar output comes with a schema, and `verify` runs
  Cedar's strict validator with it. See the
  [OPA guide](https://raivana.dev/opa/).
- `raivana scan --aws`, `--github`, `--okta` and `--entra` list non-human identities, such as service accounts and
  tokens, without changing anything. `raivana audit` checks them against a written policy and maps the results to
  the OWASP NHI Top 10. `raivana demo-audit` produces a
  [sample report](https://raivana.dev/sample_audit_report.html) for a made-up company.
- `raivana mcp` runs raivana as an MCP server. `raivana serve` starts a local web UI and REST API.

Install options, engine details, accuracy numbers and known limitations are in [docs/guide.md](docs/guide.md).

## Benchmarks

- [Scenario report 1: filesystem + fetch](benchmarks/scenarios/filesystem-fetch/) runs a real leak through the two
  official MCP servers. It shows what raivana refuses, one harmless call it also refuses, and one attack it misses by default.
- [benchmarks/live-guardrail](benchmarks/live-guardrail/) runs the same exfiltration attempt against local
  processes 100 times without protection and 100 times with each enforcement option, and records the results and
  decision latency. Run it with `python benchmarks/live-guardrail/run.py`.
- [benchmarks/mcp-top-100](benchmarks/mcp-top-100/) is a static scan of 100 popular MCP servers. The results have
  not been reviewed by a person yet; until they are, treat them as unverified.

## Compared with other tools

raivana finds the problem and writes rules. Apart from the Claude Code hook and plugin, enforcement is left to
something you already run: a gateway, an AuthZEN decision point, OPA or Cedar.

| | raivana | `snyk/agent-scan` | `cisco-ai-defense/mcp-scanner` | agentgateway, ToolHive |
|---|---|---|---|---|
| What it is | CLI that checks how configured servers combine, and generates policies and hooks | Scanner for MCP configs, tools and skills | Scanner for MCP tools and servers (YARA, LLM, AI Defense API, behavioral and more) | MCP gateway / proxy (agentgateway); MCP server container runtime and gateway (ToolHive) |
| Account or API key | No | Snyk API token | None for the YARA analyzer; the LLM and API analyzers need keys | No for open-source deployments; you run it |
| Sends data off the machine | No | Tool names, descriptions and skill content go to the Agent Scan API, after secrets are redacted | Only with the LLM or API analyzers | No; it sits in the call path |
| Connects to your MCP servers | No, reads config files only | Yes, to fetch tool descriptions | Yes, or scans pre-generated JSON offline | Proxies every call |
| Question it answers | Which servers together form a lethal trifecta in one session | Are the tools, prompts or skills malicious or poisoned, and can tools combine into a "toxic flow" | Are the tools or server code malicious or unsafe | Is this call allowed (agentgateway: RBAC with CEL) |
| Output | Findings, plus a hook, Cedar, Rego and an AuthZEN catalog | Findings | Findings | Enforcement |

These tools can be used together: a description scanner looks for poisoned tools, raivana looks at how servers
combine, and your gateway or client enforces the result. The other projects are described from their READMEs as
of December 2026. If something here is wrong, please open an issue.

## Design partners and pilots

Rolling out coding agents across a team? We are working with a small number
of platform and AppSec teams as design partners. Run `uvx raivana scan`
against your team's configs, then book a 15-minute readout: we walk the
findings together — what is noise, what is real, and what you would want
governed centrally. The findings are yours either way.
[Book a readout](mailto:michael@vectoraccessgroup.com?subject=Raivana%20design-partner%20readout) · Commercial support: [Vector Access Group](https://vectoraccessgroup.com)

If raivana found a chain in your setup, a star helps other developers find
it before their agent does.

## Contributing

Bug reports and false positives are welcome as issues. For code, see [CONTRIBUTING.md](CONTRIBUTING.md).
Contributions are accepted under the [CLA](CLA.md). Release steps are in [docs/releasing.md](docs/releasing.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).

The policy compiler implements US patent 10,606,957 B1, held by raivana's authors, Michael Good and Benjamin
Coffinberger. [PATENTS.md](PATENTS.md) explains how it relates to the Apache-2.0 patent grant. "Raivana" is a
trademark of its authors ([TRADEMARKS.md](TRADEMARKS.md)). Commercial support is available from
[Vector Access Group](https://vectoraccessgroup.com).
