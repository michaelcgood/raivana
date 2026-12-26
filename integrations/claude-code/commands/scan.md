---
description: Check the MCP servers configured for Claude Code for combinations that could leak data
allowed-tools: Bash(uvx raivana==0.3.15 scan:*)
argument-hint: "[path]"
---

Run `uvx raivana==0.3.15 scan $ARGUMENTS` and report the result.

raivana reads MCP config files only. It does not start or connect to any server, and it redacts secrets in its
output.

For each finding, say in one or two sentences which servers are involved and what each one contributes (private
data, untrusted input, or sending data out). If there are no findings, say so and stop.

This plugin's hook already enforces the rule for servers that have a bundled capability manifest. If a finding is
`RVN002` (at least one server classified by heuristic), tell the user that `/raivana:sync` extends the hook to those
servers. Do not run the `fix:` commands raivana prints: they install a second, separate hook that this plugin
doesn't need.

If `uvx` is not installed, say that raivana needs uv (https://docs.astral.sh/uv/) or `pip install raivana`, and stop.
