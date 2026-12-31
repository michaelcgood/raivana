---
description: Extend the raivana hook to MCP servers that have no bundled capability manifest
argument-hint: "[--project-dir DIR]"
---

The user wants the raivana hook to cover every MCP server Claude Code loads, not only those with a bundled manifest.

1. Show the user the command and what it changes:
   `raivana hook sync $ARGUMENTS`
   It reads MCP config files (it doesn't start or connect to any server) and writes
   `~/.raivana/claude-code-hook-table.json`, which the plugin's hook reads on every MCP tool call. Nothing else is
   changed.
2. Run it only after the user agrees. If `raivana` is not installed, point to the plugin's README for how to install it, and
   stop. Do not install it yourself. If it answers `No such command`, the installed version is too old: say so, point to
   the README for how to upgrade, and stop.
3. Report the servers it classified and their legs (P private data, U untrusted input, E sends data out). Point out
   any classified by heuristic rather than a manifest, since those are guesses from the package name and arguments.
4. Tell the user to run `/raivana:sync` again after adding or renaming a server.
