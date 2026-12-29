# `raivana scan` JSON contract and exit codes

This page documents the machine-readable output agents should consume, as implemented by the current CLI. The JSON Schema is [scan-output.schema.json](scan-output.schema.json).

## Commands

```bash
uvx raivana scan --json
uvx raivana scan --json --fail-on-trifecta
uvx raivana scan --format json        # equivalent to --json
uvx raivana scan --format sarif       # SARIF for code-scanning tools
```

With raivana installed (`pip install raivana`), drop the `uvx` prefix. A config path may be passed positionally, and `--client` scopes discovery to one client; see `raivana scan --help`.

## Exit codes

| Exit code | Meaning | Agent action |
| --- | --- | --- |
| `0` | The scan completed. **Findings may still be present** unless `--fail-on-trifecta` or a `--fail-on` severity threshold was passed. | Inspect `findings` in the JSON; do not treat exit `0` alone as clean. |
| `1` | With `--fail-on-trifecta`, at least one lethal-trifecta finding is present. A `--fail-on` severity threshold can also produce exit `1`. Separately, exit `1` is returned when every non-MCP result errored. | Read `findings`, apply each `fix` where possible, then re-run. If there are no findings, surface the errors instead of reporting clean. |
| `2` | Invalid command-line usage (unknown option, invalid value, or a rejected combination such as `--json` together with a conflicting `--format`). | Correct the invocation and re-run; do not report a security result. |

For CI and agent fix loops, prefer `scan --json --fail-on-trifecta` so the exit code and the JSON agree.

## Top-level fields

`scan --json` prints one JSON object with these stable top-level fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `servers` | array of server objects | MCP servers discovered in the scanned configuration, with their classified capabilities. |
| `findings` | array of finding objects | Lethal-trifecta combinations. Empty means no trifecta was found in what could be read. |
| `suppressed` | array of finding objects | Findings suppressed by an existing suppression entry, in the same shape as `findings`. |
| `missing_packages` | array of strings | Referenced packages that could not be found. |
| `unreadable_configs` | array of strings | Config files that exist but could not be parsed or read. |
| `warnings` | array of strings | Non-fatal problems encountered during the scan. |

Consumers should ignore unknown fields: new fields may be added, but the fields above and their types are the stable contract.

### Server object (`servers[]`)

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | Server name as configured. |
| `client` | string | MCP client the server was discovered under. |
| `source` | string | Where the server definition came from (for example a config path). |
| `capabilities` | array of strings | Classified capabilities, drawn from `private_data`, `untrusted_input`, and `egress`. |
| `tools` | array of strings | Tool names attributed to the server, when known. |
| `known` | boolean | Whether raivana recognized the server. |
| `notes` | array of strings | Classification notes. |

### Finding object (`findings[]`, `suppressed[]`)

| Field | Type | Meaning |
| --- | --- | --- |
| `private_server` | string | Server that can read private data. |
| `untrusted_server` | string | Server that ingests untrusted text. |
| `egress_server` | string | Server that can send data out. |
| `severity` | string | Finding severity. |
| `summary` | string | One-line description of the combination. |
| `attack` | string | The concrete leak path. |
| `recommendation` | string | What to change. |
| `fix` | string | The specific fix to apply. |

## Example (abridged)

```json
{
  "servers": [
    {
      "name": "filesystem",
      "client": "claude-code",
      "source": ".mcp.json",
      "capabilities": ["private_data"],
      "tools": ["read_file"],
      "known": true,
      "notes": []
    }
  ],
  "findings": [
    {
      "private_server": "filesystem",
      "untrusted_server": "fetch",
      "egress_server": "fetch",
      "severity": "high",
      "summary": "filesystem + fetch form a lethal trifecta",
      "attack": "Untrusted fetched text instructs the agent to read a private file and send it out.",
      "recommendation": "Remove one leg of the trifecta or split the servers across sessions.",
      "fix": "Remove fetch from this session, or scope filesystem to a public directory."
    }
  ],
  "suppressed": [],
  "missing_packages": [],
  "unreadable_configs": [],
  "warnings": []
}
```

The example values are illustrative; field names and types are the contract.

## Agent fix loop

1. Run `uvx raivana scan --json --fail-on-trifecta`.
2. If exit `2`, fix the invocation and re-run. Do not report a result.
3. If `findings` is non-empty, explain each `private_server` / `untrusted_server` / `egress_server` combination and apply the finding's `fix` where possible: remove one leg, scope credentials to least privilege, make a server read-only, or split servers across sessions. Never suppress a finding or disable the guard without explicit human approval.
4. Surface any `warnings`, `unreadable_configs`, and `missing_packages`; a scan that could not read a config is not a clean scan.
5. Re-run the same command and report the final exit code and whether `findings` is empty. If a finding remains because the human accepted the risk, say so explicitly.
