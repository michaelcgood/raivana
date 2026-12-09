# NHI access audit demo: Quillfeather Financial (fictional)

A ready-made engagement for a fictional 300-person fintech. It's for demos, partner previews and tests.

| File | What it is |
|---|---|
| `ai_access_policy.md` | The client's written AI-use / non-human identity access policy |
| `sample_nhi_inventory.json` | 30 identities across AWS IAM, GitHub, Okta, Entra ID and local Claude Desktop / Claude Code / Cursor / VS Code MCP configs, in the exact format `raivana scan` writes (secrets already redacted) |
| `sample_audit_report.html` | The report `raivana demo-audit` produces from the two files above (open it, or print it to PDF) |
| `build_demo_inventory.py` | Regenerates the inventory. The MCP servers come from running the real collector over throwaway configs |

```bash
raivana demo-audit                       # audit + report in ./raivana-nhi-demo/, opens the HTML
raivana demo-audit --no-open             # headless / CI
raivana audit --policy examples/nhi_demo/ai_access_policy.md \
              --inventory examples/nhi_demo/sample_nhi_inventory.json --as-of 2026-12-01
```

Planted issues include an unowned production `AdministratorAccess` key that is 995 days old, a live Stripe
key and a production Postgres password in plaintext in `claude_desktop_config.json`, a GitHub token
hardcoded in a Cursor project config, an Okta API token used by an AI helpdesk agent (it inherits admin
rights), and an Entra app with organization-wide `Mail.ReadWrite` and no owner.

All names, account ids and domains (`quillfeather.example`) are invented. The secrets that the inventory
describes never existed in this repository: the builder script assembles fake values at runtime, and only
their redacted metadata is stored.
