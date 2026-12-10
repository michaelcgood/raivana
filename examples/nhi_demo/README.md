# NHI access audit demo: Quillfeather Financial (fictional)

A ready-made engagement for a fictional 300-person fintech. It's for demos, partner previews and tests.

| File | What it is |
|---|---|
| `ai_access_policy.md` | The client's written AI-use / non-human identity access policy |
| `sample_nhi_inventory.json` | 30 identities across AWS IAM, GitHub, Okta, Entra ID and local Claude Desktop / Claude Code / Cursor / VS Code MCP configs, in the exact format `raivana scan` writes (secrets already redacted) |
| `sample_audit_report.html` | The report `raivana demo-audit` produces from the two files above ([view it online](https://michaelcgood.github.io/raivana/sample_audit_report.html)) |
| `remediation_policy/` (written by `demo-audit` and `audit`) | Report section 5: one plain-English guardrail per high/critical finding, compiled to Cedar, Rego and IR, plus `remediation_proof.json` with the conflict analysis and, per finding, the decisions of the Raivana PDP, Cedar and OPA on a request from that identity |
| `policy_code/` (written by `demo-audit`) | Report section 6 (synthetic): a short AI agent access standard compiled to Raivana IR, Cedar and Rego, with `policy_proof.json` holding the conflict analysis and Cedar/OPA verification results. Run `raivana check` / `raivana verify` on the `.raivana.json` to reproduce |
| `build_demo_inventory.py` | Regenerates the inventory. The MCP servers come from running the real collector over throwaway configs |

```bash
raivana demo-audit                       # audit + report (HTML, Markdown, PDF) in ./raivana-nhi-demo/, opens the HTML
raivana demo-audit --no-open             # headless / CI
raivana demo-audit --no-pdf              # skip the PDF
raivana demo-audit --no-branding         # no Vector Access Group branding or contact footer
raivana audit --policy examples/nhi_demo/ai_access_policy.md \
              --inventory examples/nhi_demo/sample_nhi_inventory.json --as-of 2026-12-01
```

Planted issues include an unowned production `AdministratorAccess` key that is 995 days old, a live Stripe
key and a production Postgres password in plaintext in `claude_desktop_config.json`, a GitHub token
hardcoded in a Cursor project config, an Okta API token used by an AI helpdesk agent (it inherits admin
rights), and an Entra app with organization-wide `Mail.ReadWrite` and no owner.

Regenerate the committed `sample_audit_report.html` with
`raivana demo-audit --format html --no-open --no-pdf` (copy `audit_report.html` here; `tests/test_nhi_audit.py` checks
it matches) and the README screenshot with `python scripts/capture_report_png.py`.

All names, account ids and domains (`quillfeather.example`) are invented. The secrets that the inventory
describes never existed in this repository: the builder script assembles fake values at runtime, and only
their redacted metadata is stored.
