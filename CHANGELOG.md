# Changelog

## Unreleased

- **Fix: an unreadable "unless"/"except" clause no longer yields a broader rule.** The offline rules engine
  could match the main clause of a sentence such as *"AI agents can send messages to external destinations unless
  the session contains untrusted input and private data"* while recognising nothing after "unless", and emit the
  bare permission (*AI agents can share any message*) as translated. It now leaves such a sentence unresolved with
  a warning, as it already did when the sentence stood alone; `hybrid` mode sends it to Claude. Add the missing
  vocabulary (`--dictionary`) to translate it offline. Eval and messy-benchmark results are unchanged.

- **OWASP taxonomy mapping.** Every NHI audit finding now carries `check`, `check_params` and `frameworks`, its
  OWASP Non-Human Identities Top 10 (2025) IDs and, for AI agents and MCP servers, its OWASP Top 10 for Agentic
  Applications (2026) IDs. The findings schema is now `1.1`; 1.0 files still load and are backfilled. All IDs and
  titles live in `nhi/frameworks.py`. Reports show badges and a framework coverage summary that marks risks no
  check covers as *not checked automatically*.
- **Policy-to-code remediation per finding.** `raivana audit`, `demo-audit` and `report --findings` compile a
  plain-English guardrail for each high/critical finding with the offline rules engine into Cedar and Rego, analyze
  the set (redundant guardrails are folded into the rule that covers them), and evaluate a request from the
  affected identity with the reference PDP, Cedar and OPA. Each finding is marked *verified* only if every
  available engine denies it by that guardrail. Files go to `remediation_policy/`. The report shows this as new
  section 5, and the synthetic demo becomes section 6. `raivana audit --no-guardrails` skips the step. Exit codes
  are unchanged.
- **`raivana guard` and the MCP lethal-trifecta demo.** `raivana.guard.Guard` checks each agent tool call against a
  compiled plain-English policy, using session facts `private_data` and `untrusted_input` and the destination
  taken from the URL. It cross-checks with Cedar and OPA, fails closed when they disagree, and logs every decision
  with its rule. It is exposed as the `check_tool_call` MCP tool. `raivana demo-trifecta` (or
  `python examples/mcp_trifecta_demo/run.py`) runs one agent twice: without Raivana it exfiltrates 3 records;
  with Raivana the egress is denied by rule `r5`. Offline; exits 0 only if the block happened.
- **Report branding.** The HTML/Markdown NHI report footer reads "Generated locally by Raivana (Apache-2.0,
  read-only)" plus a contact line for Vector Access Group (`RAIVANA_REPORT_CONTACT_URL`, default
  https://vectoraccessgroup.com). `--no-branding` on `report` and `demo-audit` removes all vendor branding.
- README rewritten around the audit, the guardrails and the trifecta demo. The previous long-form README content
  moved to `docs/guide.md`. Added `docs/assets/sample_audit_report.png` and `scripts/capture_report_png.py`
  (headless Chrome screenshot, no new dependencies).
- **Hosted sample report** at https://michaelcgood.github.io/raivana/: the sample audit report (HTML, PDF, unbranded), the findings JSON, the
  compiled Cedar/Rego guardrails with their proof, and the trifecta transcript and logs, rebuilt from source by
  `scripts/build_site.py` on every push to `main` (`.github/workflows/pages.yml`). The build fails if the committed
  sample no longer matches `raivana demo-audit` or a landing-page link is broken; CI builds it on every PR.
- PDF export retries once without Chrome's sandbox on Linux hosts that disallow it (Ubuntu 24.04+ runners), and its
  error shows Chrome's fatal line instead of a crash dump.

- **AI agent & non-human identity access audit** (`raivana.nhi`):
  - `raivana scan` runs read-only collectors for local MCP client configs, AWS IAM, GitHub, Okta and
    Entra ID, and writes a sanitized `nhi_inventory.json`. Secrets are redacted to keyed fingerprints and
    the output is re-scanned before it is written.
  - `raivana audit` checks the inventory against a written AI/NHI policy, using hygiene clause mapping
    plus access rules translated by the existing engine, and against a 9-rule offline baseline.
  - `raivana report --findings` renders an executive HTML/Markdown report (blast radius score, top 10,
    violations by clause, 30-day plan). `raivana report <policy>` is unchanged.
  - `raivana demo-audit [--no-open] [--pdf]` runs the bundled fictional fintech demo; `--pdf` also prints
    `audit_report.pdf`. `tests/test_nhi_pdf.py` validates that PDF (A4 pages, no blank pages, every
    section and finding present, figures matching `audit_findings.json`, no secrets or browser
    header/footer). CI requires those tests to run (`RAIVANA_REQUIRE_PDF=1`) and publishes the demo report
    as the `nhi-demo-audit-report` build artifact. The PDF is now printed by default whenever Chrome,
    Chromium or Edge is found (`--no-pdf` to skip; `--pdf` makes a missing browser an error).
  - The demo report gains **5. Policy-to-code & conflict verification**, labeled synthetic: a short
    bundled access standard (`data/nhi/demo/agent_access_standard.txt`) is compiled by the deterministic
    rules engine to IR, Cedar and Rego, analyzed like `raivana check` (a planted conflict with its
    triggering request, and a redundant rule) and verified like `raivana verify` against Cedar and OPA.
    The compiled files and `policy_proof.json` are written to `policy_code/` in the demo folder.
  - New `aws` extra (boto3).

- `raivana report` and `POST /api/report`: a self-contained HTML audit report (executive summary,
  severity-grouped findings with triggering requests and current outcome, statement-by-statement
  mapping, verification results, provenance), with optional PDF export through a local Chrome, Chromium
  or Edge. Public sample in `examples/sample-audit-report/`, regenerated and checked by the test suite.
- New report findings: untranslated statements, possible requirements the offline engine filed as non-rules,
  impossible conditions found during translation, low-confidence translations and requests on which the
  policy is silent.
- XACML output is validated against the bundled official OASIS XACML 3.0 schema (`lxml`, now part of the
  `verify` extra). CI gates on `raivana verify`, `opa check --strict` and the schema.
- Bedrock and Vertex AI: `bedrock` / `vertex` extras, provider-specific model ids (`anthropic.` prefix on
  Bedrock), credential checks in `raivana doctor`, provider-specific error messages, and tests that exercise
  the real SDK clients against a mocked transport.
- Dockerfile for offline evaluation: CLI and web UI, Cedar engine and a pinned, checksum-verified OPA.
- Client dictionaries (`--dictionary`) now override synonyms from the bundled vocabulary.
- Translation notes record why a candidate reading was rejected (for example, contradictory conditions).
- Messy-policy stress test (`benchmarks/messy/`) with an empty-policy baseline and a hybrid routing dry run.
- Fixed: `raivana doctor` hid the extra name in `pip install "raivana[...]"` hints.

## 0.1.0 - 2026-11-18

First public release.

- Policy composer pipeline implementing US 10,606,957 B1: language and policy-type detection, attribute
  dictionary with learning, natural-language policy sets, signature matching, rule population,
  well-formedness checks, human review loop and policy archive.
- Engines: offline rules engine, Claude engine (structured outputs, multi-model routing with escalation,
  prompt caching, server-side refusal fallback) and hybrid mode.
- Generators: XACML 3.0, NGAC (PML and graph), Cedar, Rego, JSON IR.
- Reference PDP with five combining algorithms and decision traces. Static analysis for conflicts,
  overlaps, redundancy, unreachable and unsatisfiable rules, with example requests.
- Differential verification against the Cedar engine and OPA.
- Interfaces: CLI, Python API, REST API, web UI, MCP server.
- Domain packs: core, healthcare, finance, cloud. 35-case behavioural evaluation suite.
