# Changelog

## Unreleased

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
