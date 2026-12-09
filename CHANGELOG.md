# Changelog

## Unreleased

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
