<div align="center">

# raivana

**Write access policy in plain English. Get verified XACML, NGAC, Cedar and Rego.**

[![CI](https://github.com/michaelcgood/raivana/actions/workflows/ci.yml/badge.svg)](https://github.com/michaelcgood/raivana/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![Patent US 10,606,957 B1](https://img.shields.io/badge/patent-US%2010%2C606%2C957%20B1-555.svg)](PATENTS.md)

*The reference implementation of US Patent 10,606,957 B1,
"Method and system for translating natural language policy to logical access control policy",
by its inventors Michael Good and Benjamin Coffinberger.*

</div>

---

Access policy starts as English, in a compliance document, a ticket or an email. Someone then
hand-translates it into XACML, Rego, Cedar or an IAM console, and the meaning drifts along the way.
**Raivana closes that gap.** It reads policy text, identifies who, what, which action and under
which conditions, and compiles the result into executable policy for four access control languages.
It then checks its own work.

```text
$ raivana translate "Only doctors can prescribe medication. Nurses may view patient records during
  business hours. Contractors cannot access patient records unless they are on the corporate network."

 #  Policy text                                       Status      Via                     Conf  Rules
 0  Only doctors can prescribe medication.            translated  rules:only-subject      1.00  r1, r2
 1  Nurses may view patient records during ...        translated  rules:permit-condition  1.00  r3
 2  Contractors cannot access patient records ...     translated  rules:deny-unless       1.00  r4, r5

  PERMIT  r1  ALLOW users whose role is doctor to perform prescribe on resources where type is prescription.
  DENY    r2  DENY users whose role is not doctor to perform prescribe on resources where type is prescription.
  PERMIT  r3  ALLOW users whose role is nurse to perform read on resources where type is medical record,
              when the time is at or after 09:00 and the time is before 17:00.
  DENY    r4  DENY users whose employment type is contractor to perform any action on resources where
              type is medical record, when network is not corporate.
  PERMIT  r5  ALLOW users whose employment type is contractor to perform any action on resources where
              type is medical record, when network is corporate.

  overlap r3 (Permit) and r4 (Deny) constrain different attributes but both apply to a request like
          the example; r4 wins under deny-overrides.
```

```cedar
// DENY users whose role is not doctor to perform prescribe on resources where type is prescription.
// Source: Only doctors can prescribe medication.
@id("r2")
forbid (principal, action == Action::"prescribe", resource)
when {
  !(principal has role && principal.role == "doctor") &&
  (resource has type && resource.type == "prescription")
};
```

## Why Raivana is different

- **Four targets from one source of truth.** Output is [XACML 3.0](examples/hospital/hospital.xml),
  [NGAC](examples/hospital/hospital.pml), [Cedar](examples/hospital/hospital.cedar) and
  [Rego / OPA](examples/hospital/hospital.rego), all compiled from one validated intermediate representation.
- **The AI never writes policy code.** Claude produces a small, schema-validated IR. The code is generated
  deterministically, so it is syntactically valid by construction, and LLM costs stay low.
- **Works offline and free.** A purpose-built NLP engine (the patent's method) handles everyday policy
  language with no API key. Hybrid mode sends Claude only the sentences that engine can't handle confidently.
- **It proves its output.** `raivana verify` sends hundreds of randomised access requests through the
  real **Cedar** engine and **OPA**, and checks that every decision matches the reference decision point.
- **It finds policy bugs.** Raivana flags conflicts, redundant and unreachable rules and impossible conditions.
  Each finding comes with a concrete example request that triggers it.
- **A reviewer stays in the loop.** Every rule has a plain-English back-translation and a confidence score.
  A reviewer can accept or reject each translation. Rejecting one tries the next-best interpretation.
- **Built for AI agents.** The MCP server lets Claude and other agents write, test and analyse
  access policy as tools.

## Try it in Docker (no Python setup)

With [Docker](https://docs.docker.com/get-docker/) installed, build once from a clone of this repository,
then run any command. Nothing leaves your machine, and no API key is needed:

```bash
docker build -t raivana https://github.com/michaelcgood/raivana.git     # or: docker build -t raivana .
docker run --rm --network none raivana demo                              # offline showcase, network disabled
docker run --rm -p 127.0.0.1:8000:8000 raivana                           # web UI at http://127.0.0.1:8000
```

For your own files, mount the current folder as `/work`. In PowerShell, replace `"$PWD"` with `"${PWD}"`.
On Linux, add `--user "$(id -u):$(id -g)"` so the files the container writes are owned by you.

```bash
docker run --rm --network none -v "$PWD:/work" raivana translate -f my-policy.txt -o out
docker run --rm --network none -v "$PWD:/work" raivana check out/my-policy.raivana.json
docker run --rm --network none -v "$PWD:/work" raivana verify out/my-policy.raivana.json
docker run --rm --network none -v "$PWD:/work" raivana report my-policy.txt -o audit.html
```

The image includes the Cedar engine and a pinned, checksum-verified OPA binary, so `verify` checks both
Cedar and Rego. To use Claude inside the container, pass your key at run time
(`-e ANTHROPIC_API_KEY`) and drop `--network none`. Never bake a key into the image.

## Getting started, step by step

You need **Python 3.10 or newer** and **Git**. Copy each command and run it in a terminal.
Lines starting with `#` are comments; you don't type them.

### 1. Check Python and Git

| Windows (PowerShell) | macOS / Linux (Terminal) |
|---|---|
| `py --version` | `python3 --version` |
| `git --version` | `git --version` |

If Python is missing or older than 3.10, install it from [python.org/downloads](https://www.python.org/downloads/).
On Windows, tick **"Add python.exe to PATH"** in the installer. If Git is missing, install it from
[git-scm.com/downloads](https://git-scm.com/downloads). Then **close and reopen the terminal**.

### 2. Download Raivana and install it

**Windows (PowerShell)**

```powershell
git clone https://github.com/michaelcgood/raivana.git
cd raivana
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[all]"
```

> If PowerShell says *"running scripts is disabled on this system"*, run
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, answer `Y`, then repeat the `Activate.ps1` line.

**macOS / Linux**

```bash
git clone https://github.com/michaelcgood/raivana.git
cd raivana
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[all]"
```

When `(.venv)` appears at the start of your prompt, the environment is active. **Each time you open a new
terminal**, `cd` into the `raivana` folder and run the activate line again (`.venv\Scripts\Activate.ps1` on
Windows, `source .venv/bin/activate` on macOS/Linux).

### 3. Check the installation

```bash
raivana doctor
```

Every line should read `OK` or `opt` (optional). The Claude engine shows as *off* until step 5. That's expected.

### 4. Run it. No API key needed.

```bash
raivana demo                                   # full showcase on a sample hospital policy
raivana demo --example bank                    # also: cloud
raivana serve                                  # web app: open http://127.0.0.1:8000 in your browser (Ctrl+C to stop)
```

Translate your own policy:

```bash
raivana translate "Only doctors can prescribe medication. Nurses may view patient records during business hours."
raivana translate -f examples/hospital/policy.txt -o out      # a text file in, XACML/NGAC/Cedar/Rego files out
raivana test out/hospital.raivana.json -s role=nurse -a read -R type=medical_record -E hour=22
raivana check out/hospital.raivana.json        # conflicts, redundant rules, validation
raivana verify out/hospital.raivana.json       # proves the Cedar/Rego output makes the same decisions
```

`out/` now holds `hospital.xml` (XACML), `hospital.pml` (NGAC), `hospital.cedar`, `hospital.rego` and
`hospital.raivana.json` (the editable policy).

Produce a client-ready audit report (translation, findings with triggering requests, verification):

```bash
raivana report examples/hospital/policy.txt -o hospital-audit.html --prepared-for "Example Hospital"
raivana report examples/hospital/policy.txt -o hospital-audit.html --pdf hospital-audit.pdf   # PDF needs Chrome/Edge
```

### 5. Optional: turn on Claude with your own API key

The free offline engine handles standard policy phrasing. For informal, messy or non-English text, add
**your own** Anthropic API key. Raivana ships with no key, and your key stays on your machine.

1. Create a key at [console.anthropic.com/settings/keys](https://console.anthropic.com/settings/keys).
2. In the `raivana` folder, copy the template:
   - Windows: `copy .env.example .env`
   - macOS / Linux: `cp .env.example .env`
3. Open `.env` in any text editor and paste your key after `ANTHROPIC_API_KEY=`, for example
   `ANTHROPIC_API_KEY=sk-ant-...`. Save the file.
4. Run `raivana doctor`. The Claude engine line should now say **enabled**.

`.env` is listed in `.gitignore`, so it is never committed. You can also set `ANTHROPIC_API_KEY` as a
normal environment variable, or put the `.env` file in `~/.raivana/.env` so it works from any folder.
With a key, the default `auto` engine runs in **hybrid** mode: offline first, and only the sentences it
can't handle go to Claude.

### Troubleshooting

| Problem | Fix |
|---|---|
| `raivana: command not found` / `not recognized` | The virtual environment isn't active. `cd raivana`, then run the activate line from step 2. |
| `py` / `python3` not found | Install Python (step 1). Reopen the terminal afterwards. |
| Claude engine *off* in `raivana doctor` | Check that `.env` is in the folder you run `raivana` from, and that the line reads `ANTHROPIC_API_KEY=sk-ant-...` with no spaces. |
| `rego: opa CLI not on PATH` | Optional. Install [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) to verify Rego output locally. |
| Port 8000 already in use | `raivana serve --port 8080` |

> Need Raivana connected to SailPoint, Entra ID, Okta or AWS IAM? See
> [Enterprise implementation](#enterprise-implementation---vector-access-group).

## Audit reports

`raivana report` runs translation, `check` and `verify` in one pass. It writes a self-contained HTML
report you can hand to a CISO or auditor, with no external assets, and it prints cleanly to PDF. The
report has these sections:

- **Executive summary**: statement coverage, findings by severity, verification status, priority items.
- **Scope and limitations**: what was and was not analysed.
- **Findings**, grouped High / Medium / Low / Informational. Each finding about rule behaviour includes
  a concrete triggering request and the decision the policy makes today. Findings cover conflicts,
  impossible conditions, redundant and unreachable rules, blanket rules, untranslated statements,
  sentences that look like requirements but produced no rule, low-confidence translations, and requests
  the policy is silent on.
- **Statement-by-statement mapping**: each written sentence next to its rules, in plain English, as IR
  conditions and as Cedar and Rego.
- **Verification**: Cedar and OPA differential checks, XACML structure, and validation against the
  official OASIS XACML 3.0 schema.
- **Appendices**: source text, all generated code, and provenance (version, fingerprint, SHA-256 of the
  source).

Pass `--dictionary client.yaml` so the report uses the client's role and resource names. Synonyms in that
file override the bundled vocabulary. `--json` writes the same data for your own tooling, and
`POST /api/report` returns the HTML from the REST API.

**Sample:** [examples/sample-audit-report/](examples/sample-audit-report/) holds a report for a
synthetic payments policy with planted conflicts, a duplicate rule, an impossible condition and
untranslatable sentences: [HTML](examples/sample-audit-report/sample-audit-report.html),
[PDF](examples/sample-audit-report/sample-audit-report.pdf). It is unedited Raivana output, and a test
(`tests/test_report.py`) regenerates it and checks it matches.

## AI agent & non-human identity (NHI) access audit

A separate workflow checks what your **machine identities can actually do** against what your written
AI-use / NHI policy says they may do: service accounts, access keys, OAuth grants, GitHub Apps, deploy keys,
Okta and Entra ID apps, and the MCP servers wired into local AI clients (Claude Desktop, Claude Code,
Cursor, VS Code / Copilot).

```bash
# 1. Discover (read-only, on your machine). Writes a sanitized inventory with no secret values in it.
raivana scan --mcp --project-dir ~/src/payments-api
raivana scan --all --github-org acme --owners owners.yaml --org "Acme Corp" --out nhi_inventory.json

# 2. Check it against your written policy plus the built-in baseline (offline, no LLM calls).
raivana audit --policy ai_access_policy.md --inventory nhi_inventory.json --out audit_findings.json

# 3. Executive report: self-contained HTML (print to PDF), or Markdown.
raivana report --findings audit_findings.json --out audit_report.html
raivana report --findings audit_findings.json --format md --out audit_report.md

# Or see the whole thing on a fictional 300-person fintech in about a second:
raivana demo-audit                 # writes ./raivana-nhi-demo/ (HTML, Markdown, PDF) and opens the report
raivana demo-audit --no-open       # CI / headless
raivana demo-audit --no-pdf        # skip audit_report.pdf (printed by default when Chrome, Chromium or Edge is found)
```

The demo report ends with a section labeled synthetic, **Policy-to-code & conflict verification**. It compiles a
short AI agent access standard into Raivana IR, Cedar and Rego, shows the conflict `raivana check` finds (with the
concrete request that triggers it) and a redundant rule, and reports the `raivana verify` results against Cedar and OPA.

**Security model.** The scan is designed to be run by the customer:

- **Read-only.** Cloud collectors go through wrappers that allow only `List*`/`Get*` SDK calls and HTTP
  `GET`. The one exception is the OAuth token request Entra needs when you use client credentials. Anything
  else raises before a request is sent. Minimum roles: AWS `SecurityAudit`, a GitHub token with `read:org`
  and repo read, an Okta read-only admin token, and Entra `Application.Read.All` + `Directory.Read.All`.
- **No secret leaves the machine.** Values in MCP `env`, `headers`, arguments and URLs are checked
  against known token formats (AWS, GitHub, Stripe, Slack, OpenAI, Anthropic, JWTs, private keys,
  database URLs with passwords) and an entropy check. Any secret found is replaced with
  `<redacted:kind:fingerprint>`. The fingerprint is an HMAC with a per-machine salt in
  `~/.raivana/nhi_salt`, so repeated scans on the same machine match, but nobody without that salt can
  brute-force it. References such as `${env:X}` and `op://...` are recognized and kept.
- **Guarded output.** `nhi_inventory.json`, `audit_findings.json` and the report are re-scanned
  before they are written. If anything still looks like a credential, nothing is written.

| Collector | What it finds |
|---|---|
| `--mcp` | Servers in every known client config (`~/.claude.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, Claude Desktop on macOS/Linux/Windows, Copilot CLI, Windsurf): plaintext secrets, unpinned `npx`/`uvx`/`docker` packages, broad filesystem roots, database and shell access |
| `--aws` | IAM users with access keys (age, last use, owner tags, admin/wildcard policies) and roles trusted by Lambda, ECS, Bedrock, SageMaker or CI OIDC. Needs `pip install "raivana[aws]"` |
| `--github` | GitHub App installations, fine-grained PATs and SSO-authorized tokens where the token can read them, and deploy keys with write access |
| `--okta` | API tokens (which inherit their creator's admin roles) and OAuth service apps with `*.manage` scopes |
| `--entra` | App registrations and service principals: owners, client secret lifetimes, high-privilege Graph roles and directory roles |

**Policy checking.** `raivana audit` maps every sentence of the written policy to one of three outcomes,
and the report appendix lists each one:

- **Hygiene clauses** become parameterized checks. For example, "rotate every 90 days" sets the maximum
  key age to 90 days.
- **Access clauses** are translated by Raivana's existing engine and evaluated against every grant each
  identity holds. For example, "AI agents must only have read-only access to production data" becomes a
  Deny rule for non-read actions on production.
- **Anything else** is listed as *not checkable* rather than dropped.

The baseline rules (`NHI-B01`..`B09`: unowned identities, admin or wildcard grants, credentials older
than 90 days, unused credentials, non-expiring credentials, plaintext MCP secrets, write scope on MCP
servers and deploy keys, unpinned MCP packages, expired credentials left in place) run even without a
written policy. Every finding records its severity (CRITICAL/HIGH/MEDIUM/LOW), the exact clause it
violates, the evidence and a specific remediation. Use `--fail-on high` to gate CI.

**Demo data:** [examples/nhi_demo/](examples/nhi_demo/) holds the fictional Quillfeather Financial policy
and a 30-identity inventory across AWS, GitHub, Okta, Entra ID and local MCP configs.
`build_demo_inventory.py` regenerates it by running the real MCP collector over throwaway configs.

## Engines and cost

| Engine | What it does | Cost |
|---|---|---|
| `rules` | Offline NLP: tokenisation, lemmatisation, POS tagging, morphological segmentation, dictionary NER and sample-rule matching | **$0** |
| `hybrid` | Offline first. Sentences that are low-confidence or need new vocabulary go to Claude in **one** batched request | only the hard sentences |
| `claude` | Every sentence goes to Claude, which returns structured IR | ~$0.005 per sentence (Sonnet 5.5) |

The default model is **Claude Sonnet 5.5**. Model routing is configurable:

```bash
raivana translate -f p.txt --model opus          # haiku | sonnet | opus | fable | any model id
raivana translate -f p.txt --route auto          # Haiku for simple text, Sonnet for normal, Opus for complex
raivana translate -f p.txt --provider bedrock    # anthropic | bedrock | vertex | foundry
```

### Keeping policy text inside your cloud account (Bedrock / Vertex AI)

Raivana can call Claude through **Amazon Bedrock** or **Google Cloud Vertex AI**, so policy text never
leaves the customer's own cloud account. The offline engine and the direct Anthropic API work as before.

| Provider | Install | Required environment | Auth |
|---|---|---|---|
| Amazon Bedrock | `pip install -e ".[all,bedrock]"` | `RAIVANA_PROVIDER=bedrock`, `AWS_REGION` | Standard AWS chain: `AWS_PROFILE`, SSO, access keys or an instance/task role. `AWS_BEARER_TOKEN_BEDROCK` also works. |
| Vertex AI | `pip install -e ".[all,vertex]"` | `RAIVANA_PROVIDER=vertex`, `GOOGLE_CLOUD_PROJECT`, optional `GOOGLE_CLOUD_REGION` (default `global`) | Application-default credentials (`gcloud auth application-default login` or a service account) |

Model aliases map to each provider's ids automatically. On Bedrock, `sonnet` becomes
`anthropic.claude-sonnet-5-5`; you can also set `RAIVANA_MODEL` to a full Bedrock model id or an
inference-profile ARN. Run `raivana doctor` to confirm the provider is ready. The model must be
enabled in your Bedrock or Vertex console.

> **Data retention.** Whether prompts are logged or retained, including any zero-data-retention
> arrangement, is governed by the customer's Bedrock or Vertex account configuration and their agreement
> with AWS or Google, not by Raivana. Raivana sends each request only to the endpoint you configure and
> stores nothing remotely. Cost estimates printed by Raivana use Anthropic list prices; Bedrock and
> Vertex bill at their own rates.

If Claude's output fails validation, Raivana retries once on Opus. The system prompt (instructions,
attribute dictionary and policy-set examples) is byte-stable and prompt-cached, so repeat calls pay about
5% for it. In our runs, a 3-sentence policy cost **$0.009** on Sonnet 5.5, with 7.8k cached prompt tokens.

## Accuracy

The behavioural eval suite has 35 policies and 69 access decisions. It grades the generated policy's
**decisions**, not its text: a translation passes when every check request gets the right answer.

| Engine | Policies fully correct | Decisions correct | Cost of full run |
|---|---|---|---|
| `rules` (offline) | 33 / 35 | 67 / 69 (97.1%) | $0 |
| `claude` (Sonnet 5.5) | 35 / 35 | 69 / 69 (100%) | $0.19 |
| `hybrid` (rules + Sonnet 5.5) | 35 / 35 | 69 / 69 (100%) | **$0.018** |

Run it yourself with `raivana eval --engine rules|hybrid|claude`. The suite includes deliberately informal
"hard" phrasing such as *"Interns should keep their hands off production databases, full stop."* Hybrid
mode matches Claude-only accuracy at about a tenth of the cost, because the offline engine handles 30 of the 35
policies for free. The suite is small and written by the project authors, so treat it as a regression
benchmark, not an independent measurement. Contributions of real-world cases are very welcome.

**On messy real-world prose the offline engine is much weaker.** The
[messy-policy stress test](benchmarks/messy/README.md) uses five excerpts in the style of HIPAA, SOC 2,
NIST SP 800-53 / 800-162 and informal IT guidance. The offline engine captures **7 of 16 (44%)** of the
access those excerpts intend to permit, and it produces some wrong rules, including over-broad permits.
Use `--engine claude` for text like this, and treat offline output on it as a draft only. Hybrid and
Claude-only accuracy on that set has not been measured yet (`python benchmarks/messy/run.py --live`).

## How it works

```mermaid
flowchart LR
    T[Policy text] --> C[Policy composer]
    C --> R[Rules engine<br/>NLP + NER + signature]
    R -->|confident| P[Populate sample rule]
    R -->|unsure| AI[Claude<br/>structured IR]
    P --> IR[(IR)]
    AI --> IR
    IR --> V[Well-formed?]
    V --> G[XACML · NGAC · Cedar · Rego]
    IR --> PDP[Reference PDP]
    G -. differential verification .-> PDP
    D[(Attribute dictionary)] <--> R
    PS[(Policy sets)] --> R
```

1. **Rule identification** (patent FIG. 2). Detect the language and policy type (healthcare, finance,
   cloud and so on), select the matching *policy sets*, and split the text into candidate rules, including
   "X can A **but** cannot B" clauses.
2. **NLP and NER.** Each sentence is tokenised, lemmatised, POS-tagged and morphologically segmented
   (so "*non*-employees" and "*un*managed devices" are read as negations). Entities are recognised against
   the *attribute dictionary*. Time windows, monetary limits and relations such as "their own" or "in
   their department" are parsed into conditions.
3. **Learning.** Unknown subjects, resources and actions become *candidate attributes* and are stored
   in the dictionary (patent claim 1). For example, "Pharmacy technicians…" teaches `role=pharmacy_technician`.
4. **Matching.** The sentence's semantic signature (e.g. `ONLY_SUBJ SUBJECT PERMIT ACTION RESOURCE`) is
   matched against sample rules. The best match above the confidence threshold is populated with
   the attributes. Negations are expanded using De Morgan's law.
5. **Well-formedness.** Types, operators, categories and satisfiability are checked before any code exists.
6. **Generation, analysis and review.** The IR is compiled to each target. Rules are explained in plain
   English, checked for conflicts, and confirmed by a reviewer.

See [docs/architecture.md](docs/architecture.md) and the claim-by-claim
[patent-to-code map](docs/patent-mapping.md).

## What it understands

| Phrasing | Example |
|---|---|
| Permissions and prohibitions | *Managers can approve expense reports.* / *Contractors cannot delete source code.* |
| Exclusivity | *Only doctors can prescribe medication.* / *Payroll data is restricted to HR staff.* |
| Exceptions | *…unless the amount exceeds $10,000.* / *…except contractors.* / *…without MFA.* |
| Requirements | *Administrators must use MFA to access production servers.* |
| Time | *during business hours*, *between 10pm and 6am* (overnight), *after 8pm*, *on weekends* |
| Thresholds | *payments up to $5,000*, *clearance level 3 or higher* |
| Relations | *their own profiles*, *patients in their department*, *assigned to them* |
| Passive voice | *Medical records can only be viewed by doctors and nurses.* |
| Defaults | *All other access is denied.* / *Deny by default.* |
| Compound | *Billing staff can view billing records but cannot view medical records.* |

Phrasing outside these patterns, other languages and informal text are handled by the Claude engine.

## Interfaces

**Python**

```python
import raivana

result = raivana.translate(open("policy.txt").read(), formats=["cedar", "rego"], engine="hybrid")
print(result.artifacts["rego"].content)
for finding in result.findings:
    print(finding.kind, finding.message, finding.witness)

decision = raivana.evaluate(result.policy, {
    "subject": {"role": "nurse"}, "action": "read",
    "resource": {"type": "medical_record"}, "environment": {"hour": 22},
})
print(decision.decision, decision.reason)
```

**REST API.** Run `raivana serve` and open `/docs` for the interactive OpenAPI page. Endpoints:
`/api/translate`, `/api/evaluate`, `/api/analyze`, `/api/generate`, `/api/verify`, `/api/archive`
and `/api/sessions/{id}/reject|remove` for the review loop. If you deploy beyond localhost, set
`RAIVANA_SERVER_TOKEN`. `RAIVANA_DISABLE_LLM=1` forces the free engine.

**Web UI.** `raivana serve` serves a single-page app with entity highlighting, rule cards that can be
rejected or removed, code tabs with download, an NGAC graph view, an analysis panel and an interactive
policy tester.

**MCP server.** This gives AI agents IAM superpowers:

```bash
claude mcp add raivana -- raivana mcp
```

Tools: `translate_policy`, `evaluate_access`, `analyze_policy`, `generate_policy_code` and `list_vocabulary`.

If `raivana` isn't on the agent's PATH, use the full path to the executable inside your virtual
environment, e.g. `.../raivana/.venv/bin/raivana mcp` (Windows: `...\raivana\.venv\Scripts\raivana.exe mcp`).
Agents start the server from their own working folder, so put your key in `~/.raivana/.env` rather
than the project's `.env`.

## Make it yours

Extend the vocabulary with YAML. You don't need to change any code.

```yaml
# my-org.yaml
domain: acme
keywords: [widget, factory]
attributes:
  - id: role
    category: subject
    values:
      line_supervisor: [line supervisor, shift lead]
  - id: type
    category: resource
    values:
      work_order: [work order, wo]
actions:
  release: [release, sign out]
```

```bash
raivana translate -f policy.txt --dictionary my-org.yaml --policy-set my-patterns/
raivana dict add role safety_officer "safety officer, ehs officer"     # saved to ~/.raivana/dictionary.yaml
raivana translate -f policy.txt --save-learned                         # keep vocabulary Raivana learned
```

Domain packs ship for **healthcare**, **finance** and **cloud** on top of a core organisational vocabulary.

## Honest limitations

- The offline engine is English-only and targets the policy register shown above. On free-form
  compliance prose it misses intended access and can invent wrong rules, with high confidence scores
  (see the [stress test](benchmarks/messy/README.md)). Such text belongs in `claude` mode, followed by
  review.
- The translation workflow analyses **written** policy only. Drift between written policy and deployed
  configuration is covered for machine identities by the NHI audit (`raivana scan` / `audit`). That audit
  sees what the collectors can read: AWS users and roles but not resource policies or SCPs; GitHub
  fine-grained PATs only with a GitHub App token; Entra last-used dates only with Entra ID P1/P2.
  Capabilities of unknown MCP servers are inferred from their names and arguments.
- NGAC has no native notion of time, numeric thresholds or negated subjects. Raivana reports these
  conditions for enforcement at the PEP and does not drop them silently.
- Cedar always uses forbid-overrides with default deny. Policies that need another combining algorithm
  are flagged.
- Generated policy is a draft for expert review, not a substitute for it.

## Enterprise implementation - Vector Access Group

Raivana is free and open source. Turning it into a governed, production policy pipeline for your
organisation is what **[Vector Access Group](https://vectoraccessgroup.com)**, the inventors'
consultancy, does:

- **Connectors** that deploy generated policy to, and read deployed policy from, **SailPoint**,
  **Microsoft Entra ID**, **Okta**, **Ping** and **AWS IAM / Verified Permissions**
- **Policy drift detection**: continuously compare what your written policy says with what is
  actually deployed
- **Compliance packs** for HIPAA, SOX, PCI DSS and SOC 2, with control mapping and audit evidence
- **Your vocabulary and your rules**: custom dictionaries, policy sets and evaluation suites built from
  your own policies, so translation accuracy is measured on your text
- **Policy lifecycle**: approval workflows, versioning, sign-off and supported deployments with SLAs

**Talk to the inventors:** [michael@vectoraccessgroup.com](mailto:michael@vectoraccessgroup.com?subject=Raivana%20enterprise)
· [vectoraccessgroup.com](https://vectoraccessgroup.com)

## About

Raivana was created by **Michael Good** and **Benjamin Coffinberger**, the inventors of
[US 10,606,957 B1](https://patents.google.com/patent/US10606957B1/en). They filed it in 2019, years
before LLMs made natural-language policy mainstream. This project brings that method to the modern
IAM stack. See [PATENTS.md](PATENTS.md) for how the patent and the license interact.

Licensed under the [Apache License 2.0](LICENSE). "Raivana" is a trademark of its authors; see
[TRADEMARKS.md](TRADEMARKS.md).
