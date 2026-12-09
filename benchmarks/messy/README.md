# Messy-policy stress test

`cases.yaml` holds five synthetic but realistic policy excerpts written in the register of real
compliance documents (HIPAA privacy rules, SOC 2 CC6 control narratives, NIST SP 800-53 AC-family
policy, NIST SP 800-162 ABAC narrative, and informal corporate IT guidance). They contain the things
real policies contain and the main eval suite deliberately avoids: nested exceptions, disjunctions,
"notwithstanding" clauses, semicolon-joined rules, process obligations that are not access rules,
and casual phrasing. 28 statements, 35 graded access decisions.

```bash
python benchmarks/messy/run.py --write          # offline, plus a hybrid routing dry run (no key needed)
python benchmarks/messy/run.py --live --write   # also measure hybrid and claude with real API calls
```

Generated numbers are in [RESULTS.md](RESULTS.md) and [results.json](results.json). This page is the
analysis of those numbers.

## Headline (offline, measured)

| | All checks | Must-permit checks | Must-deny checks | Policies fully correct |
|---|---|---|---|---|
| Offline `rules` engine | 21/35 (60%) | **7/16 (44%)** | 14/19 (74%) | 0/5 |
| Empty policy (does nothing) | 19/35 (54%) | 0/16 (0%) | 19/19 (100%) | 0/5 |

An empty policy "passes" every must-deny check, so overall accuracy flatters any translator on this
kind of test. The must-permit column is the honest measure. On messy text **the offline engine
captures under half of the intended access and adds wrong rules on top**. Compare that with 97% on the
clean 35-case suite.

Hybrid and Claude-only modes have **not** been measured on this set yet: no API key was available
when the results were generated. The dry run shows hybrid would send 14 of the 28 statements to
Claude, at an estimated $0.03-$0.08 for all five documents at Sonnet 5.5 list price. Run with
`--live` before quoting any hybrid accuracy figure.

## Failure modes of the offline engine

1. **Dangerous over-permission.** "Except in a documented emergency, no workforce member may access
   the record of a VIP patient" became `ALLOW anyone to perform any action on any resource` (HIPAA r3),
   and "Workforce members shall access PHI only to the minimum extent necessary" became
   `ALLOW anyone ... on medical records` (r1). The analyzer flags the first as a blanket rule, but the
   translation itself is wrong in the most harmful direction.
2. **Inverted polarity.** "Nobody outside of IT should be messing with the system settings" became a
   deny for the IT department. The VIP exception became a deny *during* emergencies.
3. **OR read as AND.** "Only from the corporate network or when using MFA" requires both
   (NIST 800-53 r7-r9, confidence 1.00).
4. **Clauses merged or dropped.** "...whereas the CFO may approve requisitions of any amount" was
   merged into the managers' `amount <= 5000` rule. "...only if they own it" was dropped, and an
   unrelated `department = it` condition was added.
5. **Invented vocabulary.** Verbs and pronouns became actions or roles: `messing`, `protect`,
   `protected`, role `you're`, role `subject`, role `audit`. Rules built on these never match real
   requests.
6. **Real rules filed as "not a rule".** "Engineers are granted read-only access to production servers
   by default", "Interns get read access to dev environment stuff, nothing in prod" and "approvals
   outside business hours are not permitted for anyone" produced no rules. The audit report surfaces
   these as *Possible requirement not translated*. The plain `translate` output does not.
7. **Confidence is not a safety signal.** Several wrong translations scored 0.93-1.00. Hybrid mode only
   re-routes sentences below 0.85, so **hybrid keeps failure modes 3 and 4**. See "Kept on the offline
   translation" in RESULTS.md.

What it gets right: process and lifecycle statements ("revoked within one business day", "accounts
inactive for 90 days are disabled", "principle of least privilege") are correctly left untranslated,
and standard sentences ("Only security officers may change the system configuration", "Contractors may
not access production systems from unmanaged devices") translate exactly.

## What we can honestly promise

**Offline-only engagements** (no text leaves the client machine):

- Conflict, redundancy, unreachable-rule and impossible-condition detection, with concrete
  triggering requests, on policy that is written, or rewritten, in standard policy phrasing (the
  register of the 35-case suite, where the engine scores 97%).
- A complete inventory of which statements were and were not translated, with "possible
  requirement" flags for the ones it skipped.
- Verified Cedar, Rego and XACML output for the rules that were translated.
- Not: unattended translation of raw compliance prose. On text like this benchmark, every rule needs
  analyst review, and the analyst should expect to rewrite roughly half of the statements.

**Where an LLM backend is required:** nested exceptions, disjunctions, "whereas" / "notwithstanding"
constructions, semicolon-joined rules, informal register, and anything outside the bundled
vocabulary. For client text in this register, use `--engine claude`, not `hybrid`, until a live run
shows hybrid matches it. Hybrid keeps high-confidence offline errors. Bedrock or Vertex keep the text
inside the client's own cloud account.

**In every mode:** a qualified reviewer signs off on the plain-English reading of each rule. The
report's "Statement-by-statement translation" section exists for that step.
