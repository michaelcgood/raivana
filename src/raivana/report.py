"""Client-ready audit report: written policy -> rules -> findings -> verification, as one HTML file.

    raivana report policy.txt -o report.html             # translate, check, verify, export
    raivana report policy.txt -o report.html --pdf report.pdf

Everything in the report is computed from the policy at generation time: the translation table,
the static-analysis findings (each with a concrete triggering request evaluated by the reference
decision point), the well-formedness checks, the XACML schema validation and the differential
verification of the generated Cedar and Rego against the real engines. Nothing is hand-written
except the fixed explanatory text and recommendations attached to each finding type.

The HTML is self-contained (inline CSS, no external assets, a few lines of JS that only expand
collapsed sections before printing), so it can be emailed, archived or printed to PDF.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import html
import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .analysis import analyze, evaluate
from .composer import PolicyComposer, TranslationResult, _maybe_rule
from .explain import describe_rule
from .generators import generate_all
from .generators.cedar import CedarGenerator
from .generators.rego import RegoGenerator
from .generators.xacml import validate_xacml, validate_xacml_xsd
from .ir import CombiningAlgorithm, Policy, Rule
from .validate import check_policy

SEVERITIES = ("high", "medium", "low", "info")
SEVERITY_LABEL = {"high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}

# finding kind -> (severity, title, recommendation)
KINDS: dict[str, tuple[str, str, str]] = {
    "verification": ("high", "Generated code disagrees with the reference decision point",
                     "Do not deploy the affected target language until the mismatch is resolved."),
    "invalid": ("high", "Rule is not well-formed",
                "Correct the rule; as written it cannot be compiled into a reliable control."),
    "unsatisfiable": ("high", "Impossible condition: rule can never apply",
                      "Rewrite the conditions. As written this control is never enforced, so the access it "
                      "was meant to grant or block falls through to other rules or the default."),
    "conflict": ("medium", "Conflicting rules",
                 "Decide which statement should win and say so in the written policy (for example with "
                 "'except' or 'unless'), or narrow one of the rules so they no longer overlap."),
    "unreachable": ("medium", "Unreachable rule",
                    "Reorder or narrow the earlier rule; under first-applicable this rule never takes effect."),
    "broad": ("medium", "Blanket rule with no conditions",
              "Confirm the blanket rule is intended and add subject or resource constraints if not."),
    "untranslated": ("medium", "Policy statement not covered by any generated rule",
                     "Rephrase the statement in standard policy language, translate it with the Claude engine, "
                     "or encode it by hand. Until then this requirement is not represented in the output."),
    "possible-requirement": ("medium", "Possible requirement not translated",
                             "Confirm whether this sentence is a control. If it is, rephrase it as an access rule "
                             "or translate it with the Claude engine; it is not represented in the output."),
    "silent": ("low", "Policy is silent for some requests (no default decision)",
               "State a default such as 'All other access is denied.' so that unlisted requests have a "
               "defined, auditable outcome."),
    "redundant": ("low", "Redundant rule",
                  "Remove or merge the duplicate statement so that a later edit to one copy cannot silently "
                  "diverge from the other."),
    "low-confidence": ("low", "Low-confidence translation",
                       "Have a policy owner confirm the plain-English reading of this rule."),
    "ambiguity": ("low", "Ambiguous wording", "Define the term or tighten the wording in the written policy."),
    "overlap": ("info", "Overlapping rules on different attributes",
                "No action needed if the precedence shown is intended."),
    "exception": ("info", "Exception stated in the same sentence (by design)", "No action needed."),
    "vocabulary": ("info", "Attributes outside the standard dictionary",
                   "Map these attributes to your identity and resource attribute names before deployment."),
}


@dataclass
class ReportFinding:
    kind: str
    severity: str
    title: str
    message: str
    rules: list[str] = field(default_factory=list)
    sentences: list[str] = field(default_factory=list)
    request: dict[str, Any] | None = None
    outcome: str | None = None
    determining_rules: list[str] = field(default_factory=list)
    recommendation: str = ""


@dataclass
class RuleRow:
    id: str
    effect: str
    summary: str
    conditions: list[str]
    actions: list[str]
    confidence: float
    engine: str
    template: str | None
    cedar: str
    rego: str


@dataclass
class SentenceRow:
    index: int
    text: str
    status: str
    engine: str | None
    confidence: float
    rule_ids: list[str]
    notes: list[str]


@dataclass
class VerificationRow:
    target: str
    status: str  # pass | fail | skipped
    detail: str
    checked: int = 0
    mismatches: int = 0


@dataclass
class AuditReport:
    title: str
    prepared_for: str | None
    generated_at: str
    raivana_version: str
    policy_id: str
    fingerprint: str
    source_sha256: str
    source_text: str
    engine: str
    models: list[str]
    llm_cost_usd: float
    llm_tokens: dict[str, int]
    language: str
    policy_type: str
    combining: str
    default_effect: str | None
    sentences: list[SentenceRow]
    rules: list[RuleRow]
    findings: list[ReportFinding]
    verification: list[VerificationRow]
    artifacts: dict[str, str]
    verify_requests: int

    # ------------------------------------------------------------------ derived
    @property
    def counts(self) -> dict[str, int]:
        return {s: sum(1 for f in self.findings if f.severity == s) for s in SEVERITIES}

    @property
    def statements(self) -> list[SentenceRow]:
        return [s for s in self.sentences if s.status in ("translated", "unresolved", "needs-review")]

    @property
    def coverage(self) -> tuple[int, int]:
        st = self.statements
        return sum(1 for s in st if s.status == "translated"), len(st)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["counts"] = self.counts
        d["coverage"] = {"translated": self.coverage[0], "statements": self.coverage[1]}
        return d


# =========================================================================== building
def _usage(result: TranslationResult | None) -> tuple[list[str], float, dict[str, int]]:
    if result is None or not result.usage:
        return [], 0.0, {}
    toks = {"input": sum(u.input_tokens for u in result.usage),
            "output": sum(u.output_tokens for u in result.usage),
            "cache_read": sum(u.cache_read_tokens for u in result.usage),
            "cache_write": sum(u.cache_write_tokens for u in result.usage),
            "requests": sum(u.requests for u in result.usage)}
    return sorted({u.model for u in result.usage}), result.cost_usd, toks


def _with_outcome(policy: Policy, f: ReportFinding) -> ReportFinding:
    if f.request is not None:
        d = evaluate(policy, f.request)
        f.outcome, f.determining_rules = d.decision, list(d.determining_rules)
    return f


def _sources(policy: Policy, ids: list[str]) -> list[str]:
    by_id = {r.id: r for r in policy.rules}
    out: list[str] = []
    for i in ids:
        src = by_id[i].source_text if i in by_id else ""
        if src and src not in out:
            out.append(src)
    return out


def _make(kind: str, message: str, policy: Policy, rules: list[str] | None = None,
          request: dict[str, Any] | None = None, sentences: list[str] | None = None) -> ReportFinding:
    sev, title, rec = KINDS[kind]
    rules = rules or []
    return _with_outcome(policy, ReportFinding(
        kind=kind, severity=sev, title=title, message=message, rules=rules,
        sentences=sentences if sentences is not None else _sources(policy, rules),
        request=request, recommendation=rec))


def _possible_requirement(s: Any) -> bool:
    """A sentence the offline engine filed as 'not a rule' whose wording still suggests a control.
    Headings (no terminal punctuation) are ignored."""
    text = s.text.strip()
    return (s.status == "not-a-rule" and s.engine == "rules" and text[-1:] in ".!;:"
            and _maybe_rule(text))


def _silent_request(policy: Policy, requests: list[dict[str, Any]]) -> dict[str, Any] | None:
    if policy.default_effect is not None or policy.combining in (
            CombiningAlgorithm.DENY_UNLESS_PERMIT, CombiningAlgorithm.PERMIT_UNLESS_DENY):
        return None
    acts = set(policy.actions())
    pool = [r for r in requests if r["action"] in acts] or requests
    return next((r for r in pool if evaluate(policy, r).decision == "NotApplicable"), None)


def collect_findings(policy: Policy, result: TranslationResult | None, dictionary: Any,
                     verification: list[VerificationRow], requests: list[dict[str, Any]],
                     low_confidence: float = 0.85) -> list[ReportFinding]:
    out: list[ReportFinding] = []
    for v in verification:
        if v.status == "fail":
            out.append(_make("verification", f"{v.target}: {v.detail}", policy))
    issues = check_policy(policy, dictionary)
    for i in issues:
        if i.severity == "error" and "contradictory" not in i.message:
            out.append(_make("invalid", i.message, policy, [i.rule] if i.rule else []))
    for f in analyze(policy):
        out.append(_make(f.kind, f.message, policy, list(f.rules), f.witness))
    if result is not None:
        for s in result.unresolved:
            contradiction = next((n for n in s.notes if "contradictory" in n), None)
            if contradiction:
                out.append(_make("unsatisfiable", f"Sentence {s.index} states conditions that can never all hold "
                                                  f"at once, so no enforceable rule exists for it "
                                                  f"({contradiction.rstrip('.')}).", policy, sentences=[s.text]))
                continue
            note = f" ({s.notes[-1].rstrip('.')})" if s.notes else ""
            out.append(_make("untranslated", f"Sentence {s.index} produced no rule{note}.", policy,
                             sentences=[s.text]))
        for s in result.sentences:
            if _possible_requirement(s):
                out.append(_make("possible-requirement", f"Sentence {s.index} was classified as not being an "
                                                         f"access rule, but its wording suggests a requirement.",
                                 policy, sentences=[s.text]))
        for a in result.ambiguities:
            out.append(_make("ambiguity", a, policy, sentences=[]))
    for r in policy.rules:
        if r.confidence < low_confidence:
            out.append(_make("low-confidence", f"{r.id} was translated with confidence {r.confidence:.2f} "
                                               f"(review threshold {low_confidence:.2f}): {describe_rule(r)}",
                             policy, [r.id]))
    silent = _silent_request(policy, requests)
    if silent is not None:
        out.append(_make("silent", "No rule applies to the example request and the policy states no default, "
                                   "so the outcome depends on how the enforcement point treats NotApplicable.",
                         policy, request=silent, sentences=[]))
    unknown = sorted({i.message.split(" ")[1] for i in issues
                      if i.severity == "warning" and "not in the attribute dictionary" in i.message
                      and i.message.startswith("Attribute ")})
    if unknown:
        out.append(_make("vocabulary", "Attributes used that are not in the standard dictionary: "
                                       + ", ".join(unknown) + ".", policy, sentences=[]))
    order = {s: n for n, s in enumerate(SEVERITIES)}
    out.sort(key=lambda f: (order[f.severity], f.kind, f.rules))
    return out


def run_verification(policy: Policy, xacml: str, n: int, seed: int = 7) -> tuple[list[VerificationRow],
                                                                                list[dict[str, Any]]]:
    from .verify import sample_requests, verify_cedar, verify_rego

    reqs = sample_requests(policy, n, seed)
    rows: list[VerificationRow] = []
    for rep in (verify_cedar(policy, reqs), verify_rego(policy, reqs)):
        name = {"cedar": "Cedar (cedarpy engine)", "rego": "Rego (OPA CLI)"}[rep.engine]
        if not rep.available or rep.skipped_reason:
            rows.append(VerificationRow(name, "skipped", rep.skipped_reason or "not available"))
        elif rep.error:
            rows.append(VerificationRow(name, "fail", f"engine error: {rep.error}", rep.checked))
        elif rep.mismatches:
            rows.append(VerificationRow(name, "fail", f"{len(rep.mismatches)} of {rep.checked} decisions "
                                                      f"differ from the reference PDP", rep.checked,
                                        len(rep.mismatches)))
        else:
            rows.append(VerificationRow(name, "pass", f"{rep.checked}/{rep.checked} randomized requests "
                                                      f"decided identically", rep.checked))
    structural = validate_xacml(xacml)
    rows.append(VerificationRow("XACML 3.0 structure", "fail" if structural else "pass",
                                "; ".join(structural[:3]) if structural else "well-formed; required elements, "
                                                                             "attributes and ordering present"))
    ran, errs = validate_xacml_xsd(xacml)
    if not ran:
        rows.append(VerificationRow("XACML 3.0 OASIS schema", "skipped", errs[0]))
    else:
        rows.append(VerificationRow("XACML 3.0 OASIS schema", "fail" if errs else "pass",
                                    "; ".join(errs[:3]) if errs else
                                    "valid against xacml-core-v3-schema-wd-17.xsd"))
    return rows, reqs


def build_report(policy: Policy, result: TranslationResult | None = None, composer: PolicyComposer | None = None,
                 title: str | None = None, prepared_for: str | None = None, verify_requests: int = 300,
                 seed: int = 7, now: _dt.datetime | None = None) -> AuditReport:
    """Assemble an :class:`AuditReport` for `policy` (and the translation that produced it, if any)."""
    composer = composer or PolicyComposer(engine="rules")
    arts = generate_all(policy, ["cedar", "rego", "xacml", "json"], composer.dictionary)
    verification, reqs = run_verification(policy, arts["xacml"].content, verify_requests, seed)
    findings = collect_findings(policy, result, composer.dictionary, verification, reqs)

    cedar, rego = CedarGenerator(), RegoGenerator()
    rules = [RuleRow(r.id, r.effect.value, describe_rule(r), [c.describe() for c in r.all_conditions()],
                     list(r.actions), r.confidence, r.engine, r.template, cedar._rule(r), rego._rule(r))
             for r in policy.rules]
    if result is not None:
        sentences = [SentenceRow(s.index, s.text,
                                 "needs-review" if _possible_requirement(s) else s.status,
                                 s.engine, s.confidence, list(s.rule_ids), list(s.notes))
                     for s in result.sentences]
    else:  # loaded IR: rebuild the mapping from each rule's recorded source text
        groups: dict[str, list[Rule]] = {}
        for r in policy.rules:
            groups.setdefault(r.source_text or f"(rule {r.id}, no source text recorded)", []).append(r)
        sentences = [SentenceRow(i, text, "translated", rs[0].engine, min(r.confidence for r in rs),
                                 [r.id for r in rs], []) for i, (text, rs) in enumerate(groups.items())]
    models, cost, toks = _usage(result)
    src = policy.source_text or "\n".join(s.text for s in sentences)
    now = now or _dt.datetime.now(_dt.timezone.utc)
    return AuditReport(
        title=title or f"Written Policy Conflict & Gap Audit: {policy.id}",
        prepared_for=prepared_for, generated_at=now.strftime("%Y-%m-%d %H:%M UTC"),
        raivana_version=__version__, policy_id=policy.id, fingerprint=policy.fingerprint(),
        source_sha256=hashlib.sha256(src.encode("utf-8")).hexdigest(), source_text=src,
        engine=result.engine if result is not None else "loaded IR", models=models, llm_cost_usd=cost,
        llm_tokens=toks, language=policy.language, policy_type=policy.policy_type,
        combining=policy.combining.value, default_effect=policy.default_effect.value if policy.default_effect else None,
        sentences=sentences, rules=rules, findings=findings, verification=verification,
        artifacts={k: a.content for k, a in arts.items()}, verify_requests=verify_requests)


def report_from_text(text: str, policy_id: str | None = None, engine: str = "rules", **kwargs: Any) -> AuditReport:
    comp_kwargs = {k: kwargs.pop(k) for k in ("model", "provider", "route", "effort", "threshold",
                                              "llm_client", "learn", "extra_dictionaries",
                                              "extra_policy_sets") if k in kwargs}
    composer = PolicyComposer(engine=engine, **comp_kwargs)
    result = composer.translate(text, policy_id=policy_id, formats=["json"])
    return build_report(result.policy, result, composer, **kwargs)


# =========================================================================== rendering
def _e(v: Any) -> str:
    return html.escape(str(v), quote=True)


def _badge(text: str, cls: str) -> str:
    return f'<span class="badge {cls}">{_e(text)}</span>'


def _req(req: dict[str, Any] | None) -> str:
    if not req:
        return ""
    parts = []
    for cat in ("subject", "resource", "environment"):
        attrs = req.get(cat) or {}
        if attrs:
            parts.append(f"<div><b>{cat}</b> " + ", ".join(f"{_e(k)}=<code>{_e(json.dumps(v))}</code>"
                                                          for k, v in attrs.items()) + "</div>")
    return (f'<div class="req"><div><b>action</b> <code>{_e(req.get("action"))}</code></div>'
            + "".join(parts) + "</div>")


def _executive_summary(r: AuditReport) -> str:
    c = r.counts
    done, total = r.coverage
    pct = f"{done / total:.0%}" if total else "n/a"
    ver = [v for v in r.verification if v.target.startswith(("Cedar", "Rego"))]
    v_pass = [v for v in ver if v.status == "pass"]
    v_fail = [v for v in ver if v.status == "fail"]
    v_skip = [v for v in ver if v.status == "skipped"]
    lines = [f"Raivana reviewed <b>{total}</b> policy statement{'s' if total != 1 else ''} and translated "
             f"<b>{done}</b> ({pct}) into <b>{len(r.rules)}</b> executable rule{'s' if len(r.rules) != 1 else ''}."]
    if total - done:
        lines.append(f"<b>{total - done}</b> statement{'s' if total - done != 1 else ''} could not be translated "
                     f"automatically and {'are' if total - done != 1 else 'is'} listed as gaps requiring manual review.")
    actionable = c["high"] + c["medium"] + c["low"]
    lines.append(f"Static analysis produced <b>{actionable}</b> actionable finding{'s' if actionable != 1 else ''} "
                 f"(<b>{c['high']}</b> high, <b>{c['medium']}</b> medium, <b>{c['low']}</b> low) and "
                 f"{c['info']} informational note{'s' if c['info'] != 1 else ''}. Every finding about rule behaviour "
                 f"comes with a concrete access request that triggers it and the decision the policy makes today.")
    if v_fail:
        lines.append("<b>Differential verification failed</b> for " + ", ".join(_e(v.target) for v in v_fail) + ".")
    elif v_pass:
        lines.append("Generated " + " and ".join(_e(v.target.split(" ")[0]) for v in v_pass)
                     + f" code made the same decision as the reference decision point on every one of "
                       f"{v_pass[0].checked} randomized requests.")
    if v_skip:
        lines.append("Not verified in this run: " + ", ".join(_e(f"{v.target} ({v.detail})") for v in v_skip) + ".")
    tiles = "".join(
        f'<div class="tile {s}"><div class="n">{c[s]}</div><div class="l">{SEVERITY_LABEL[s]}</div></div>'
        for s in SEVERITIES)
    tiles = (f'<div class="tile"><div class="n">{done}/{total}</div><div class="l">Statements translated</div></div>'
             f'<div class="tile"><div class="n">{len(r.rules)}</div><div class="l">Rules</div></div>' + tiles)
    top = [f for f in r.findings if f.severity in ("high", "medium")][:5]
    top_html = ""
    if top:
        top_html = "<h3>Priority items</h3><ol class='top'>" + "".join(
            f"<li>{_badge(SEVERITY_LABEL[f.severity], f.severity)} <b>{_e(f.title)}</b>"
            + (f" ({_e(', '.join(f.rules))})" if f.rules else "")
            + (f": <q>{_e(f.sentences[0])}</q>" if f.sentences else "") + "</li>" for f in top) + "</ol>"
    return (f'<section id="summary"><h2>1. Executive summary</h2><div class="tiles">{tiles}</div>'
            f'<p class="lede">{" ".join(lines)}</p>{top_html}</section>')


def _scope(r: AuditReport) -> str:
    engine_note = {
        "rules": "the offline rules engine (no data left the machine running Raivana)",
        "loaded IR": "a previously translated, reviewed policy file",
    }.get(r.engine, f"the {r.engine} engine")
    if r.models:
        engine_note += f" with Claude ({_e(', '.join(r.models))}) for statements the offline engine could not handle"
    return f"""<section id="scope"><h2>2. Scope, method and limitations</h2>
<p>This report analyses the <b>written</b> policy text reproduced in Appendix A. It was produced with
{engine_note}. The pipeline: (1) split the text into statements; (2) translate each statement into an
attribute-based rule; (3) check every rule for well-formedness; (4) search all rule pairs for conflicts,
redundancy, unreachable and impossible rules, and solve for an access request that demonstrates each
finding; (5) compile the rules to Cedar, Rego and XACML 3.0 and check that the real Cedar engine and OPA
reach the same decision as Raivana's reference decision point on {r.verify_requests} randomized requests.</p>
<div class="callout"><b>What this report does not cover.</b> It does not inspect deployed systems (IdP,
IAM, application configuration); findings describe the written policy only. Automated translations are a
draft for expert review: the plain-English restatement of each rule should be confirmed by the policy
owner. Statements listed as gaps were not analysed. Attribute names (such as <code>role</code> or
<code>type</code>) are Raivana's normalized vocabulary and must be mapped to your systems before any
generated code is deployed.</div></section>"""


def _findings(r: AuditReport) -> str:
    out = ['<section id="findings"><h2>3. Findings</h2>']
    if not r.findings:
        out.append("<p>No findings.</p>")
    n = 0
    for sev in SEVERITIES:
        group = [f for f in r.findings if f.severity == sev]
        if not group:
            continue
        out.append(f'<h3 class="sev-head {sev}">{SEVERITY_LABEL[sev]} ({len(group)})</h3>')
        if sev == "info":
            out.append(_info_table(group, n))
            n += len(group)
            continue
        for f in group:
            n += 1
            src = "".join(f"<blockquote>{_e(s)}</blockquote>" for s in f.sentences)
            outcome = ""
            if f.request is not None:
                det = f" via {_e(', '.join(f.determining_rules))}" if f.determining_rules else ""
                outcome = (f'<div class="kv"><span>Triggering request</span>{_req(f.request)}</div>'
                           f'<div class="kv"><span>Outcome today</span><div><b class="dec {_e(f.outcome)}">'
                           f'{_e(f.outcome)}</b>{det} under {_e(r.combining)}</div></div>')
            rules = f'<div class="kv"><span>Rules</span>{_e(", ".join(f.rules))}</div>' if f.rules else ""
            out.append(f"""<article class="finding {sev}" id="f{n}">
<header>{_badge(SEVERITY_LABEL[sev], sev)} <b>F{n}. {_e(f.title)}</b> <span class="kind">{_e(f.kind)}</span></header>
{src}<p>{_e(f.message)}</p>{rules}{outcome}
<div class="kv rec"><span>Recommendation</span>{_e(f.recommendation)}</div></article>""")
    out.append("</section>")
    return "".join(out)


def _info_table(group: list[ReportFinding], start: int) -> str:
    rows = []
    for k, f in enumerate(group, start + 1):
        ex = ""
        if f.request is not None:
            ex = (f"<details><summary>example request &rarr; {_e(f.outcome)}</summary>{_req(f.request)}</details>")
        rows.append(f"<tr id='f{k}'><td class='num'>F{k}</td><td><b>{_e(f.title)}</b><br>{_e(f.message)}{ex}</td>"
                    f"<td>{_e(', '.join(f.rules))}</td></tr>")
    return ("<p class='note'>Informational notes need no action if the behaviour shown is intended.</p>"
            "<table class='info'><thead><tr><th>#</th><th>Note</th><th>Rules</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _mapping(r: AuditReport) -> str:
    by_id = {x.id: x for x in r.rules}
    rows = []
    for s in r.sentences:
        if s.status == "not-a-rule" or s.status == "meta":
            continue
        status = {"translated": _badge("translated", "ok"), "unresolved": _badge("gap", "medium"),
                  "needs-review": _badge("review: not translated", "medium")}.get(
            s.status, _badge(s.status, "info"))
        via = _e(s.engine or "-") + (f" &middot; {s.confidence:.2f}" if s.confidence else "")
        cells = []
        for rid in s.rule_ids:
            ru = by_id.get(rid)
            if ru is None:
                continue
            conds = "".join(f"<li><code>{_e(c)}</code></li>" for c in ru.conditions) or "<li><i>no conditions</i></li>"
            acts = ", ".join(ru.actions) if ru.actions else "any action"
            cells.append(f"""<div class="rule"><div>{_badge(ru.effect.upper(), 'permit' if ru.effect == 'Permit' else 'deny')}
<b>{_e(ru.id)}</b> {_e(ru.summary)}</div><div class="ir">actions: <code>{_e(acts)}</code><ul>{conds}</ul></div>
<details><summary>Cedar / Rego</summary><pre>{_e(ru.cedar)}</pre><pre>{_e(ru.rego)}</pre></details></div>""")
        body = "".join(cells) or ("<i>No rule generated.</i>" + (f"<div class='note'>{_e(s.notes[-1])}</div>"
                                                                 if s.notes else ""))
        rows.append(f"<tr><td class='num'>{s.index}</td><td><blockquote>{_e(s.text)}</blockquote>{status} "
                    f"<span class='via'>{via}</span></td><td>{body}</td></tr>")
    return (f'<section id="mapping"><h2>4. Statement-by-statement translation</h2>'
            f'<p>Combining algorithm: <b>{_e(r.combining)}</b>; default decision: '
            f'<b>{_e(r.default_effect or "none stated (NotApplicable)")}</b>.</p>'
            f'<table class="map"><thead><tr><th>#</th><th>Written policy</th><th>Generated rules</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></section>')


def _verification(r: AuditReport) -> str:
    rows = "".join(
        f"<tr><td>{_e(v.target)}</td><td>{_badge(v.status.upper(), {'pass': 'ok', 'fail': 'high'}.get(v.status, 'info'))}</td>"
        f"<td>{_e(v.detail)}</td></tr>" for v in r.verification)
    return (f'<section id="verification"><h2>5. Verification</h2>'
            f'<p>Randomized requests are drawn from every attribute value the policy mentions, plus absent and '
            f'out-of-vocabulary values, so that boundary cases (missing attributes, negations, thresholds) are '
            f'exercised. Seeded for reproducibility.</p>'
            f'<table class="ver"><thead><tr><th>Target</th><th>Result</th><th>Detail</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></section>')


def _appendix(r: AuditReport) -> str:
    code = "".join(f"<details><summary>{_e(name)}</summary><pre>{_e(r.artifacts[key])}</pre></details>"
                   for key, name in (("cedar", "Cedar"), ("rego", "Rego / OPA"), ("xacml", "XACML 3.0"),
                                     ("json", "Raivana IR (JSON)")) if key in r.artifacts)
    llm = ""
    if r.models:
        t = r.llm_tokens
        llm = (f"<tr><th>Claude usage</th><td>{_e(', '.join(r.models))}: {t.get('requests', 0)} request(s), "
               f"{t.get('input', 0) + t.get('cache_read', 0) + t.get('cache_write', 0)} input / {t.get('output', 0)} "
               f"output tokens, est. ${r.llm_cost_usd:.4f} at list price</td></tr>")
    return f"""<section id="appendix"><h2>Appendix A. Source policy text</h2><pre class="src">{_e(r.source_text)}</pre>
<h2>Appendix B. Generated policy code</h2>{code}
<h2>Appendix C. Provenance</h2><table class="prov">
<tr><th>Generated</th><td>{_e(r.generated_at)} by Raivana {_e(r.raivana_version)}</td></tr>
<tr><th>Engine</th><td>{_e(r.engine)}</td></tr>{llm}
<tr><th>Policy id / fingerprint</th><td>{_e(r.policy_id)} / <code>{_e(r.fingerprint)}</code></td></tr>
<tr><th>Source text SHA-256</th><td><code>{_e(r.source_sha256)}</code></td></tr>
<tr><th>Language / policy type</th><td>{_e(r.language)} / {_e(r.policy_type)}</td></tr>
</table></section>"""


CSS = """
:root{--ink:#14202b;--muted:#5b6875;--line:#d9dee4;--bg:#f6f8fa;--accent:#1f4e79;
--high:#b42318;--medium:#b54708;--low:#175cd3;--info:#5b6875;--ok:#067647}
*{box-sizing:border-box}html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:#fff}
main{max-width:1040px;margin:0 auto;padding:40px 48px 64px}
.cover{border-bottom:3px solid var(--accent);padding-bottom:18px;margin-bottom:28px}
.cover .eyebrow{text-transform:uppercase;letter-spacing:.12em;font-size:11px;color:var(--muted);font-weight:600}
h1{font-size:26px;margin:6px 0 10px;line-height:1.25}h2{font-size:19px;margin:36px 0 12px;color:var(--accent);
border-bottom:1px solid var(--line);padding-bottom:6px}h3{font-size:15px;margin:22px 0 10px}
.meta{display:flex;flex-wrap:wrap;gap:6px 22px;color:var(--muted);font-size:12.5px}.meta b{color:var(--ink);font-weight:600}
.tiles{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin:8px 0 16px}
.tile{border:1px solid var(--line);border-radius:8px;padding:10px 12px;background:var(--bg)}
.tile .n{font-size:22px;font-weight:700}.tile .l{font-size:11.5px;color:var(--muted)}
.tile.high .n{color:var(--high)}.tile.medium .n{color:var(--medium)}.tile.low .n{color:var(--low)}.tile.info .n{color:var(--info)}
.lede{font-size:14.5px}.top li{margin:4px 0}
.callout{border-left:4px solid var(--medium);background:#fffaeb;padding:10px 14px;border-radius:4px;font-size:13px}
.badge{display:inline-block;font-size:10.5px;font-weight:700;letter-spacing:.04em;padding:1px 7px;border-radius:10px;
color:#fff;vertical-align:1px;text-transform:uppercase}
.badge.high{background:var(--high)}.badge.medium{background:var(--medium)}.badge.low{background:var(--low)}
.badge.info{background:var(--info)}.badge.ok{background:var(--ok)}.badge.permit{background:var(--ok)}.badge.deny{background:var(--high)}
.sev-head{border-left:4px solid;padding-left:8px}.sev-head.high{border-color:var(--high)}.sev-head.medium{border-color:var(--medium)}
.sev-head.low{border-color:var(--low)}.sev-head.info{border-color:var(--info)}
.finding{border:1px solid var(--line);border-left:4px solid var(--info);border-radius:6px;padding:12px 16px;margin:10px 0;
break-inside:avoid;page-break-inside:avoid}
.finding.high{border-left-color:var(--high)}.finding.medium{border-left-color:var(--medium)}.finding.low{border-left-color:var(--low)}
.finding header{margin-bottom:6px}.finding p{margin:6px 0}.kind{color:var(--muted);font-size:11.5px;margin-left:4px}
blockquote{margin:6px 0;padding:4px 10px;border-left:3px solid var(--line);color:#344054;font-style:italic;background:var(--bg)}
.kv{display:grid;grid-template-columns:150px 1fr;gap:8px;margin:6px 0;font-size:13px}.kv>span{color:var(--muted);font-weight:600}
.rec{background:#f0f6ff;border-radius:4px;padding:6px 8px}
.req{font-size:12.5px}.req div{margin:1px 0}
.dec.Permit{color:var(--ok)}.dec.Deny{color:var(--high)}.dec.NotApplicable{color:var(--medium)}
code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#eef1f4;padding:1px 4px;border-radius:3px}
pre{font:11.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--bg);border:1px solid var(--line);
padding:10px 12px;border-radius:6px;white-space:pre-wrap;word-break:break-word;margin:6px 0}
pre.src{font-size:12.5px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:8px;
text-align:left;vertical-align:top}thead th{background:var(--bg);font-size:12px;color:var(--muted)}
table.map td:nth-child(2){width:38%}td.num{width:28px;color:var(--muted)}tr{break-inside:avoid;page-break-inside:avoid}
.rule{margin:0 0 10px}.ir{color:var(--muted);font-size:12px;margin:2px 0 0 4px}.ir ul{margin:2px 0;padding-left:18px}
.via{color:var(--muted);font-size:11.5px}.note{color:var(--muted);font-size:12px}
details{margin:4px 0}summary{cursor:pointer;color:var(--accent);font-size:12.5px}
table.prov th{width:200px;color:var(--muted)}
footer{margin-top:40px;color:var(--muted);font-size:11.5px;border-top:1px solid var(--line);padding-top:10px}
@page{size:A4;margin:16mm 14mm}
@media print{main{padding:0;max-width:none}h2{break-after:avoid}.tiles{grid-template-columns:repeat(6,1fr)}
a{color:inherit;text-decoration:none}}
@media (max-width:760px){main{padding:20px}.tiles{grid-template-columns:repeat(3,1fr)}.kv{grid-template-columns:1fr}}
"""

JS = """window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});"""


def render_html(r: AuditReport, expanded: bool = False) -> str:
    """Render the report. `expanded` opens every collapsible section (used for PDF export)."""
    page = _render(r)
    return page.replace("<details>", "<details open>") if expanded else page


def _render(r: AuditReport) -> str:
    prepared = f"<span>Prepared for <b>{_e(r.prepared_for)}</b></span>" if r.prepared_for else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="generator" content="Raivana {_e(r.raivana_version)}"><title>{_e(r.title)}</title>
<style>{CSS}</style></head><body><main>
<div class="cover"><div class="eyebrow">Written Policy Conflict &amp; Gap Audit</div><h1>{_e(r.title)}</h1>
<div class="meta">{prepared}<span>Generated <b>{_e(r.generated_at)}</b></span><span>Policy <b>{_e(r.policy_id)}</b></span>
<span>Fingerprint <b>{_e(r.fingerprint)}</b></span><span>Raivana <b>{_e(r.raivana_version)}</b></span>
<span>Engine <b>{_e(r.engine)}</b></span></div></div>
{_executive_summary(r)}{_scope(r)}{_findings(r)}{_mapping(r)}{_verification(r)}{_appendix(r)}
<footer>Generated automatically by Raivana {_e(r.raivana_version)} from the policy text in Appendix A. Every finding,
example request and verification result above is computed output, reproducible from the same input with
<code>raivana report</code>. Automated analysis supports, and does not replace, review by a qualified policy owner.</footer>
</main><script>{JS}</script></body></html>
"""


# =========================================================================== PDF
CHROME_CANDIDATES = (
    "chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "msedge",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
)


def find_browser() -> str | None:
    env = os.environ.get("RAIVANA_CHROME")
    for c in ((env,) if env else ()) + CHROME_CANDIDATES:
        p = shutil.which(c) or (c if os.path.isfile(c) else None)
        if p:
            return p
    return None


def html_to_pdf(html_path: str | os.PathLike[str], pdf_path: str | os.PathLike[str], browser: str | None = None) -> Path:
    """Print the report to PDF with a locally installed Chrome/Chromium/Edge (headless). No extra Python deps."""
    browser = browser or find_browser()
    if not browser:
        raise RuntimeError("No Chrome, Chromium or Edge found for PDF export. Open the HTML report in a browser "
                           "and use Print > Save as PDF, or set RAIVANA_CHROME to the browser executable.")
    src = Path(html_path).resolve()
    out = Path(pdf_path).resolve()
    def _print(extra: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as profile:
            return subprocess.run([browser, "--headless=new", "--disable-gpu", "--no-first-run",
                                   "--no-default-browser-check", *extra,
                                   f"--user-data-dir={profile}", "--no-pdf-header-footer", "--print-to-pdf-no-header",
                                   "--run-all-compositor-stages-before-draw", "--virtual-time-budget=2000",
                                   f"--print-to-pdf={out}", src.as_uri()],
                                  capture_output=True, text=True, timeout=120)

    def _ok() -> bool:
        return out.is_file() and out.stat().st_size > 0

    proc = _print()
    if not _ok() and sys.platform.startswith("linux"):
        # Chrome's sandbox needs unprivileged user namespaces, which some Linux hosts (Ubuntu 24.04+ AppArmor,
        # containers, CI runners) disallow, and Chrome then aborts. The page is our own local report file, so
        # retry once without the sandbox rather than fail.
        proc = _print(("--no-sandbox",))
    if not _ok():
        raise RuntimeError(f"PDF export failed: {_chrome_error(proc.stderr)}")
    return out


def _chrome_error(stderr: str) -> str:
    """The first FATAL/ERROR line Chrome printed (a crash dump's tail hides the cause), else the stderr tail."""
    lines = [ln.strip() for ln in (stderr or "").splitlines() if ln.strip()]
    for ln in lines:
        if "FATAL" in ln or ":ERROR:" in ln:
            return ln[:500]
    return "\n".join(lines)[-500:] or "browser exited without writing the PDF"
