"""Executive NHI access audit report: self-contained HTML (inline CSS, no external assets) or Markdown.

Sections: 1. Executive summary & blast radius score, 2. Top 10 highest-risk identities, 3. Policy-vs-reality
violations grouped by rule, 4. 30-day remediation plan, optionally 5. policy-to-code & conflict verification (from
nhi/proof.py, used by the demo), plus appendices (policy coverage, scope, method).
Everything is computed from `audit_findings.json` (and the proof data); the only fixed text is explanatory.
"""

from __future__ import annotations

import html
import json
from collections import Counter, defaultdict
from dataclasses import dataclass

from .evaluator import blast_band, blast_radius, entity_risk
from .models import AuditFinding, AuditResult, NHIEntity, Severity

BRAND = "Vector Access Group"
BRAND_URL = "https://vectoraccessgroup.com"
SEVS = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
SOURCE_LABEL = {"aws": "AWS IAM", "github": "GitHub", "okta": "Okta", "entra": "Entra ID", "mcp": "Local MCP",
                "manual": "Manual"}
ACTION_LABEL = {"revoke": "Revoke / disable", "rotate": "Rotate", "assign_owner": "Assign owner",
                "scope_down": "Scope down", "pin": "Pin version", "move_to_vault": "Revoke & move to vault",
                "set_expiry": "Set expiry", "review": "Review"}
WEEKS = [
    ("Week 1 (days 1-7)", "Contain exposed and critical access",
     lambda f: f.severity == Severity.CRITICAL or f.remediation_action == "move_to_vault"),
    ("Week 2 (days 8-14)", "Establish ownership and remove dead credentials",
     lambda f: f.remediation_action in ("assign_owner", "revoke")),
    ("Week 3 (days 15-21)", "Right-size privileged and write access",
     lambda f: f.remediation_action in ("scope_down", "rotate")),
    ("Week 4 (days 22-30)", "Harden supply chain and credential lifecycle", lambda f: True),
]


@dataclass
class EntityRisk:
    entity: NHIEntity
    score: int
    findings: list[AuditFinding]

    @property
    def worst(self) -> Severity:
        return max((f.severity for f in self.findings), key=lambda s: s.rank)


def rank_entities(r: AuditResult) -> list[EntityRisk]:
    by: dict[str, list[AuditFinding]] = defaultdict(list)
    for f in r.findings:
        by[f.entity_id].append(f)
    out = [EntityRisk(e, entity_risk(e, by[e.id]), sorted(by[e.id], key=lambda f: -f.severity.rank))
           for e in r.entities if by.get(e.id)]
    out.sort(key=lambda x: (-x.score, -x.worst.rank, x.entity.name.lower()))
    return out


def summary(r: AuditResult) -> dict[str, object]:
    ents = r.entities
    owned_scope = [e for e in ents if e.type.value != "mcp_server"]
    unowned = [e for e in owned_scope if not e.owner]
    counts = Counter(f.severity for f in r.findings)
    score = blast_radius(r)
    return {
        "entities": len(ents), "ai_agents": sum(e.role == "ai_agent" for e in ents),
        "owned_scope": len(owned_scope), "unowned": len(unowned),
        "unowned_pct": round(100 * len(unowned) / len(owned_scope)) if owned_scope else 0,
        "plaintext": sum(e.has_plaintext_secret for e in ents),
        "admin": sum(e.privilege == "admin" for e in ents),
        "counts": {s.value: counts.get(s, 0) for s in SEVS}, "findings": len(r.findings),
        "affected": len({f.entity_id for f in r.findings}),
        "score": score, "band": blast_band(score),
        "sources": Counter(e.source for e in ents),
    }


def plan(r: AuditResult) -> list[tuple[str, str, list[tuple[str, list[AuditFinding]]]]]:
    """Assign each finding to the first week whose predicate matches, then group by remediation action."""
    remaining = list(r.findings)
    weeks = []
    for label, goal, pred in WEEKS:
        taken = [f for f in remaining if pred(f)]
        remaining = [f for f in remaining if f not in taken]
        groups: dict[str, list[AuditFinding]] = defaultdict(list)
        for f in taken:
            groups[f.remediation_action].append(f)
        order = ["move_to_vault", "revoke", "rotate", "assign_owner", "scope_down", "set_expiry", "pin", "review"]
        weeks.append((label, goal, [(a, groups[a]) for a in order if groups.get(a)]))
    return weeks


def takeaways(r: AuditResult, s: dict[str, object]) -> list[str]:
    out = []
    crit = [f for f in r.findings if f.severity == Severity.CRITICAL]
    plain = [f for f in r.findings if f.rule_title.startswith("Plaintext")]
    unowned_admin = [f for f in r.findings if f.remediation_action == "assign_owner" and f.severity.rank >= 3]
    agents_over = [f for f in r.findings if f.rule_title.startswith("Over-privileged")]
    access = [f for f in r.findings if f.rule_title == "Access violates written policy"]
    if plain:
        out.append(f"{len({f.entity_id for f in plain})} local AI client configuration(s) contain plaintext secrets "
                   f"({', '.join(sorted({f.entity_name for f in plain})[:3])}). Treat these credentials as exposed.")
    if unowned_admin:
        out.append(f"{len(unowned_admin)} privileged machine identit{'y has' if len(unowned_admin) == 1 else 'ies have'}"
                   f" no accountable owner, including {unowned_admin[0].entity_name}.")
    if agents_over:
        out.append(f"{len(agents_over)} identit{'y holds' if len(agents_over) == 1 else 'ies hold'} administrator "
                   "or wildcard grants, which turns any prompt injection or key leak into full-environment access.")
    if access:
        out.append(f"{len(access)} identit{'y' if len(access) == 1 else 'ies'} hold access the written policy "
                   "prohibits (policy says one thing, configuration does another).")
    if not out and crit:
        out.append(f"{len(crit)} critical finding(s) require action this week.")
    if not out:
        out.append("No critical exposure found in the scanned scope.")
    return out[:4]


# =========================================================================== HTML
def _e(v: object) -> str:
    return html.escape("" if v is None else str(v))


def _badge(sev: Severity) -> str:
    return f'<span class="badge {sev.value.lower()}">{sev.value}</span>'


CSS = """
:root{--ink:#111c2a;--muted:#5a6878;--line:#d8dee6;--bg:#f5f7fa;--brand:#0d2c54;--brand2:#1d6fb8;
--critical:#7a0b14;--high:#c0261a;--medium:#b7590a;--low:#2563a8;--ok:#067647}
*{box-sizing:border-box}html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;font:13.5px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
color:var(--ink);background:#fff}
main{max-width:1060px;margin:0 auto;padding:0 44px 56px}
.brandbar{display:flex;justify-content:space-between;align-items:center;background:var(--brand);color:#fff;
margin:0 -44px;padding:12px 44px;font-size:12px;letter-spacing:.04em}
.brandbar b{font-size:14px;letter-spacing:.08em;text-transform:uppercase}.brandbar span{opacity:.8}
.cover{padding:28px 0 18px;border-bottom:3px solid var(--brand2);margin-bottom:24px}
.eyebrow{text-transform:uppercase;letter-spacing:.14em;font-size:11px;color:var(--brand2);font-weight:700}
h1{font-size:27px;margin:6px 0 10px;line-height:1.2}
h2{font-size:18px;margin:34px 0 12px;color:var(--brand);border-bottom:1px solid var(--line);padding-bottom:6px;
break-after:avoid}h3{font-size:14.5px;margin:20px 0 8px;break-after:avoid}
.meta{display:flex;flex-wrap:wrap;gap:4px 22px;color:var(--muted);font-size:12px}.meta b{color:var(--ink)}
.conf{font-size:11px;color:var(--high);font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.exec{display:grid;grid-template-columns:200px 1fr;gap:22px;align-items:start}
.gauge{border:1px solid var(--line);border-radius:10px;padding:16px;text-align:center;background:var(--bg)}
.ring{width:132px;height:132px;border-radius:50%;margin:4px auto 8px;display:grid;place-items:center;
background:conic-gradient(var(--sc) calc(var(--v)*1%),#e3e8ee 0)}
.ring div{width:100px;height:100px;border-radius:50%;background:#fff;display:grid;place-items:center;
font-size:34px;font-weight:800;color:var(--sc)}
.gauge .band{font-weight:700;color:var(--sc)}.gauge .l{font-size:11px;color:var(--muted)}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:9px;margin-bottom:12px}
.tile{border:1px solid var(--line);border-radius:8px;padding:9px 11px;background:var(--bg)}
.tile .n{font-size:21px;font-weight:750}.tile .l{font-size:11px;color:var(--muted)}
.tile.critical .n{color:var(--critical)}.tile.high .n{color:var(--high)}.tile.medium .n{color:var(--medium)}
.tile.low .n{color:var(--low)}
ul.take{margin:6px 0 0;padding-left:18px}ul.take li{margin:3px 0}
.badge{display:inline-block;font-size:10px;font-weight:700;letter-spacing:.05em;padding:1px 7px;border-radius:10px;
color:#fff;white-space:nowrap}
.badge.critical{background:var(--critical)}.badge.high{background:var(--high)}.badge.medium{background:var(--medium)}
.badge.low{background:var(--low)}.badge.src{background:#e8edf3;color:var(--ink);font-weight:600}
.badge.wp{background:var(--brand2)}.badge.bl{background:#6b7785}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
thead th{background:var(--bg);font-size:11.5px;color:var(--muted);font-weight:700}
tr{break-inside:avoid;page-break-inside:avoid}td.num{color:var(--muted);width:26px}td.id{white-space:nowrap;width:52px}
td.who{width:190px}
.score{font-weight:800;font-size:14px}.sub{color:var(--muted);font-size:11.5px}
.rule{border:1px solid var(--line);border-radius:8px;margin:14px 0;overflow:hidden;break-inside:auto}
.rule header{padding:10px 14px;background:var(--bg);border-bottom:1px solid var(--line);break-after:avoid}
.rule header .t{font-weight:700;font-size:14px}.rule .body{padding:4px 10px 8px}
blockquote{margin:6px 0 0;padding:4px 10px;border-left:3px solid var(--brand2);color:#2c3a4b;font-style:italic;
background:#fff}
.ev{margin:0;padding-left:16px}.ev li{margin:1px 0}
.fix{background:#eef5ff;border-radius:4px;padding:4px 7px;font-size:12px}
.week{border-left:4px solid var(--brand2);padding:2px 0 2px 14px;margin:16px 0;break-inside:avoid-page}
.week h3{margin:4px 0 2px}.week .goal{color:var(--muted);font-size:12px;margin-bottom:6px}
.act{margin:6px 0}.act b{display:inline-block;min-width:150px}
code{font:11.5px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#eef1f4;padding:1px 4px;border-radius:3px;
word-break:break-all}
.note{color:var(--muted);font-size:12px}
.callout{border-left:4px solid var(--medium);background:#fff8eb;padding:9px 13px;border-radius:4px;font-size:12.5px;
margin:10px 0}
.badge.syn{background:#6d3fb2}
pre{font:10.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:#f3f5f8;border:1px solid var(--line);
border-radius:6px;padding:8px 10px;margin:4px 0 10px;white-space:pre-wrap;word-break:break-word;break-inside:avoid}
.code3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}.code3>div{break-inside:avoid}.code3 .l{font-size:11px;font-weight:700;
color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.ok{color:var(--ok);font-weight:700}.bad{color:var(--high);font-weight:700}
footer{margin-top:38px;color:var(--muted);font-size:11px;border-top:1px solid var(--line);padding-top:10px;
display:flex;justify-content:space-between;gap:20px}
@page{size:A4;margin:14mm 12mm}
@media print{main{padding:0 0 20px;max-width:none}.brandbar{margin:0;padding:10px 14px}
h2{break-after:avoid}.pb{break-before:page}a{color:inherit;text-decoration:none}}
@media (max-width:760px){main{padding:0 16px 40px}.brandbar{margin:0 -16px;padding:10px 16px}
.exec{grid-template-columns:1fr}.code3{grid-template-columns:1fr}.tiles{grid-template-columns:repeat(2,1fr)}table{font-size:12px}}
"""

SCORE_COLOR = {"Severe": "#7a0b14", "High": "#c0261a", "Moderate": "#b7590a", "Low": "#067647"}


def _exec(r: AuditResult, s: dict) -> str:
    c = s["counts"]
    color = SCORE_COLOR[s["band"]]
    srcs = ", ".join(f"{SOURCE_LABEL.get(k, k)} {v}" for k, v in sorted(s["sources"].items()))
    tiles = [("", s["entities"], "non-human identities discovered"), ("", s["ai_agents"], "AI agents / MCP servers"),
             ("high" if s["unowned_pct"] >= 25 else "", f"{s['unowned_pct']}%",
              f"unowned ({s['unowned']} of {s['owned_scope']} ownable)"),
             ("critical" if s["plaintext"] else "", s["plaintext"], "configs with plaintext secrets")]
    tiles += [(sev.value.lower(), c[sev.value], f"{sev.value.title()} findings") for sev in SEVS]
    tile_html = "".join(f'<div class="tile {cls}"><div class="n">{_e(n)}</div><div class="l">{_e(lab)}</div></div>'
                        for cls, n, lab in tiles)
    take = "".join(f"<li>{_e(t)}</li>" for t in takeaways(r, s))
    return f"""<h2>1. Executive summary</h2>
<div class="exec"><div class="gauge" style="--sc:{color};--v:{s['score']}"><div class="l">BLAST RADIUS SCORE</div>
<div class="ring"><div>{s['score']}</div></div><div class="band">{_e(s['band'])} exposure</div>
<div class="l">0-100, higher is worse</div></div>
<div><div class="tiles">{tile_html}</div>
<p><b>{s['findings']}</b> findings across <b>{s['affected']}</b> of {s['entities']} identities ({_e(srcs)}).</p>
<b>Key takeaways</b><ul class="take">{take}</ul></div></div>"""


def _top10(r: AuditResult, ranked: list[EntityRisk]) -> str:
    rows = []
    for i, er in enumerate(ranked[:10], 1):
        e, lead = er.entity, er.findings[0]
        owner = _e(e.owner) if e.owner else '<span style="color:var(--high);font-weight:600">no owner</span>'
        rows.append(f"""<tr><td class="num">{i}</td><td><span class="badge src">{_e(SOURCE_LABEL.get(e.source))}</span></td>
<td><b>{_e(e.name)}</b><div class="sub">{_e(e.type.value.replace('_', ' '))} &middot; {_e(e.role.replace('_', ' '))}
&middot; {owner}</div></td><td><span class="score">{er.score}</span> {_badge(er.worst)}
<div class="sub">{len(er.findings)} finding(s)</div></td>
<td><b>{_e(lead.rule_id)}</b> {_e(lead.rule_title)}<div class="sub">&ldquo;{_e(lead.clause)}&rdquo;</div></td></tr>""")
    if not rows:
        return "<h2>2. Top 10 highest-risk AI agents &amp; machine identities</h2><p>No findings.</p>"
    return f"""<h2>2. Top 10 highest-risk AI agents &amp; machine identities</h2>
<table><thead><tr><th>#</th><th>Source</th><th>Identity</th><th>Risk</th><th>Violated policy clause</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
<p class="note">Risk = worst finding (critical 70, high 45, medium 20, low 5) + 6 per additional finding (up to +24),
x privilege factor (admin 1.0, write 0.9, read 0.8).</p>"""


def _violations(r: AuditResult) -> str:
    groups: dict[str, list[AuditFinding]] = defaultdict(list)
    for f in r.findings:
        groups[f.rule_id].append(f)
    order = sorted(groups, key=lambda k: (-max(f.severity.rank for f in groups[k]), groups[k][0].clause_origin != "written_policy", k))
    parts = ['<h2 class="pb">3. Policy vs. reality: detailed violations</h2>',
             '<p class="note">Grouped by the policy rule violated. <span class="badge wp">WRITTEN POLICY</span> '
             'clauses come from your policy document; <span class="badge bl">BASELINE</span> rules are the '
             'Vector Access Group NHI baseline applied to every engagement.</p>']
    for rid in order:
        fs = sorted(groups[rid], key=lambda f: (-f.severity.rank, f.entity_name.lower()))
        f0 = fs[0]
        origin = '<span class="badge wp">WRITTEN POLICY</span>' if f0.clause_origin == "written_policy" else \
            '<span class="badge bl">BASELINE</span>'
        cnt = Counter(f.severity for f in fs)
        sev_s = " ".join(f"{_badge(s)} {cnt[s]}" for s in SEVS if cnt.get(s))
        shared = len({(f.remediation_action, f.remediation) for f in fs}) == 1
        rows = []
        for f in fs:
            ev = "".join(f"<li>{_e(x)}</li>" for x in f.evidence)
            also = f'<div class="sub">Also violates: {_e(", ".join(f.also_violates))}</div>' if f.also_violates else ""
            fix = "" if shared else \
                f'<td><div class="fix"><b>{_e(ACTION_LABEL[f.remediation_action])}:</b> {_e(f.remediation)}</div></td>'
            rows.append(f"""<tr><td class="num id">{_e(f.id)}</td><td class="who"><b>{_e(f.entity_name)}</b>
<div class="sub">{_e(SOURCE_LABEL.get(f.source))} &middot; {_e(f.entity_type.value.replace('_', ' '))}</div></td>
<td>{_badge(f.severity)}</td><td><ul class="ev">{ev}</ul>{also}</td>{fix}</tr>""")
        head_fix = f'<div class="fix" style="margin-top:8px"><b>{_e(ACTION_LABEL[f0.remediation_action])}:</b> ' \
                   f'{_e(f0.remediation)}</div>' if shared else ""
        fix_th = "" if shared else "<th>Remediation</th>"
        parts.append(f"""<section class="rule"><header><div class="t">{_e(rid)} &middot; {_e(f0.rule_title)} {origin}</div>
<div class="sub">{len(fs)} identit{'y' if len(fs) == 1 else 'ies'} &middot; {sev_s}</div>
<blockquote>{_e(f0.clause)}</blockquote>{head_fix}</header><div class="body"><table>
<thead><tr><th>ID</th><th>Identity</th><th>Severity</th><th>Evidence</th>{fix_th}</tr></thead>
<tbody>{''.join(rows)}</tbody></table></div></section>""")
    if not r.findings:
        parts.append("<p>No violations found.</p>")
    return "".join(parts)


def _plan(r: AuditResult) -> str:
    parts = ['<h2 class="pb">4. 30-day remediation plan</h2>',
             '<p class="note">Every finding appears exactly once, in the earliest week it belongs to. Owners are the '
             'recorded owner where one exists; otherwise the platform owner for that source must assign one.</p>']
    for label, goal, groups in plan(r):
        if not groups:
            continue
        acts = []
        for action, fs in groups:
            items = ", ".join(f"{_e(f.entity_name)} <span class=\"sub\">({_e(f.id)})</span>" for f in fs[:12])
            more = f" and {len(fs) - 12} more" if len(fs) > 12 else ""
            acts.append(f'<div class="act"><b>{_e(ACTION_LABEL[action])}</b> {len(fs)}: {items}{more}</div>')
        parts.append(f'<div class="week"><h3>{_e(label)}</h3><div class="goal">{_e(goal)}</div>{"".join(acts)}</div>')
    parts.append("""<div class="week"><h3>Day 30: verify</h3><div class="goal">Re-run <code>raivana scan</code> and
<code>raivana audit</code> with the same policy and compare finding counts; open items carry into the next cycle with a
named owner and due date.</div></div>""")
    return "".join(parts)


PROOF_TITLE = "5. Policy-to-code &amp; conflict verification"
KIND_LABEL = {"conflict": "Conflict", "redundant": "Redundant rule", "unreachable": "Unreachable rule",
              "unsatisfiable": "Impossible rule", "broad": "Over-broad rule", "overlap": "Overlap",
              "exception": "Intended exception"}


def _verify_line(v: dict) -> tuple[str, str, bool | None]:
    """(engine label, outcome text, ok) for one differential verification run."""
    label = {"cedar": "Cedar (official cedarpy engine)", "rego": "Rego (Open Policy Agent)"}.get(v["engine"], v["engine"])
    if not v["available"] or v.get("skipped_reason"):
        return label, f"not run: {v.get('skipped_reason') or 'engine unavailable'}", None
    if v.get("error"):
        return label, f"engine error: {v['error']}", False
    bad = len(v.get("mismatches") or [])
    if bad:
        return label, f"{bad} of {v['checked']} decisions differ from the reference decision point", False
    return label, f"{v['checked']} of {v['checked']} decisions identical to the reference decision point", True


def _proof(p: dict | None) -> str:
    if not p:
        return ""
    rules = "".join(f"""<tr><td>&ldquo;{_e(r['source'])}&rdquo;</td><td class="id"><b>{_e(r['id'])}</b></td>
<td><span class="badge {'high' if r['effect'] == 'Deny' else 'low'}">{_e(r['effect'].upper())}</span></td>
<td class="sub">{_e(r['summary'])}</td></tr>""" for r in p["rules"])
    ex = p.get("example")
    code = "" if not ex else f"""<h3>Step 1 (detail): one clause, three forms</h3>
<p class="note">Rule <b>{_e(ex['rule'])}</b>, &ldquo;{_e(ex['source'])}&rdquo;, as Raivana's intermediate
representation and the Cedar and Rego compiled from it. The IR is the single source of truth; every engine format is
generated from it, so they cannot drift apart.</p>
<div class="code3"><div><div class="l">Raivana IR</div><pre>{_e(ex['ir'])}</pre></div>
<div><div class="l">Cedar</div><pre>{_e(ex['cedar'])}</pre></div>
<div><div class="l">Rego (OPA)</div><pre>{_e(ex['rego'])}</pre></div></div>"""
    found = []
    for f in p["findings"]:
        wit = f'<div class="sub" style="margin-top:4px">Concrete request that triggers it:</div><pre>'               f'{_e(json.dumps(f["witness"]))}</pre>' if f.get("witness") else ""
        found.append(f"""<tr><td><b>{_e(KIND_LABEL.get(f['kind'], f['kind']))}</b>
<div class="sub">{_e(', '.join(f['rules']))}</div></td><td>{_e(f['message'])}{wit}</td></tr>""")
    issues = "".join(f"<li>{_e(i.get('rule') or '')} {_e(i['message'])}</li>" for i in p.get("issues", []))
    found_html = f"""<table><thead><tr><th>Finding</th><th>Detail</th></tr></thead><tbody>{''.join(found)}</tbody>
</table>""" if found else '<p class="ok">No conflicts, redundancies or impossible rules.</p>'
    ver = "".join(f"""<tr><td><b>{_e(lab)}</b></td><td class="{'ok' if ok else 'bad' if ok is False else 'sub'}">
{_e(txt)}</td></tr>""" for lab, txt, ok in map(_verify_line, p["verification"]))
    files = p.get("files") or {}
    src = _e(files.get("json", f"{p['policy_id']}.raivana.json"))
    return f"""<h2 class="pb">{PROOF_TITLE} <span class="badge syn">SYNTHETIC DEMO</span></h2>
<div class="callout"><b>Demonstration only.</b> The access standard below is a short synthetic excerpt written to show
how Raivana checks rules. It is separate from the inventory findings in sections 1-4, and two problems were placed in it
on purpose. Everything else in this section (rules, code, conflicts, example requests, verification counts) is
real output from Raivana's engines.</div>
<p>Sections 1-4 show <i>what is exposed</i>. This section shows <i>how the rules are checked</i>: written clauses
compile into a formal intermediate representation (IR) and engine code, the rule set is analyzed for conflicts and dead
rules, and the generated code is tested against Raivana's reference decision point. Translation used the
deterministic <b>{_e(p['engine'])}</b> engine: no LLM, and the policy text never left the machine.</p>
<h3>Step 1: plain-English clauses to formal rules</h3>
<p class="note">Combining algorithm <b>{_e(p['combining'])}</b>, default <b>{_e(p['default_effect'] or 'none')}</b>.</p>
<table><thead><tr><th>Written clause</th><th>Rule</th><th>Effect</th><th>Compiled meaning</th></tr></thead>
<tbody>{rules}</tbody></table>{code}
<h3>Step 2: conflict &amp; redundancy analysis (<code>raivana check</code>)</h3>
{found_html}{f'<ul class="take">{issues}</ul>' if issues else ''}
<h3>Step 3: differential engine verification (<code>raivana verify</code>)</h3>
<p class="note">{p['requests']} generated requests (seed {p['seed']}), each decided by Raivana's reference decision
point and by the real target engine running the generated code.</p>
<table><thead><tr><th>Engine</th><th>Result</th></tr></thead><tbody>{ver}</tbody></table>
<p class="note">Reproduce: <code>raivana check policy_code/{src}</code> and <code>raivana verify policy_code/{src}</code>
in the demo output folder.</p>"""


def _appendix(r: AuditResult) -> str:
    rows = "".join(f"""<tr><td class="num">{_e(c.id)}</td><td>{_e(c.text)}</td><td>{_e(c.status.replace('_', ' '))}</td>
<td class="sub">{_e('; '.join(c.checks))}{('<br>' if c.checks and c.note else '') + _e(c.note)}</td></tr>"""
                   for c in r.clauses)
    clause_block = f"""<h3>A. Written policy coverage</h3><p class="note">Each statement in
{_e(r.policy_file or 'the written policy')} and how it was enforced: <b>checked</b> = mapped to an automated hygiene
check, <b>access rule</b> = translated by Raivana into an access rule and evaluated against every grant, <b>not
checkable</b> = needs manual review.</p><table><thead><tr><th>#</th><th>Clause</th><th>Status</th><th>Enforced as</th>
</tr></thead><tbody>{rows}</tbody></table>""" if r.clauses else \
        "<h3>A. Written policy coverage</h3><p class=\"note\">No written policy supplied: baseline rules only.</p>"
    nc = [c for c in r.clauses if c.status == "not_checkable"]
    warn = f'<div class="callout">{len(nc)} policy statement(s) could not be checked automatically and need manual ' \
           f'review (listed above).</div>' if nc else ""
    coll = "".join(f"<tr><td>{_e(SOURCE_LABEL.get(c.collector, c.collector))}</td><td>{_e(c.status)}</td>"
                   f"<td>{c.entities}</td><td class=\"sub\">{_e(c.detail)}</td></tr>" for c in r.collectors)
    return f"""<h2 class="pb">Appendix</h2>{clause_block}{warn}
<h3>B. Discovery scope</h3><table><thead><tr><th>Collector</th><th>Status</th><th>Identities</th><th>Notes</th></tr>
</thead><tbody>{coll or '<tr><td colspan="4">No collector metadata recorded.</td></tr>'}</tbody></table>
<h3>C. Method</h3><ul class="take">
<li>Discovery ran on the client's own machine using read-only API calls (List/Get only) and local config file reads.
Secret values were detected and removed before the inventory was written; only metadata (type, location, length,
keyed fingerprint) left the machine.</li>
<li>Hygiene rules (ownership, rotation, expiry, plaintext secrets, pinning, write scope) are evaluated directly on the
inventory. Access clauses are translated by Raivana into access rules and every grant each identity holds is
evaluated against them by the reference decision point.</li>
<li>Blast radius score = 100 x (0.6 x sqrt(mean exposure) + 0.4 x max exposure) over all discovered identities, where
exposure is the worst finding severity (critical 1.0, high 0.5, medium 0.2, low 0.05, none 0) x privilege factor
(admin 1.0, write 0.7, read 0.4). The mean term measures how widespread the problems are; the max term keeps a single
critical identity from being averaged away. Bands: 0-24 Low, 25-49 Moderate, 50-74 High, 75-100 Severe.</li>
<li>Findings reflect configuration at the time of the scan ({_e(_date(r.inventory_generated_at))}). Automated analysis
supports, and does not replace, review by the identity owners.</li></ul>"""


def _date(d: object) -> str:
    return d.strftime("%B %d, %Y").replace(" 0", " ") if hasattr(d, "strftime") else "n/a"  # type: ignore[union-attr]


def render_html(r: AuditResult, prepared_for: str | None = None, proof: dict | None = None) -> str:
    s = summary(r)
    ranked = rank_entities(r)
    org = prepared_for or r.organization or "Client"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="generator" content="{_e(r.generator)}"><title>{_e(org)} - AI Agent &amp; NHI Access Audit</title>
<style>{CSS}</style></head><body><main>
<div class="brandbar"><b>{BRAND}</b><span>AI Agent &amp; Non-Human Identity Access Audit</span></div>
<div class="cover"><div class="eyebrow">AI Agent &amp; NHI Access Audit</div>
<h1>{_e(org)}: machine identity access review</h1>
<div class="meta"><span>Prepared for <b>{_e(org)}</b></span><span>Prepared by <b>{BRAND}</b></span>
<span>Report date <b>{_e(_date(r.generated_at))}</b></span><span>Inventory captured <b>{_e(_date(r.inventory_generated_at))}</b></span>
<span>Policy <b>{_e(r.policy_file or 'baseline only')}</b></span></div>
<div class="conf" style="margin-top:8px">Confidential: prepared for {_e(org)}</div></div>
{_exec(r, s)}{_top10(r, ranked)}{_violations(r)}{_plan(r)}{_proof(proof)}{_appendix(r)}
<footer><span>Prepared by {BRAND} &middot; {BRAND_URL.removeprefix('https://')}</span>
<span>Generated by {_e(r.generator)} from audit_findings.json. Reproducible with <code>raivana report</code>.</span></footer>
</main></body></html>
"""


# =========================================================================== Markdown
def _md(v: object) -> str:
    return str(v or "").replace("|", "\\|").replace("\n", " ")


def _proof_md(p: dict | None) -> list[str]:
    if not p:
        return []
    out = ["## 5. Policy-to-code & conflict verification (SYNTHETIC DEMO)", "",
           "> **Demonstration only.** The access standard below is a short synthetic excerpt written to show how "
           "Raivana checks rules. It is separate from the inventory findings in sections 1-4, and two problems were "
           "placed in it on purpose. Everything else here is real output from Raivana's engines.", "",
           f"Translated by the deterministic `{p['engine']}` engine (no LLM; the policy text never left the machine). "
           f"Combining `{p['combining']}`, default `{p['default_effect'] or 'none'}`.", "",
           "### Step 1: plain-English clauses to formal rules", "",
           "| Written clause | Rule | Effect | Compiled meaning |", "|---|---|---|---|",
           *(f"| {_md(r['source'])} | {r['id']} | {r['effect']} | {_md(r['summary'])} |" for r in p["rules"]), ""]
    ex = p.get("example")
    if ex:
        out += [f"Rule `{ex['rule']}` as Raivana IR, Cedar and Rego:", "", "```json", ex["ir"], "```", "",
                "```cedar", ex["cedar"], "```", "", "```rego", ex["rego"], "```", ""]
    out += ["### Step 2: conflict & redundancy analysis (`raivana check`)", ""]
    for f in p["findings"]:
        out.append(f"- **{KIND_LABEL.get(f['kind'], f['kind'])}** ({', '.join(f['rules'])}): {f['message']}")
        if f.get("witness"):
            out.append(f"  - Concrete request that triggers it: `{json.dumps(f['witness'])}`")
    if not p["findings"]:
        out.append("- No conflicts, redundancies or impossible rules.")
    out += ["", f"### Step 3: differential engine verification (`raivana verify`, {p['requests']} requests, "
                f"seed {p['seed']})", ""]
    out += [f"- **{lab}:** {txt}" for lab, txt, _ in map(_verify_line, p["verification"])]
    return [*out, ""]


def render_markdown(r: AuditResult, prepared_for: str | None = None, proof: dict | None = None) -> str:
    s = summary(r)
    org = prepared_for or r.organization or "Client"
    c = s["counts"]
    out = [f"# {org}: AI Agent & Non-Human Identity Access Audit", "",
           f"Prepared by **{BRAND}** for **{org}** - report date {_date(r.generated_at)}, inventory captured "
           f"{_date(r.inventory_generated_at)}, policy `{r.policy_file or 'baseline only'}`.", "",
           "## 1. Executive summary", "",
           f"**Blast radius score: {s['score']}/100 ({s['band']} exposure)**", "",
           "| Metric | Value |", "|---|---|",
           f"| Non-human identities discovered | {s['entities']} |",
           f"| AI agents / MCP servers | {s['ai_agents']} |",
           f"| Unowned | {s['unowned_pct']}% ({s['unowned']} of {s['owned_scope']}) |",
           f"| Configs with plaintext secrets | {s['plaintext']} |",
           *(f"| {sev.value.title()} findings | {c[sev.value]} |" for sev in SEVS), "",
           "**Key takeaways**", "", *(f"- {t}" for t in takeaways(r, s)), "",
           "## 2. Top 10 highest-risk AI agents & machine identities", "",
           "| # | Source | Identity | Risk | Violated policy clause |", "|---|---|---|---|---|"]
    for i, er in enumerate(rank_entities(r)[:10], 1):
        f0 = er.findings[0]
        out.append(f"| {i} | {SOURCE_LABEL.get(er.entity.source)} | {_md(er.entity.name)} "
                   f"({er.entity.type.value}, owner: {_md(er.entity.owner or 'none')}) | {er.score} {er.worst.value} | "
                   f"{f0.rule_id} {_md(f0.rule_title)}: \"{_md(f0.clause)}\" |")
    out += ["", "## 3. Policy vs. reality: detailed violations", ""]
    groups: dict[str, list[AuditFinding]] = defaultdict(list)
    for f in r.findings:
        groups[f.rule_id].append(f)
    for rid in sorted(groups, key=lambda k: (-max(f.severity.rank for f in groups[k]), k)):
        fs = groups[rid]
        out += [f"### {rid} - {fs[0].rule_title} ({'written policy' if fs[0].clause_origin == 'written_policy' else 'baseline'})",
                "", f"> {fs[0].clause}", ""]
        for f in sorted(fs, key=lambda f: -f.severity.rank):
            out.append(f"- **{f.id} {f.severity.value} - {f.entity_name}** ({SOURCE_LABEL.get(f.source)})")
            out += [f"  - {x}" for x in f.evidence]
            out.append(f"  - *{ACTION_LABEL[f.remediation_action]}:* {f.remediation}")
        out.append("")
    out += ["## 4. 30-day remediation plan", ""]
    for label, goal, groups_ in plan(r):
        if not groups_:
            continue
        out += [f"### {label}: {goal}", ""]
        for action, fs in groups_:
            out.append(f"- **{ACTION_LABEL[action]}** ({len(fs)}): " + ", ".join(f"{f.entity_name} ({f.id})" for f in fs))
        out.append("")
    out += _proof_md(proof)
    if r.clauses:
        out += ["## Appendix: written policy coverage", "", "| # | Clause | Status | Enforced as |", "|---|---|---|---|"]
        out += [f"| {c.id} | {_md(c.text)} | {c.status.replace('_', ' ')} | {_md('; '.join(c.checks) or c.note)} |"
                for c in r.clauses]
    out += ["", "---", f"Prepared by {BRAND} ({BRAND_URL}). Generated by {r.generator}."]
    return "\n".join(out) + "\n"
