"""Messy-policy stress test: offline vs hybrid.

    python benchmarks/messy/run.py                 # offline run + hybrid routing dry run (no API key)
    python benchmarks/messy/run.py --live          # also run hybrid and claude engines for real
    python benchmarks/messy/run.py --write         # write RESULTS.md and results.json next to this file

The offline numbers are measured. Without --live, the hybrid numbers are a *dry run*: a recording
client captures exactly which sentences hybrid mode would send to Claude and the size of the request;
tokens are estimated at ~4 characters per token and priced at Claude Sonnet 5.5 list prices. With
--live and credentials (`raivana doctor`), hybrid and claude results are measured from real calls.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import yaml

from raivana import PolicyComposer, evaluate
from raivana.engines.llm import PRICES, llm_available
from raivana.explain import describe_rule
from raivana.ir import Policy

HERE = Path(__file__).resolve().parent
CHARS_PER_TOKEN = 4.0
SONNET = "claude-sonnet-5-5"


def load_cases(path: Path = HERE / "cases.yaml") -> list[dict[str, Any]]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))["cases"]


def _request(c: dict[str, Any]) -> dict[str, Any]:
    return {"subject": c.get("s", {}), "action": c["a"], "resource": c.get("r", {}), "environment": c.get("e", {})}


def grade(policy: Policy, checks: list[dict[str, Any]]) -> dict[str, Any]:
    rows = []
    for chk in checks:
        d = evaluate(policy, _request(chk))
        rows.append({"request": _request(chk), "expect_allow": bool(chk["allow"]), "decision": d.decision,
                     "ok": (d.decision == "Permit") == bool(chk["allow"]), "rules": d.determining_rules})
    pos = [r for r in rows if r["expect_allow"]]
    neg = [r for r in rows if not r["expect_allow"]]
    return {"checks": rows, "passed": sum(r["ok"] for r in rows), "total": len(rows),
            "permit_passed": sum(r["ok"] for r in pos), "permit_total": len(pos),
            "deny_passed": sum(r["ok"] for r in neg), "deny_total": len(neg)}


class _Recorder:
    """Stands in for the Anthropic client: records each request, returns no translation."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.messages = self
        self.beta = SimpleNamespace(messages=self)

    def parse(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        usage = SimpleNamespace(input_tokens=0, output_tokens=0, cache_read_input_tokens=0,
                                cache_creation_input_tokens=0)
        return SimpleNamespace(parsed_output=None, usage=usage, stop_reason="end_turn", model=kwargs["model"])


def hybrid_dry_run(text: str) -> dict[str, Any]:
    rec = _Recorder()
    comp = PolicyComposer(engine="hybrid", llm_client=rec, learn=False)
    comp.router.escalate = False
    comp.translate(text)
    if not rec.calls:
        return {"requests": 0, "sentences_sent": [], "est_input_tokens": 0, "est_system_tokens": 0,
                "est_user_tokens": 0, "est_output_tokens": 0, "est_cost_cold_usd": 0.0, "est_cost_warm_usd": 0.0}
    call = rec.calls[0]
    system_chars = sum(len(b["text"]) for b in call["system"])
    user = call["messages"][0]["content"]
    sent = [ln.split("] ", 1)[1] for ln in user.splitlines() if ln.startswith("[")]
    sys_t, user_t = system_chars / CHARS_PER_TOKEN, len(user) / CHARS_PER_TOKEN
    out_t = 180 * len(sent)  # typical structured-IR output per sentence observed in the main eval
    pi, po, pr, pw = PRICES[SONNET]
    cold = (sys_t * pw + user_t * pi + out_t * po) / 1e6   # first document: system prompt written to cache
    warm = (sys_t * pr + user_t * pi + out_t * po) / 1e6   # later documents within the cache TTL
    return {"requests": len(rec.calls), "sentences_sent": sent, "est_system_tokens": round(sys_t),
            "est_user_tokens": round(user_t), "est_input_tokens": round(sys_t + user_t),
            "est_output_tokens": out_t, "est_cost_cold_usd": round(cold, 4), "est_cost_warm_usd": round(warm, 4)}


def run_case(case: dict[str, Any], live: bool = False) -> dict[str, Any]:
    comp = PolicyComposer(engine="rules", learn=False)
    res = comp.translate(case["text"], policy_id=case["id"])
    out: dict[str, Any] = {
        "id": case["id"], "style": case.get("style", ""), "untestable": case.get("untestable", []),
        "offline": {
            **grade(res.policy, case["checks"]),
            "sentences": [{"index": s.index, "text": s.text, "status": s.status, "template": s.template,
                           "confidence": s.confidence, "notes": s.notes, "rules": s.rule_ids}
                          for s in res.sentences],
            "rules": [{"id": r.id, "effect": r.effect.value, "summary": describe_rule(r)} for r in res.policy.rules],
            "learned": [x.get("value") for x in res.learned],
        },
        "empty_policy_baseline": grade(Policy(id="empty"), case["checks"]),
        "hybrid_dry_run": hybrid_dry_run(case["text"]),
    }
    sent = set(out["hybrid_dry_run"]["sentences_sent"])
    out["hybrid_dry_run"]["kept_offline"] = [
        {"index": x["index"], "text": x["text"], "confidence": x["confidence"], "rules": x["rules"]}
        for x in out["offline"]["sentences"] if x["status"] == "translated" and x["text"] not in sent]
    if live:
        for engine in ("hybrid", "claude"):
            r = PolicyComposer(engine=engine, learn=False).translate(case["text"], policy_id=case["id"])
            out[engine] = {**grade(r.policy, case["checks"]), "cost_usd": r.cost_usd,
                           "usage": [u.to_dict() for u in r.usage],
                           "errors": [i.message for i in r.issues if i.message.startswith("Claude engine")]}
    return out


def run(live: bool = False) -> dict[str, Any]:
    cases = [run_case(c, live) for c in load_cases()]

    def total(key: str, field: str) -> int:
        return sum(c[key][field] for c in cases if key in c)

    summary: dict[str, Any] = {}
    for key in ("offline", "empty_policy_baseline", "hybrid", "claude"):
        if all(key in c for c in cases):
            summary[key] = {f: total(key, f) for f in ("passed", "total", "permit_passed", "permit_total",
                                                       "deny_passed", "deny_total")}
            summary[key]["policies_fully_correct"] = sum(c[key]["passed"] == c[key]["total"] for c in cases)
    sents = [s for c in cases for s in c["offline"]["sentences"]]
    summary["offline_sentences"] = {k: sum(s["status"] == k for s in sents)
                                    for k in ("translated", "unresolved", "not-a-rule", "meta")}
    summary["hybrid_dry_run"] = {
        "sentences_sent": sum(len(c["hybrid_dry_run"]["sentences_sent"]) for c in cases),
        "sentences_total": len(sents),
        "est_cost_cold_usd": round(sum(c["hybrid_dry_run"]["est_cost_cold_usd"] for c in cases), 4),
        "est_cost_warm_usd": round(sum(c["hybrid_dry_run"]["est_cost_warm_usd"] for c in cases), 4),
        "est_system_tokens": max((c["hybrid_dry_run"]["est_system_tokens"] for c in cases), default=0)}
    return {"live": live, "summary": summary, "cases": cases}


def _pct(a: int, b: int) -> str:
    return f"{a}/{b} ({a / b:.0%})" if b else "-"


def to_markdown(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    o, e, h = s["offline"], s["empty_policy_baseline"], s["hybrid_dry_run"]
    lines = ["# Messy-policy stress test: results", "",
             "Generated by `python benchmarks/messy/run.py --write`. Offline numbers are measured. "
             + ("Hybrid and Claude numbers are measured from live API calls."
                if rep["live"] else "Hybrid numbers are a **dry run** (routing measured, tokens and cost "
                                    "estimated); no API key was used."), "",
             "## Decision accuracy", "",
             "| Engine | Policies fully correct | All checks | Must-permit checks | Must-deny checks |",
             "|---|---|---|---|---|",
             f"| offline (`rules`) | {o['policies_fully_correct']}/{len(rep['cases'])} | {_pct(o['passed'], o['total'])} "
             f"| {_pct(o['permit_passed'], o['permit_total'])} | {_pct(o['deny_passed'], o['deny_total'])} |",
             f"| empty policy (baseline) | {e['policies_fully_correct']}/{len(rep['cases'])} | "
             f"{_pct(e['passed'], e['total'])} | {_pct(e['permit_passed'], e['permit_total'])} | "
             f"{_pct(e['deny_passed'], e['deny_total'])} |"]
    for key in ("hybrid", "claude"):
        if key in s:
            k = s[key]
            lines.append(f"| {key} (live) | {k['policies_fully_correct']}/{len(rep['cases'])} | "
                         f"{_pct(k['passed'], k['total'])} | {_pct(k['permit_passed'], k['permit_total'])} | "
                         f"{_pct(k['deny_passed'], k['deny_total'])} |")
    st = s["offline_sentences"]
    lines += ["", "An empty policy already \"passes\" every must-deny check (nothing is permitted), so the "
                  "must-permit column is the honest measure of how much policy was actually captured.", "",
              "## Offline statement handling", "",
              f"{st['translated']} translated, {st['unresolved']} unresolved, {st['not-a-rule']} classified as "
              f"not a rule, {st['meta']} meta (defaults/combining).", "",
              "## Hybrid routing and cost", "",
              f"Hybrid mode would send **{h['sentences_sent']} of {h['sentences_total']}** sentences to Claude "
              f"in one request per document. Estimated cached system prompt: ~{h['est_system_tokens']} tokens. "
              f"Estimated cost for all five documents at Sonnet 5.5 list price: **${h['est_cost_cold_usd']:.3f}** "
              f"with a cold cache, **${h['est_cost_warm_usd']:.3f}** when the system prompt is already cached.",
              ""]
    if "hybrid" in s:
        live_cost = sum(c["hybrid"]["cost_usd"] for c in rep["cases"])
        lines += [f"Measured hybrid cost for the five documents: **${live_cost:.4f}**.", ""]
    lines += ["## Per policy", ""]
    for c in rep["cases"]:
        off = c["offline"]
        lines += [f"### {c['id']} ({c['style']})", "",
                  f"Offline: {off['passed']}/{off['total']} checks "
                  f"(permit {off['permit_passed']}/{off['permit_total']}, deny {off['deny_passed']}/{off['deny_total']}); "
                  f"hybrid would send {len(c['hybrid_dry_run']['sentences_sent'])} sentence(s) to Claude."
                  + (f" Live hybrid: {c['hybrid']['passed']}/{c['hybrid']['total']}." if "hybrid" in c else ""), "",
                  "| # | Statement (excerpt) | Offline status | Rules |", "|---|---|---|---|"]
        for snt in off["sentences"]:
            txt = snt["text"] if len(snt["text"]) <= 90 else snt["text"][:87] + "..."
            tag = snt["status"] + (f" ({snt['template']}, {snt['confidence']:.2f})" if snt["template"] else "")
            lines.append(f"| {snt['index']} | {txt} | {tag} | {', '.join(snt['rules'])} |")
        fails = [r for r in off["checks"] if not r["ok"]]
        if fails:
            lines += ["", "Failed offline checks:", ""]
            for r in fails:
                q = r["request"]
                lines.append(f"- `{json.dumps({k: v for k, v in q.items() if v})}` -> {r['decision']}, "
                             f"expected {'Permit' if r['expect_allow'] else 'not Permit'}")
        kept = c["hybrid_dry_run"]["kept_offline"]
        if kept:
            lines += ["", "Kept on the offline translation in hybrid mode (confidence >= 0.85, not sent to Claude): "
                      + "; ".join(f"#{k['index']} ({k['confidence']:.2f}, {', '.join(k['rules'])})" for k in kept) + "."]
        if off["learned"]:
            lines += ["", f"Vocabulary guessed by the offline engine: {', '.join(map(str, off['learned']))}."]
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--live", action="store_true", help="also run hybrid and claude engines (needs credentials)")
    ap.add_argument("--write", action="store_true", help="write RESULTS.md and results.json")
    args = ap.parse_args()
    if args.live and not llm_available():
        sys.exit("--live needs a configured Claude provider (run `raivana doctor`).")
    rep = run(args.live)
    md = to_markdown(rep)
    if args.write:
        (HERE / "results.json").write_text(json.dumps(rep, indent=2, default=str) + "\n", encoding="utf-8")
        (HERE / "RESULTS.md").write_text(md + "\n", encoding="utf-8")
    print(md)


if __name__ == "__main__":
    main()
