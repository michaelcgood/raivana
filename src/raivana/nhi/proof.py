"""Policy-to-code & conflict verification for the demo audit report.

Compiles a short written access standard with the deterministic rules engine (no LLM, nothing leaves the machine)
into Raivana's IR and Cedar/Rego, runs the same conflict analysis as `raivana check`, and differentially verifies the
generated code against the reference decision point like `raivana verify`. Every value in the result comes from
those engine runs; the renderers in report.py add only explanatory text.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

N_REQUESTS = 300
SEED = 7


def _block(text: str, marker: str) -> str:
    """The blank-line-separated block of generated code that contains `marker`."""
    return next((b.strip("\n") for b in text.split("\n\n") if marker in b), "")


def _ir_text(rule: dict[str, Any]) -> str:
    """The rule's IR as JSON, one condition per line so it fits on a report page."""
    lines = [f'  "id": {json.dumps(rule["id"])}, "effect": {json.dumps(rule["effect"])}, '
             f'"actions": {json.dumps(rule["actions"])},']
    cats = [c for c in ("subject", "resource", "environment") if rule.get(c)]
    for i, cat in enumerate(cats):
        conds = ",\n".join(f"    {json.dumps(c)}" for c in rule[cat])
        lines.append(f'  "{cat}": [\n{conds}\n  ]' + ("," if i < len(cats) - 1 else ""))
    return "{\n" + "\n".join(lines) + "\n}"


def build_proof(text: str, policy_id: str, outdir: Path | None = None, n: int = N_REQUESTS, seed: int = SEED) -> dict[str, Any]:
    from ..composer import PolicyComposer
    from ..explain import describe_rule
    from ..verify import verify

    comp = PolicyComposer(engine="rules")
    res = comp.translate(text, policy_id=policy_id, formats=["json", "cedar", "rego"])
    pol = res.policy
    findings = [f.to_dict() for f in res.findings]
    shown = next((f["rules"] for f in findings if f["kind"] == "conflict"), [pol.rules[0].id] if pol.rules else [])
    deny = next((r for r in pol.rules if r.id in shown and r.effect.value == "Deny"), None) or \
        next((r for r in pol.rules if r.id in shown), None)
    files: dict[str, str] = {}
    if outdir is not None:
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "policy.txt").write_text(text, encoding="utf-8")
        files["source"] = "policy.txt"
        for fmt, art in res.artifacts.items():
            (outdir / art.filename).write_text(art.content, encoding="utf-8")
            files[fmt] = art.filename
    return {
        "synthetic": True,
        "policy_id": pol.id,
        "engine": res.engine,
        "combining": pol.combining.value,
        "default_effect": pol.default_effect.value if pol.default_effect else None,
        "rules": [{"id": r.id, "effect": r.effect.value, "summary": describe_rule(r), "source": r.source_text}
                  for r in pol.rules],
        "issues": [i.to_dict() for i in res.issues],
        "findings": findings,
        "example": None if deny is None else {
            "rule": deny.id, "source": deny.source_text,
            "ir": _ir_text(deny.model_dump(mode="json")),
            "cedar": _block(res.artifacts["cedar"].content, f'@id("{deny.id}")'),
            "rego": _block(res.artifacts["rego"].content, f"\n{deny.id} if {{"),
        },
        "verification": [rep.to_dict() for rep in verify(pol, n, seed)],
        "requests": n,
        "seed": seed,
        "files": files,
    }
