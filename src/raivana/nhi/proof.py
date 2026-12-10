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


# =========================================================================== remediation guardrails (per finding)
# For every high/critical audit finding, a plain-English guardrail that would have blocked it is compiled by the
# deterministic rules engine into IR, Cedar and Rego, analyzed for conflicts and redundancy, and then evaluated on a
# request from the very identity the finding is about, by Raivana's reference decision point and by the real
# Cedar and OPA engines when installed. Guardrails are deny rules meant to be layered on existing access, so
# evaluation adds an allow-all baseline rule: every forbid then has an observable effect.

GUARDRAIL_SEVERITIES = ("CRITICAL", "HIGH")
NEVER_EXPIRES_DAYS = 36500
BASELINE_RULE = "baseline_allow"
ROLE_NOUN = {"ai_agent": "AI agents", "service_account": "Service accounts", "integration": "Integrations",
             "human_proxy": "Non-human identities"}
TYPE_ADJ = {"mcp_server": "MCP-hosted", "deploy_key": "Deploy-key"}


def remediation_dictionary_path() -> str:
    from importlib import resources

    return str(resources.files("raivana") / "data" / "nhi" / "remediation-dictionary.yaml")


def _days_between(a: Any, b: Any) -> int | None:
    return None if a is None else (b - a).days


def subject_attributes(e: Any, as_of: Any) -> dict[str, Any]:
    """Facts about an identity, derived from the inventory with the same rules the audit checks use."""
    from .baseline import EXPIRABLE

    active = [c for c in e.credentials if c.status == "active" and c.kind != "public_key"]
    ages = [d for c in active if c.kind != "certificate" and (d := _days_between(c.created_at, as_of)) is not None]
    idle = []
    for c in active:
        if c.last_used is None and e.source == "aws" and (d := _days_between(c.created_at, as_of)) is not None:
            idle.append(d)  # never used: idle since creation
        elif (d := _days_between(c.last_used, as_of)) is not None:
            idle.append(d)
    if not e.credentials and (d := _days_between(e.last_used, as_of)) is not None:
        idle.append(d)
    life = []
    for c in active:
        if c.kind not in EXPIRABLE or c.kind == "access_key" or (c.kind == "api_token" and c.expires_at is not None):
            continue
        life.append(NEVER_EXPIRES_DAYS if c.expires_at is None else
                    (c.expires_at - c.created_at).days if c.created_at else 0)
    owned = bool(e.owner and e.owner.strip() and e.owner.strip().lower() not in ("unknown", "none", "n/a", "tbd"))
    return {"kind": "nhi", "role": e.role, "nhi_type": e.type.value, "owner_status": "owned" if owned else "unowned",
            "credential_age_days": max(ages, default=0), "idle_days": max(idle, default=0),
            "credential_lifetime_days": max(life, default=0),
            "secret_storage": "plaintext" if e.has_plaintext_secret else "managed",
            "package_pinning": "unpinned" if e.metadata.get("pinned") is False else "pinned"}


def guardrail_statement(f: Any, e: Any) -> tuple[str, str, dict[str, Any]] | None:
    """(plain-English guardrail, probe action, probe resource) for a finding, or None if no template applies."""
    roles = ROLE_NOUN.get(e.role, "Non-human identities")
    p = f.check_params or {}
    if f.check == "owner_required":
        return "Unowned non-human identities cannot access anything.", "read", {}
    if f.check == "max_credential_age":
        return (f"Non-human identities with a credential age greater than {int(p.get('days', 90))} cannot access "
                "anything.", "read", {})
    if f.check == "max_idle":
        return (f"Non-human identities with idle days greater than {int(p.get('days', 90))} cannot access anything.",
                "read", {})
    if f.check == "must_expire":
        return (f"Non-human identities with a credential lifetime greater than "
                f"{int(p.get('max_lifetime_days', 365))} cannot access anything.", "read", {})
    if f.check == "no_plaintext_secrets":
        return f"Plaintext-configured {roles.lower() if roles[0] != 'A' else roles} cannot access anything.", \
            "read", {}
    if f.check == "pinned_packages":
        return f"Unpinned {roles if roles.startswith('AI') else roles.lower()} cannot write or execute.", "execute", {}
    if f.check == "least_privilege":
        if any(x.action == "admin" for x in e.permissions):
            return f"{roles} cannot manage anything.", "manage", {}
        return f"{roles} cannot write or delete anything.", "write", {}
    if f.check == "write_scope":
        adj = TYPE_ADJ.get(e.type.value)
        subj = f"{adj} {roles if roles.startswith('AI') else roles.lower()}" if adj else roles
        return f"{subj} cannot write, delete or execute.", "write", {}
    if f.check == "access_rule":
        return f.clause, "write", {"tier": "production"}
    return None


def _candidates(e: Any, probe_action: str, probe_resource: dict[str, Any]) -> list[tuple[str, dict[str, Any], str]]:
    """Requests this identity can make: one per grant it holds, then the template's probe request."""
    from .evaluator import RESOURCE_ALIASES

    out = []
    for p in e.permissions:
        res: dict[str, Any] = {"type": RESOURCE_ALIASES.get(p.resource_type, p.resource_type)}
        tier = p.tier or ("production" if p.wildcard else None)
        if tier:
            res["tier"] = tier
        out.append(("manage" if p.action == "admin" else p.action, res, f"grant {p.scope or p.action}"))
    out.append((probe_action, probe_resource, "probe"))
    return out


def _cedar_reasons(cedar_text: str, n_rules: int, rule_ids: list[str], req: dict[str, Any]) -> tuple[str, list[str]]:
    import cedarpy  # type: ignore[import-not-found]

    entities = [{"uid": {"type": "User", "id": "subject"}, "attrs": req["subject"], "parents": []},
                {"uid": {"type": "Resource", "id": "resource"}, "attrs": req["resource"], "parents": []},
                {"uid": {"type": "Action", "id": req["action"]}, "attrs": {}, "parents": []}]
    res = cedarpy.is_authorized({"principal": 'User::"subject"', "action": f'Action::"{req["action"]}"',
                                 "resource": 'Resource::"resource"', "context": {}}, cedar_text, entities)
    if res.diagnostics.errors:
        raise RuntimeError(f"Cedar evaluation errors: {res.diagnostics.errors}")
    # cedarpy names policies policy0..policyN in text order; the generator emits one statement per rule, in order
    ids = [rule_ids[int(x.removeprefix("policy"))] for x in res.diagnostics.reasons
           if x.startswith("policy") and int(x.removeprefix("policy")) < n_rules]
    return ("Permit" if res.allowed else "Deny"), ids


def _opa_reasons(rego_text: str, reqs: list[dict[str, Any]]) -> list[tuple[str, list[str]]] | str:
    import shutil
    import subprocess
    import tempfile

    opa = shutil.which("opa")
    if not opa:
        return "opa CLI not on PATH"
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "p.rego").write_text(rego_text, encoding="utf-8")
        (Path(td) / "i.json").write_text(json.dumps({"requests": reqs}), encoding="utf-8")
        q = ("[[d, r] | some x in input.requests; d := data.raivana.guardrails.decision with input as x; "
             "r := data.raivana.guardrails.reasons with input as x]")
        proc = subprocess.run([opa, "eval", "-f", "json", "-d", str(Path(td) / "p.rego"), "-i",
                               str(Path(td) / "i.json"), q], capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        return f"engine error: {(proc.stderr or proc.stdout).strip()[:300]}"
    return [(d, sorted(r)) for d, r in json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]]


def build_remediation(result: Any, outdir: Path | None = None, n: int = N_REQUESTS, seed: int = SEED,
                      severities: tuple[str, ...] = GUARDRAIL_SEVERITIES) -> dict[str, Any] | None:
    """Compile guardrails for the result's high/critical findings and verify each blocks its finding.

    Returns None when there are no such findings. Deterministic: no LLM, no network, fixed seed.
    """
    from ..analysis import analyze, evaluate
    from ..composer import PolicyComposer
    from ..explain import describe_rule
    from ..generators import generate
    from ..generators.cedar import CedarGenerator
    from ..generators.rego import RegoGenerator
    from ..ir import CombiningAlgorithm, Effect, Policy, Rule
    from ..verify import verify
    from .frameworks import annotate
    from .policy import _read_only_rewrite, nhi_dictionary_path

    annotate(result)
    ents = {e.id: e for e in result.entities}
    targets = [f for f in result.findings if f.severity.value in severities and f.entity_id in ents]
    if not targets:
        return None
    statements: dict[str, dict[str, Any]] = {}  # statement text -> {probe, findings}
    skipped = []
    for f in targets:
        g = guardrail_statement(f, ents[f.entity_id])
        if g is None:
            skipped.append(f.id)
            continue
        text, act, res = g
        statements.setdefault(text, {"probe": (act, res), "findings": [], "checks": set()})
        statements[text]["findings"].append(f)
        statements[text]["checks"].add(f.check)

    comp = PolicyComposer(engine="rules", learn=False,
                          extra_dictionaries=(nhi_dictionary_path(), remediation_dictionary_path()))
    texts = list(statements)
    tr = comp.translate("\n".join(texts), policy_id="nhi-remediation-guardrails", formats=["json"])
    by_id = {r.id: r for r in tr.policy.rules}
    rules: list[Rule] = []
    stmt_rule: dict[str, str | None] = {}
    for i, s in enumerate(tr.sentences):
        text = texts[i] if i < len(texts) else s.text
        made = _read_only_rewrite([by_id[r] for r in s.rule_ids if r in by_id], s.text.strip())
        deny = [r for r in made if r.effect == Effect.DENY]
        if s.status != "translated" or len(deny) != 1:
            stmt_rule[text] = None
            continue
        rid = f"g{len(rules) + 1}"
        rules.append(deny[0].model_copy(update={"id": rid, "source_text": text}))
        stmt_rule[text] = rid

    policy = Policy(id="nhi-remediation-guardrails", description="Deny guardrails for high/critical NHI findings",
                    combining=CombiningAlgorithm.DENY_OVERRIDES, rules=rules)
    analysis = [x.to_dict() for x in analyze(policy)]
    # a guardrail entirely covered by another one is folded into it: its findings move to the covering rule
    merged: dict[str, str] = {}
    for a in analysis:
        if a["kind"] == "redundant":
            dropped, keeper = a["rules"]
            if dropped not in merged and keeper not in merged:
                merged[dropped] = keeper
    if merged:
        policy = policy.model_copy(update={"rules": [r for r in rules if r.id not in merged]})
        analysis = [x.to_dict() for x in analyze(policy)]
    conflicted = {rid for a in analysis if a["kind"] == "conflict" for rid in a["rules"]}

    eval_policy = policy.model_copy(update={"rules": [*policy.rules, Rule(
        id=BASELINE_RULE, effect=Effect.PERMIT, description="Existing access, modeled as allow-all",
        source_text="(evaluation only) existing access is allowed")]})
    eval_ids = [r.id for r in eval_policy.rules]
    cedar_eval = CedarGenerator().generate(eval_policy)
    rego_eval = RegoGenerator(package="raivana.guardrails").generate(eval_policy)
    try:
        import cedarpy  # noqa: F401

        has_cedar = cedar_eval.count("\n@id(") + cedar_eval.startswith("@id(") == len(eval_ids)
        cedar_note = "" if has_cedar else "generated statements do not map 1:1 to rules"
    except ImportError:
        has_cedar, cedar_note = False, "cedarpy not installed (pip install cedarpy)"

    # one witness per finding: the first request from its own identity that its guardrail denies
    per_finding: list[dict[str, Any]] = []
    for text, info in statements.items():
        rid = stmt_rule.get(text)
        target = merged.get(rid, rid) if rid else None
        for f in info["findings"]:
            e = ents[f.entity_id]
            subj = subject_attributes(e, result.generated_at)
            chosen = None
            for act, res, origin in _candidates(e, *info["probe"]):
                req = {"subject": subj, "action": act, "resource": res, "environment": {}}
                d = evaluate(eval_policy, req)
                if target and d.decision == "Deny" and target in d.determining_rules:
                    chosen = (req, origin, d)
                    break
            if chosen is None:
                act, res = info["probe"]
                req = {"subject": subj, "action": act, "resource": res, "environment": {}}
                chosen = (req, "probe", evaluate(eval_policy, req))
            req, origin, d = chosen
            per_finding.append({"finding": f.id, "entity": f.entity_name, "severity": f.severity.value,
                                "rule_id": f.rule_id, "check": f.check, "statement": text, "guardrail": target,
                                "merged_from": rid if rid in merged else None, "request": req,
                                "request_origin": origin,
                                "engines": {"raivana": {"decision": d.decision, "rules": d.determining_rules}}})
    reqs = [p["request"] for p in per_finding]
    if has_cedar:
        for p in per_finding:
            try:
                dec, why = _cedar_reasons(cedar_eval, len(eval_ids), eval_ids, p["request"])
                p["engines"]["cedar"] = {"decision": dec, "rules": why}
            except Exception as ex:  # noqa: BLE001 - report any engine error in the result
                p["engines"]["cedar"] = {"error": str(ex)}
    opa = _opa_reasons(rego_eval, reqs)
    if isinstance(opa, str):
        rego_note = opa
    else:
        rego_note = ""
        for p, (dec, why) in zip(per_finding, opa, strict=True):
            p["engines"]["rego"] = {"decision": dec, "rules": why}

    order = {rid: i for i, rid in enumerate(eval_ids)}
    for p in per_finding:
        for v in p["engines"].values():
            if "rules" in v:
                v["rules"] = sorted(v["rules"], key=lambda x: order.get(x, len(order)))
        g = p["guardrail"]
        ok_engines = all(v.get("decision") == "Deny" and g in v.get("rules", []) for v in p["engines"].values())
        p["status"] = ("no_guardrail" if g is None else "conflict" if g in conflicted else
                       "verified" if ok_engines else "not_blocked")

    verification = [rep.to_dict() for rep in verify(eval_policy, n, seed)]
    if any(v["error"] or v["mismatches"] for v in verification):
        for p in per_finding:
            if p["status"] == "verified":
                p["status"] = "engine_mismatch"

    files: dict[str, str] = {}
    cedar_text = generate(policy, "cedar", comp.dictionary).content
    rego_text = generate(policy, "rego", comp.dictionary).content
    if outdir is not None:
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "guardrails.txt").write_text("\n".join(r.source_text for r in policy.rules) + "\n", encoding="utf-8")
        files["source"] = "guardrails.txt"
        for fmt in ("json", "cedar", "rego"):
            art = generate(policy, fmt, comp.dictionary)
            (outdir / art.filename).write_text(art.content, encoding="utf-8")
            files[fmt] = art.filename

    findings_of: dict[str, list[str]] = {}
    for p in per_finding:
        if p["guardrail"]:
            findings_of.setdefault(p["guardrail"], []).append(p["finding"])
    status_of = {}
    for p in per_finding:
        if p["guardrail"]:
            prev = status_of.get(p["guardrail"], "verified")
            status_of[p["guardrail"]] = prev if p["status"] == "verified" else p["status"]
    return {
        "engine": tr.engine, "policy_id": policy.id, "combining": policy.combining.value,
        "severities": list(severities),
        "rules": [{"id": r.id, "statement": r.source_text, "summary": describe_rule(r),
                   "cedar": _block(cedar_text, f'@id("{r.id}")'), "rego": _block(rego_text, f"\n{r.id} if {{"),
                   "findings": findings_of.get(r.id, []), "status": status_of.get(r.id, "verified"),
                   "merged": sorted(k for k, v in merged.items() if v == r.id)} for r in policy.rules],
        "untranslated": [t for t, rid in stmt_rule.items() if rid is None],
        "analysis": analysis, "merged": merged, "findings": per_finding, "skipped": skipped,
        "engines": {"cedar": cedar_note or "ok", "rego": rego_note or "ok"},
        "verification": verification, "requests": n, "seed": seed, "files": files,
        "counts": {s: sum(p["status"] == s for p in per_finding)
                   for s in ("verified", "conflict", "not_blocked", "engine_mismatch", "no_guardrail")},
    }
