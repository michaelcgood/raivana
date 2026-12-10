"""Evaluate an NHI inventory against the baseline ruleset and a parsed written policy.

Hygiene rules run their check function on every in-scope entity. Access rules are evaluated with Raivana's
reference decision point: each permission an identity *holds* becomes one access request per implied action
(admin implies write, delete, manage, ...), and a Deny decided by a written-policy rule is a violation. Wildcard
grants are expanded to every resource type and tier the policy mentions, since they cover them.
"""

from __future__ import annotations

import datetime as _dt
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any

from .. import __version__
from ..analysis import evaluate
from ..ir import Operator, Policy
from .baseline import CHECKS, Ctx, RuleSpec, baseline_rules
from .frameworks import map_finding
from .models import AuditFinding, AuditResult, Inventory, NHIEntity, Permission, Severity
from .policy import ParsedPolicy
from .redact import assert_clean

ACTION_EXPANSION = {
    "admin": ["manage", "write", "create", "delete", "read", "execute", "deploy", "share", "reset", "export"],
    "write": ["write", "create", "share", "deploy"],
    "delete": ["delete"],
    "execute": ["execute", "deploy"],
    "read": ["read", "export"],
}
RESOURCE_ALIASES = {"repository": "source_code", "directory": "identity", "organization": "identity",
                    "secret": "secret", "audit_log": "audit_log"}
REQUEST_PATHS = {"subject.role", "subject.kind", "subject.type", "subject.source", "resource.type", "resource.tier",
                 "resource.id", "action.id", "action.action"}
SEV_WEIGHT = {Severity.CRITICAL: 40, Severity.HIGH: 20, Severity.MEDIUM: 8, Severity.LOW: 2}
EXPOSURE = {Severity.CRITICAL: 1.0, Severity.HIGH: 0.5, Severity.MEDIUM: 0.2, Severity.LOW: 0.05}
PRIV_FACTOR = {"admin": 1.0, "write": 0.7, "read": 0.4, "none": 0.3}


def _policy_values(policy: Policy, path: str) -> list[str]:
    out: list[str] = []
    for r in policy.rules:
        for c in r.all_conditions():
            if c.attribute.path == path and c.operator in (Operator.EQ, Operator.IN) and not c.is_reference:
                out += [str(v) for v in c.values if str(v) not in out]
    return out


def _requests(e: NHIEntity, p: Permission, types: list[str], tiers: list[str]) -> list[tuple[str, dict[str, Any]]]:
    # A grant on resource_type "any" covers every type the policy names; "*" on one service covers every tier
    # of that service, never other services.
    rtype = [RESOURCE_ALIASES.get(p.resource_type, p.resource_type)]
    if p.resource_type == "any":
        rtype = list(dict.fromkeys([*rtype, *types]))
    if p.tier:
        tier: list[str] = [p.tier]
    elif p.resource_type == "any" or p.resource in ("*", ""):
        tier = list(tiers)
    else:
        tier = []
    subject = {"role": e.role, "kind": "nhi", "type": e.type.value, "source": e.source}
    resource: dict[str, Any] = {"type": rtype if len(rtype) > 1 else rtype[0], "id": p.resource}
    if tier:
        resource["tier"] = tier if len(tier) > 1 else tier[0]
    return [(a, {"subject": subject, "action": a, "resource": resource}) for a in ACTION_EXPANSION[p.action]]


def _access_findings(entities: list[NHIEntity], parsed: ParsedPolicy) -> list[dict[str, Any]]:
    pol = parsed.access_policy
    if pol is None:
        return []
    types = _policy_values(pol, "resource.type")
    tiers = _policy_values(pol, "resource.tier")
    hits: dict[tuple[str, str], dict[str, Any]] = {}
    for e in entities:
        for p in e.permissions:
            for action, req in _requests(e, p, types, tiers):
                d = evaluate(pol, req)
                if d.decision != "Deny" or not d.determining_rules:
                    continue
                for rid in d.determining_rules:
                    clause_id = rid.split(".")[0]
                    key = (e.id, clause_id)
                    h = hits.setdefault(key, {"entity": e, "clause_id": clause_id, "rule_ids": set(), "grants": {},
                                              "actions": set(), "tiers": set(), "destructive": False})
                    h["rule_ids"].add(rid)
                    h["actions"].add(action)
                    label = (p.scope or f"{p.action} {p.resource_type}") + \
                        (f" on {p.resource}" if p.resource not in ("*", "", p.resource_type) else
                         (" on all resources" if p.resource == "*" else ""))
                    h["grants"].setdefault(label, set()).add(action)
                    if p.tier:
                        h["tiers"].add(p.tier)
                    elif "tier" in req["resource"]:
                        h["tiers"].add("all tiers (wildcard)")
                    if action in ("delete", "manage", "execute"):
                        h["destructive"] = True
    # One finding per entity: the clause with the most denied actions leads, the others are listed as also violated.
    per_entity: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for h in hits.values():
        per_entity[h["entity"].id].append(h)
    merged = []
    for group in per_entity.values():
        group.sort(key=lambda h: (-len(h["actions"]), _clause_num(h["clause_id"])))
        lead = group[0]
        for other in group[1:]:
            lead["rule_ids"] |= other["rule_ids"]
            lead["actions"] |= other["actions"]
            lead["tiers"] |= other["tiers"]
            lead["destructive"] = lead["destructive"] or other["destructive"]
            for g, acts in other["grants"].items():
                lead["grants"].setdefault(g, set()).update(acts)
        lead["also"] = sorted({o["clause_id"] for o in group[1:]}, key=_clause_num)
        merged.append(lead)
    out = []
    for h in merged:
        clause_id = h["clause_id"]
        e: NHIEntity = h["entity"]
        prod = any("production" in t or "wildcard" in t for t in h["tiers"])
        sev = Severity.CRITICAL if (prod and h["destructive"]) or (e.role == "ai_agent" and e.is_admin and prod) \
            else Severity.HIGH if prod or h["destructive"] else Severity.MEDIUM
        ev = [f"Holds {g} -> policy denies: {', '.join(sorted(acts))}." for g, acts in list(h["grants"].items())[:5]]
        if h["tiers"]:
            ev.append("Environment: " + ", ".join(sorted(h["tiers"])) + ".")
        ev.append(f"Decision by Raivana reference PDP: Deny (rule {', '.join(sorted(h['rule_ids']))}).")
        lead_rule = next(r for r in sorted(h["rule_ids"]) if r.split(".")[0] == clause_id)
        out.append({"entity": e, "clause_id": clause_id, "severity": sev, "evidence": ev,
                    "clause": parsed.clause_text.get(lead_rule, ""), "actions": sorted(h["actions"]),
                    "also": h["also"]})
    return out


def _clause_num(rule_id: str) -> tuple[int, str]:
    digits = "".join(ch for ch in rule_id.split(".")[0] if ch.isdigit())
    return (int(digits) if digits else 0, rule_id)


def audit(inventory: Inventory, parsed: ParsedPolicy | None = None, baseline: bool = True,
          as_of: _dt.datetime | None = None, policy_file: str | None = None) -> AuditResult:
    as_of = as_of or _dt.datetime.now(_dt.timezone.utc)
    ctx = Ctx(as_of=as_of)
    specs: list[RuleSpec] = (baseline_rules() if baseline else []) + (parsed.rules if parsed else [])
    raw: list[dict[str, Any]] = []
    for e in inventory.entities:
        for spec in specs:
            if not spec.scope.applies(e):
                continue
            v = CHECKS[spec.check](e, spec.params, ctx)
            if v:
                raw.append({"entity": e, "spec": spec, "v": v})

    # one finding per (entity, check): a written-policy clause outranks the baseline rule that says the same thing
    by_key: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in raw:
        by_key[(r["entity"].id, r["spec"].check)].append(r)
    findings: list[AuditFinding] = []
    for (_, _check), group in by_key.items():
        group.sort(key=lambda r: (r["spec"].origin != "written_policy", -r["v"].severity.rank))
        lead, rest = group[0], group[1:]
        e, spec, v = lead["entity"], lead["spec"], lead["v"]
        sev = max((r["v"].severity for r in group), key=lambda s: s.rank)
        findings.append(AuditFinding(
            id="", rule_id=spec.id, rule_title=spec.title, severity=sev, entity_id=e.id, entity_name=e.name,
            source=e.source, entity_type=e.type, clause=spec.statement,
            clause_origin="written_policy" if spec.origin == "written_policy" else "baseline",
            evidence=v.evidence, remediation=v.remediation, remediation_action=v.action,  # type: ignore[arg-type]
            also_violates=sorted({r["spec"].id for r in rest}), check=spec.check, check_params=dict(spec.params),
            frameworks=map_finding(spec.check, e)))
    access = _access_findings(inventory.entities, parsed) if parsed else []
    access_entities = {a["entity"].id: a for a in access}
    kept = []
    for f in findings:  # an access-clause violation supersedes the generic baseline write-scope finding
        if f.rule_id == "NHI-B07" and f.entity_id in access_entities:
            access_entities[f.entity_id]["also"].append(f.rule_id)
            continue
        kept.append(f)
    findings = kept
    for a in access:
        e = a["entity"]
        findings.append(AuditFinding(
            id="", rule_id=a["clause_id"], rule_title="Access violates written policy", severity=a["severity"],
            entity_id=e.id, entity_name=e.name, source=e.source, entity_type=e.type, clause=a["clause"],
            clause_origin="written_policy", evidence=a["evidence"],
            remediation=f"Remove or narrow the grant so '{e.name}' can no longer {', '.join(a['actions'][:4])} "
                        "the protected resources (separate read and write identities if both are needed), then "
                        "re-run the audit.", remediation_action="scope_down", also_violates=a["also"],
            check="access_rule", frameworks=map_finding("access_rule", e)))
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id.startswith("NHI"), _clause_num(f.rule_id), f.source,
                                 f.entity_name.lower()))
    for i, f in enumerate(findings, 1):
        f.id = f"F-{i:03d}"

    clauses = list(parsed.clauses) if parsed else []
    if parsed and parsed.access_policy:
        for c in clauses:
            if c.status != "access_rule":
                continue
            rules = [r for r in parsed.access_policy.rules if r.id.split(".")[0] == c.id]
            unknown = sorted({cond.attribute.path for r in rules for cond in r.all_conditions()} - REQUEST_PATHS)
            if unknown:
                c.note = (f"Refers to {', '.join(unknown)}, which discovery does not record; evaluated as not "
                          "matching. Supply a client dictionary or tag resources to make it checkable.")
    return AuditResult(generated_at=as_of, generator=f"raivana {__version__}", organization=inventory.organization,
                       policy_file=Path(policy_file).name if policy_file else None,
                       policy_fingerprint=parsed.fingerprint if parsed else None,
                       inventory_generated_at=inventory.generated_at, baseline=baseline,
                       engine=parsed.engine if parsed else "baseline", collectors=inventory.collectors,
                       clauses=clauses, entities=inventory.entities, findings=findings)


# --------------------------------------------------------------------------- scoring
def entity_risk(e: NHIEntity, findings: list[AuditFinding]) -> int:
    """0-100: worst finding (critical 70, high 45, medium 20, low 5) + 6 per extra finding (max +24),
    x privilege factor (admin 1.0, write 0.9, read 0.8, none 0.7)."""
    if not findings:
        return 0
    worst = max(f.severity.rank for f in findings)
    base = {4: 70, 3: 45, 2: 20, 1: 5}[worst] + min(24, 6 * (len(findings) - 1))
    return min(100, round(base * PRIV_RISK[e.privilege]))


PRIV_RISK = {"admin": 1.0, "write": 0.9, "read": 0.8, "none": 0.7}


def blast_radius(result: AuditResult) -> int:
    """0-100: 100 x (0.6 x sqrt(mean exposure) + 0.4 x max exposure), over every discovered identity.

    exposure(identity) = weight of its worst finding (critical 1.0, high 0.5, medium 0.2, low 0.05, none 0)
    x privilege factor (admin 1.0, write 0.7, read 0.4, none 0.3). The mean term measures how widespread the
    problems are; the max term guarantees that a single unowned production admin key is never averaged away.
    """
    if not result.entities:
        return 0
    worst: dict[str, Severity] = {}
    for f in result.findings:
        if f.entity_id not in worst or f.severity.rank > worst[f.entity_id].rank:
            worst[f.entity_id] = f.severity
    xs = [EXPOSURE[worst[e.id]] * PRIV_FACTOR[e.privilege] if e.id in worst else 0.0 for e in result.entities]
    score = 0.6 * math.sqrt(sum(xs) / len(xs)) + 0.4 * max(xs)
    return min(100, int(math.floor(100 * score + 0.5)))


def blast_band(score: int) -> str:
    return "Severe" if score >= 75 else "High" if score >= 50 else "Moderate" if score >= 25 else "Low"


# --------------------------------------------------------------------------- safe output
def write_json(model: Any, path: str | Path, what: str) -> Path:
    """Serialize a pydantic model, re-scan it for secrets, then write. Raises SecretLeakError before writing."""
    data = json.loads(model.model_dump_json())
    assert_clean(data, what)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return p
