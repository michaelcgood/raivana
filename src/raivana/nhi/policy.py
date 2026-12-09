"""Turn a customer's written AI-use / NHI access policy into checkable rules.

Every sentence of the policy ends up in exactly one of three buckets, and the audit reports which:

* **checked** - an identity-hygiene clause ("must have a named owner", "rotate every 90 days", "no plaintext
  credentials in MCP configs") mapped onto a parameterized check from `baseline.CHECKS`.
* **access_rule** - an access clause ("AI agents must only have read-only access to production data") translated
  by Raivana's policy composer into IR rules, which the evaluator runs against every permission an identity holds
  using the reference decision point (`raivana.analysis.evaluate`).
* **not_checkable** - anything else. Listed in the report so no requirement is silently dropped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from ..composer import PolicyComposer
from ..ir import Effect, Policy, Rule
from .baseline import CHECK_TITLES, RuleSpec, Scope
from .models import EntityType, PolicyClause

WRITE_ACTIONS = ["write", "create", "delete", "manage", "execute", "deploy", "share", "reset"]

ROLE_PATTERNS = [
    ("ai_agent", re.compile(r"\b(ai|agents?|agentic|mcp|copilots?|assistants?|llms?|coding tools?|ai tools?)\b", re.I)),
    ("service_account", re.compile(r"\b(service accounts?|automation|bots?|pipelines?|ci/cd|ci|workloads?|"
                                   r"machine accounts?)\b", re.I)),
    ("integration", re.compile(r"\b(integrations?|third[- ]party|oauth apps?|github apps?|saas apps?|vendors?)\b",
                               re.I)),
]
ALL_NHI_RE = re.compile(r"\b(non-human|machine identit|nhis?\b|all (credentials|keys|tokens|secrets|identities)|"
                        r"every (credential|key|token|identity))", re.I)
TYPE_PATTERNS = [
    ({EntityType.MCP_SERVER}, re.compile(r"\bmcp\b|model context protocol|claude desktop|cursor|ai client", re.I)),
    ({EntityType.DEPLOY_KEY}, re.compile(r"\bdeploy keys?\b", re.I)),
    ({EntityType.PERSONAL_ACCESS_TOKEN}, re.compile(r"personal access tokens?|\bpats?\b", re.I)),
    ({EntityType.ENTRA_APP, EntityType.SERVICE_PRINCIPAL, EntityType.OKTA_SERVICE_APP},
     re.compile(r"\bclient secrets?\b|\bapp registrations?\b|\bservice principals?\b", re.I)),
]
GENERIC_CRED_RE = re.compile(r"\b(credentials?|secrets?|tokens?|keys?|identities|accounts?)\b", re.I)
OBLIGATION_RE = re.compile(r"\b(must|shall|required?|need to|needs to|has to|have to|will|should|are to|is to|"
                           r"may not|cannot|can't|must not|never|no|prohibited|forbidden|not permitted|not allowed)\b",
                           re.I)
NEGATIVE_RE = re.compile(r"\b(must not|may not|cannot|can't|shall not|never|no|prohibited|forbidden|not permitted|"
                         r"not allowed|not be)\b", re.I)
SECRET_WORDS = r"(credentials?|secrets?|tokens?|api keys?|keys?|passwords?)"

UNIT_DAYS = {"day": 1, "days": 1, "week": 7, "weeks": 7, "month": 30, "months": 30, "year": 365, "years": 365}
WORD_PERIODS = {"daily": 1, "weekly": 7, "monthly": 30, "quarterly": 90, "every quarter": 90, "annually": 365,
                "yearly": 365, "every year": 365, "every month": 30, "twice a year": 182, "semi-annually": 182}
NUM_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "six": 6, "twelve": 12, "thirty": 30, "sixty": 60,
             "ninety": 90}


def _period_days(text: str) -> int | None:
    m = re.search(r"(\d+|one|two|three|four|six|twelve|thirty|sixty|ninety)[\s-]*(days?|weeks?|months?|years?)\b",
                  text, re.I)
    if m:
        n = m.group(1).lower()
        return (int(n) if n.isdigit() else NUM_WORDS[n]) * UNIT_DAYS[m.group(2).lower()]
    low = text.lower()
    for word, days in WORD_PERIODS.items():
        if word in low:
            return days
    return None


def _scope(text: str) -> Scope:
    if ALL_NHI_RE.search(text):
        roles = None
    else:
        roles = {r for r, pat in ROLE_PATTERNS if pat.search(text)} or None
    types: set[EntityType] | None = None
    rest = text
    for ts, pat in TYPE_PATTERNS:
        if pat.search(text):
            types = (types or set()) | ts
            rest = pat.sub(" ", rest)
    if types and roles is None and GENERIC_CRED_RE.search(rest):
        types = None  # "API keys, deploy keys and tokens": the generic word widens the clause to everything
    if types and roles == {"ai_agent"} and types == {EntityType.MCP_SERVER}:
        roles = None  # "MCP servers" names the type; role filter would be redundant
    tier = "production" if re.search(r"\b(prod|production|live)\b", text, re.I) else None
    return Scope(roles=roles, types=types, tier=tier)


@dataclass
class Match:
    check: str
    params: dict[str, Any] = field(default_factory=dict)


def match_hygiene(text: str) -> list[Match]:
    """Map a sentence to zero or more parameterized hygiene checks. Pure regex: offline and deterministic."""
    t = text.lower()
    if not OBLIGATION_RE.search(t):
        return []
    out: list[Match] = []
    if re.search(r"\b(owner|owned by|ownership|accountable (human|person|individual)|sponsor|custodian)\b", t):
        out.append(Match("owner_required", {"human": "human" in t or "named" in t or "individual" in t}))
    if re.search(r"rotat", t) and (days := _period_days(t)):
        out.append(Match("max_credential_age", {"days": days}))
    elif re.search(rf"{SECRET_WORDS}.*\b(older than|more than|over|exceed(ing)?)\b", t) and \
            re.search(r"\b(revok|replac|disabl|delet|rotat|remov)", t) and (days := _period_days(t)):
        out.append(Match("max_credential_age", {"days": days}))
    if re.search(r"\b(unused|inactive|not (been )?used|dormant|idle|stale)\b", t) and (days := _period_days(t)):
        out.append(Match("max_idle", {"days": days}))
    if re.search(r"\b(expir\w*|never-expiring|non-expiring|lifetime|valid for|maximum validity)\b", t) and \
            "rotat" not in t:
        out.append(Match("must_expire", {"max_lifetime_days": _period_days(t) or 365}))
    if re.search(r"plain\s?-?text|hard-?coded|clear\s?text|in (the )?(config|configuration) files?|unencrypted|"
                 r"committed to|embedded in", t) and re.search(SECRET_WORDS, t):
        out.append(Match("no_plaintext_secrets"))
    elif re.search(r"\b(stored|kept|managed)\b.*\b(vault|secrets? manager|keychain|key vault|1password)\b", t):
        out.append(Match("no_plaintext_secrets"))
    if re.search(r"\b(admin\w*|administrator|wildcard|full[- ]access|super[- ]?admin|global admin\w*|owner role|"
                 r"least[- ]privilege|\*)\b", t) and (NEGATIVE_RE.search(t) or "least" in t):
        out.append(Match("least_privilege"))
    if re.search(r"\b(pinn?ed|specific versions?|exact versions?|version[- ]locked|approved versions?|"
                 r"reviewed versions?|unvetted|latest)\b", t):
        out.append(Match("pinned_packages"))
    if re.search(r"\b(deploy keys?|mcp servers?)\b.*\bread[- ]only\b|\bread[- ]only\b.*\b(deploy keys?|mcp servers?)\b",
                 t) and not re.search(r"\b(data|database|production|prod)\b", t):
        out.append(Match("write_scope"))
    return out


READ_ONLY_RE = re.compile(r"\bread[- ]only\b|\bonly (have )?read\b|\bonly be (able|allowed) to read\b|"
                          r"\bonly (have |be granted )?read access\b|\blimited to read", re.I)


def _read_only_rewrite(rules: list[Rule], sentence: str) -> list[Rule]:
    """'X must only have read-only access to Y' -> Deny every non-read action for X on Y.

    The general translator reads 'read-only access' as a plain Permit (correct for an access policy, useless for
    an audit). For conformance checking the clause's intent is the prohibition, so we emit the Deny explicitly.
    """
    if not READ_ONLY_RE.search(sentence):
        return rules
    base = next((r for r in rules if r.effect == Effect.PERMIT), None)
    if base is None:
        return rules
    subject = [c for c in base.subject]
    resource = [c for c in base.resource]
    deny = Rule(id=base.id, effect=Effect.DENY, description=f"Read-only: deny non-read actions ({sentence})",
                subject=subject, actions=list(WRITE_ACTIONS), resource=resource, environment=list(base.environment),
                source_text=sentence, confidence=base.confidence, engine=f"{base.engine}+nhi-read-only")
    return [deny]


@dataclass
class ParsedPolicy:
    clauses: list[PolicyClause]
    rules: list[RuleSpec]
    access_policy: Policy | None
    clause_text: dict[str, str]  # IR rule id -> clause text
    engine: str
    fingerprint: str | None


def clean_markdown(text: str) -> str:
    """Flatten a Markdown/plain-text policy into one statement per line.

    Headings, tables, code fences and rules are dropped; bullets and clause numbers are stripped; wrapped paragraph
    lines are joined back together so a sentence broken across lines stays one statement.
    """
    out: list[str] = []
    para: list[str] = []
    in_code = False

    def flush() -> None:
        if para:
            out.append(" ".join(para))
            para.clear()

    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("```"):
            in_code = not in_code
            flush()
            continue
        if in_code:
            continue
        if not s or s.startswith(("#", "|", "---", "***", "===")):
            flush()
            continue
        s = re.sub(r"^>\s*", "", s)
        bullet = re.match(r"^([-*+\u2022]|\d+(\.\d+)*[.)]|[a-z][.)]|\(?[ivx]+\))\s+", s)
        if bullet:
            flush()
            s = s[bullet.end():]
        s = re.sub(r"\*\*|__|`", "", s)
        s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
        s = re.sub(r"^\(?[A-Z]{1,4}-?\d+(\.\d+)*\)?[:.]\s+", "", s)  # "NHI-3:" / "4.2." clause numbers
        if s:
            para.append(s)
    flush()
    lines = []
    for s in out:
        s = s.strip()
        if s.endswith(":"):
            continue  # lead-in ("The following rules apply:")
        if not s.endswith((".", "!", "?", ";")):
            s += "."
        lines.append(s)
    return "\n".join(lines)


NORMATIVE_RE = re.compile(r"\b(must|shall|should|may|can|cannot|can't|will not|won't|never|required?|prohibited|"
                          r"forbidden|allowed|permitted|only|no|not)\b", re.I)


def nhi_dictionary_path() -> str:
    return str(resources.files("raivana") / "data" / "nhi" / "nhi-dictionary.yaml")


def parse_policy(text: str, engine: str = "rules", composer: PolicyComposer | None = None,
                 extra_dictionaries: tuple[str, ...] = ()) -> ParsedPolicy:
    cleaned = clean_markdown(text)
    composer = composer or PolicyComposer(engine=engine, learn=False,
                                          extra_dictionaries=(nhi_dictionary_path(), *extra_dictionaries))
    result = composer.translate(cleaned, policy_id="written-nhi-policy", formats=["json"]) if cleaned.strip() \
        else None
    clauses: list[PolicyClause] = []
    specs: list[RuleSpec] = []
    access_rules: list[Rule] = []
    clause_text: dict[str, str] = {}
    rule_by_id = {r.id: r for r in (result.policy.rules if result else [])}
    for s in (result.sentences if result else []):
        text_s = s.text.strip()
        if not NORMATIVE_RE.search(text_s):
            continue  # preamble, headings turned sentences, version lines: not requirements
        cid = f"P{len(clauses) + 1}"
        matches = match_hygiene(text_s)
        if matches:
            scope = _scope(text_s)
            ids = []
            for i, m in enumerate(matches, 1):
                rid = cid if len(matches) == 1 else f"{cid}.{i}"
                sc = scope
                if m.check == "owner_required" and scope.types is None:
                    # a local MCP server's owner is the workstation user; ownership applies to shared identities
                    sc = Scope(roles=scope.roles, types=None, exclude_types={EntityType.MCP_SERVER}, tier=scope.tier)
                specs.append(RuleSpec(rid, CHECK_TITLES[m.check], text_s, m.check, m.params, sc, "written_policy"))
                ids.append(f"{m.check}({', '.join(f'{k}={v}' for k, v in m.params.items() if k != 'human')})"
                           .replace("()", ""))
            clauses.append(PolicyClause(id=cid, text=text_s, status="checked", checks=ids,
                                        note=f"Applies to {scope.describe()}."))
            continue
        rules = [rule_by_id[r] for r in s.rule_ids if r in rule_by_id]
        rules = _read_only_rewrite(rules, text_s)
        enforceable = [r for r in rules if r.effect == Effect.DENY]
        if s.status == "translated" and enforceable:
            new_ids = []
            for j, r in enumerate(rules, 1):
                r = r.model_copy(update={"id": f"{cid}" if len(rules) == 1 else f"{cid}.{j}"})
                access_rules.append(r)
                clause_text[r.id] = text_s
                new_ids.append(f"{r.effect.value} {', '.join(r.actions) or 'any action'} if "
                               + (" and ".join(c.describe() for c in r.all_conditions()) or "always"))
            clauses.append(PolicyClause(id=cid, text=text_s, status="access_rule", checks=new_ids))
        elif s.status == "meta":
            continue
        else:
            grants = rules and re.search(r"\b(may|can|is allowed to|are allowed to|is permitted to|are permitted to)\b",
                                         text_s, re.I) and not NEGATIVE_RE.search(text_s)
            note = "Grants access rather than restricting it, so there is nothing to audit against." if grants else \
                "No checkable rule recognized. Review manually, or rephrase as an access or hygiene requirement."
            clauses.append(PolicyClause(id=cid, text=text_s, status="not_checkable", note=note))
    policy = Policy(id="written-nhi-policy", rules=access_rules) if access_rules else None
    return ParsedPolicy(clauses, specs, policy, clause_text, composer.effective_engine,
                        result.policy.fingerprint() if result else None)

