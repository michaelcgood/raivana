"""The sentences a live policy may use, and a check that the compiled rules say the same.

A policy that decides real calls must not say more or less than its author wrote, and English has too many ways to say things to
list the ones that go wrong. So this accepts a few patterns and refuses the rest. It reads each sentence without the rules engine and
then compares the two for every combination of person, action, thing and condition."""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

from . import nlp
from .analysis import eval_condition, rule_applies
from .dictionary import AttributeDictionary
from .ir import AccessRequest, CombiningAlgorithm, Condition, Effect, Operator, Policy, Rule

FORMS = """Use one of these forms, one rule per sentence:
  AI agents can read customer records.
  AI agents cannot delete anything.
  AI agents can send messages to internal destinations.
  AI agents cannot fetch web pages if the session contains untrusted input and private data.
  AI agents cannot send messages to external destinations unless they have human approval.
  Deny by default.
Start a title or comment with "# "."""

DEFAULTS = {"deny by default", "allow by default", "permit by default"}
_MODAL = re.compile(r"^(?P<who>.+?) (?P<modal>can not|cannot|can't|may not|must not|can|may) (?P<rest>.+)$")
_CONDITION = re.compile(r"^(?P<what>.+?) (?P<kind>if|when|unless|without|with) (?P<facts>.+)$")
_CONTAINS = re.compile(r"^the session (?P<verb>contains|holds|does not contain|does not hold) (?P<facts>.+)$")
_HAS = re.compile(r"^(?:they have|there is) (?P<facts>.+)$")
_DESTINATION = re.compile(r"^(?P<what>.+?) (?:to (?P<to>.+)|(?P<adverb>internally|externally))$")
_WORD = re.compile(r"^[a-z]{3,}$")  # a resource type of the user's own catalog, such as "invoices"
_STAND_INS = {"it", "its", "them", "they", "this", "that", "these", "those", "one", "ones", "some", "any", "all", "none", "nothing",
              "something", "everything", "others", "other", "both", "more", "such", "same", "each", "own", "theirs", "who"}
_BULLET = re.compile(r"^[ \t]*[-*\u2022][ \t]+")


@dataclass
class Exact:
    """What one sentence says. None stands for anyone, any action or anything."""

    permit: bool
    who: tuple[str, str] | None
    actions: list[str]  # the meanings of its verb, none for any action. "send" has two; the rules must have exactly one of them
    thing: str | None
    destination: str | None = None
    facts: list[tuple[str, str, object, bool]] = field(default_factory=list)  # category, attribute, value, wanted
    unless: bool = False

    def decides(self, who: bool, action: bool, thing: bool, destination: bool, facts: tuple[bool, ...]) -> str | None:
        if not (who and action and thing and destination):
            return None
        met = all(have == wanted for have, (_, _, _, wanted) in zip(facts, self.facts, strict=True))
        if self.unless:  # "cannot X unless F" also says that they can when F holds
            return "Permit" if met != self.permit else "Deny"
        return ("Permit" if self.permit else "Deny") if met else None


def _norm(phrase: str) -> str:
    words = phrase.lower().split()
    return " ".join([*words[:-1], nlp.singular(words[-1])]) if words else ""


class Reader:
    def __init__(self, dictionary: AttributeDictionary) -> None:
        self.people: dict[str, set[tuple[str, str]]] = {}
        self.things: dict[str, set[str]] = {}
        self.destinations: dict[str, set[str]] = {}
        self.facts: dict[str, set[tuple[str, str, object]]] = {}
        self.actions: dict[str, set[str]] = {}
        for attr in dictionary.attributes.values():
            for value, surfaces in attr.values.items():
                for phrase in {_norm(s) for s in [*surfaces, *([] if attr.datatype == "boolean" else [value.replace("_", " ")])]}:
                    if attr.categories[0] == "subject" and attr.datatype == "string":
                        self.people.setdefault(phrase, set()).add((attr.id, value))
                    if attr.categories[0] == "resource" and attr.id == "type":
                        self.things.setdefault(phrase, set()).add(value)
                    if attr.categories[0] == "resource" and attr.id == "destination":
                        self.destinations.setdefault(phrase, set()).add(value)
                    if attr.categories[0] == "environment" and attr.datatype == "boolean":
                        self.facts.setdefault(phrase, set()).add(("environment", attr.id, value == "true"))
                    if attr.categories[0] == "environment" and attr.id == "delegation":
                        self.facts.setdefault(phrase, set()).add(("environment", attr.id, value))
        for action, surfaces in dictionary.actions.items():
            for s in [action, *surfaces]:
                self.actions.setdefault(s.lower(), set()).add(action)
        self.actions.setdefault("call", {"call"})  # MCP: "call tools"
        self.things.setdefault("mcp resource", {"mcp_resource"})

    @staticmethod
    def _one(table: dict[str, set], phrase: str, what: str):  # type: ignore[no-untyped-def, type-arg]
        found = table.get(_norm(re.sub(r"^(?:a|an|the) ", "", phrase)), set())
        if len(found) != 1:
            raise ValueError(f"{phrase!r} is not {what} Raivana knows" if not found else f"{phrase!r} has more than one meaning")
        return next(iter(found))

    def read(self, sentence: str) -> Exact | None:
        """What the sentence says; None for a default. Raises ValueError if it has another form."""
        s = " ".join(sentence.replace("\u2019", "'").lower().rstrip(".").split())
        if s in DEFAULTS:
            return None
        m = _MODAL.match(s)
        if not m:
            raise ValueError("it does not say who can or cannot do what")
        out = Exact(permit=m["modal"] in ("can", "may"), who=None, actions=[], thing=None)
        if m["who"] not in ("everyone", "anyone"):
            out.who = self._one(self.people, m["who"], "a kind of user")
        what = m["rest"]
        if c := _CONDITION.match(what):
            what, out.unless = c["what"], c["kind"] in ("unless", "without")
            facts, wanted = c["facts"], True
            if c["kind"] == "without" and out.permit:
                raise ValueError("'can ... without' has two meanings: leave the condition out, or use 'unless'")
            if c["kind"] not in ("with", "without"):
                form = _CONTAINS.match(facts) or _HAS.match(facts)
                if not form:
                    raise ValueError(f"the condition {facts!r} has another form")
                wanted = "verb" not in form.groupdict() or form["verb"] in ("contains", "holds")
                facts = form["facts"]
            if out.unless and not wanted:
                raise ValueError("'unless ... does not' is a double negative: use 'if ... contains'")
            names = facts.split(" and ")
            if len(names) > 1 and not wanted:
                raise ValueError(f"{facts!r} can mean both or either: write one sentence for each")
            for name in names:
                category, attribute, value = self._one(self.facts, name, "a condition")
                out.facts.append((category, attribute, value, wanted))
            if len({f[1] for f in out.facts}) != len(out.facts):
                raise ValueError(f"{facts!r} names the same condition twice")
        if what == "do anything":
            return out
        for n in range(len(what.split()), 0, -1):  # the longest action that fits
            verb, rest = " ".join(what.split()[:n]), " ".join(what.split()[n:])
            if rest and verb in self.actions:
                break
        else:
            raise ValueError(f"{what!r} does not start with an action Raivana knows, followed by what it is done to")
        out.actions = sorted(self.actions[verb])
        if d := _DESTINATION.match(rest):
            if d["to"] in ("internally", "externally"):
                raise ValueError(f"'to {d['to']}' is not a destination")
            rest = d["what"]
            out.destination = self._one(self.destinations, d["to"] or d["adverb"], "a destination")
        if rest == "anything":
            return out
        if _WORD.match(rest) and _norm(rest) not in self.things and rest not in _STAND_INS:
            out.thing = nlp.singular(rest)
        else:
            out.thing = self._one(self.things, rest, "a kind of resource")
        return out


def difference(says: Exact, rules: list[Rule]) -> str | None:
    """Where the compiled rules decide something else than the sentence says, or None."""
    named = next((a for r in rules for a in r.actions if a in says.actions), None)
    if says.actions and any(r.actions != [named] for r in rules):
        return f"the rule covers {sorted({a for r in rules for a in r.actions}) or 'every action'}"
    known = {("resource", "type"), ("resource", "destination"), *((c, a) for c, a, _, _ in says.facts)}
    if says.who:
        known.add(("subject", says.who[0]))
    for rule in rules:
        for c in rule.all_conditions():
            if (c.attribute.category, c.attribute.id) not in known or c.is_reference:
                return f"the rule also depends on {c.attribute.path}"
    yes_no = (True, False)
    for who, action, thing, there, *facts in itertools.product(yes_no, yes_no, yes_no, yes_no, *([yes_no] * len(says.facts))):
        request: dict[str, dict[str, object]] = {"subject": {}, "resource": {}, "environment": {}}
        if says.who:
            request["subject"][says.who[0]] = says.who[1] if who else "someone else"
        request["resource"]["type"] = says.thing if says.thing and thing else "something else"
        request["resource"]["destination"] = says.destination if says.destination and there else "somewhere else"
        for have, (category, attribute, value, _) in zip(facts, says.facts, strict=True):
            request[category][attribute] = value if have else (not value if isinstance(value, bool) else "something else")
        name = named if named and action else "something-else"
        asked = AccessRequest.model_validate({**request, "action": name})
        effects = {str(t.effect) for t in (rule_applies(r, asked) for r in rules) if t.applicable}
        got = "Deny" if "Deny" in effects else "Permit" if effects else None
        want = says.decides(who or not says.who, action or not says.actions, thing or not says.thing,
                            there or not says.destination, tuple(facts))
        if got != want:
            return f"for {name} on {request['resource']['type']} the rule gives {got or 'nothing'}, the sentence {want or 'nothing'}"
    return None


def widen_denials(policy: Policy, dictionary: AttributeDictionary) -> None:
    """Let each denial cover every meaning of its verb. The rules engine picks one, and a tool can be listed under another: "cannot
    post messages" has to stop a tool whose action is "share" too. Permissions keep the one meaning. A meaning that no rule
    permits is left out: it is refused already."""
    permits = [r.actions for r in policy.rules if r.effect.value == "Permit"]
    anything = policy.default_effect == Effect.PERMIT or policy.combining == CombiningAlgorithm.PERMIT_UNLESS_DENY or any(not a or "*" in a for a in permits)
    permitted = {a for actions in permits for a in actions}
    verbs = Reader(dictionary).actions

    def related(action: str) -> set[str]:
        return {action, *verbs.get(action, ())} | {a for a in dictionary.actions if action in verbs.get(a, ())}

    for rule in policy.rules:
        if rule.effect.value != "Deny" or not rule.actions:
            continue
        m = _MODAL.match(" ".join(rule.source_text.lower().split()))
        words = m["rest"].split() if m else []
        meant = next((verbs[v] for n in range(len(words), 0, -1) if (v := " ".join(words[:n])) in verbs), set())
        wider = set().union(*(related(a) for a in {*rule.actions, *meant}))
        if "read" in rule.actions:
            wider.add("fetch")  # "cannot read web pages": a tool that gets one is listed under "fetch"
        if words[:1] == ["write"]:
            wider.add("create")  # not for "cannot edit"
        extra = {a for a in wider if anything or a in permitted} - set(rule.actions)
        if extra:
            rule.actions = sorted({*rule.actions, *extra})


def problems(text: str, policy: Policy, dictionary: AttributeDictionary) -> list[str]:
    """Each sentence that has another form, or whose compiled rules say something else, with the reason."""
    reader, out = Reader(dictionary), []
    said = set()
    for line in text.splitlines():
        if re.match(r"^[ \t]*#+(?:[ \t]|$)", line):
            continue
        for sentence in re.split(r"(?<=\.)[ \t]+", _BULLET.sub("", line).strip()):
            if not sentence:
                continue
            said.add(sentence.rstrip("."))
            try:
                says = reader.read(sentence)
                rules = [r for r in policy.rules if r.source_text.strip().rstrip(".") == sentence.rstrip(".")]
                wrong = says and (difference(says, rules) if rules else "no rule came of it")
            except ValueError as e:
                wrong = str(e)
            if wrong:
                out.append(f"{sentence!r} ({wrong})")
    out += [f"{r.source_text!r} (not a sentence of its own)" for r in policy.rules if r.source_text.strip().rstrip(".") not in said]
    return out


def _plain(name: str) -> str:
    """One spelling for "customer_records", "Customer Record" and "customer-record"."""
    *start, last = re.split(r"[\W_]+", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.strip()).lower())
    last = nlp.singular(last)
    return "_".join([*start, last[:-1] if last.endswith("s") and not last.endswith("ss") else last])  # "wikis" too


def unmatched_denials(policy: Policy, items: set[tuple[str, str]], complete: bool = True) -> tuple[list[str], list[str]]:
    """Each "cannot" that would not stop what it is about, given every action and resource type that a call can have.

    First the errors: the sentence covers an item by meaning but not by spelling, and another rule permits that item. Or whether it does
    can't be told, because the item's action is not one of the policy language. Or it is about a word that neither the dictionary nor
    the catalog has (unless the catalog is not `complete`). Then the warnings: what may be meant."""
    from .authzen import authzen_dictionary_path
    from .guard import guard_dictionary_path
    from .nhi.policy import nhi_dictionary_path

    dictionary = AttributeDictionary.default([nhi_dictionary_path(), guard_dictionary_path(), authzen_dictionary_path()])
    reader = Reader(dictionary)

    def key(name: str) -> str:
        return _plain(name).replace("_", "")

    verbs: dict[str, set[str]] = {}
    for verb, actions in reader.actions.items():
        verbs.setdefault(key(verb), set()).update(actions)
    things: dict[str, set[str]] = {}
    for thing, values in reader.things.items():
        things.setdefault(key(thing), set()).update(values)
    kind_def = dictionary.get("type")
    protocol = {"tool", "prompt", "mcp_resource", "mcp_server"}
    usual_types = {*(kind_def.values if kind_def else ()), *protocol}
    usual_actions = {*dictionary.actions, "call", "list"}
    kinds = {key(kind) for _, kind in items}

    def types(rule: Rule) -> list[Condition]:
        return [c for c in rule.resource if c.attribute.id == "type"]

    def fits(c: Condition, kind: str) -> bool:
        return eval_condition(c, AccessRequest.model_validate({"action": "any", "resource": {"type": kind}}))[0]

    def means(c: Condition, kind: str) -> bool:
        if fits(c, kind) or c.operator not in (Operator.EQ, Operator.IN):
            return fits(c, kind)
        values = set(map(str, c.values))
        return key(kind) in set(map(key, values)) or bool(things.get(key(kind), set()) & values)

    def may_run(action: str, kind: str) -> bool:
        if policy.default_effect == Effect.PERMIT or policy.combining == CombiningAlgorithm.PERMIT_UNLESS_DENY:
            return True
        return any(r.effect == Effect.PERMIT and (not r.actions or action in r.actions or "*" in r.actions)
                   and all(fits(c, kind) for c in types(r)) for r in policy.rules)

    permitted = sorted((a, k) for a, k in items if may_run(a, k))
    denials = [r for r in policy.rules if r.effect == Effect.DENY]
    wrong, unsure = [], []
    for rule in denials:
        said, about, named = repr(rule.source_text or rule.id), types(rule), set(rule.actions) - {"*"}
        own_types = set()
        if named and named != {"call"} and not any((not named or a in named) and all(fits(c, k) for c in about) for a, k in items):
            if any(all(fits(c, k) for c in about) for _, k in permitted):
                unsure.append(f"{said} stops nothing that the catalog has, so check its action and the actions in the catalog")
        for action, kind in permitted:
            same_action = not named or bool({action, "*"} & set(rule.actions))
            same_type = all(fits(c, kind) for c in about)
            if same_action and same_type:
                continue
            if named == {"call"}:
                if same_type or all("tool" in map(str, c.values) for c in about):
                    wrong.append(f"{said} covers only tools that the catalog doesn't have. Name the action, as in 'cannot delete anything'")
                continue
            like_type = all(means(c, kind) for c in about)
            meant = verbs.get(key(action), set())
            if (same_action or meant & named) and like_type:
                use = [] if same_action else [f"the action {' or '.join(map(repr, sorted(meant & named)))} for {action!r}"]
                use += [] if same_type else [f"the type {' or '.join(repr(str(v)) for c in about for v in c.values)} for {kind!r}"]
                wrong.append(f"{said} does not stop {action!r} on {kind!r}. In the catalog, use {' and '.join(use)}")
            elif like_type and not meant and action not in usual_actions:
                wrong.append(f"{said} may not stop {action!r} on {kind!r}, because the policy language has no such action. In the catalog, use "
                             f"one of {', '.join(sorted(usual_actions - {'*', 'call', 'list'}))}")
            elif (same_action or meant & named) and kind not in usual_types:
                own_types.add(kind)
        if own_types:
            unsure.append(f"{said} does not stop calls on {', '.join(map(repr, sorted(own_types)))}, which the catalog has as a type of its own")
        for c in about:
            if c.operator in (Operator.EQ, Operator.IN) and not {key(str(v)) for v in c.values} & {*kinds, *things, *map(key, protocol)}:
                (wrong if complete else unsure).append(f"{said} is about {' or '.join(repr(str(v)) for v in c.values)}, which neither Raivana "
                                                       "nor the catalog knows")
        for c in rule.subject:
            if c.attribute.id in ("role", "kind") and not set(map(str, c.values)) & {"ai_agent", "nhi"}:
                unsure.append(f"{said} never applies to an MCP call, where the user is an AI agent for the policy")
            elif c.attribute.id not in ("role", "kind"):
                unsure.append(f"{said} applies only to requests that give {c.attribute.path}")
    if any(r.actions or types(r) for r in denials) and (may_run("call", "tool") or may_run("read", "mcp_resource")):
        unsure.append("this policy also permits tools or resources that are not in the catalog. A 'cannot' about an action or a type does "
                      "not stop those, because nothing says what they do")
    return list(dict.fromkeys(wrong)), list(dict.fromkeys(unsure))
