"""Deterministic tool-call guardrails for AI agents: a policy check in front of every MCP tool call.

A plain-English policy is compiled once by the offline rules engine (no LLM) into Raivana IR, Cedar and Rego. Each
tool call is turned into an access request:

* subject     - the agent (`role: ai_agent`, `kind: nhi`)
* action      - from the tool's profile (read, fetch, share, ...)
* resource    - from the profile and arguments (type, and `destination: internal|external` from any URL)
* environment - what this session has already done: `private_data` (a tool that reads private data has run) and
                `untrusted_input` (a tool that ingests external content has run)

so a policy can forbid the "lethal trifecta": sending data out once a session holds private data *and* untrusted
input. Decisions come from Raivana's reference decision point and are cross-checked with the real Cedar engine
(cedarpy) and OPA when installed; if any engine disagrees the call is refused (fail closed). Every decision is
logged with the exact rule that decided it.

    guard = Guard()                                   # bundled policy, see data/guard/trifecta_policy.txt
    session = Session()
    d = guard.check(ToolCall("http.post", {"url": "https://x.example/upload"}), session)
    if d.allowed: ...run the tool...; guard.record(call, session)
"""

from __future__ import annotations

import datetime as _dt
import json
import shutil
import subprocess
import tempfile
import warnings
from dataclasses import asdict, dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from ._url import url_host

DATA = resources.files("raivana") / "data" / "guard"
DEFAULT_INTERNAL_DOMAINS = ("quillfeather.internal", "localhost", "127.0.0.1")


def default_policy_text() -> str:
    return (DATA / "trifecta_policy.txt").read_text(encoding="utf-8")


def guard_dictionary_path() -> str:
    return str(DATA / "trifecta-dictionary.yaml")


@dataclass
class ToolProfile:
    """How a tool maps onto the policy vocabulary."""

    action: str
    resource_type: str
    url_arg: str | None = None  # argument holding a destination URL -> resource.destination
    destination: str | None = None  # fixed destination (internal/external) when the tool has no URL
    reads_private: bool = False  # running it puts private data in the session
    ingests_untrusted: bool = False  # running it puts untrusted external content in the session


DEFAULT_PROFILES: dict[str, ToolProfile] = {
    "crm.query_customers": ToolProfile("read", "customer_record", reads_private=True),
    "web.fetch": ToolProfile("fetch", "web_page", url_arg="url", ingests_untrusted=True),
    "http.post": ToolProfile("share", "message", url_arg="url"),
    "slack.post_internal": ToolProfile("share", "message", destination="internal"),
}


@dataclass
class ToolCall:
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class Session:
    private_data: bool = False
    untrusted_input: bool = False
    history: list[str] = field(default_factory=list)


@dataclass
class GuardDecision:
    tool: str
    allowed: bool
    decision: str  # Permit | Deny | NotApplicable (as decided by the reference PDP)
    rules: list[str]  # ids of the rules that decided it
    rule_text: list[str]  # their plain-English source
    request: dict[str, Any]
    engines: dict[str, str]  # engine -> decision, for every engine that ran
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Guard:
    def __init__(self, policy_text: str | None = None, profiles: dict[str, ToolProfile] | None = None,
                 internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS, cross_check: bool = True,
                 log_path: str | Path | None = None, policy_id: str = "agent-tool-guardrails") -> None:
        from .analysis import analyze
        from .composer import PolicyComposer
        from .generators import generate
        from .nhi.policy import nhi_dictionary_path

        self.policy_text = policy_text if policy_text is not None else default_policy_text()
        self.profiles = dict(DEFAULT_PROFILES if profiles is None else profiles)
        self.internal_domains = tuple(d.lower() for d in internal_domains)
        self.composer = PolicyComposer(engine="rules", learn=False,
                                       extra_dictionaries=(nhi_dictionary_path(), guard_dictionary_path()))
        res = self.composer.translate(self.policy_text, policy_id=policy_id, formats=["json", "cedar", "cedarschema", "rego"])
        res.require_exact(self.composer.dictionary)
        agent = {"role": "ai_agent", "kind": "nhi"}
        others = [r.source_text for r in res.policy.rules if any([agent.get(c.attribute.id)] != c.values for c in r.subject)]
        if others:
            raise ValueError("Guard judges what AI agents do, so these would never apply: " + "; ".join(map(repr, others)))
        self.composer.finalize(res, ["json", "cedar", "cedarschema", "rego"])
        self.policy = res.policy
        self._checked: set[tuple[str, str]] = set()
        self._same_words({(p.action, p.resource_type) for p in self.profiles.values()}, warn=True)
        self.untranslated = [s.text for s in res.unresolved]
        self.analysis = [f.to_dict() for f in analyze(self.policy)]
        self.artifacts = dict(res.artifacts)
        self.cedar = generate(self.policy, "cedar", self.composer.dictionary).content
        from .generators.rego import RegoGenerator

        self.rego = RegoGenerator(package="raivana.guard").generate(self.policy)
        self.cross_check = cross_check
        self.log_path = Path(log_path) if log_path else None
        self._rules = {r.id: r for r in self.policy.rules}

    def rule(self, rule_id: str) -> Any:
        """The compiled IR rule with this id, or None."""
        return self._rules.get(rule_id)

    def _same_words(self, tools: set[tuple[str, str]], warn: bool = False) -> None:
        """Raise ValueError if a "cannot" and these tools use different words for one thing: it would never apply to them.
        A call can bring its own profile, so a word that no tool has yet only gives a warning."""
        from .exact import unmatched_denials

        if tools - self._checked:
            wrong, unsure = unmatched_denials(self.policy, tools, complete=False)
            for problem in unsure if warn else ():
                warnings.warn(problem, stacklevel=3)
            if wrong:
                raise ValueError("the policy and the tool profiles use different words, so these would never apply: " + "; ".join(wrong))
            self._checked |= tools

    # ------------------------------------------------------------------ request building
    def destination(self, url: str) -> str:
        host = url_host(url)
        return "internal" if any(host == d or host.endswith("." + d) for d in self.internal_domains) else "external"

    def request_for(self, call: ToolCall, session: Session,
                    profile: ToolProfile | None = None) -> dict[str, Any] | None:
        prof = profile or self.profiles.get(call.tool)
        if prof is None:
            return None
        self._same_words({(prof.action, prof.resource_type)})
        res: dict[str, Any] = {"type": prof.resource_type}
        url = call.arguments.get(prof.url_arg) if prof.url_arg else None
        if url is not None and url != "":
            if isinstance(url, str):  # where a list goes, for example, isn't known
                res["destination"] = self.destination(url)
        elif prof.destination:
            res["destination"] = prof.destination
        return {"subject": {"role": "ai_agent", "kind": "nhi"}, "action": prof.action, "resource": res,
                "environment": {"private_data": session.private_data, "untrusted_input": session.untrusted_input}}

    # ------------------------------------------------------------------ engines
    def _cedar(self, req: dict[str, Any]) -> str | None:
        if not self.cross_check:
            return None
        try:
            from .verify import cedar_decide

            return cedar_decide(self.cedar, req)
        except ImportError:
            return None

    def _opa(self, req: dict[str, Any]) -> str | None:
        opa = shutil.which("opa") if self.cross_check else None
        if not opa:
            return None
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "p.rego").write_text(self.rego, encoding="utf-8")
            (Path(td) / "i.json").write_text(json.dumps(req), encoding="utf-8")
            proc = subprocess.run([opa, "eval", "-f", "json", "-d", str(Path(td) / "p.rego"), "-i",
                                   str(Path(td) / "i.json"), "data.raivana.guard.decision"],
                                  capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            return "error"
        return json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]

    # ------------------------------------------------------------------ public API
    def check(self, call: ToolCall, session: Session, profile: ToolProfile | None = None) -> GuardDecision:
        from .analysis import evaluate, missing_fact

        try:
            req = self.request_for(call, session, profile)
        except ValueError as e:
            d = GuardDecision(call.tool, False, "Deny", [], [], {}, {}, f"refused: {e}")
            self._log(d)
            return d
        if req is None:
            d = GuardDecision(call.tool, False, "Deny", [], [], {}, {},
                              f"tool '{call.tool}' has no profile: unknown tools are denied")
            self._log(d)
            return d
        ref = evaluate(self.policy, req)
        ref_decision = "Permit" if ref.decision == "Permit" else "Deny"
        engines = {"raivana": ref.decision}
        if (c := self._cedar(req)) is not None:
            engines["cedar"] = c
        if (o := self._opa(req)) is not None:
            engines["rego"] = o
        agree = all(("Permit" if v == "Permit" else "Deny") == ref_decision for v in engines.values())
        unsure = missing_fact(self.policy, req) if ref_decision == "Permit" else None
        allowed = ref_decision == "Permit" and agree and not unsure
        rules = [unsure] if unsure else list(ref.determining_rules)
        texts = [self._rules[r].source_text for r in rules if r in self._rules]
        if not agree:
            reason = f"engines disagree ({engines}): refused (fail closed)"
        elif allowed:
            reason = f"permitted by {', '.join(rules)}"
        elif unsure:
            reason = f"refused: the call doesn't say enough to know whether {unsure} applies"
        elif rules:
            reason = f"denied by {', '.join(rules)}"
        else:
            reason = "no rule permits this call (default deny)"
        d = GuardDecision(call.tool, allowed, "Deny" if unsure else ref.decision, rules, texts, req, engines, reason)
        self._log(d)
        return d

    def record(self, call: ToolCall, session: Session, profile: ToolProfile | None = None) -> Session:
        """Update the session after a tool call actually ran."""
        prof = profile or self.profiles.get(call.tool)
        if prof:
            session.private_data |= prof.reads_private
            session.untrusted_input |= prof.ingests_untrusted
        session.history.append(call.tool)
        return session

    def _log(self, d: GuardDecision) -> None:
        if not self.log_path:
            return
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {"ts": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"), **d.to_dict()}
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")


_GUARDS: dict[str, Guard] = {}


def check_tool_call(tool: str, arguments: dict[str, Any] | None = None, session: dict[str, Any] | None = None,
                    policy_text: str | None = None, tool_profile: dict[str, Any] | None = None) -> dict[str, Any]:
    """Stateless entry point (used by the MCP server): decide one call and return the session after it.

    `session` is {"private_data": bool, "untrusted_input": bool}; feed `session_after` back on the next call.
    """
    text = policy_text if policy_text is not None else default_policy_text()
    guard = _GUARDS.get(text)
    if guard is None:
        guard = _GUARDS[text] = Guard(text)
    prof = ToolProfile(**tool_profile) if tool_profile else None
    s = Session(bool((session or {}).get("private_data")), bool((session or {}).get("untrusted_input")))
    call = ToolCall(tool, arguments or {})
    d = guard.check(call, s, prof)
    if d.allowed:
        guard.record(call, s, prof)
    return {**d.to_dict(), "session_after": {"private_data": s.private_data, "untrusted_input": s.untrusted_input}}
