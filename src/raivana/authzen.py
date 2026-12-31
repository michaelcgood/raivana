"""An OpenID AuthZEN Authorization API 1.0 policy decision point (PDP) for MCP tool calls.

    raivana serve-authzen --policy policy.txt --engine rego --port 8080

Endpoints (AuthZEN 1.0):

* ``GET  /.well-known/authzen-configuration`` - PDP metadata
* ``POST /access/v1/evaluation``              - one decision
* ``POST /access/v1/evaluations``             - a batch, with ``options.evaluations_semantic`` set to
  ``execute_all`` (default), ``deny_on_first_deny`` or ``permit_on_first_permit``

Requests in the COAZ-MCP shape (``action.name`` is an MCP method such as ``tools/call`` or ``resources/read``) are
normalized into Raivana's canonical input before evaluation::

    {"subject": {"role": "ai_agent", "kind": "nhi", ...}, "action": "share",
     "resource": {"type": "message", "destination": "external", ...},
     "environment": {"delegation": "valid", "private_data": true, "untrusted_input": true, "human_approval": false}}

The same input goes to the selected engine: Raivana's built-in evaluator, Rego (``opa eval``) or Cedar
(``cedarpy``). With Rego or Cedar the built-in evaluator decides too, and the call is denied if they disagree.
No language model is involved at any point.

Environment attributes are computed by the PDP and cannot be set directly by the caller:

* ``delegation`` / ``delegation_status`` - from ``context.delegation`` (``aud`` and ``exp`` of the delegated token):
  ``valid`` only when the token has not expired and its audience includes the MCP server, or a gateway that the
  catalog's ``gateways`` lists the server behind
* ``private_data`` / ``untrusted_input`` - the session's taint flags, from ``context.session``. The PDP keeps no
  state: each MCP response carries ``context.session_after``, and the PEP passes it as the next call's
  ``context.session`` once the call has run. Items of a batch are independent (Authorization API 1.0, section 7.1)
* ``human_approval`` - true only when ``context.approval.status`` is ``"approved"``

A denial that human approval would lift (the same request, re-evaluated with ``human_approval`` true, is permitted)
carries an ARAP ``access_request`` hint, which makes it requestable. Any other denial is a hard block. Responses
carry no obligations: under AuthZEN Obligations a PDP returns them only to a PEP that has opted in, and the ARAP
hint alone is enough for a requestable denial.
"""

from __future__ import annotations

import copy
import datetime as _dt
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ._local_http import addressed_here, listens_locally
from ._url import CONTROL, url_host
from .analysis import evaluate, missing_fact
from .exact import unmatched_denials
from .ir import CombiningAlgorithm, Effect, Policy

DATA = resources.files("raivana") / "data" / "authzen"
ENGINES = ("builtin", "rego", "cedar")
SEMANTICS = ("execute_all", "deny_on_first_deny", "permit_on_first_permit")
WELL_KNOWN = "/.well-known/authzen-configuration"
EVALUATION = "/access/v1/evaluation"
EVALUATIONS = "/access/v1/evaluations"
MAX_BODY = 1 << 20

# MCP client-to-server methods named by the COAZ-MCP binding
MCP_METHODS = {
    "tools/list", "tools/call", "resources/list", "resources/read", "resources/subscribe", "resources/unsubscribe",
    "prompts/list", "prompts/get", "completion/complete", "logging/setLevel", "tasks/get", "tasks/result",
    "tasks/cancel", "tasks/list",
}
# environment attributes only the PDP may set
RESERVED_ENV = {"delegation", "delegation_status", "private_data", "untrusted_input", "human_approval", "mcp_method"}


class RequestError(ValueError):
    """The request is malformed: HTTP 400."""


class EngineUnavailable(RuntimeError):
    """The selected engine cannot run (not installed, or cannot express the policy)."""


def default_policy_text() -> str:
    return (DATA / "mcp_policy.txt").read_text(encoding="utf-8")


def authzen_dictionary_path() -> str:
    return str(DATA / "authzen-dictionary.yaml")


def compile_policy(text: str, policy_id: str = "mcp-authzen") -> tuple[Policy, Any]:
    """Compile plain-English policy text with the offline rules engine. Fails if any sentence is not understood, or if a word
    was not and the policy could permit more without it."""
    from .composer import PolicyComposer
    from .guard import guard_dictionary_path
    from .nhi.policy import nhi_dictionary_path

    composer = PolicyComposer(engine="rules", learn=False, extra_dictionaries=(
        nhi_dictionary_path(), guard_dictionary_path(), authzen_dictionary_path()))
    res = composer.translate(text, policy_id=policy_id, formats=["json"])
    res.require_exact(composer.dictionary)
    return res.policy, composer.dictionary


def load_policy(path: str | Path | None = None) -> tuple[Policy, Any]:
    """A policy from plain-English text (any extension) or Raivana IR (``.json``); the bundled one if None."""
    if path is None:
        return compile_policy(default_policy_text())
    p = Path(path)
    if p.suffix == ".json":
        from .dictionary import AttributeDictionary

        return Policy.load(str(p)), AttributeDictionary.default([authzen_dictionary_path()])
    stem = re.sub(r"[^a-z0-9]+", "-", p.stem.lower()).strip("-")
    return compile_policy(p.read_text(encoding="utf-8"),
                          "mcp-authzen" if stem in ("", "policy", "mcp-policy") else stem)


# =========================================================================== catalog
@dataclass
class Profile:
    """How a tool (or an MCP resource URI prefix, or a prompt) maps onto the policy vocabulary."""

    action: str
    resource_type: str
    url_arg: str | None = None  # argument holding a destination URL -> resource.destination
    destination: str | None = None  # fixed destination (internal/external) when the tool has no URL
    reads_private: bool = False  # once it runs, the session holds private data
    ingests_untrusted: bool = False  # once it runs, the session holds untrusted content


# A URI that every server reads the same way: no escapes, query, port, user name, or empty or dot segments.
# file:/// is the usual way to write a local file, which has no host but may have a Windows drive.
_PLAIN_URI = re.compile(r"(?:file://(?:/[A-Za-z]:(?=/))?|[a-z][a-z0-9+.-]*:/)(?:/(?!\.+(?:/|\Z))[A-Za-z0-9._~-]+)+/?\Z")
_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*\Z")


def _comparable(prefix: str, uri: str) -> bool:
    """Whether a prefix is written the way an ordinary `uri` is, so that not matching means it is something else."""
    return bool(_PLAIN_URI.match(prefix + "x")) and prefix.startswith("file:///") == uri.startswith("file:///")


@dataclass
class Catalog:
    tools: dict[str, Profile] = field(default_factory=dict)
    resources: list[tuple[str, Profile]] = field(default_factory=list)
    internal_domains: tuple[str, ...] = ()
    prompts: dict[str, Profile] = field(default_factory=dict)
    servers: dict[str, Catalog] = field(default_factory=dict)  # by server id: its own tools, resources and prompts
    gateways: dict[str, tuple[str, ...]] = field(default_factory=dict)  # a token's audience -> the servers behind it
    general: list[tuple[str, Profile]] = field(default_factory=list)  # in a server's view: the resources of the whole catalog

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Catalog:
        servers, gateways = data.get("servers") or {}, data.get("gateways") or {}
        if not isinstance(servers, dict) or not all(
                s and isinstance(c, dict) and c.keys() <= {"tools", "resources", "prompts"} for s, c in servers.items()):
            raise ValueError("catalog servers: each server id needs an object with tools, resources or prompts")
        if not isinstance(gateways, dict) or not all(
                g and isinstance(b, list) and all(isinstance(s, str) and s for s in b) for g, b in gateways.items()):
            raise ValueError("catalog gateways: each gateway id needs a list of the server ids behind it")
        tools = {name: Profile(**p) for name, p in (data.get("tools") or {}).items()}
        res = []
        for r in data.get("resources") or []:
            r = dict(r)
            prefix = r.pop("uri_prefix")
            res.append((prefix, Profile(action=r.pop("action", "read"), **r)))
        prompts = {name: Profile(**{"action": "read", "resource_type": "prompt", **p})
                   for name, p in (data.get("prompts") or {}).items()}
        return cls(tools, res, tuple(d.lower() for d in data.get("internal_domains") or ()), prompts,
                   {s: cls.from_dict(c) for s, c in servers.items()}, {g: tuple(b) for g, b in gateways.items()})

    @classmethod
    def load(cls, path: str | Path | None = None) -> Catalog:
        text = Path(path).read_text(encoding="utf-8") if path else (DATA / "catalog.json").read_text(encoding="utf-8")
        return cls.from_dict(json.loads(text))

    def at(self, server: str) -> Catalog:
        """What this catalog says about one listed server: its own entries, then the general ones."""
        own = self.servers[server]
        general = [r for r in self.resources if all(r[0] != prefix for prefix, _ in own.resources)]
        return Catalog({**self.tools, **own.tools}, [*own.resources, *general], self.internal_domains,
                       {**self.prompts, **own.prompts}, general=self.resources)

    def views(self, server: str | None) -> list[Catalog]:
        """The catalogs that could apply to a request for `server`. One that is missing, unlisted or misspelled could be
        a server without entries of its own, or any of the listed ones, so all of them have to permit the request."""
        if server is not None and server in self.servers:
            return [self.at(server)]
        return [self, *(self.at(s) for s in self.servers)]

    def resource(self, uri: str) -> Profile | None:
        return next((p for prefix, p in self.resources if uri.startswith(prefix)), None)

    def narrower_general(self, uri: str) -> Profile | None:
        """The general entry for `uri` if it is for a narrower part than the server's own. Which of the two is stricter
        can't be known here, so both apply."""
        own = next((prefix for prefix, _ in self.resources if uri.startswith(prefix)), "")
        found = next(((prefix, p) for prefix, p in self.general if uri.startswith(prefix)), None)
        return found[1] if found and found[0] != own and found[0].startswith(own) else None

    def possible_resources(self, uri: str) -> tuple[bool, list[Profile]]:
        """The other entries a server could take `uri` for, and whether the policy must permit those as well.

        How a server reads a URI can't be known here, so this doesn't guess. An unusual or unlisted URI could be any
        entry of its scheme. An ordinary one could still be an entry inside its own, under another name for the host or
        in another letter case, or an entry that is written in an unusual way itself. That only adds to what the session
        holds, or a broad entry would be unusable."""
        scheme = uri.partition(":")[0].lower()
        if not _SCHEME.match(scheme):
            return True, [p for _, p in self.resources]

        def same_scheme(prefix: str) -> bool:
            return prefix.partition(":")[0].lower() == scheme if ":" in prefix else scheme.startswith(prefix.lower())

        def inside(prefix: str, outer: str) -> bool:
            return prefix.lower().startswith(outer.lower())

        own = next((prefix for prefix, _ in self.resources if uri.startswith(prefix)), None)
        if own is not None and _PLAIN_URI.match(uri):
            return False, [p for prefix, p in self.resources if inside(prefix, own) or (
                same_scheme(prefix) and not own.startswith(prefix) and not _comparable(prefix, uri))]
        # an entry without a scheme, such as "http", can have entries of several schemes inside it
        broad = [prefix for prefix, _ in self.resources if ":" not in prefix and same_scheme(prefix)]
        return True, [p for prefix, p in self.resources if same_scheme(prefix) or any(inside(prefix, b) for b in broad)]

    def destination(self, url: str) -> str:
        # What urlparse takes for the host, if there is one. Older Pythons take minutes over some long ones.
        host = re.match(r"[^/?#]*//([^/?#]*)", CONTROL.sub("", url))
        if host and len(host[1]) > 1024 and not host[1].isascii():
            raise RequestError("the host in the destination URL is too long")
        try:
            name = url_host(url)
        except ValueError:  # a client may still send data somewhere with it, inside or outside
            raise RequestError("the host in the destination URL is unclear") from None
        return "internal" if any(name == d or name.endswith("." + d) for d in self.internal_domains) else "external"


# =========================================================================== normalization
@dataclass
class Normalized:
    request: dict[str, Any]  # Raivana's canonical input
    profile: Profile | None = None
    mcp: bool = False
    possible: list[Profile] = field(default_factory=list)  # what else the item could be: it counts as all of them
    others: list[dict[str, Any]] = field(default_factory=list)  # the same call read in other ways: all must be permitted

    def session_after(self, allowed: bool) -> dict[str, bool]:
        env = self.request["environment"]
        profiles = [p for p in (self.profile, *self.possible) if p] if allowed else []
        return {"private_data": env["private_data"] or any(p.reads_private for p in profiles),
                "untrusted_input": env["untrusted_input"] or any(p.ingests_untrusted for p in profiles)}


def _scalar(v: Any) -> bool:
    if isinstance(v, (str, bool)):
        return True
    return isinstance(v, int) and abs(v) <= 2 ** 53  # floats are left out: Cedar has no floating-point type


def _scalars(d: Any) -> dict[str, Any]:
    """Attributes the engines can compare: strings, booleans, integers, and lists of them."""
    if not isinstance(d, dict):
        return {}
    out = {}
    for k, v in d.items():
        if _scalar(v):
            out[str(k)] = v
        elif isinstance(v, list) and v and all(_scalar(x) for x in v):
            out[str(k)] = list(v)
    return out


def _entity(req: dict[str, Any], key: str, fields: tuple[str, ...]) -> dict[str, Any]:
    v = req.get(key)
    if not isinstance(v, dict):
        raise RequestError(f"{key} is required and must be an object")
    for f in fields:
        if not isinstance(v.get(f), str) or not v[f]:
            raise RequestError(f"{key}.{f} is required and must be a non-empty string")
    if "properties" in v and not isinstance(v["properties"], dict):
        raise RequestError(f"{key}.properties must be an object")
    return v


def validate(req: Any) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    if not isinstance(req, dict):
        raise RequestError("the request body must be a JSON object")
    subject = _entity(req, "subject", ("type", "id"))
    action = _entity(req, "action", ("name",))
    resource = _entity(req, "resource", ("type", "id"))
    context = req.get("context", {})
    if not isinstance(context, dict):
        raise RequestError("context must be an object")
    return subject, action, resource, context


def _timestamp(v: Any) -> _dt.datetime | None:
    """A JWT NumericDate (seconds) or an RFC 3339 string."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        try:
            return _dt.datetime.fromtimestamp(v, _dt.timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    if isinstance(v, str):
        try:
            t = _dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None
        return t if t.tzinfo else t.replace(tzinfo=_dt.timezone.utc)
    return None


def delegation_status(delegation: Any, server: str | None, now: _dt.datetime, gateways: tuple[str, ...] = ()) -> str:
    """valid | missing | expired | audience_mismatch, for the delegated token's claims in context.delegation. `gateways`
    are the ones that `server` is behind: a client's token names the gateway it calls, not the server."""
    if not isinstance(delegation, dict):
        return "missing"
    exp = _timestamp(delegation.get("exp"))
    if exp is None:
        return "missing"
    if exp <= now:
        return "expired"
    aud = delegation.get("aud")
    auds = [aud] if isinstance(aud, str) else [a for a in aud if isinstance(a, str)] if isinstance(aud, list) else []
    return "valid" if server and any(a in auds for a in (server, *gateways)) else "audience_mismatch"


def _object(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def normalize(req: dict[str, Any], catalog: Catalog, now: _dt.datetime) -> Normalized:
    """An AuthZEN request -> Raivana's canonical input."""
    subject, action, resource, context = validate(req)
    method = action["name"]
    sess = {} if context.get("session") is None else context["session"]
    if not isinstance(sess, dict) or not all(isinstance(sess.get(k, False), bool) for k in ("private_data", "untrusted_input")):
        raise RequestError("context.session must be an object whose private_data and untrusted_input are true or false")
    approval = _object(context.get("approval"))
    env = {k: v for k, v in _scalars(context).items() if k not in RESERVED_ENV}
    env.update({
        "private_data": sess.get("private_data") is True,
        "untrusted_input": sess.get("untrusted_input") is True,
        "human_approval": approval.get("status") == "approved",
    })
    sprops, rprops = _scalars(subject.get("properties")), _scalars(resource.get("properties"))
    if method not in MCP_METHODS:  # a plain AuthZEN request: attributes pass through
        return Normalized({"subject": {**sprops, "type": subject["type"], "id": subject["id"]}, "action": method,
                           "resource": {**rprops, "type": resource["type"], "id": resource["id"]},
                           "environment": env})

    # COAZ-MCP: the subject is the user the agent acts for; the caller of the MCP method is the agent.
    raw_props = resource.get("properties") or {}
    agent = context.get("agent")
    if not isinstance(agent, str):
        act = (context.get("delegation") or {}).get("act") if isinstance(context.get("delegation"), dict) else None
        agent = act.get("sub") if isinstance(act, dict) and isinstance(act.get("sub"), str) else None
    subj = {(f"user_{k}" if k in ("role", "kind") else k): v for k, v in sprops.items()}
    subj.update({"role": "ai_agent", "kind": "nhi", "type": subject["type"], "id": subject["id"]})
    if agent:
        subj["agent"] = agent
    server = raw_props.get("server") if isinstance(raw_props.get("server"), str) else None
    if resource["type"] == "mcp_server":
        server = resource["id"]
    if "mcp_server" in context:
        named = context["mcp_server"]
        if not isinstance(named, str) or not named:
            raise RequestError("context.mcp_server must be a non-empty string")
        if server and server != named:
            raise RequestError("the request names two servers: context.mcp_server and the resource's")
        server = named
    # Where a call goes comes from the catalog and the call's URL, not from the request's own properties.
    res: dict[str, Any] = {**{k: v for k, v in rprops.items() if k not in ("type", "id", "destination")}, "mcp_type": resource["type"],
                           "id": resource["id"]}
    if server:
        res["server"] = server
    behind = tuple(g for g, servers in catalog.gateways.items() if server in servers)
    status = delegation_status(context.get("delegation"), server, now, behind)
    env.update({"mcp_method": method, "delegation": "valid" if status == "valid" else "invalid",
                "delegation_status": status})
    first: Profile | None = None
    possible: list[Profile] = []
    ways: list[dict[str, Any]] = []
    for n, view in enumerate(catalog.views(server)):
        act, types, destination, profile, more = _read_as(view, method, resource, context)
        if n == 0:
            first = profile
        elif profile:
            possible.append(profile)
        possible += more
        # Tool annotations come from the MCP server: they may only make a call stricter. So one that is marked as destructive must be
        # permitted as "delete" and as what the catalog says.
        marked = method == "tools/call" and _object(raw_props.get("annotations")).get("destructiveHint") is True
        for action_name in ("delete", act) if marked else (act,):
            for kind in types:
                to = {} if destination is None else {"destination": destination}
                way = {"subject": subj, "action": action_name, "resource": {**res, "type": kind, **to}, "environment": env}
                if way not in ways:
                    ways.append(way)
    return Normalized(ways[0], first, mcp=True, possible=possible, others=ways[1:])


def _read_as(catalog: Catalog, method: str, resource: dict[str, Any], context: dict[str, Any]) -> tuple[str, list[str], str | None, Profile | None, list[Profile]]:
    """What an MCP call is according to `catalog`: the action, the resource types that must all be permitted, the
    destination, the item's entry, and the other entries it could be."""
    item = resource["id"]
    if method == "tools/call":
        tool = catalog.tools.get(item)
        act, kind = (tool.action, tool.resource_type) if tool else ("call", "tool")
        args = _object(context.get("arguments"))
        destination = tool.destination if tool else None
        url = args.get(tool.url_arg) if tool and tool.url_arg else None
        if isinstance(url, str) and url:
            destination = catalog.destination(url)
        elif url is not None and url != "":
            destination = None  # a list, for example: the fixed destination need not be where it goes
        return act, [kind], destination or None, tool, []
    if method in ("resources/read", "resources/subscribe"):
        entry = catalog.resource(item)
        kind = entry.resource_type if entry else "mcp_resource"
        unsure, possible = catalog.possible_resources(item)
        needed = list(possible) if unsure else []
        if general := catalog.narrower_general(item):
            needed.append(general)
            possible = [*possible, general]
        return "read", list(dict.fromkeys([kind, *(p.resource_type for p in needed)])), None, entry, possible
    if method == "prompts/get":
        prompt = catalog.prompts.get(item)
        return "read", [prompt.resource_type if prompt else "prompt"], None, prompt, []
    return "list" if method.endswith("/list") else method, [resource["type"]], None, None, []


# =========================================================================== engines
class BuiltinEngine:
    name = "builtin"

    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def decide(self, request: dict[str, Any]) -> tuple[str, list[str]]:
        d = evaluate(self.policy, request)
        return d.decision, list(d.determining_rules)


class RegoEngine:
    """The generated Rego v1 module, evaluated by the `opa` CLI (one `opa eval` per decision)."""

    name = "rego"

    def __init__(self, policy: Policy, opa: str | None = None) -> None:
        from .generators.rego import RegoGenerator, package_name

        opa = opa or shutil.which("opa")
        if not opa:
            raise EngineUnavailable("--engine rego needs the opa CLI on PATH (https://www.openpolicyagent.org)")
        self.opa = opa
        self.rego = RegoGenerator().generate(policy)
        self.package = package_name(policy)
        self._dir = tempfile.TemporaryDirectory(prefix="raivana-authzen-")
        self.path = Path(self._dir.name) / "policy.rego"
        self.path.write_text(self.rego, encoding="utf-8", newline="\n")
        self.query = f'{{"decision": data.{self.package}.decision, "reasons": data.{self.package}.reasons}}'
        self.query_all = (f'[r | x := input[_]; d := data.{self.package}.decision with input as x; '
                          f'why := data.{self.package}.reasons with input as x; '
                          'r := {"decision": d, "reasons": why}]')

    def decide(self, request: dict[str, Any]) -> tuple[str, list[str]]:
        value = self._eval(self.query, request)
        return value["decision"], list(value["reasons"])

    def decide_all(self, requests: list[dict[str, Any]]) -> list[tuple[str, list[str]]]:
        """The same for several requests, in one run of `opa`."""
        values = self._eval(self.query_all, requests)
        if len(values) != len(requests):
            raise RuntimeError(f"opa eval gave {len(values)} decisions for {len(requests)} requests")
        return [(v["decision"], list(v["reasons"])) for v in values]

    def _eval(self, query: str, data: Any) -> Any:
        proc = subprocess.run([self.opa, "eval", "-f", "json", "--stdin-input", "-d", str(self.path), query],
                              input=json.dumps(data), capture_output=True, text=True, encoding="utf-8",
                              timeout=30)
        if proc.returncode != 0:
            raise RuntimeError(f"opa eval failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]


class CedarEngine:
    """The generated Cedar policy set, evaluated by the Cedar engine (cedarpy)."""

    name = "cedar"

    def __init__(self, policy: Policy, dictionary: Any = None) -> None:
        try:
            import cedarpy  # type: ignore[import-not-found]  # noqa: F401
        except ImportError as e:
            raise EngineUnavailable("--engine cedar needs cedarpy: pip install 'raivana[verify]'") from e
        if policy.combining not in (CombiningAlgorithm.DENY_OVERRIDES, CombiningAlgorithm.DENY_UNLESS_PERMIT) \
                or policy.default_effect == Effect.PERMIT:
            raise EngineUnavailable("Cedar only expresses deny-overrides with default deny: use --engine rego")
        from .generators import generate

        self.cedar = generate(policy, "cedar", dictionary).content
        self.ids = re.findall(r'^@id\("([^"]+)"\)', self.cedar, re.M)

    def decide(self, request: dict[str, Any]) -> tuple[str, list[str]]:
        import cedarpy  # type: ignore[import-not-found]

        action = request["action"]
        entities = [
            {"uid": {"type": "User", "id": "subject"}, "attrs": request["subject"], "parents": []},
            {"uid": {"type": "Resource", "id": "resource"}, "attrs": request["resource"], "parents": []},
            {"uid": {"type": "Action", "id": action}, "attrs": {}, "parents": []},
        ]
        res = cedarpy.is_authorized({"principal": 'User::"subject"', "action": f"Action::{json.dumps(action)}",
                                     "resource": 'Resource::"resource"', "context": request["environment"]},
                                    self.cedar, entities)
        diag: Any = getattr(res, "diagnostics", None)
        if getattr(diag, "errors", None):
            raise RuntimeError(f"Cedar evaluation errors: {diag.errors}")
        reasons = []
        for r in getattr(diag, "reasons", None) or []:  # cedarpy names policies policy0, policy1, ... in file order
            m = re.fullmatch(r"policy(\d+)", r)
            reasons.append(self.ids[int(m[1])] if m and int(m[1]) < len(self.ids) else r)
        return ("Permit" if res.allowed else "Deny"), reasons


def make_engine(name: str, policy: Policy, dictionary: Any = None) -> Any:
    if name == "builtin":
        return BuiltinEngine(policy)
    if name == "rego":
        return RegoEngine(policy)
    if name == "cedar":
        return CedarEngine(policy, dictionary)
    raise ValueError(f"unknown engine {name!r}: choose from {', '.join(ENGINES)}")


# =========================================================================== decision point
def _rfc3339(t: _dt.datetime) -> str:
    return t.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


@dataclass
class _Outcome:
    allowed: bool
    reasons: list[str]  # rule ids, in policy order
    code: str | None = None  # why a denial happened (None when permitted)
    error: str | None = None


class AuthZenPDP:
    """Decides AuthZEN requests against one compiled policy, with one engine. Stateless between requests."""

    def __init__(self, policy: Policy, engine: str = "builtin", catalog: Catalog | None = None,
                 dictionary: Any = None, base_url: str = "http://127.0.0.1:8080",
                 clock: Callable[[], _dt.datetime] | None = None, approval_ttl: int = 900) -> None:
        self.policy = policy
        self.catalog = catalog or Catalog.load()
        self.reference = BuiltinEngine(policy)
        self.engine = self.reference if engine == "builtin" else make_engine(engine, policy, dictionary)
        self.base_url = base_url.rstrip("/")
        self.clock = clock or _utcnow
        self.approval_ttl = approval_ttl
        catalogs = [self.catalog, *self.catalog.servers.values()]
        # as `_read_as` does: reading a resource or a prompt is always "read", and a server can mark any tool as destructive
        items = {(a, p.resource_type) for c in catalogs for p in c.tools.values() for a in (p.action, "delete")}
        items |= {("read", p.resource_type) for c in catalogs for p in (*(p for _, p in c.resources), *c.prompts.values())}
        wrong, unsure = unmatched_denials(policy, items, complete=bool(policy.source_text))
        if wrong:
            raise ValueError("the policy and the catalog use different words, so these would never apply: " + "; ".join(wrong))
        for problem in unsure:
            warnings.warn(problem, stacklevel=2)
        self._order = {r.id: i for i, r in enumerate(policy.rules)}
        self._rules = {r.id: r for r in policy.rules}

    # ------------------------------------------------------------------ metadata
    def metadata(self) -> dict[str, Any]:
        return {"policy_decision_point": self.base_url,
                "access_evaluation_endpoint": self.base_url + EVALUATION,
                "access_evaluations_endpoint": self.base_url + EVALUATIONS}

    # ------------------------------------------------------------------ deciding
    def _decide_all(self, requests: list[dict[str, Any]]) -> tuple[int, _Outcome]:
        """The first of the requests that is not permitted, or the first one if all are, and its outcome."""
        for i, request in enumerate(requests):
            if self.reference.decide(request)[0] != "Permit":  # no engine can permit this one, so ask about it alone
                return i, self._decide(request)
        known: list[tuple[str, list[str]]] | None = None
        if len(requests) > 1 and hasattr(self.engine, "decide_all"):
            try:
                known = self.engine.decide_all(requests)
            except Exception as e:  # noqa: BLE001 - any engine failure denies the request
                return 0, _Outcome(False, [], "evaluation_error", f"{self.engine.name}: {e}")
        outcomes = []
        for i, request in enumerate(requests):
            outcomes.append(self._decide(request, known[i] if known else None))
            if not outcomes[-1].allowed:
                return i, outcomes[-1]
        return 0, outcomes[0]

    def _decide(self, request: dict[str, Any], known: tuple[str, list[str]] | None = None) -> _Outcome:
        ref, ref_reasons = self.reference.decide(request)
        if self.engine is self.reference:
            decision, reasons = ref, ref_reasons
        else:
            try:
                decision, reasons = known or self.engine.decide(request)
            except Exception as e:  # noqa: BLE001 - any engine failure denies the request
                return _Outcome(False, [], "evaluation_error", f"{self.engine.name}: {e}")
            if (decision == "Permit") != (ref == "Permit"):
                return _Outcome(False, ref_reasons, "engines_disagree",
                                f"{self.engine.name} decided {decision}, the built-in evaluator {ref}")
        reasons = sorted(set(reasons), key=lambda r: self._order.get(r, len(self._order)))
        if decision == "Permit":
            if unsure := missing_fact(self.policy, request):
                return _Outcome(False, [unsure], "denied_by_policy")
            return _Outcome(True, reasons)
        return _Outcome(False, reasons, "denied_by_policy" if reasons else "no_matching_permit")

    def _reason(self, rule_id: str) -> dict[str, Any]:
        rule = self._rules.get(rule_id)
        return {"rule_id": rule_id, "effect": rule.effect.value.lower() if rule else None,
                "text": rule.source_text if rule else None}

    def _id(self, request: Any) -> str:
        blob = json.dumps({"policy": self.policy.fingerprint(), "input": request}, sort_keys=True, default=str)
        return "raz-" + hashlib.sha256(blob.encode()).hexdigest()[:16]

    def evaluation(self, req: Any) -> dict[str, Any]:
        """POST /access/v1/evaluation: one decision. Raises RequestError for a malformed request.

        For an MCP call the response's `context.session_after` holds the session's taint flags once the call has run
        (a denied call adds nothing). The PEP passes them as the next call's `context.session`."""
        now = self.clock()
        norm = normalize(req, self.catalog, now)
        ways = [norm.request, *norm.others]
        n, out = self._decide_all(ways)
        request = ways[n]
        ctx: dict[str, Any] = {"id": self._id(request), "reasons": [self._reason(r) for r in out.reasons]}
        if not out.allowed:
            ctx["reason"] = out.code
            if out.error:
                ctx["error"] = {"status": 500, "message": out.error}
            if out.code in ("denied_by_policy", "no_matching_permit") and not request["environment"]["human_approval"]:
                self._step_up(out, ctx, now, ways)
        if norm.mcp:
            ctx["session_after"] = norm.session_after(out.allowed)
            if out.allowed and request["environment"]["mcp_method"] in ("resources/read", "prompts/get"):
                # raivana.pdp_client reads this: a PDP without it doesn't check resources and prompts the same way
                ctx["checked_types"] = list(dict.fromkeys(r["resource"]["type"] for r in ways))
            if out.allowed and self.catalog.servers and norm.others:  # why session_after holds more than this reading would
                ctx["also_read_as"] = [{"action": r["action"], **{k: r["resource"][k] for k in ("type", "destination")
                                                                  if k in r["resource"]}} for r in norm.others]
        ctx["evaluated_input"] = request
        return {"decision": out.allowed, "context": ctx}

    def _step_up(self, out: _Outcome, ctx: dict[str, Any], now: _dt.datetime, needed: list[dict[str, Any]]) -> None:
        """If human approval alone would permit all the `needed` requests, say so (ARAP step-up)."""
        approved = copy.deepcopy(needed)
        for r in approved:
            r["environment"]["human_approval"] = True
        if not self._decide_all(approved)[1].allowed:
            return  # a hard block: approval would not change the outcome
        rule_id = out.reasons[0] if out.reasons else None
        text = self._rules[rule_id].source_text if rule_id in self._rules else "No rule permits this call without " \
            "human approval."
        ctx["reason"] = "approval_required"
        ctx["evaluation_id"] = ctx["id"]
        ctx["evaluated_at"] = _rfc3339(now)
        ctx["access_request"] = {
            "template": f"raivana:{self.policy.id}:{rule_id or 'default'}",
            "expires_at": _rfc3339(now + _dt.timedelta(seconds=self.approval_ttl)),
            "display": {"title": "Human approval required", "description": text}}

    def evaluations(self, body: Any) -> dict[str, Any]:
        """POST /access/v1/evaluations. Each item is decided on its own (Authorization API 1.0, section 7.1): no session
        state passes from one item to the next. An item's session taint comes only from its own `context.session`."""
        if not isinstance(body, dict):
            raise RequestError("the request body must be a JSON object")
        items = body.get("evaluations")
        if items is None or items == []:
            return self.evaluation(body)  # AuthZEN 1.0: treated as a single evaluation
        if not isinstance(items, list):
            raise RequestError("evaluations must be an array")
        options = body.get("options") or {}
        if not isinstance(options, dict):
            raise RequestError("options must be an object")
        semantic = options.get("evaluations_semantic", "execute_all")
        if semantic not in SEMANTICS:
            raise RequestError(f"options.evaluations_semantic must be one of {', '.join(SEMANTICS)}")
        defaults = {k: body[k] for k in ("subject", "action", "resource", "context") if k in body}
        results = []
        for item in items:
            merged = {**defaults, **({k: item[k] for k in ("subject", "action", "resource", "context") if k in item}
                                     if isinstance(item, dict) else {})}
            try:
                if not isinstance(item, dict):
                    raise RequestError("each evaluation must be an object")
                resp = self.evaluation(merged)
            except RequestError as e:
                resp = {"decision": False, "context": {"id": self._id(merged), "reasons": [],
                                                       "reason": "invalid_request",
                                                       "error": {"status": 400, "message": str(e)}}}
            results.append(resp)
            if (semantic == "deny_on_first_deny" and not resp["decision"]) or \
                    (semantic == "permit_on_first_permit" and resp["decision"]):
                break
        return {"evaluations": results}


# =========================================================================== HTTP
# An X-Request-ID that a reply repeats. The client of a gateway can choose it, and a proxy answers 502 to a reply whose
# headers are too large or malformed, which looks like a PDP that is down.
REQUEST_ID = re.compile(r"[!-~]([ -~]{0,198}[!-~])?")


class _Handler(BaseHTTPRequestHandler):
    server_version = "raivana-authzen"
    pdp: AuthZenPDP

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - quiet unless verbose
        if getattr(self.server, "verbose", False):
            super().log_message(format, *args)

    def _send(self, status: int, body: Any, content_type: str | None = None) -> None:
        text = body if isinstance(body, str) else json.dumps(body, indent=2) + "\n"
        data = text.encode("utf-8", "backslashreplace")  # half a character has no encoding
        self.send_response(status)
        self.send_header("Content-Type", content_type or ("text/plain; charset=utf-8" if isinstance(body, str) else "application/json"))
        self.send_header("Content-Length", str(len(data)))
        rid = self.headers.get("X-Request-ID")
        if rid and REQUEST_ID.fullmatch(rid):
            self.send_header("X-Request-ID", rid)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _refused(self) -> bool:
        """A server on this machine only answers requests addressed to it or to its public URL (DNS rebinding)."""
        url, sent = self.server.pdp.base_url, self.headers.get("Host")  # type: ignore[attr-defined]
        public = urlparse(url if "//" in url else "//" + url).hostname or ""
        host = str(self.server.server_address[0])  # type: ignore[index]
        # a browser always sends a Host; an HTTP/1.0 health check may not
        if not self.server.local or sent is None or addressed_here(sent, host, public):  # type: ignore[attr-defined]
            return False
        self.close_connection = True  # a body is not read
        self._send(400, "unknown host")
        return True

    def do_GET(self) -> None:  # noqa: N802
        if self._refused():
            return
        path = urlparse(self.path).path
        if path == WELL_KNOWN:
            self._send(200, self.server.pdp.metadata())  # type: ignore[attr-defined]
        elif path in (EVALUATION, EVALUATIONS):
            self._send(405, "use POST")
        else:
            self._send(404, "not found")

    def do_POST(self) -> None:  # noqa: N802
        if self._refused():
            return
        path = urlparse(self.path).path
        pdp: AuthZenPDP = self.server.pdp  # type: ignore[attr-defined]
        handler = {EVALUATION: pdp.evaluation, EVALUATIONS: pdp.evaluations}.get(path)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self.close_connection = True  # the body is not read, so the connection cannot be reused
            self._send(413 if length > MAX_BODY else 400, "invalid Content-Length")
            return
        raw = self.rfile.read(length)  # read even when rejecting: an unread body makes some clients see a reset
        if handler is None:
            self._send(405 if path == WELL_KNOWN else 404, "not found" if path != WELL_KNOWN else "use GET")
            return
        # Decide what to answer first: a connection without an answer looks like a PDP that is down, and so does a 5xx. What
        # fails here depends on the request, and a gateway may let calls through while its PDP is down.
        status, answer = 400, ""
        try:
            answer = json.dumps(handler(json.loads(raw.decode("utf-8") or "null")), indent=2) + "\n"
            status = 200
        except (json.JSONDecodeError, UnicodeDecodeError):
            answer = "the request body must be JSON"
        except RecursionError:
            answer = "the request body is nested too deeply"
        except RequestError as e:
            answer = str(e)[:500]
        except Exception as e:  # noqa: BLE001
            answer = f"the request could not be evaluated ({type(e).__name__})"
        self._send(status, answer, "application/json" if status == 200 else None)


def make_server(pdp: AuthZenPDP, host: str = "127.0.0.1", port: int = 8080,
                verbose: bool = False) -> ThreadingHTTPServer:
    """An HTTP server for `pdp` (port 0 picks a free port). Call serve_forever(), then shutdown()."""
    httpd = ThreadingHTTPServer((host, port), _Handler)
    httpd.daemon_threads = True
    httpd.pdp = pdp  # type: ignore[attr-defined]
    httpd.verbose = verbose  # type: ignore[attr-defined]
    httpd.local = listens_locally(host)  # type: ignore[attr-defined]
    return httpd
