"""Ask an AuthZEN 1.0 decision point about one MCP tool call, resource read or prompt, for the framework integrations.

The PDP is Raivana's own, either in-process (``policy=``) or a running ``raivana serve-authzen`` (``endpoint=``).
Any failure to get a usable answer raises ``PDPUnavailable`` and callers refuse the call. Told to fail open, they run it only
on ``PDPUnreachable``: other failures can come from the request, which an agent or an attacker may have written.
Standard library only.
"""

from __future__ import annotations

import errno
import json
import socket
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .authzen import EVALUATION, MAX_BODY, AuthZenPDP, Catalog, load_policy

Session = dict[str, bool]
CLEAN: Session = {"private_data": False, "untrusted_input": False}


class PDPUnavailable(RuntimeError):
    """The PDP could not be reached or gave no usable answer."""


class PDPUnreachable(PDPUnavailable):
    """The PDP is down: no connection, no answer in time, or a proxy that says so. Only this may fail open."""


_NO_ROUTE = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN, errno.ENETDOWN}


def _is_down(e: BaseException) -> bool:
    """Whether the PDP is down, and not just unhappy with this request: a server can refuse a request that is too large by
    closing the connection."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code in (502, 503, 504)
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, BaseException):
        e = e.reason
    return isinstance(e, (ConnectionRefusedError, TimeoutError, socket.gaierror)) or (
        isinstance(e, OSError) and e.errno in _NO_ROUTE)


class PDPClient:
    """One AuthZEN evaluation per tool call, resource read or prompt: (permitted, session after the call, the policy's reasons)."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None, timeout: float = 3.0,
                 engine: str = "builtin") -> None:
        if (policy is None) == (endpoint is None):
            raise ValueError("give either policy (in-process PDP) or endpoint (a running AuthZEN PDP)")
        self.timeout = timeout
        self.headers = {"Content-Type": "application/json", **(headers or {})}
        self.url = endpoint.rstrip("/") + EVALUATION if endpoint else None
        self.pdp: AuthZenPDP | None = None
        if policy is not None:
            compiled, dictionary = load_policy(policy)
            cat = Catalog.from_dict(dict(catalog)) if isinstance(catalog, Mapping) else Catalog.load(catalog)
            self.pdp = AuthZenPDP(compiled, engine, cat, dictionary)

    def _post(self, body: dict[str, Any]) -> Any:
        assert self.url is not None
        data = json.dumps(body).encode()
        if len(data) > MAX_BODY:  # serve-authzen refuses it unread, which a proxy in between can report as a PDP that is down
            raise PDPUnavailable(f"the request is larger than the {MAX_BODY} bytes that the PDP reads")
        req = urllib.request.Request(self.url, data, self.headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - the configured PDP URL
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            raise (PDPUnreachable if _is_down(e) else PDPUnavailable)(f"the PDP answered HTTP {e.code}") from e
        except OSError as e:
            if _is_down(e):
                raise PDPUnreachable(f"the PDP could not be reached: {e}") from e
            raise PDPUnavailable(f"the connection to the PDP failed: {e}") from e

    def evaluate(self, subject: Mapping[str, Any], tool: str, arguments: Mapping[str, Any] | None,
                 session: Session, context: Mapping[str, Any] | None = None) -> tuple[bool, Session, list[str]]:
        return self._evaluate({"subject": dict(subject), "action": {"name": "tools/call"},
                               "resource": {"type": "tool", "id": tool},
                               "context": {**(context or {}), "session": dict(session),
                                           "arguments": dict(arguments or {})}})

    def evaluate_read(self, subject: Mapping[str, Any], uri: str, session: Session) -> tuple[bool, Session, list[str]]:
        """The same for reading the MCP resource `uri`, which the catalog's ``resources`` describe by URI prefix."""
        return self._evaluate({"subject": dict(subject), "action": {"name": "resources/read"},
                               "resource": {"type": "resource", "id": uri}, "context": {"session": dict(session)}},
                              reads=True)

    def evaluate_prompt(self, subject: Mapping[str, Any], name: str, session: Session) -> tuple[bool, Session, list[str]]:
        """The same for getting the MCP prompt `name`, which the catalog's ``prompts`` describe."""
        return self._evaluate({"subject": dict(subject), "action": {"name": "prompts/get"},
                               "resource": {"type": "prompt", "id": name}, "context": {"session": dict(session)}},
                              reads=True)

    def _evaluate(self, body: dict[str, Any], reads: bool = False) -> tuple[bool, Session, list[str]]:
        try:
            resp = self.pdp.evaluation(body) if self.pdp is not None else self._post(body)
        except PDPUnavailable:
            raise
        except Exception as e:  # noqa: BLE001 - any failure refuses the call
            raise PDPUnavailable(f"the PDP failed: {e}") from e
        if not isinstance(resp, Mapping):
            raise PDPUnavailable("the PDP response is not a JSON object")
        ctx: Any = resp.get("context")
        after = ctx.get("session_after") if isinstance(ctx, Mapping) else None
        if (not isinstance(resp.get("decision"), bool) or not isinstance(after, Mapping)
                or not all(isinstance(after.get(k), bool) for k in CLEAN)):
            raise PDPUnavailable("the PDP response has no boolean decision and context.session_after")
        checked = ctx.get("checked_types")
        if reads and resp["decision"] and not (isinstance(checked, list) and checked):
            # up to 0.3.20 it ignored the catalog's prompts and took a URI only for its first matching entry
            raise PDPUnavailable("the PDP is too old to check resources and prompts: upgrade raivana serve-authzen")
        reasons = [r["text"] for r in ctx.get("reasons") or []
                   if isinstance(r, Mapping) and isinstance(r.get("text"), str)]
        return resp["decision"], {k: after[k] for k in CLEAN}, reasons
