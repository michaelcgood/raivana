"""Raivana as an Agno tool hook: refuse a tool call that would complete the lethal trifecta.

Before a tool runs, the hook asks an OpenID AuthZEN 1.0 policy decision point whether the call may run in this
session. A refused call doesn't run: the model gets the reason in place of the tool's output, and the run carries on::

    from agno.agent import Agent
    from agno.tools.mcp import MCPTools
    from raivana.agno_hook import raivana_tool_hook

    guard = raivana_tool_hook(policy="policy.txt", catalog="catalog.json")
    agent = Agent(model=..., tools=[http_post, MCPTools(...)], tool_hooks=[guard])

    # or against a running `raivana serve-authzen`
    raivana_tool_hook(endpoint="http://127.0.0.1:8080")

``tool_hooks`` on the agent (or team) applies to every tool it can call, MCP tools included.

The session (has the agent read private data, has it taken in untrusted input) comes from two places, and a leg set in
either counts. Earlier tool calls in the run's messages, including history Agno adds from storage, are replayed
through the PDP; calls that Raivana refused are skipped, since they never ran. Calls the hook permitted are also
remembered per Agno ``session_id``, which covers calls the model asked for in the same response and sessions whose
history isn't sent to the model.

Needs ``pip install "raivana[agno]"``.
"""

from __future__ import annotations

import json
import logging
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    import agno  # noqa: F401
except ImportError as e:  # pragma: no cover - exercised when agno is not installed
    raise ImportError('The Agno tool hook needs agno: pip install "raivana[agno]"') from e

from .pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable, Session

log = logging.getLogger(__name__)

__all__ = ["RaivanaToolHook", "REFUSED_PREFIXES", "history_calls", "raivana_tool_hook"]

REFUSED_PREFIXES = ("Blocked by Raivana:", "Raivana PDP unavailable")


def _field(item: Any, name: str) -> Any:
    return item.get(name) if isinstance(item, Mapping) else getattr(item, name, None)


def _arguments(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    try:
        args = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return args if isinstance(args, dict) else {}


def history_calls(messages: Sequence[Any] | None) -> list[tuple[str, dict[str, Any]]]:
    """(tool name, arguments) of the tool calls that ran before the current model response, in order.

    The last assistant message with tool calls is the response being executed now, so it is left out; the hook's
    own memory covers calls from it that already ran. Calls whose result is a Raivana refusal are left out too.
    """
    msgs = list(messages or [])
    asked = [i for i, m in enumerate(msgs) if _field(m, "role") == "assistant" and _field(m, "tool_calls")]
    if not asked:
        return []
    refused = {str(_field(m, "tool_call_id")) for m in msgs
               if _field(m, "role") == "tool" and isinstance(_field(m, "content"), str)
               and _field(m, "content").startswith(REFUSED_PREFIXES)}
    out = []
    for i in asked[:-1]:
        for call in _field(msgs[i], "tool_calls") or []:
            fn = _field(call, "function") or {}
            name = _field(fn, "name")
            if name and str(_field(call, "id")) not in refused:
                out.append((str(name), _arguments(_field(fn, "arguments"))))
    return out


class RaivanaToolHook:
    """An Agno tool hook. Pass the instance in ``tool_hooks=[...]``; it is called once per tool call."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 subject_id: str | None = None, agent_id: str | None = None,
                 context: Mapping[str, Any] | None = None, tool_id: Callable[[str], str] | None = None,
                 fail_open: bool = False, timeout: float = 3.0, engine: str = "builtin") -> None:
        """
        Args:
            policy: plain-English policy file for the in-process PDP.
            catalog: tool catalog (a JSON file or a dict) for the in-process PDP. Default: Raivana's bundled one.
            endpoint: base URL of a running AuthZEN PDP, such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``, for example an ``Authorization`` header.
            subject_id: the user the agent acts for (``subject.id``). Default: the run's ``user_id``, else
                ``agno-user``.
            agent_id: sent as ``context.agent``. Default: the name of the agent (or team) making the call.
            context: extra ``context`` members for every request, for example ``delegation`` or ``approval``.
            tool_id: maps an Agno tool name to the catalog's tool id. Default: the name unchanged.
            fail_open: run the tool when the PDP is down (no connection, a timeout, or HTTP 502-504). By default the call is refused.
            timeout: seconds for each call to ``endpoint``.
            engine: decision engine for the in-process PDP: ``builtin``, ``rego`` or ``cedar``.
        """
        reserved = {"session", "arguments", "agent"} & set(context or {})
        if reserved:
            raise ValueError(f"context may not set {sorted(reserved)}: the hook sets them")
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers,
                                timeout=timeout, engine=engine)
        self.subject_id = subject_id
        self.agent_id = agent_id
        self.context = dict(context or {})
        self.tool_id = tool_id or (lambda name: name)
        self.fail_open = fail_open
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()
        self.__name__ = "raivana_tool_hook"

    # ------------------------------------------------------------------ remembered taint per Agno session
    def session(self, session_id: str | None) -> Session:
        """The legs this hook has seen in an Agno session (for inspection and tests)."""
        with self._lock:
            return dict(self._sessions.get(str(session_id), CLEAN))

    def reset(self, session_id: str | None = None) -> None:
        """Forget remembered taint for one session, or for all of them."""
        with self._lock:
            if session_id is None:
                self._sessions.clear()
            else:
                self._sessions.pop(str(session_id), None)

    def _remember(self, session_id: str | None, after: Session) -> None:
        with self._lock:
            cur = self._sessions.setdefault(str(session_id), dict(CLEAN))
            for k, v in after.items():
                cur[k] = cur[k] or v

    # ------------------------------------------------------------------ deciding
    def evaluate(self, tool: str, arguments: Mapping[str, Any], session: Session, subject: str,
                 agent: str | None = None) -> tuple[bool, Session, list[str]]:
        """One decision: (permitted, session after the call, the policy's reasons)."""
        context = dict(self.context)
        if self.agent_id or agent:
            context["agent"] = self.agent_id or agent
        return self.client.evaluate({"type": "user", "id": subject}, self.tool_id(tool), arguments, session, context)

    def decide(self, tool: str, arguments: Mapping[str, Any], messages: Sequence[Any] | None,
               remembered: Session | None = None, subject: str = "agno-user",
               agent: str | None = None) -> tuple[bool, Session, list[str]]:
        """Rebuild the session from earlier calls and remembered taint, then decide the current call."""
        session = dict(CLEAN)
        for name, args in history_calls(messages):
            _, session, _ = self.evaluate(name, args, session, subject, agent)
        for k, v in (remembered or {}).items():
            session[k] = session[k] or v
        return self.evaluate(tool, arguments, session, subject, agent)

    def __call__(self, function_name: str, function_call: Callable[..., Any], arguments: dict[str, Any],
                 run_context: Any = None, agent: Any = None, team: Any = None) -> Any:
        session_id = getattr(run_context, "session_id", None)
        subject = self.subject_id or getattr(run_context, "user_id", None) or "agno-user"
        who = getattr(agent, "name", None) or getattr(team, "name", None)
        args = dict(arguments or {})
        try:
            allowed, after, reasons = self.decide(function_name, args, getattr(run_context, "messages", None),
                                                  self.session(session_id), subject, who)
        except PDPUnavailable as e:
            if self.fail_open and isinstance(e, PDPUnreachable):
                log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", function_name, e)
                return function_call(**args)
            return f"Raivana PDP unavailable, so {function_name} was not run: {e}"
        if not allowed:
            why = " ".join(reasons) or "No rule permits it."
            return f"Blocked by Raivana: {function_name} was not run. {why}"
        self._remember(session_id, after)
        return function_call(**args)


def raivana_tool_hook(**kwargs: Any) -> RaivanaToolHook:
    """A tool hook for ``Agent(tool_hooks=[...])`` or ``Team(tool_hooks=[...])``. Takes the arguments of
    :class:`RaivanaToolHook`."""
    return RaivanaToolHook(**kwargs)
