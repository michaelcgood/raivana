"""Strands Agents intervention handler: refuse the tool call that would complete the lethal trifecta.

``RaivanaIntervention`` is a Strands ``InterventionHandler``. Its ``before_tool_call`` decides each tool call, MCP tools
included, against an OpenID AuthZEN 1.0 policy decision point (Raivana's own, in process or at ``endpoint``) before the
tool runs. Each agent has its own session: the legs (private data, untrusted input, egress) of the calls permitted so
far. A refused call returns ``Deny``, so Strands cancels it and the model sees the reason as the tool result.

    from strands import Agent
    from raivana.strands_intervention import RaivanaIntervention

    agent = Agent(tools=[...], interventions=[RaivanaIntervention(policy="policy.txt", catalog="catalog.json")])

Decisions are made one at a time, so tool calls that Strands runs concurrently each see the legs of every call permitted
before them. Requires ``strands-agents`` 1.70 or later.
"""

from __future__ import annotations

import logging
import threading
import weakref
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from strands.interventions import Deny, InterventionHandler, OnError, Proceed

from .pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable, Session

log = logging.getLogger(__name__)

__all__ = ["RaivanaIntervention"]

SubjectId = str | Callable[[Mapping[str, Any]], str | None]


class RaivanaIntervention(InterventionHandler):
    """Decides every tool call against a Raivana policy and keeps one session per agent (or one for all of them)."""

    name = "raivana"

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 subject_id: SubjectId = "strands-user", agent_id: str | None = None,
                 context: Mapping[str, Any] | None = None, tool_id: Callable[[str], str] | None = None,
                 shared_session: bool = False, fail_open: bool = False, timeout: float = 3.0,
                 engine: str = "builtin") -> None:
        """
        Args:
            policy: plain-English policy file for the in-process PDP.
            catalog: tool catalog (a JSON file or a dict) for the in-process PDP. Default: Raivana's bundled one.
            endpoint: base URL of a running AuthZEN PDP, such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``, for example an ``Authorization`` header.
            subject_id: the user the agent acts for (``subject.id``), or a function of the invocation state
                (``agent(..., invocation_state={...})``) that returns it. Default: ``strands-user``.
            agent_id: sent as ``context.agent``. Default: the agent's ``name`` when it has one.
            context: extra ``context`` members for every request, for example ``delegation`` or ``approval``.
            tool_id: maps a tool name to the catalog's tool id. Default: the name unchanged.
            shared_session: one session for every agent this handler is attached to, for a swarm or graph whose
                agents pass data to each other. By default each agent has its own.
            fail_open: run the tool when the PDP is down (no connection, a timeout, or HTTP 502-504), or when `tool_id`
                or `subject_id` raises. By default the call is refused.
            timeout: seconds for each call to ``endpoint``.
            engine: decision engine for the in-process PDP: ``builtin``, ``rego`` or ``cedar``.
        """
        reserved = {"session", "arguments", "agent"} & set(context or {})
        if reserved:
            raise ValueError(f"context may not set {sorted(reserved)}: the handler sets them")
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers,
                                timeout=timeout, engine=engine)
        self.subject_id = subject_id
        self.agent_id = agent_id
        self.context = dict(context or {})
        self.tool_id = tool_id or (lambda name: name)
        self.shared_session = shared_session
        self.fail_open = fail_open
        self._sessions: weakref.WeakKeyDictionary[Any, Session] = weakref.WeakKeyDictionary()
        self._shared: Session = dict(CLEAN)
        self._lock = threading.Lock()

    @property
    def on_error(self) -> OnError:
        """An error inside the handler refuses the call, unless ``fail_open``."""
        return "proceed" if self.fail_open else "deny"

    def _session_for(self, agent: Any) -> Session:
        if self.shared_session or agent is None:
            return self._shared
        try:
            return self._sessions.setdefault(agent, dict(CLEAN))
        except TypeError:  # an agent that can't be weakly referenced shares the handler's session
            return self._shared

    def session(self, agent: Any = None) -> Session:
        """The legs of the calls permitted so far, for ``agent`` (or the shared session)."""
        with self._lock:
            return dict(self._session_for(agent))

    def reset(self, agent: Any = None) -> None:
        """Start a new session for ``agent``, or for every agent when it is None."""
        with self._lock:
            if agent is None:
                self._sessions.clear()
                self._shared.update(CLEAN)
            else:
                self._session_for(agent).update(CLEAN)

    def _subject(self, invocation_state: Mapping[str, Any]) -> dict[str, str]:
        sid = self.subject_id(invocation_state) if callable(self.subject_id) else self.subject_id
        return {"type": "user", "id": sid or "strands-user"}

    def check(self, tool: str, arguments: Mapping[str, Any], agent: Any = None,
              invocation_state: Mapping[str, Any] | None = None) -> str | None:
        """Decide one call. Returns None when it may run (and records its legs), else the refusal text."""
        context = dict(self.context)
        agent_id = self.agent_id or getattr(agent, "name", None)
        if isinstance(agent_id, str) and agent_id:
            context["agent"] = agent_id
        subject = self._subject(invocation_state or {})
        with self._lock:
            session = self._session_for(agent)
            try:
                allowed, after, reasons = self.client.evaluate(subject, self.tool_id(tool), arguments, session,
                                                               context)
            except PDPUnavailable as e:
                if self.fail_open and isinstance(e, PDPUnreachable):
                    log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", tool, e)
                    return None
                return f"Raivana PDP unavailable, so {tool} was not run: {e}"
            if not allowed:
                return f"Blocked by Raivana: {tool} was not run. {' '.join(reasons) or 'No rule permits it.'}"
            for k, v in after.items():
                session[k] = session[k] or v
            return None

    def before_tool_call(self, event: Any, **kwargs: Any) -> Proceed | Deny:
        tool_use = event.tool_use
        arguments = tool_use.get("input") or {}
        if not isinstance(arguments, Mapping):
            arguments = {"input": arguments}
        refusal = self.check(tool_use["name"], arguments, getattr(event, "agent", None),
                             getattr(event, "invocation_state", None))
        return Deny(reason=refusal) if refusal else Proceed()
