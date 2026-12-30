"""Raivana as a Google Agent Development Kit (ADK) plugin: refuse a tool call that would complete the lethal trifecta.

Before each tool runs, the plugin asks an OpenID AuthZEN 1.0 policy decision point whether the call may run in this
session. A refused call doesn't run: the model gets ``{"error": "..."}`` with the reason as the tool's result, and the
agent carries on::

    from google.adk.apps import App
    from raivana.adk_plugin import RaivanaPlugin

    app = App(name="support", root_agent=root_agent,
              plugins=[RaivanaPlugin(policy="policy.txt", catalog="catalog.json")])

    # or against a running `raivana serve-authzen`
    RaivanaPlugin(endpoint="http://127.0.0.1:8080")

A plugin on the app covers every tool of every agent it runs, MCP toolsets included. Without a runner plugin, pass
``plugin.before_tool_callback_for_agent`` as an agent's ``before_tool_callback``.

The session's taint (has it read private data, has it taken in untrusted input) is kept in the ADK session's state
under ``raivana_session``, so it lasts as long as the session, across turns, and goes where the session service stores
it. A call is counted when it is permitted, before it runs. Calls the model asks for in one response may therefore
see each other's taint, which only makes the plugin stricter.

Needs ``pip install "raivana[adk]"`` (Python 3.11+).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

try:
    from google.adk.plugins.base_plugin import BasePlugin
except ImportError as e:  # pragma: no cover - exercised when google-adk is not installed
    raise ImportError('The ADK plugin needs google-adk: pip install "raivana[adk]"') from e

from .pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable, Session

log = logging.getLogger(__name__)

__all__ = ["STATE_KEY", "RaivanaPlugin"]

STATE_KEY = "raivana_session"


class RaivanaPlugin(BasePlugin):
    """Asks an AuthZEN PDP about each tool call before it runs, and refuses the calls the PDP denies."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 subject_id: str | None = None, agent_id: str | None = None,
                 context: Mapping[str, Any] | None = None, tool_id: Callable[[str], str] | None = None,
                 fail_open: bool = False, timeout: float = 3.0, engine: str = "builtin",
                 name: str = "raivana") -> None:
        """
        Args:
            policy: plain-English policy file for the in-process PDP.
            catalog: tool catalog (a JSON file or a dict) for the in-process PDP. Default: Raivana's bundled one.
            endpoint: base URL of a running AuthZEN PDP, such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``, for example an ``Authorization`` header.
            subject_id: the user the agent acts for (``subject.id``). Default: the ADK session's user id.
            agent_id: sent as ``context.agent``. Default: the name of the agent making the call.
            context: extra ``context`` members for every request, for example ``delegation`` or ``approval``.
            tool_id: maps an ADK tool name to the catalog's tool id. Default: the name unchanged.
            fail_open: run the tool when the PDP is down (no connection, a timeout, or HTTP 502-504). By default the call is refused.
            timeout: seconds for each call to ``endpoint``.
            engine: decision engine for the in-process PDP: ``builtin``, ``rego`` or ``cedar``.
            name: the plugin's name on the runner.
        """
        super().__init__(name=name)
        reserved = {"session", "arguments", "agent"} & set(context or {})
        if reserved:
            raise ValueError(f"context may not set {sorted(reserved)}: the plugin sets them")
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers,
                                timeout=timeout, engine=engine)
        self.subject_id = subject_id
        self.agent_id = agent_id
        self.context = dict(context or {})
        self.tool_id = tool_id or (lambda name: name)
        self.fail_open = fail_open

    def evaluate(self, tool: str, arguments: Mapping[str, Any], session: Session, *, user: str | None = None,
                 agent: str | None = None) -> tuple[bool, Session, list[str]]:
        """One decision: (permitted, session after the call, the policy's reasons)."""
        context = dict(self.context)
        if self.agent_id or agent:
            context["agent"] = self.agent_id or agent
        subject = {"type": "user", "id": self.subject_id or user or "adk-user"}
        return self.client.evaluate(subject, self.tool_id(tool), arguments, session, context)

    @staticmethod
    def session_of(state: Any) -> Session:
        """The taint recorded in an ADK session's state; anything malformed counts as tainted."""
        saved = state.get(STATE_KEY) if state is not None else None
        if saved is None:
            return dict(CLEAN)
        if not isinstance(saved, Mapping):
            return {k: True for k in CLEAN}
        return {k: saved.get(k) is not False for k in CLEAN}

    def _verdict(self, tool: Any, tool_args: Mapping[str, Any], tool_context: Any) -> dict[str, Any] | None:
        name = getattr(tool, "name", str(tool))
        state = getattr(tool_context, "state", None)
        try:
            allowed, after, reasons = self.evaluate(
                name, dict(tool_args or {}), self.session_of(state),
                user=getattr(tool_context, "user_id", None), agent=getattr(tool_context, "agent_name", None))
        except PDPUnavailable as e:
            if self.fail_open and isinstance(e, PDPUnreachable):
                log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", name, e)
                return None
            return {"error": f"Raivana PDP unavailable, so {name} was not run: {e}",
                    "raivana": {"decision": None, "error": str(e)}}
        if allowed:
            if state is not None:
                # Merge with what is there now: a call decided at the same time may have written since.
                current = self.session_of(state)
                state[STATE_KEY] = {k: current[k] or after[k] for k in CLEAN}
            return None
        why = " ".join(reasons) or "No rule permits it."
        return {"error": f"Blocked by Raivana: {name} was not run. {why}",
                "raivana": {"decision": False, "session": after, "reasons": reasons}}

    async def before_tool_callback(self, *, tool: Any, tool_args: dict[str, Any],
                                   tool_context: Any) -> dict[str, Any] | None:
        return await asyncio.to_thread(self._verdict, tool, tool_args, tool_context)

    async def before_tool_callback_for_agent(self, tool: Any, args: dict[str, Any],
                                             tool_context: Any) -> dict[str, Any] | None:
        """The same check, with the signature of an agent's ``before_tool_callback``."""
        return await self.before_tool_callback(tool=tool, tool_args=args, tool_context=tool_context)
