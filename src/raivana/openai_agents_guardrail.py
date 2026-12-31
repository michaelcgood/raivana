"""Raivana as an OpenAI Agents SDK tool guardrail: refuse a tool call that would complete the lethal trifecta.

Before a tool runs, the guardrail asks an OpenID AuthZEN 1.0 policy decision point whether the call may run in this
session. A refused call doesn't run: the model gets the reason in place of the tool's output, and the run carries on::

    from agents import Agent, function_tool
    from agents.mcp import MCPServerStdio
    from raivana.openai_agents_guardrail import raivana_guardrail

    guard = raivana_guardrail(policy="policy.txt", catalog="catalog.json")

    @function_tool(tool_input_guardrails=[guard])
    def http_post(url: str, body: str) -> str: ...

    crm = MCPServerStdio(params={...}, tool_input_guardrails=[guard])   # every tool on this server
    agent = Agent(name="support", tools=[http_post], mcp_servers=[crm])

    # or against a running `raivana serve-authzen`
    raivana_guardrail(endpoint="http://127.0.0.1:8080")

Attach the same guardrail to every tool and MCP server the agent can use; a tool without it is neither checked nor
counted.

The session (has the agent read private data, has it taken in untrusted input) comes from two places. The tool calls in
the run's input, such as the history from ``result.to_input_list()`` or a session, are replayed through the PDP. Calls
permitted earlier in the same run are remembered by the guardrail, because the SDK doesn't show a guardrail the items a
run has generated so far. Calls the model asks for in one response may therefore see each other, which can only make
the guardrail stricter.

Needs ``pip install "raivana[openai-agents]"``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import weakref
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from agents import ToolGuardrailFunctionOutput, ToolInputGuardrail, ToolInputGuardrailData
except ImportError as e:  # pragma: no cover - exercised when openai-agents is not installed
    raise ImportError('The OpenAI Agents SDK guardrail needs openai-agents: pip install "raivana[openai-agents]"') from e

from .pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable, Session

log = logging.getLogger(__name__)

__all__ = ["RaivanaToolGuard", "history_calls", "raivana_guardrail"]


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


def history_calls(items: Sequence[Any] | None) -> list[tuple[str, dict[str, Any]]]:
    """(tool name, arguments) of every function call in a run's input items, in order."""
    return [(str(_field(i, "name")), _arguments(_field(i, "arguments")))
            for i in items or [] if _field(i, "type") == "function_call"]


class RaivanaToolGuard:
    """The decision logic behind ``raivana_guardrail``; use ``.guardrail`` as the SDK's ``ToolInputGuardrail``."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 subject_id: str = "openai-agents-user", agent_id: str | None = None,
                 context: Mapping[str, Any] | None = None, tool_id: Callable[[str], str] | None = None,
                 fail_open: bool = False, timeout: float = 3.0, engine: str = "builtin") -> None:
        """
        Args:
            policy: plain-English policy file for the in-process PDP.
            catalog: tool catalog (a JSON file or a dict) for the in-process PDP. Default: Raivana's bundled one.
            endpoint: base URL of a running AuthZEN PDP, such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``, for example an ``Authorization`` header.
            subject_id: the user the agent acts for (``subject.id``).
            agent_id: sent as ``context.agent``. Default: the name of the agent making the call.
            context: extra ``context`` members for every request, for example ``delegation`` or ``approval``.
            tool_id: maps an SDK tool name to the catalog's tool id. Default: the name unchanged.
            fail_open: run the tool when the PDP is down (no connection, a timeout, or HTTP 502-504). By default the call is refused.
            timeout: seconds for each call to ``endpoint``.
            engine: decision engine for the in-process PDP: ``builtin``, ``rego`` or ``cedar``.
        """
        reserved = {"session", "arguments", "agent"} & set(context or {})
        if reserved:
            raise ValueError(f"context may not set {sorted(reserved)}: the guardrail sets them")
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers,
                                timeout=timeout, engine=engine)
        self.subject = {"type": "user", "id": subject_id}
        self.agent_id = agent_id
        self.context = dict(context or {})
        self.tool_id = tool_id or (lambda name: name)
        self.fail_open = fail_open
        self._runs: dict[int, Session] = {}
        self._lock = threading.Lock()
        self.guardrail: ToolInputGuardrail[Any] = ToolInputGuardrail(guardrail_function=self._check, name="raivana")

    # ------------------------------------------------------------------ session state for the current run
    def _run_session(self, run_marker: Any) -> Session:
        with self._lock:
            return dict(self._runs.get(id(run_marker), CLEAN))

    def _remember(self, run_marker: Any, after: Session) -> None:
        key = id(run_marker)
        with self._lock:
            if key not in self._runs:
                self._runs[key] = dict(CLEAN)
                weakref.finalize(run_marker, self._runs.pop, key, None)
            for k, v in after.items():
                self._runs[key][k] = self._runs[key][k] or v

    # ------------------------------------------------------------------ deciding
    def evaluate(self, tool: str, arguments: Mapping[str, Any], session: Session,
                 agent: str | None = None) -> tuple[bool, Session, list[str]]:
        """One decision: (permitted, session after the call, the policy's reasons)."""
        context = dict(self.context)
        if self.agent_id or agent:
            context["agent"] = self.agent_id or agent
        return self.client.evaluate(self.subject, self.tool_id(tool), arguments, session, context)

    def decide(self, tool: str, arguments: Mapping[str, Any], history: Sequence[Any] | None,
               run_session: Session | None = None, agent: str | None = None) -> tuple[bool, Session, list[str]]:
        """Rebuild the session from the run's input and this run's earlier calls, then decide the current call."""
        session = dict(CLEAN)
        for name, args in history_calls(history):
            _, session, _ = self.evaluate(name, args, session, agent)
        for k, v in (run_session or {}).items():
            session[k] = session[k] or v
        return self.evaluate(tool, arguments, session, agent)

    def _verdict(self, data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
        tc = data.context
        name = tc.tool_name
        agent = getattr(data.agent, "name", None)
        marker = tc.usage
        try:
            allowed, session, reasons = self.decide(name, _arguments(tc.tool_arguments), tc.turn_input,
                                                    self._run_session(marker), agent)
        except PDPUnavailable as e:
            if self.fail_open and isinstance(e, PDPUnreachable):
                log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", name, e)
                return ToolGuardrailFunctionOutput.allow({"raivana": {"decision": None, "error": str(e)}})
            return ToolGuardrailFunctionOutput.reject_content(
                f"Raivana PDP unavailable, so {name} was not run: {e}",
                {"raivana": {"decision": None, "error": str(e)}})
        if allowed:
            self._remember(marker, session)
            return ToolGuardrailFunctionOutput.allow({"raivana": {"decision": True, "session": session}})
        why = " ".join(reasons) or "No rule permits it."
        return ToolGuardrailFunctionOutput.reject_content(
            f"Blocked by Raivana: {name} was not run. {why}",
            {"raivana": {"decision": False, "session": session, "reasons": reasons}})

    async def _check(self, data: ToolInputGuardrailData) -> ToolGuardrailFunctionOutput:
        return await asyncio.to_thread(self._verdict, data)


def raivana_guardrail(**kwargs: Any) -> ToolInputGuardrail[Any]:
    """A tool input guardrail for ``function_tool(tool_input_guardrails=[...])`` and MCP servers'
    ``tool_input_guardrails``. Takes the arguments of :class:`RaivanaToolGuard`."""
    return RaivanaToolGuard(**kwargs).guardrail
