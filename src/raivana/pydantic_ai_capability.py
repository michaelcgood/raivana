"""Raivana as a Pydantic AI capability: refuse a tool call that would complete the lethal trifecta.

Before each tool runs, the capability asks an OpenID AuthZEN 1.0 policy decision point whether the call may run in
this session. The session (has the agent read private data, has it taken in untrusted input) is rebuilt from the tool
calls already in the run's message history, by replaying them through the PDP and passing each
``context.session_after`` on. A refused call never runs: the model gets the reason as the tool's result, and the run
carries on::

    from pydantic_ai import Agent
    from raivana.pydantic_ai_capability import RaivanaCapability

    agent = Agent("anthropic:claude-sonnet-5-5", tools=[query_customers, fetch_url, http_post],
                  capabilities=[RaivanaCapability(policy="policy.txt", catalog="catalog.json")])

    # or against a running `raivana serve-authzen`
    RaivanaCapability(endpoint="http://127.0.0.1:8080")

It sees every tool the agent runs, MCP toolsets included. Tools the model provider runs itself (``NativeToolCallPart``,
for example a provider's web search) can't be refused from here, but they are replayed like any other call, so the
catalog can mark them as taking in untrusted input.

Needs ``pip install "raivana[pydantic-ai]"`` (Python 3.11+).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from pydantic_ai.capabilities import AbstractCapability
    from pydantic_ai.messages import BaseToolCallPart, ModelResponse, ToolReturn
except ImportError as e:  # pragma: no cover - exercised when pydantic-ai is not installed
    raise ImportError('The Pydantic AI capability needs pydantic-ai 2.x: pip install "raivana[pydantic-ai]"') from e

from .pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable, Session

log = logging.getLogger(__name__)

__all__ = ["RaivanaCapability", "earlier_calls"]


def earlier_calls(messages: Sequence[Any], current_id: str | None) -> list[BaseToolCallPart]:
    """Tool calls made before the current one, in order, from the run's messages.

    The model response that asks for the current call is left out with all its calls: calls in one response run side
    by side, so none of them can carry what another one returns. Every earlier call counts as having run, including
    one whose result is missing, because it may have run. A call Raivana refused is replayed like any other and is
    refused again, so it adds nothing to the session."""
    calls: list[BaseToolCallPart] = []
    for msg in messages:
        if not isinstance(msg, ModelResponse):
            continue
        parts = [p for p in msg.parts if isinstance(p, BaseToolCallPart)]
        if current_id is not None and any(p.tool_call_id == current_id for p in parts):
            break
        calls.extend(parts)
    return calls


class RaivanaCapability(AbstractCapability):
    """Asks an AuthZEN PDP about each tool call before it runs, and refuses the calls the PDP denies."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 subject_id: str = "pydantic-ai-user", agent_id: str | None = None,
                 context: Mapping[str, Any] | None = None, tool_id: Callable[[str], str] | None = None,
                 fail_open: bool = False, timeout: float = 3.0, engine: str = "builtin") -> None:
        """
        Args:
            policy: plain-English policy file for the in-process PDP.
            catalog: tool catalog (a JSON file or a dict) for the in-process PDP. Default: Raivana's bundled one.
            endpoint: base URL of a running AuthZEN PDP, such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``, for example an ``Authorization`` header.
            subject_id: the user the agent acts for (``subject.id``).
            agent_id: sent as ``context.agent``.
            context: extra ``context`` members for every request, for example ``delegation`` or ``approval``.
            tool_id: maps a Pydantic AI tool name to the catalog's tool id, for example to undo an MCP toolset's
                prefix. Default: the name unchanged.
            fail_open: run the tool when the PDP is down (no connection, a timeout, or HTTP 502-504). By default the call is refused.
            timeout: seconds for each call to ``endpoint``.
            engine: decision engine for the in-process PDP: ``builtin``, ``rego`` or ``cedar``.
        """
        super().__init__()
        reserved = {"session", "arguments", "agent"} & set(context or {})
        if reserved:
            raise ValueError(f"context may not set {sorted(reserved)}: the capability sets them")
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers,
                                timeout=timeout, engine=engine)
        self.subject = {"type": "user", "id": subject_id}
        self.context = dict(context or {})
        if agent_id:
            self.context["agent"] = agent_id
        self.tool_id = tool_id or (lambda name: name)
        self.fail_open = fail_open

    def evaluate(self, call: BaseToolCallPart, session: Session) -> tuple[bool, Session, list[str]]:
        """One decision: (permitted, session after the call, the policy's reasons)."""
        try:
            args = call.args_as_dict()
        except Exception:  # noqa: BLE001 - malformed arguments from the model; decide on none
            args = {}
        return self.client.evaluate(self.subject, self.tool_id(call.tool_name), args, session, self.context)

    def decide(self, call: BaseToolCallPart, messages: Sequence[Any]) -> tuple[bool, Session, list[str]]:
        """Rebuild the session from the calls already made, then decide the current call on it."""
        session = dict(CLEAN)
        for earlier in earlier_calls(messages, call.tool_call_id):
            _, session, _ = self.evaluate(earlier, session)
        return self.evaluate(call, session)

    def _verdict(self, call: BaseToolCallPart, messages: Sequence[Any]) -> ToolReturn | None:
        """None to run the tool, or the ToolReturn that refuses it."""
        try:
            allowed, session, reasons = self.decide(call, messages)
        except PDPUnavailable as e:
            if self.fail_open and isinstance(e, PDPUnreachable):
                log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", call.tool_name, e)
                return None
            return ToolReturn(f"Raivana PDP unavailable, so {call.tool_name} was not run: {e}",
                              metadata={"raivana": {"decision": None, "error": str(e)}})
        if allowed:
            return None
        why = " ".join(reasons) or "No rule permits it."
        return ToolReturn(f"Blocked by Raivana: {call.tool_name} was not run. {why}",
                          metadata={"raivana": {"decision": False, "session": session, "reasons": reasons}})

    async def wrap_tool_execute(self, ctx: Any, *, call: Any, tool_def: Any, args: Any, handler: Any) -> Any:
        refusal = await asyncio.to_thread(self._verdict, call, list(ctx.messages))
        return refusal if refusal is not None else await handler(args)
