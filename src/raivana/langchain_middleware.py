"""Raivana as LangChain agent middleware: refuse a tool call that would complete the lethal trifecta.

Before each tool runs, the middleware asks an OpenID AuthZEN 1.0 policy decision point whether the call may run in
this session. The session (has the agent read private data, has it taken in untrusted input) is rebuilt from the tool
calls the agent already made, by replaying them through the PDP and passing each ``context.session_after`` on. A
refused call never runs: the agent gets a ``ToolMessage`` with ``status="error"`` that says why, and carries on.

The PDP is Raivana's own, either in-process or over HTTP. Both are deterministic: no model call, no API key::

    from langchain.agents import create_agent
    from raivana.langchain_middleware import RaivanaMiddleware

    agent = create_agent(model, tools=[query_customers, fetch_url, http_post],
                         middleware=[RaivanaMiddleware(policy="policy.txt", catalog="catalog.json")])

    # or against a running `raivana serve-authzen`
    RaivanaMiddleware(endpoint="http://127.0.0.1:8080")

The catalog maps your tool names onto the policy's vocabulary and marks the tools that read private data
(``reads_private``) or take in untrusted input (``ingests_untrusted``). See ``raivana serve-authzen --help``.

Needs ``pip install "raivana[langchain]"``.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from langchain.agents.middleware import AgentMiddleware, ToolCallRequest
    from langchain_core.messages import AIMessage, ToolMessage
except ImportError as e:  # pragma: no cover - exercised by the import test with langchain hidden
    raise ImportError('The LangChain middleware needs LangChain 1.x: pip install "raivana[langchain]"') from e

from .authzen import AuthZenPDP
from .pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable, Session

log = logging.getLogger(__name__)

__all__ = ["CLEAN", "PDPUnavailable", "RaivanaMiddleware", "Session", "executed_calls"]


def executed_calls(messages: Sequence[Any], current_id: str | None) -> list[dict[str, Any]]:
    """Tool calls the agent already made, in order, from the agent state's messages.

    The message that asks for the current call is left out with all its calls: calls in one model response run
    side by side, so none of them can carry what another one returns. Every earlier call counts as having run,
    including one whose result is missing, because it may have run. A call Raivana refused is replayed like any
    other and is refused again, so it adds nothing to the session."""
    calls: list[dict[str, Any]] = []
    for msg in messages:
        if not isinstance(msg, AIMessage):
            continue
        if current_id is not None and any(c.get("id") == current_id for c in msg.tool_calls):
            break
        calls.extend(dict(c) for c in msg.tool_calls)
    return calls


class RaivanaMiddleware(AgentMiddleware):
    """Asks an AuthZEN PDP about each tool call before it runs, and refuses the calls the PDP denies."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 subject_id: str = "langchain-user", agent_id: str | None = None,
                 context: Mapping[str, Any] | None = None, fail_open: bool = False, timeout: float = 3.0,
                 engine: str = "builtin") -> None:
        """
        Args:
            policy: plain-English policy file for the in-process PDP.
            catalog: tool catalog (a JSON file or a dict) for the in-process PDP. Default: Raivana's bundled one.
            endpoint: base URL of a running AuthZEN PDP, such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``, for example an ``Authorization`` header.
            subject_id: the user the agent acts for (``subject.id``).
            agent_id: sent as ``context.agent``.
            context: extra ``context`` members for every request, for example ``delegation`` or ``approval``.
            fail_open: run the tool when the PDP is down (no connection, a timeout, or HTTP 502-504). By default the call is refused.
            timeout: seconds for each call to ``endpoint``.
            engine: decision engine for the in-process PDP: ``builtin``, ``rego`` or ``cedar``.
        """
        super().__init__()
        reserved = {"session", "arguments", "agent"} & set(context or {})
        if reserved:
            raise ValueError(f"context may not set {sorted(reserved)}: the middleware sets them")
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers,
                                timeout=timeout, engine=engine)
        self.subject = {"type": "user", "id": subject_id}
        self.agent_id = agent_id
        self.context = dict(context or {})
        if agent_id:
            self.context["agent"] = agent_id
        self.fail_open = fail_open

    @property
    def url(self) -> str | None:
        """The evaluation URL for ``endpoint``, or None for the in-process PDP."""
        return self.client.url

    @property
    def headers(self) -> dict[str, str]:
        return self.client.headers

    @property
    def pdp(self) -> AuthZenPDP | None:
        """The in-process PDP, or None when using ``endpoint``."""
        return self.client.pdp

    # ------------------------------------------------------------------ asking the PDP
    def evaluate(self, call: Mapping[str, Any], session: Session) -> tuple[bool, Session, list[str]]:
        """One decision: (permitted, session after the call, the policy's reasons)."""
        args = call.get("args")
        return self.client.evaluate(self.subject, str(call.get("name")), args if isinstance(args, Mapping) else {},
                                    session, self.context)

    def decide(self, call: Mapping[str, Any], messages: Sequence[Any]) -> tuple[bool, Session, list[str]]:
        """Rebuild the session from the calls already made, then decide the current call on it."""
        session = dict(CLEAN)
        for earlier in executed_calls(messages, call.get("id")):
            _, session, _ = self.evaluate(earlier, session)
        return self.evaluate(call, session)

    # ------------------------------------------------------------------ the middleware hooks
    def _verdict(self, request: ToolCallRequest) -> ToolMessage | None:
        """None to run the tool, or the ToolMessage that refuses it."""
        call = request.tool_call
        messages = (request.state or {}).get("messages", []) if isinstance(request.state, Mapping) else []
        try:
            allowed, session, reasons = self.decide(call, messages)
        except PDPUnavailable as e:
            if self.fail_open and isinstance(e, PDPUnreachable):
                log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", call.get("name"), e)
                return None
            return self._refusal(call, f"Raivana PDP unavailable, so {call.get('name')} was not run: {e}",
                                 {"decision": None, "error": str(e)})
        if allowed:
            return None
        why = " ".join(reasons) or "No rule permits it."
        return self._refusal(call, f"Blocked by Raivana: {call.get('name')} was not run. {why}",
                             {"decision": False, "session": session, "reasons": reasons})

    @staticmethod
    def _refusal(call: Mapping[str, Any], text: str, detail: dict[str, Any]) -> ToolMessage:
        return ToolMessage(content=text, tool_call_id=call.get("id") or "", name=call.get("name"), status="error",
                           artifact={"raivana": detail})

    def wrap_tool_call(self, request: ToolCallRequest,
                       handler: Callable[[ToolCallRequest], Any]) -> Any:
        refusal = self._verdict(request)
        return refusal if refusal is not None else handler(request)

    async def awrap_tool_call(self, request: ToolCallRequest,
                              handler: Callable[[ToolCallRequest], Awaitable[Any]]) -> Any:
        refusal = await asyncio.to_thread(self._verdict, request)
        return refusal if refusal is not None else await handler(request)
