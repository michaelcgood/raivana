"""Raivana as CrewAI tool-call hooks: refuse a tool call that would complete the lethal trifecta.

Before each tool runs, the hook asks an OpenID AuthZEN 1.0 policy decision point whether the call may run in this
crew's session. A refused call doesn't run: the agent gets the policy's reason as the tool's result, and carries on::

    from raivana.crewai_hooks import RaivanaCrewGuard

    guard = RaivanaCrewGuard(policy="policy.txt", catalog="catalog.json").install()
    crew.kickoff()

    # or against a running `raivana serve-authzen`
    RaivanaCrewGuard(endpoint="http://127.0.0.1:8080").install()

CrewAI's tool-call hooks are global, so an installed guard checks every tool call of every crew and agent in the
process, MCP tools included. ``guard.uninstall()`` removes it; ``with RaivanaCrewGuard(...):`` installs it for a block.

Taint (has it read private data, has it taken in untrusted input) is kept per crew, or per agent for an agent run
without a crew, for as long as that object lives: a crew that read private data in one kickoff is still tainted in
the next. ``guard.reset(crew)`` clears it. A call is counted when it is permitted, before it runs.

Needs ``pip install "crewai>=1.15.30"``. There is no raivana extra for it: crewai requires ``mcp<2``, which
conflicts with raivana's ``mcp`` extra.
"""

from __future__ import annotations

import logging
import threading
import weakref
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

try:
    from crewai.hooks import (
        register_after_tool_call_hook,
        register_before_tool_call_hook,
        unregister_after_tool_call_hook,
        unregister_before_tool_call_hook,
    )
except ImportError as e:  # pragma: no cover - exercised when crewai is not installed
    raise ImportError('The CrewAI hooks need crewai: pip install "crewai>=1.15.30"') from e

from .pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable, Session

log = logging.getLogger(__name__)

__all__ = ["RaivanaCrewGuard"]

# What CrewAI hands the agent when a before-hook blocks a call; the after-hook swaps in the policy's reason.
_CREWAI_BLOCKED = "Tool execution blocked by hook."


class RaivanaCrewGuard:
    """Asks an AuthZEN PDP about each CrewAI tool call before it runs, and blocks the calls the PDP denies."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 subject_id: str = "crewai-user", agent_id: str | None = None,
                 context: Mapping[str, Any] | None = None, tool_id: Callable[[str], str] | None = None,
                 fail_open: bool = False, timeout: float = 3.0, engine: str = "builtin") -> None:
        """
        Args:
            policy: plain-English policy file for the in-process PDP.
            catalog: tool catalog (a JSON file or a dict) for the in-process PDP. Default: Raivana's bundled one.
            endpoint: base URL of a running AuthZEN PDP, such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``, for example an ``Authorization`` header.
            subject_id: the user the crew acts for (``subject.id``).
            agent_id: sent as ``context.agent``. Default: the role of the agent making the call.
            context: extra ``context`` members for every request, for example ``delegation`` or ``approval``.
            tool_id: maps a tool name to the catalog's tool id. Default: the name unchanged. For an MCP tool the
                name is the one the server gives it, without the prefix CrewAI adds.
            fail_open: run the tool when the PDP is down (no connection, a timeout, or HTTP 502-504). By default the call is refused.
            timeout: seconds for each call to ``endpoint``.
            engine: decision engine for the in-process PDP: ``builtin``, ``rego`` or ``cedar``.
        """
        reserved = {"session", "arguments", "agent"} & set(context or {})
        if reserved:
            raise ValueError(f"context may not set {sorted(reserved)}: the guard sets them")
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers,
                                timeout=timeout, engine=engine)
        self.subject_id = subject_id
        self.agent_id = agent_id
        self.context = dict(context or {})
        self.tool_id = tool_id or (lambda name: name)
        self.fail_open = fail_open
        self._sessions: dict[int, Session] = {}
        self._refusals: dict[int, str] = {}
        self._lock = threading.Lock()
        self._installed = False

    # -- installing ---------------------------------------------------------------------------------------------

    def install(self) -> RaivanaCrewGuard:
        """Register the hooks with CrewAI. Returns the guard."""
        if not self._installed:
            register_before_tool_call_hook(self.before_tool_call)
            register_after_tool_call_hook(self.after_tool_call)
            self._installed = True
        return self

    def uninstall(self) -> None:
        """Remove the hooks from CrewAI."""
        if self._installed:
            unregister_before_tool_call_hook(self.before_tool_call)
            unregister_after_tool_call_hook(self.after_tool_call)
            self._installed = False

    def __enter__(self) -> RaivanaCrewGuard:
        return self.install()

    def __exit__(self, *exc: object) -> None:
        self.uninstall()

    # -- sessions -----------------------------------------------------------------------------------------------

    @staticmethod
    def tool_name(ctx: Any) -> str:
        """The tool's own name. CrewAI prefixes MCP tools with their server; this undoes that when it can."""
        original = getattr(getattr(getattr(ctx, "tool", None), "_original_tool", None), "_original_tool_name", None)
        return original if isinstance(original, str) and original else ctx.tool_name

    @staticmethod
    def _owner(ctx: Any) -> Any:
        return getattr(ctx, "crew", None) or getattr(ctx, "agent", None)

    def session_for(self, owner: Any) -> Session:
        """The taint recorded for a crew (or an agent run without one)."""
        with self._lock:
            return dict(self._sessions.get(id(owner), CLEAN))

    def reset(self, owner: Any = None) -> None:
        """Forget the taint of one crew or agent, or of all of them."""
        with self._lock:
            if owner is None:
                self._sessions.clear()
            else:
                self._sessions.pop(id(owner), None)

    def _remember(self, owner: Any, after: Session) -> None:
        key = id(owner)
        with self._lock:
            if key not in self._sessions and owner is not None:
                weakref.finalize(owner, self._forget, key)
            current = self._sessions.get(key, CLEAN)
            self._sessions[key] = {k: current[k] or after[k] for k in CLEAN}

    def _forget(self, key: int) -> None:
        with self._lock:
            self._sessions.pop(key, None)

    # -- hooks --------------------------------------------------------------------------------------------------

    def evaluate(self, tool: str, arguments: Mapping[str, Any], session: Session, *,
                 agent: str | None = None) -> tuple[bool, Session, list[str]]:
        """One decision: (permitted, session after the call, the policy's reasons)."""
        context = dict(self.context)
        if self.agent_id or agent:
            context["agent"] = self.agent_id or agent
        subject = {"type": "user", "id": self.subject_id}
        return self.client.evaluate(subject, self.tool_id(tool), arguments, session, context)

    def before_tool_call(self, ctx: Any) -> bool | None:
        """CrewAI before-tool-call hook: ``False`` blocks the call."""
        try:
            return self._decide(ctx)
        except Exception as e:  # noqa: BLE001 - CrewAI ignores an exception from a hook and runs the tool
            log.exception("Raivana could not check %s, so it was not run", ctx.tool_name)
            return self._refuse(ctx, f"Blocked by Raivana: {ctx.tool_name} was not run ({type(e).__name__}).")

    def _decide(self, ctx: Any) -> bool | None:
        name = self.tool_name(ctx)
        owner = self._owner(ctx)
        role = getattr(getattr(ctx, "agent", None), "role", None)
        try:
            allowed, after, reasons = self.evaluate(name, dict(ctx.tool_input or {}), self.session_for(owner),
                                                    agent=role)
        except PDPUnavailable as e:
            if self.fail_open and isinstance(e, PDPUnreachable):
                log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", name, e)
                return None
            return self._refuse(ctx, f"Raivana PDP unavailable, so {name} was not run: {e}")
        if allowed:
            self._remember(owner, after)
            return None
        why = " ".join(reasons) or "No rule permits it."
        log.info("Raivana blocked %s: %s", name, why)
        return self._refuse(ctx, f"Blocked by Raivana: {name} was not run. {why}")

    def _refuse(self, ctx: Any, message: str) -> bool:
        with self._lock:
            self._refusals[id(ctx.tool_input)] = message
        return False

    def after_tool_call(self, ctx: Any) -> str | None:
        """CrewAI after-tool-call hook: replaces CrewAI's generic "blocked" text with the reason."""
        with self._lock:
            message = self._refusals.pop(id(ctx.tool_input), None)
        result = getattr(ctx, "tool_result", None)
        if message and isinstance(result, str) and result.startswith(_CREWAI_BLOCKED):
            return message
        return None
