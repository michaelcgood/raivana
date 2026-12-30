"""One session's lethal-trifecta guard, shared by the integrations that wrap a framework's tools.

``SessionGuard.check`` decides a tool call against an OpenID AuthZEN 1.0 policy decision point (Raivana's own, in
process or at ``endpoint``) and records the legs of every call it permits. Decisions are made one at a time, so calls a
framework runs in parallel each see the legs of every call permitted before them. Standard library only.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .pdp_client import CLEAN, PDPClient, PDPUnavailable, PDPUnreachable, Session

log = logging.getLogger(__name__)

__all__ = ["SessionGuard"]


class SessionGuard:
    """Decides tool calls against a Raivana policy and keeps one session, for frameworks whose tools are wrapped."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 subject_id: str = "agent-user", agent_id: str | None = None,
                 context: Mapping[str, Any] | None = None, tool_id: Callable[[str], str] | None = None,
                 fail_open: bool = False, timeout: float = 3.0, engine: str = "builtin") -> None:
        """
        Args:
            policy: plain-English policy file for the in-process PDP.
            catalog: tool catalog (a JSON file or a dict) for the in-process PDP. Default: Raivana's bundled one.
            endpoint: base URL of a running AuthZEN PDP, such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``, for example an ``Authorization`` header.
            subject_id: the user the agent acts for (``subject.id``).
            agent_id: sent as ``context.agent`` when given.
            context: extra ``context`` members for every request, for example ``delegation`` or ``approval``.
            tool_id: maps a tool name to the catalog's tool id. Default: the name unchanged.
            fail_open: run the tool when the PDP is down (no connection, a timeout, or HTTP 502-504). By default the call is refused.
            timeout: seconds for each call to ``endpoint``.
            engine: decision engine for the in-process PDP: ``builtin``, ``rego`` or ``cedar``.
        """
        reserved = {"session", "arguments", "agent"} & set(context or {})
        if reserved:
            raise ValueError(f"context may not set {sorted(reserved)}: the guard sets them")
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers,
                                timeout=timeout, engine=engine)
        self.subject = {"type": "user", "id": subject_id}
        self.context = dict(context or {})
        if agent_id:
            self.context["agent"] = agent_id
        self.tool_id = tool_id or (lambda name: name)
        self.fail_open = fail_open
        self._session: Session = dict(CLEAN)
        self._lock = threading.Lock()

    @property
    def session(self) -> Session:
        """The legs of the calls permitted so far."""
        with self._lock:
            return dict(self._session)

    def reset(self) -> None:
        """Start a new session."""
        with self._lock:
            self._session = dict(CLEAN)

    def check(self, tool: str, arguments: Mapping[str, Any]) -> str | None:
        """Decide one call. Returns None when it may run (and records its legs), else the refusal text."""
        with self._lock:
            try:
                allowed, after, reasons = self.client.evaluate(self.subject, self.tool_id(tool), arguments,
                                                               self._session, self.context)
            except PDPUnavailable as e:
                if self.fail_open and isinstance(e, PDPUnreachable):
                    log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", tool, e)
                    return None
                return f"Raivana PDP unavailable, so {tool} was not run: {e}"
            if not allowed:
                return f"Blocked by Raivana: {tool} was not run. {' '.join(reasons) or 'No rule permits it.'}"
            for k, v in after.items():
                self._session[k] = self._session[k] or v
            return None
