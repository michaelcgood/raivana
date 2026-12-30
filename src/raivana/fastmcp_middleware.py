"""Raivana as FastMCP middleware: refuse a tool call that would complete the lethal trifecta.

Most useful on a FastMCP server that proxies or mounts several MCP servers, because that is where one session can
reach a private-data tool, an untrusted-input tool and an egress tool at once::

    from fastmcp.server import create_proxy
    from raivana.fastmcp_middleware import RaivanaMiddleware

    gateway = create_proxy({"mcpServers": {...}})
    gateway.add_middleware(RaivanaMiddleware(policy="policy.txt", catalog="catalog.json"))

Before each ``tools/call`` the middleware asks an AuthZEN 1.0 decision point (Raivana's, in-process or over HTTP)
whether the call may run, given what the session has already done. A refused call raises ``ToolError`` and never
reaches the tool.

Session state is kept in a store under a key, never taken from the client. FastMCP's ``session_id`` can't be the
key: on MCP 2026-07-28 connections every request is its own connection and gets a new id, so taint would never
add up. The default key is the authenticated principal; without auth, a negotiated session id on a handshake-era
HTTP connection; otherwise the call is refused. Pass ``key=`` to say what a session is (``process_key`` for a stdio
server, or an agent run id or tenant), and ``store=`` to keep state outside the process. Taint is recorded when a call is permitted, before the tool runs, so a
call that fails or times out still counts.

Needs ``pip install "raivana[fastmcp]"``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Protocol

try:
    from fastmcp.exceptions import ToolError
    from fastmcp.server.middleware import Middleware, MiddlewareContext
except ImportError as e:  # pragma: no cover
    raise ImportError('The FastMCP middleware needs FastMCP: pip install "raivana[fastmcp]"') from e

from .pdp_client import CLEAN, PDPClient, PDPUnavailable, Session

log = logging.getLogger(__name__)


class SessionStore(Protocol):
    def get(self, key: str) -> Session: ...
    def add(self, key: str, after: Mapping[str, bool]) -> None: ...


class MemorySessionStore:
    """Taint per key, in this process. Taint only accumulates; an entry expires `ttl` seconds after its last write.
    When the store is full, `add` raises, so the call is refused rather than tracked badly."""

    def __init__(self, ttl: float = 3600, max_entries: int = 100_000) -> None:
        self.ttl, self.max_entries = ttl, max_entries
        self._data: dict[str, tuple[float, Session]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Session:
        with self._lock:
            entry = self._data.get(key)
            if entry is None or entry[0] < time.monotonic():
                self._data.pop(key, None)
                return dict(CLEAN)
            return dict(entry[1])

    def add(self, key: str, after: Mapping[str, bool]) -> None:
        with self._lock:
            now = time.monotonic()
            if key not in self._data and len(self._data) >= self.max_entries:
                for k in [k for k, (exp, _) in self._data.items() if exp < now]:
                    del self._data[k]
                if len(self._data) >= self.max_entries:
                    raise RuntimeError("session store full")
            old = self._data.get(key, (0.0, CLEAN))[1]
            self._data[key] = (now + self.ttl, {k: old[k] or after.get(k) is True for k in CLEAN})


def _principal() -> str | None:
    """The authenticated caller: the access token's client id and subject, if FastMCP auth is configured.

    The subject is the token's ``sub`` claim, or its ``subject`` field if there is no such claim. A token with neither
    doesn't say whose it is, so all such tokens of one client share a key. FastMCP's own ``current_principal`` keys
    those on the token instead, but then a refreshed token would start with a clean record. The issuer is left out for
    the same reason: it can change or be missing between two calls of one user."""
    try:
        from fastmcp.server.dependencies import get_access_token
        token = get_access_token()
    except Exception:  # noqa: BLE001 - no auth configured, or not in a request
        return None
    if token is None:
        return None
    client = getattr(token, "client_id", None) or ""
    claims = getattr(token, "claims", None)
    claims = claims if isinstance(claims, Mapping) else {}
    subject = claims.get("sub") or getattr(token, "subject", None) or ""
    if not (client or subject):
        return None
    return json.dumps([str(client), str(subject)], separators=(",", ":"))


def _negotiated_session_id(context: MiddlewareContext) -> str | None:
    """The session id negotiated on a handshake-era streamable-HTTP connection, which stays the same across calls.
    None on MCP 2026-07-28 connections, where every request is its own connection and has no stable id."""
    fctx = getattr(context, "fastmcp_context", None)
    req = getattr(fctx, "request_context", None) if fctx is not None else None
    connection = getattr(getattr(req, "session", None), "_connection", None)
    sid = getattr(connection, "session_id", None)
    return sid if isinstance(sid, str) and sid else None


def default_key(context: MiddlewareContext) -> str | None:
    """The authenticated principal if there is one (taint is then shared by all of that principal's sessions, which
    errs toward refusing). Otherwise a negotiated, stable MCP session id. Otherwise None, which refuses the call:
    pass ``key=`` (for example ``process_key`` on a stdio server) to say what a session is."""
    principal = _principal()
    if principal:
        return "p:" + principal
    sid = _negotiated_session_id(context)
    return "s:" + sid if sid else None


def process_key(context: MiddlewareContext) -> str:
    """One session per server process. Right for a stdio server, which serves a single client."""
    return "process"


class RaivanaMiddleware(Middleware):
    """Asks an AuthZEN PDP about each tool call before it runs, and refuses the calls the PDP denies."""

    def __init__(self, *, policy: str | Path | None = None, catalog: str | Path | Mapping[str, Any] | None = None,
                 endpoint: str | None = None, headers: Mapping[str, str] | None = None,
                 key: Callable[[MiddlewareContext], str | None] = default_key,
                 store: SessionStore | None = None, subject_id: str | Callable[[MiddlewareContext], str] = "mcp-user",
                 tool_id: Callable[[str], str] = lambda name: name, fail_open: bool = False, timeout: float = 3.0,
                 engine: str = "builtin") -> None:
        """
        Args:
            policy / catalog: plain-English policy and tool catalog for the in-process PDP.
            endpoint: base URL of a running AuthZEN PDP such as ``raivana serve-authzen``. Give this or ``policy``.
            headers: extra HTTP headers for ``endpoint``.
            key: function from the middleware context to the session key. Returning None refuses the call.
            store: where session taint is kept. Default: ``MemorySessionStore()``.
            subject_id: ``subject.id`` sent to the PDP, or a function of the context that returns it.
            tool_id: maps the tool name FastMCP sees (for example ``crm_query_customers`` on a proxy) to the catalog id.
            fail_open: run the tool when the PDP is unavailable. By default the call is refused.
        """
        self.client = PDPClient(policy=policy, catalog=catalog, endpoint=endpoint, headers=headers, timeout=timeout,
                                engine=engine)
        self.key = key
        self.store = store if store is not None else MemorySessionStore()
        self.subject_id = subject_id
        self.tool_id = tool_id
        self.fail_open = fail_open

    def decide(self, context: MiddlewareContext) -> str | None:
        """None to run the tool, or the reason it is refused. Records taint on a permit."""
        msg = context.message
        name = str(getattr(msg, "name", ""))
        args = getattr(msg, "arguments", None) or {}
        key = self.key(context)
        if not key:
            return (f"Blocked by Raivana: {name} was not run, because there is no authenticated principal or stable "
                    "session to track. Configure auth, or pass key= to RaivanaMiddleware.")
        subject = self.subject_id(context) if callable(self.subject_id) else self.subject_id
        try:
            allowed, after, reasons = self.client.evaluate({"type": "user", "id": subject}, self.tool_id(name), args,
                                                           self.store.get(key))
            if allowed:
                self.store.add(key, after)
                return None
        except PDPUnavailable as e:
            if self.fail_open:
                log.warning("Raivana PDP unavailable, running %s anyway (fail_open): %s", name, e)
                return None
            return f"Raivana PDP unavailable, so {name} was not run: {e}"
        except Exception as e:  # noqa: BLE001 - a store failure refuses the call
            return f"Blocked by Raivana: {name} was not run ({e})."
        return f"Blocked by Raivana: {name} was not run. {' '.join(reasons) or 'No rule permits it.'}"

    async def on_call_tool(self, context: MiddlewareContext, call_next: Callable[[MiddlewareContext], Any]) -> Any:
        refusal = await asyncio.to_thread(self.decide, context)
        if refusal is not None:
            raise ToolError(refusal)
        return await call_next(context)
