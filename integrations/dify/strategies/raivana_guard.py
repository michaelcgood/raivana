"""Ask an OpenID AuthZEN 1.0 decision point about each tool call before it runs.

The decision point keeps no state. This module carries the session for one agent run: it starts clean, takes in the
tool calls already in the conversation history, and after every permitted call passes the response's
``context.session_after`` on as the next request's ``context.session``. A call the decision point denies is not run.
"""

from __future__ import annotations

import errno
import json
import logging
import socket
import urllib.error
import urllib.request
from collections.abc import Generator, Iterable, Mapping
from typing import Any

from dify_plugin.entities.tool import ToolInvokeMessage

EVALUATION_PATH = "/access/v1/evaluation"
FLAGS = ("private_data", "untrusted_input")

log = logging.getLogger(__name__)


class PDPUnavailable(RuntimeError):
    """The decision point could not be reached or gave no usable answer."""


class PDPUnreachable(PDPUnavailable):
    """The decision point is down. Only this may fail open: the model can cause other failures with the arguments it writes."""


# The same rules as in raivana.pdp_client, which the plugin doesn't install.
MAX_BODY = 1 << 20
_NO_ROUTE = {errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN, errno.ENETDOWN}


def _is_down(e: BaseException) -> bool:
    if isinstance(e, urllib.error.HTTPError):
        return e.code in (502, 503, 504)
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, BaseException):
        e = e.reason
    return isinstance(e, (ConnectionRefusedError, TimeoutError, socket.gaierror)) or (
        isinstance(e, OSError) and e.errno in _NO_ROUTE)


class Decision:
    def __init__(self, allowed: bool, session: dict[str, bool], reasons: list[str]) -> None:
        self.allowed = allowed
        self.session = session
        self.reasons = reasons


class AuthZenClient:
    """Posts AuthZEN evaluation requests for MCP-style ``tools/call`` actions."""

    def __init__(self, endpoint: str, token: str | None = None, subject_id: str = "dify-user",
                 timeout: float = 3.0) -> None:
        if not endpoint or not endpoint.startswith(("http://", "https://")):
            raise ValueError("raivana_endpoint must be an http:// or https:// URL")
        self.url = endpoint.rstrip("/") + EVALUATION_PATH
        self.headers = {"Content-Type": "application/json"}
        if token:
            self.headers["Authorization"] = f"Bearer {token}"
        self.subject = {"type": "user", "id": subject_id or "dify-user"}
        self.timeout = timeout if timeout and timeout > 0 else 3.0

    def request_body(self, tool: str, arguments: Mapping[str, Any], session: Mapping[str, bool]) -> dict[str, Any]:
        return {"subject": self.subject, "action": {"name": "tools/call"},
                "resource": {"type": "tool", "id": tool},
                "context": {"session": dict(session), "arguments": dict(arguments)}}

    def post(self, body: dict[str, Any]) -> Any:
        try:
            data = json.dumps(body, default=str).encode()
        except (ValueError, TypeError, RecursionError) as e:
            raise PDPUnavailable(f"the request cannot be sent: {e}") from e
        if len(data) > MAX_BODY:
            raise PDPUnavailable(f"the request is larger than the {MAX_BODY} bytes that the decision point reads")
        req = urllib.request.Request(self.url, data, self.headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 - the configured PDP URL
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            raise (PDPUnreachable if _is_down(e) else PDPUnavailable)(f"the decision point answered HTTP {e.code}") from e
        except OSError as e:
            if _is_down(e):
                raise PDPUnreachable(f"the decision point could not be reached: {e}") from e
            raise PDPUnavailable(f"the connection to the decision point failed: {e}") from e
        except Exception as e:  # noqa: BLE001 - an answer that can't be read refuses the call
            raise PDPUnavailable(f"the decision point's answer cannot be read: {e}") from e

    def evaluate(self, tool: str, arguments: Mapping[str, Any], session: Mapping[str, bool]) -> Decision:
        resp = self.post(self.request_body(tool, arguments, session))
        if not isinstance(resp, Mapping):
            raise PDPUnavailable("the decision point's answer is not a JSON object")
        ctx = resp.get("context")
        after = ctx.get("session_after") if isinstance(ctx, Mapping) else None
        if (not isinstance(resp.get("decision"), bool) or not isinstance(after, Mapping)
                or not all(isinstance(after.get(f), bool) for f in FLAGS)):
            raise PDPUnavailable("the decision point's answer has no boolean decision and context.session_after")
        reasons = [r["text"] for r in ctx.get("reasons") or []
                   if isinstance(r, Mapping) and isinstance(r.get("text"), str)]
        return Decision(resp["decision"], {f: after[f] for f in FLAGS}, reasons)


def _text(message: str) -> ToolInvokeMessage:
    return ToolInvokeMessage(type=ToolInvokeMessage.MessageType.TEXT,
                             message=ToolInvokeMessage.TextMessage(text=message))


class Guard:
    """Holds the session for one agent run and decides each tool call on it."""

    def __init__(self, client: AuthZenClient, fail_open: bool = False) -> None:
        self.client = client
        self.fail_open = fail_open
        self.session = {f: False for f in FLAGS}
        self.unavailable: str | None = None  # why the rest of the run is not decided
        self.down = False  # whether that is because the decision point is down, the only case that may fail open

    def take_history(self, calls: Iterable[tuple[str, Mapping[str, Any]]]) -> None:
        """Replay tool calls already in the conversation. Each counts as having run, so its effect is recorded."""
        try:
            for tool, arguments in calls:
                self.session = self.client.evaluate(tool, arguments, self.session).session
        except PDPUnavailable as e:
            self.unavailable, self.down = str(e), isinstance(e, PDPUnreachable)

    def check(self, tool: str, arguments: Mapping[str, Any]) -> str | None:
        """None if the call may run, or the refusal the model is told instead."""
        if self.unavailable is None:
            try:
                decision = self.client.evaluate(tool, arguments, self.session)
            except PDPUnavailable as e:
                self.unavailable, self.down = str(e), isinstance(e, PDPUnreachable)
            else:
                if decision.allowed:
                    self.session = decision.session
                    return None
                why = " ".join(decision.reasons) or "No rule permits it."
                return f"Blocked by Raivana: {tool} was not run. {why}"
        if self.fail_open and self.down:
            log.warning("Raivana decision point unavailable, running %s anyway (fail_open): %s", tool, self.unavailable)
            return None
        return f"Raivana decision point unavailable, so {tool} was not run: {self.unavailable}"


class GuardedTools:
    """Stands in for ``session.tool``: asks the guard before each ``invoke`` and runs only permitted calls."""

    def __init__(self, inner: Any, guard: Guard) -> None:
        self._inner = inner
        self._guard = guard

    def invoke(self, *, provider_type: Any, provider: str, tool_name: str,
               parameters: Mapping[str, Any]) -> Generator[ToolInvokeMessage, None, None]:
        # The parameters the tool will run with: the model's arguments merged over the tool's configured ones.
        refusal = self._guard.check(tool_name, parameters)
        if refusal is not None:
            return iter([_text(refusal)])
        return self._inner.invoke(provider_type=provider_type, provider=provider, tool_name=tool_name,
                                  parameters=parameters)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class GuardedSession:
    """Stands in for the plugin session, with ``tool`` guarded and everything else unchanged."""

    def __init__(self, inner: Any, tools: GuardedTools) -> None:
        self._inner = inner
        self.tool = tools

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)
