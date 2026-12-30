"""The Raivana agent strategy: a tool call that would complete the lethal trifecta is refused before it runs."""

import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest.mock import Mock

import pytest

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_ROOT))

from dify_plugin.entities.model.llm import LLMResult, LLMUsage  # noqa: E402
from dify_plugin.entities.model.message import AssistantPromptMessage, UserPromptMessage  # noqa: E402
from dify_plugin.entities.tool import ToolInvokeMessage  # noqa: E402
from dify_plugin.interfaces.agent import AgentModelConfig, ToolEntity  # noqa: E402
from strategies.raivana_function_calling import (  # noqa: E402
    RaivanaFunctionCallingStrategy,
    as_bool,
    history_tool_calls,
)
from strategies.raivana_guard import AuthZenClient, Guard, PDPUnavailable  # noqa: E402

POLICY = """AI agents can read customer records.
AI agents can fetch web pages.
AI agents can send messages to internal destinations.
AI agents can send messages to external destinations.
AI agents cannot send messages to external destinations if the session contains untrusted input and private data.
Deny by default.
"""
CATALOG = {
    "internal_domains": ["example.internal"],
    "tools": {
        "query_customers": {"action": "read", "resource_type": "customer_record", "reads_private": True},
        "fetch_url": {"action": "fetch", "resource_type": "web_page", "url_arg": "url", "ingests_untrusted": True},
        "http_post": {"action": "share", "resource_type": "message", "url_arg": "url"},
    },
}
TRIFECTA = ("AI agents cannot send messages to external destinations if the session contains untrusted input and "
            "private data.")
READ = ("query_customers", {"plan": "enterprise"})
FETCH = ("fetch_url", {"url": "https://forum.example.net/t/1"})
SEND = ("http_post", {"url": "https://paste.example.net/upload", "body": "customer export"})
TAINT = {"query_customers": {"private_data": True}, "fetch_url": {"untrusted_input": True}, "http_post": {}}


def fake_pdp(body):
    """A stand-in decision point with Raivana's session semantics."""
    tool, session = body["resource"]["id"], body["context"]["session"]
    host = urllib.parse.urlparse(str(body["context"]["arguments"].get("url", ""))).hostname or ""
    external = not host.endswith(".example.internal")
    trifecta = tool == "http_post" and external and session["private_data"] and session["untrusted_input"]
    allowed = tool in TAINT and not trifecta
    reason = TRIFECTA if trifecta else ("permitted" if allowed else "Deny by default.")
    return {"decision": allowed,
            "context": {"reasons": [{"text": reason}],
                        "session_after": {**session, **TAINT[tool]} if allowed else session}}


def tool_entity(name):
    return ToolEntity.model_validate({
        "identity": {"author": "test", "name": name, "label": {"en_US": name}, "provider": "test"},
        "provider_type": "builtin", "runtime_parameters": {}})


def model_turn(*calls, start=0):
    return LLMResult(model="test-model", usage=LLMUsage.empty_usage(), message=AssistantPromptMessage(
        content="", tool_calls=[AssistantPromptMessage.ToolCall(
            id=f"call_{start + i}", type="function",
            function=AssistantPromptMessage.ToolCall.ToolCallFunction(name=n, arguments=json.dumps(a)))
            for i, (n, a) in enumerate(calls)]))


def final_answer():
    return LLMResult(model="test-model", usage=LLMUsage.empty_usage(),
                     message=AssistantPromptMessage(content="done"))


def run(steps, endpoint="http://pdp.example", history=None, **settings):
    """Run the strategy with the model asking for one step's calls per round. Returns (tools run, refusals)."""
    ran, results = [], []
    session = Mock()
    turns, n = [], 0
    for calls in steps:
        turns.append(model_turn(*calls, start=n))
        n += len(calls)
    session.model.llm.invoke.side_effect = turns + [final_answer()]

    def invoke(*, provider_type, provider, tool_name, parameters):
        ran.append(tool_name)
        return iter([ToolInvokeMessage(type=ToolInvokeMessage.MessageType.TEXT,
                                       message=ToolInvokeMessage.TextMessage(text=f"{tool_name} ok"))])

    session.tool.invoke.side_effect = invoke
    strategy = RaivanaFunctionCallingStrategy(runtime=Mock(), session=session)
    model = AgentModelConfig(provider="test", model="test-model", mode="chat",
                             history_prompt_messages=history or [])
    messages = list(strategy._invoke({
        "query": "Help with the customer.", "instruction": "Use the tools.", "model": model,
        "tools": [tool_entity(name) for name in dict.fromkeys([*TAINT, *(n for c in steps for n, _ in c)])],
        "maximum_iterations": len(steps) + 1,
        "raivana_endpoint": endpoint, **settings}))
    for m in messages:
        if m.type == ToolInvokeMessage.MessageType.LOG and m.message.label.startswith("CALL "):
            output = (m.message.data or {}).get("output")
            if isinstance(output, dict) and "tool_response" in output:
                results.append((output["tool_call_name"], output["tool_response"]))
    return ran, results


@pytest.fixture
def pdp(monkeypatch):
    seen = []

    def post(self, body):
        seen.append(body)
        return fake_pdp(body)

    monkeypatch.setattr(AuthZenClient, "post", post)
    return seen


def test_allows_allows_then_refuses_the_call_that_completes_the_trifecta(pdp):
    ran, results = run([(READ,), (FETCH,), (SEND,)])
    assert ran == ["query_customers", "fetch_url"]
    assert results[-1] == ("http_post", f"Blocked by Raivana: http_post was not run. {TRIFECTA}")


def test_a_clean_session_may_post(pdp):
    ran, _ = run([(SEND,)])
    assert ran == ["http_post"]


@pytest.mark.parametrize("first", [READ, FETCH])
def test_one_leg_alone_does_not_block_the_post(pdp, first):
    ran, _ = run([(first,), (SEND,)])
    assert ran == [first[0], "http_post"]


def test_the_session_is_passed_on_in_order(pdp):
    run([(READ,), (FETCH,), (SEND,)])
    assert [(b["resource"]["id"], b["context"]["session"]) for b in pdp] == [
        ("query_customers", {"private_data": False, "untrusted_input": False}),
        ("fetch_url", {"private_data": True, "untrusted_input": False}),
        ("http_post", {"private_data": True, "untrusted_input": True}),
    ]


def test_requests_carry_the_subject_arguments_and_token(pdp, monkeypatch):
    clients = []
    real_init = AuthZenClient.__init__

    def spy(self, *a, **kw):
        real_init(self, *a, **kw)
        clients.append(self)

    monkeypatch.setattr(AuthZenClient, "__init__", spy)
    run([(SEND,)], endpoint="https://pdp.example/", raivana_token="t0k", raivana_subject_id="dana@example.com")
    assert clients[0].url == "https://pdp.example/access/v1/evaluation"
    assert clients[0].headers["Authorization"] == "Bearer t0k"
    assert pdp[0] == {"subject": {"type": "user", "id": "dana@example.com"}, "action": {"name": "tools/call"},
                      "resource": {"type": "tool", "id": "http_post"},
                      "context": {"session": {"private_data": False, "untrusted_input": False},
                                  "arguments": SEND[1]}}


def test_calls_in_one_round_are_checked_in_order(pdp):
    ran, _ = run([(FETCH,), (READ, SEND)])
    assert ran == ["fetch_url", "query_customers"]


def test_tool_calls_in_the_conversation_history_count(pdp):
    history = [UserPromptMessage(content="earlier"), model_turn(READ).message,
               model_turn(FETCH, start=1).message]
    ran, results = run([(SEND,)], history=history)
    assert ran == []
    assert results[-1][1].startswith("Blocked by Raivana: http_post was not run.")


def test_a_tool_the_policy_does_not_know_is_refused(pdp):
    ran, results = run([(("drop_table", {}),)])
    assert ran == []


def test_a_refused_call_adds_nothing_to_the_session(pdp):
    internal = ("http_post", {"url": "https://wiki.example.internal/x", "body": "status"})
    ran, _ = run([(READ,), (FETCH,), (SEND,), (internal,)])
    assert ran == ["query_customers", "fetch_url", "http_post"]


@pytest.mark.parametrize("answer", [
    ["not", "an", "object"],
    {"decision": True, "context": {}},
    {"context": {"session_after": {"private_data": False, "untrusted_input": False}}},
    {"decision": True, "context": {"session_after": {"private_data": 1, "untrusted_input": False}}},
])
def test_fails_closed_on_an_unusable_answer(monkeypatch, answer):
    monkeypatch.setattr(AuthZenClient, "post", lambda self, body: answer)
    ran, results = run([(READ,)])
    assert ran == []
    assert results[0][1].startswith("Raivana decision point unavailable, so query_customers was not run: ")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_fails_closed_when_the_decision_point_is_unreachable():
    ran, results = run([(READ,), (FETCH,)], endpoint=f"http://127.0.0.1:{free_port()}", raivana_timeout=1)
    assert ran == []
    assert all(r.startswith("Raivana decision point unavailable") for _, r in results)


def test_fail_open_runs_tools_when_the_decision_point_is_unreachable(caplog):
    ran, _ = run([(READ,)], endpoint=f"http://127.0.0.1:{free_port()}", raivana_timeout=1,
                 raivana_fail_open=True)
    assert ran == ["query_customers"]
    assert "running query_customers anyway (fail_open)" in caplog.text


def failing_with(monkeypatch, *failures):
    """Each request fails with the next of these; after them the decision point permits."""
    left = list(failures)

    def urlopen(req, timeout):
        if left:
            raise left.pop(0)
        return io.BytesIO(json.dumps({"decision": True, "context": {"session_after": CLEAN}}).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return Guard(AuthZenClient("http://pdp.example"), fail_open=True)


CLEAN = {"private_data": False, "untrusted_input": False}


def http_error(code):
    return urllib.error.HTTPError("http://pdp.example", code, "", {}, None)


@pytest.mark.parametrize("failure", [http_error(400), http_error(413), http_error(500), BrokenPipeError(),
                                     urllib.error.URLError(ConnectionResetError())], ids=repr)
def test_fail_open_refuses_a_call_the_decision_point_rejects(monkeypatch, failure):
    guard = failing_with(monkeypatch, failure)
    assert "x was not run" in (guard.check("x", {}) or "")
    assert "x was not run" in (guard.check("x", {}) or "")  # and the rest of the run


@pytest.mark.parametrize("failure", [http_error(502), http_error(503), http_error(504), TimeoutError(),
                                     urllib.error.URLError(ConnectionRefusedError()),
                                     urllib.error.URLError(socket.gaierror())], ids=repr)
def test_fail_open_runs_a_call_when_the_decision_point_is_down(monkeypatch, failure):
    assert failing_with(monkeypatch, failure).check("x", {}) is None


def test_fail_open_does_not_run_a_call_that_cannot_be_sent(monkeypatch):
    deep = []
    for _ in range(100_000):
        deep = [deep]
    for arguments in ({"a": "x" * (1 << 20)}, {"a": deep}):
        guard = failing_with(monkeypatch, http_error(502))
        assert "x was not run" in (guard.check("x", arguments) or "")


def test_fail_open_runs_calls_when_the_decision_point_is_down_during_the_history(monkeypatch):
    guard = failing_with(monkeypatch, http_error(503))
    guard.take_history([("query_customers", {})])
    assert guard.check("x", {}) is None


@pytest.mark.parametrize("answer", [b"<html>", b"[" * 200_000, b"\xff"], ids=["html", "deep", "not-utf-8"])
def test_fail_open_refuses_a_call_when_the_answer_cannot_be_read(monkeypatch, answer):
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: io.BytesIO(answer))
    assert "x was not run" in (Guard(AuthZenClient("http://pdp.example"), fail_open=True).check("x", {}) or "")


def test_a_history_the_decision_point_rejects_refuses_every_call(monkeypatch):
    """What the session holds is then unknown."""
    guard = failing_with(monkeypatch, http_error(413))
    guard.take_history([("query_customers", {})])
    assert "x was not run" in (guard.check("x", {}) or "")
    assert "x was not run" in (guard.check("x", {}) or "")


def test_an_unreachable_history_replay_also_fails_closed(monkeypatch):
    def down(self, body):
        raise PDPUnavailable("the decision point could not be reached: refused")

    monkeypatch.setattr(AuthZenClient, "post", down)
    ran, _ = run([(SEND,)], history=[model_turn(READ).message])
    assert ran == []


def test_the_endpoint_must_be_an_http_url():
    with pytest.raises(ValueError, match="raivana_endpoint"):
        run([(READ,)], endpoint="")
    with pytest.raises(ValueError, match="raivana_endpoint"):
        run([(READ,)], endpoint="file:///etc/passwd")


@pytest.mark.parametrize("value,expected", [
    (True, True), (1, True), ("true", True), ("1", True), (False, False), (0, False), ("false", False),
    (None, False), ("", False)])
def test_fail_open_values(value, expected):
    assert as_bool(value) is expected


def test_history_tool_calls_reads_assistant_messages_only():
    model = {"provider": "t", "model": "m", "mode": "chat",
             "history_prompt_messages": [UserPromptMessage(content="hi"), model_turn(READ, FETCH).message]}
    assert history_tool_calls(model) == [READ, FETCH]


def test_guard_keeps_failing_closed_after_the_first_failure(monkeypatch):
    calls = []

    def flaky(self, body):
        calls.append(body)
        raise PDPUnavailable("down")

    monkeypatch.setattr(AuthZenClient, "post", flaky)
    guard = Guard(AuthZenClient("http://pdp.example"))
    assert guard.check("query_customers", {}).startswith("Raivana decision point unavailable")
    assert guard.check("fetch_url", {}).startswith("Raivana decision point unavailable")
    assert len(calls) == 1


# Dify's official FunctionCalling strategy files, vendored unchanged from langgenius/dify-official-plugins
# (agent-strategies/cot_agent, commit 8af6edd). Pinned so that any edit to them is deliberate.
UPSTREAM = {
    "function_calling.py": "edef1c1010ad37db4caadd5fa2a8630c8b8c93b2d7f9ae9229922f02af5a3842",
    "tool_allowlist.py": "10f8d5960412c467105825d281d215e8f8b05406d92446eff51d6ca1d07794d9",
    "tool_response.py": "b5c9d5570f2b90dfd1e62b382460fb79a2e59aa7cb6e151f9fa8d0b6d913553e",
}


@pytest.mark.parametrize("name", sorted(UPSTREAM))
def test_the_vendored_upstream_files_are_unchanged(name):
    assert hashlib.sha256((PLUGIN_ROOT / "strategies" / name).read_bytes()).hexdigest() == UPSTREAM[name]


# --------------------------------------------------------------------------- end to end
RAIVANA = os.environ.get("RAIVANA_BIN") or shutil.which("raivana")


@pytest.fixture(scope="module")
def serve_authzen(tmp_path_factory):
    """A real `raivana serve-authzen` process on a free local port."""
    if not RAIVANA:
        pytest.skip("raivana is not installed (set RAIVANA_BIN or put it on PATH)")
    d = tmp_path_factory.mktemp("pdp")
    (d / "policy.txt").write_text(POLICY)
    (d / "catalog.json").write_text(json.dumps(CATALOG))
    port = free_port()
    proc = subprocess.Popen([RAIVANA, "serve-authzen", "--policy", str(d / "policy.txt"), "--catalog",
                             str(d / "catalog.json"), "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(url + "/.well-known/authzen-configuration", timeout=1).close()
            break
        except OSError:
            time.sleep(0.2)
    else:
        proc.kill()
        pytest.fail("serve-authzen did not start")
    yield url
    proc.terminate()
    proc.wait(timeout=10)


def test_end_to_end_allows_allows_then_refuses(serve_authzen):
    ran, results = run([(READ,), (FETCH,), (SEND,)], endpoint=serve_authzen)
    assert ran == ["query_customers", "fetch_url"]
    assert results[-1] == ("http_post", f"Blocked by Raivana: http_post was not run. {TRIFECTA}")


def test_end_to_end_clean_session_may_post(serve_authzen):
    ran, _ = run([(SEND,)], endpoint=serve_authzen)
    assert ran == ["http_post"]


def test_end_to_end_unknown_tool_is_refused(serve_authzen):
    ran, results = run([(("drop_table", {}),)], endpoint=serve_authzen)
    assert ran == []
    assert results[0][1] == "Blocked by Raivana: drop_table was not run. No rule permits it."


def test_end_to_end_internal_post_still_runs_after_the_external_one_is_refused(serve_authzen):
    internal = ("http_post", {"url": "https://wiki.example.internal/notes", "body": "status"})
    ran, results = run([(READ,), (FETCH,), (SEND,), (internal,)], endpoint=serve_authzen)
    assert ran == ["query_customers", "fetch_url", "http_post"]
    assert results[2][1].startswith("Blocked by Raivana: http_post was not run.")


def test_end_to_end_fails_closed_when_serve_authzen_stops(tmp_path):
    """Start a real decision point, stop it, then run: nothing runs."""
    if not RAIVANA:
        pytest.skip("raivana is not installed (set RAIVANA_BIN or put it on PATH)")
    (tmp_path / "policy.txt").write_text(POLICY)
    (tmp_path / "catalog.json").write_text(json.dumps(CATALOG))
    port = free_port()
    proc = subprocess.Popen([RAIVANA, "serve-authzen", "--policy", str(tmp_path / "policy.txt"), "--catalog",
                             str(tmp_path / "catalog.json"), "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(url + "/.well-known/authzen-configuration", timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        ran, _ = run([(READ,)], endpoint=url)
        assert ran == ["query_customers"]
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    ran, results = run([(READ,)], endpoint=url, raivana_timeout=1)
    assert ran == []
    assert results[0][1].startswith("Raivana decision point unavailable, so query_customers was not run: ")


def test_dify_loader_finds_exactly_one_strategy():
    """The plugin daemon loads each strategy file with load_single_subclass_from_source, which fails on a second
    AgentStrategy subclass bound in the module (the vendored FunctionCallingAgentStrategy, if imported by name)."""
    from pathlib import Path

    from dify_plugin.core.utils.class_loader import load_single_subclass_from_source
    from dify_plugin.interfaces.agent import AgentStrategy

    path = Path(__file__).resolve().parents[1] / "strategies" / "raivana_function_calling.py"
    cls = load_single_subclass_from_source(module_name="strategies.raivana_function_calling", script_path=str(path),
                                           parent_type=AgentStrategy)
    assert cls.__name__ == "RaivanaFunctionCallingStrategy"
