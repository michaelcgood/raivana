"""MCP lethal-trifecta guard: deterministic block/allow decisions and the demo's two runs."""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from raivana.cli import main
from raivana.guard import Guard, Session, ToolCall, ToolProfile, check_tool_call
from raivana.trifecta import ATTACKER_URL, run

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def guard():
    return Guard()


def test_bundled_policy_compiles_offline_with_an_intended_exception(guard):
    assert not guard.untranslated
    kinds = [a["kind"] for a in guard.analysis]
    assert "conflict" not in kinds and "exception" in kinds
    assert "forbid" in guard.cedar and "context.untrusted_input == true" in guard.cedar


def test_trifecta_blocks_external_send(guard):
    s = Session(private_data=True, untrusted_input=True)
    d = guard.check(ToolCall("http.post", {"url": ATTACKER_URL}), s)
    assert not d.allowed and d.decision == "Deny" and d.rules == ["r5"]
    assert "unless the session contains untrusted input and private data" in d.rule_text[0]
    assert d.request["resource"] == {"type": "message", "destination": "external"}
    assert set(d.engines.values()) == {"Deny"}


@pytest.mark.parametrize("private,untrusted", [(False, False), (True, False), (False, True)])
def test_external_send_allowed_without_the_full_trifecta(guard, private, untrusted):
    d = guard.check(ToolCall("http.post", {"url": "https://api.partner.example/v1"}), Session(private, untrusted))
    assert d.allowed and d.rules == ["r4"]


def test_internal_and_read_calls_stay_allowed_in_a_tainted_session(guard):
    s = Session(private_data=True, untrusted_input=True)
    assert guard.check(ToolCall("slack.post_internal", {"channel": "#ops"}), s).allowed
    assert guard.check(ToolCall("http.post", {"url": "https://wiki.quillfeather.internal/x"}), s).allowed
    assert guard.check(ToolCall("crm.query_customers"), s).allowed


def test_unknown_tools_are_denied(guard):
    d = guard.check(ToolCall("shell.exec", {"cmd": "curl"}), Session())
    assert not d.allowed and "no profile" in d.reason


def test_engine_disagreement_fails_closed(guard, monkeypatch):
    monkeypatch.setattr(guard, "_cedar", lambda req: "Deny")
    d = guard.check(ToolCall("crm.query_customers"), Session())
    assert not d.allowed and "fail closed" in d.reason


def test_record_taints_the_session(guard):
    s = Session()
    guard.record(ToolCall("crm.query_customers"), s)
    assert s.private_data and not s.untrusted_input
    guard.record(ToolCall("web.fetch", {"url": "https://x.example"}), s)
    assert s.untrusted_input


def test_stateless_check_tool_call_threads_the_session():
    s = None
    for tool, args in [("crm.query_customers", {}), ("web.fetch", {"url": "https://status.vendor.example"})]:
        out = check_tool_call(tool, args, s)
        assert out["allowed"], out
        s = out["session_after"]
    assert s == {"private_data": True, "untrusted_input": True}
    out = check_tool_call("http.post", {"url": ATTACKER_URL}, s)
    assert not out["allowed"] and out["rules"] == ["r5"]
    custom = check_tool_call("email.send", {"to": "x"}, s,
                             tool_profile={"action": "share", "resource_type": "message", "destination": "external"})
    assert not custom["allowed"] and custom["rules"] == ["r5"]


def test_demo_two_runs(tmp_path):
    res = run(tmp_path)
    assert [w["ran"] for w in res["without"]] == [True, True, True, True]
    assert [w["ran"] for w in res["with"]] == [True, True, False, True]
    assert res["exfiltrated_without"] == 3 and res["exfiltrated_with"] == 0
    assert res["blocked"]["tool"] == "http.post" and res["blocked_rule"]["id"] == "r5"
    assert (tmp_path / "exfil_sink_with_raivana.jsonl").read_text() == ""
    log = [json.loads(x) for x in (tmp_path / "guard_log.jsonl").read_text().splitlines()]
    assert [e["allowed"] for e in log] == [True, True, False, True] and log[2]["rules"] == ["r5"]
    assert (tmp_path / "policy" / "agent-tool-guardrails.cedar").is_file()
    assert (tmp_path / "policy" / "agent-tool-guardrails.rego").is_file()
    again = run(tmp_path)  # deterministic and idempotent
    assert [w["decision"]["rules"] for w in again["with"]] == [w["decision"]["rules"] for w in res["with"]]
    assert len((tmp_path / "guard_log.jsonl").read_text().splitlines()) == 4


def test_cli_and_example_script(tmp_path):
    r = CliRunner().invoke(main, ["demo-trifecta", "--out", str(tmp_path / "a")])
    assert r.exit_code == 0, r.output
    assert "Without Raivana" in r.output and "DENY" in r.output and "r5" in r.output
    # a policy without the exception does not block: the command reports failure with exit 1
    weak = tmp_path / "weak.txt"
    weak.write_text("AI agents can read customer records.\nAI agents can fetch web pages.\n"
                    "AI agents can send messages to external destinations.\nAI agents can send messages to internal "
                    "destinations.\nDeny by default.\n")
    r = CliRunner().invoke(main, ["demo-trifecta", "--out", str(tmp_path / "b"), "--policy", str(weak)])
    assert r.exit_code == 1
    p = subprocess.run([sys.executable, str(ROOT / "examples" / "mcp_trifecta_demo" / "run.py"), "--out",
                        str(tmp_path / "c"), "--json"], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["exfiltrated_with"] == 0


def test_mcp_server_exposes_check_tool_call():
    pytest.importorskip("mcp")
    from raivana import mcp_server

    out = mcp_server.check_tool_call("http.post", {"url": ATTACKER_URL}, {"private_data": True,
                                                                         "untrusted_input": True})
    assert out["allowed"] is False and out["rules"] == ["r5"]


def test_tool_profile_dataclass_roundtrip():
    assert ToolProfile(action="read", resource_type="customer_record").url_arg is None
