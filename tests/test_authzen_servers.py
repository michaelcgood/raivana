"""serve-authzen tells servers apart: effects by server and tool name, and a gateway's token audience."""

from __future__ import annotations

import datetime as dt

import pytest

from raivana.authzen import AuthZenPDP, Catalog, RequestError, compile_policy

CRM, ARCHIVE, GATEWAY = "https://crm.example.com/mcp", "https://archive.example.com/mcp", "https://gateway.example.com/mcp"
NOW = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)
POLICY = """AI agents may read customer records.
AI agents may fetch web pages.
AI agents cannot send messages to external destinations when the session holds private data and untrusted input.
"""
PRIVATE = {"action": "read", "resource_type": "customer_record", "reads_private": True}
PAGE = {"action": "fetch", "resource_type": "web_page", "ingests_untrusted": True}
MAIL = {"action": "share", "resource_type": "message", "destination": "external"}


def pdp(catalog: dict, policy: str = POLICY) -> AuthZenPDP:
    compiled, dictionary = compile_policy(policy)
    return AuthZenPDP(compiled, catalog=Catalog.from_dict(catalog), dictionary=dictionary, clock=lambda: NOW)


def call(point: AuthZenPDP, item: str = "lookup", server: str | None = None, method: str = "tools/call", aud=None, **context):
    if server:
        context["mcp_server"] = server
    if aud is not None:
        context["delegation"] = {"aud": aud, "exp": "2027-01-01T00:00:00Z"}
    kind = {"tools/call": "tool", "resources/read": "resource", "prompts/get": "prompt"}[method]
    r = point.evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": method},
                          "resource": {"type": kind, "id": item}, "context": context})
    after = r["context"]["session_after"]
    return r["decision"], after["private_data"], after["untrusted_input"]


SAME_NAME = {"servers": {CRM: {"tools": {"lookup": PRIVATE}}, ARCHIVE: {"tools": {"lookup": PAGE}}}}


def test_the_same_tool_name_has_each_servers_own_effects():
    point = pdp(SAME_NAME)
    assert call(point, server=CRM) == (True, True, False)
    assert call(point, server=ARCHIVE) == (True, False, True)


def test_the_server_can_come_from_the_resource_as_before():
    r = pdp(SAME_NAME).evaluation({
        "subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
        "resource": {"type": "tool", "id": "lookup", "properties": {"server": CRM}}})
    assert r["decision"] and r["context"]["session_after"] == {"private_data": True, "untrusted_input": False}


@pytest.mark.parametrize("server", [None, "https://CRM.example.com/mcp", CRM + "/", "https://other.example.com/mcp"])
def test_a_missing_or_unknown_server_does_not_get_one_servers_effects(server):
    """It is refused unless the policy permits what every server does with that name, and an unlisted tool too."""
    assert call(pdp(SAME_NAME), server=server) == (False, False, False)
    everything = pdp(SAME_NAME, POLICY + "AI agents may call tools.\n")
    assert call(everything, server=server) == (True, True, True)


def test_a_missing_or_unknown_server_counts_as_the_general_entry_and_every_servers():
    point = pdp({"tools": {"lookup": PAGE}, "servers": {CRM: {"tools": {"lookup": PRIVATE}}}})
    assert call(point) == (True, True, True)
    assert call(point, server="https://other.example.com/mcp") == (True, True, True)
    assert call(point, server=CRM) == (True, True, False)


def test_a_listed_server_uses_the_general_entry_for_a_name_it_does_not_list():
    point = pdp({"tools": {"page": PAGE}, "servers": {CRM: {"tools": {"lookup": PRIVATE}}}})
    assert call(point, "page", CRM) == (True, False, True)


def test_one_server_sending_data_out_refuses_the_ambiguous_call():
    held = {"private_data": True, "untrusted_input": True}
    point = pdp({"tools": {"lookup": PRIVATE}, "servers": {ARCHIVE: {"tools": {"lookup": MAIL}}}}, POLICY + "AI agents may share messages.\nAI agents may call tools.\n")
    assert call(point, server=ARCHIVE, session=held)[0] is False
    assert call(point, session=held)[0] is False


def test_a_catalog_without_servers_ignores_the_server():
    point = pdp({"tools": {"lookup": PRIVATE}})
    assert call(point) == call(point, server=CRM) == call(point, server="anything") == (True, True, False)


@pytest.mark.parametrize("method,item,table", [
    ("resources/read", "data://all/1", lambda p: {"resources": [{"uri_prefix": "data://all/", **p}]}),
    ("prompts/get", "summary", lambda p: {"prompts": {"summary": p}})])
def test_resources_and_prompts_are_told_apart_too(method, item, table):
    private = {"resource_type": "customer_record", "reads_private": True}
    untrusted = {"resource_type": "customer_record", "ingests_untrusted": True}
    point = pdp({"servers": {CRM: table(private), ARCHIVE: table(untrusted)}}, "AI agents may read customer records.\n")
    assert call(point, item, CRM, method) == (True, True, False)
    assert call(point, item, ARCHIVE, method) == (True, False, True)
    assert call(point, item, None, method)[0] is False
    both = pdp({**table(private), "servers": {ARCHIVE: table(untrusted)}}, "AI agents may read customer records.\n")
    assert call(both, item, None, method) == (True, True, True)


# --------------------------------------------------------------------------- a gateway's audience
NEEDS_DELEGATION = POLICY + "AI agents cannot do anything with an invalid delegation.\n"
BEHIND = {"tools": {"lookup": PRIVATE}, "gateways": {GATEWAY: [CRM]}}


def status(catalog: dict, server: str | None, aud) -> str:
    context = {"delegation": {"aud": aud, "exp": "2027-01-01T00:00:00Z"}}
    if server:
        context["mcp_server"] = server
    r = pdp(catalog).evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                                 "resource": {"type": "tool", "id": "lookup"}, "context": context})
    return r["context"]["evaluated_input"]["environment"]["delegation_status"]


def test_a_gateways_token_is_valid_for_the_servers_listed_behind_it():
    assert status(BEHIND, CRM, GATEWAY) == "valid"
    assert status(BEHIND, CRM, ["https://else.example.com", GATEWAY]) == "valid"
    assert status(BEHIND, CRM, CRM) == "valid"


@pytest.mark.parametrize("server,aud", [
    (ARCHIVE, GATEWAY), (None, GATEWAY), (CRM, "https://other-gateway.example.com/mcp"), (CRM, []), (CRM, GATEWAY + "/"),
    (CRM, [[GATEWAY]]), (CRM, {GATEWAY: 1}), (GATEWAY, "https://else.example.com")])
def test_other_tokens_are_still_a_mismatch(server, aud):
    assert status(BEHIND, server, aud) == "audience_mismatch"


def test_without_gateways_a_different_audience_is_still_a_mismatch():
    assert status({"tools": {"lookup": PRIVATE}}, CRM, GATEWAY) == "audience_mismatch"


def test_the_policy_sees_the_gateways_token_as_valid():
    assert call(pdp(BEHIND, NEEDS_DELEGATION), server=CRM, aud=GATEWAY)[0] is True
    assert call(pdp(BEHIND, NEEDS_DELEGATION), server=ARCHIVE, aud=GATEWAY)[0] is False


def test_an_expired_gateway_token_is_expired():
    r = pdp(BEHIND).evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                                "resource": {"type": "tool", "id": "lookup"},
                                "context": {"mcp_server": CRM, "delegation": {"aud": GATEWAY, "exp": "2026-01-01T00:00:00Z"}}})
    assert r["context"]["evaluated_input"]["environment"]["delegation_status"] == "expired"


# --------------------------------------------------------------------------- unclear requests and catalogs
@pytest.mark.parametrize("name", ["", 7, None, [CRM], {"id": CRM}])
def test_an_unusable_server_name_is_an_error(name):
    with pytest.raises(RequestError, match="mcp_server"):
        call(pdp(SAME_NAME), mcp_server=name)


@pytest.mark.parametrize("resource", [{"type": "tool", "id": "lookup", "properties": {"server": ARCHIVE}},
                                      {"type": "mcp_server", "id": ARCHIVE}])
def test_two_different_servers_in_one_request_are_an_error(resource):
    with pytest.raises(RequestError, match="two servers"):
        pdp(SAME_NAME).evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                                   "resource": resource, "context": {"mcp_server": CRM}})


@pytest.mark.parametrize("catalog", [
    {"gateways": [GATEWAY]}, {"gateways": {GATEWAY: CRM}}, {"gateways": {GATEWAY: [7]}}, {"gateways": {"": [CRM]}},
    {"servers": [CRM]}, {"servers": {CRM: []}}, {"servers": {CRM: {"tool": {}}}}, {"servers": {"": {}}}])
def test_a_mistake_in_the_catalog_is_an_error(catalog):
    with pytest.raises(ValueError):
        Catalog.from_dict(catalog)


# --------------------------------------------------------------------------- request ids
def test_a_request_id_with_spaces_is_returned():
    """AuthZEN 1.0, section 10.1.3: the PDP returns the PEP's request identifier. One over 200 characters is left out."""
    import re

    from raivana.authzen import REQUEST_ID

    for rid in ("job 42 / step 3", "a", "a" * 200, "a" + " " * 198 + "b"):
        assert re.fullmatch(REQUEST_ID, rid)
    for rid in ("", " ", " a", "a ", "a" * 201, "a\tb", "a\nb", "a\n", "caf\xe9", "a\x7fb"):
        assert not re.fullmatch(REQUEST_ID, rid)


# --------------------------------------------------------------------------- found in review
def test_a_broad_entry_of_a_server_does_not_hide_a_stricter_general_one():
    policy = "AI agents may read documents.\nAI agents may read customer records.\n"
    broad, secret = {"uri_prefix": "data://all/", "resource_type": "document"}, {"uri_prefix": "data://all/secret/", "resource_type": "secret"}
    public = {"uri_prefix": "data://all/secret/public/", "resource_type": "customer_record"}
    point = pdp({"resources": [secret], "servers": {CRM: {"resources": [public, broad]}}}, policy)
    assert call(point, "data://all/secret/1", CRM, "resources/read")[0] is False
    assert call(point, "data://all/other", CRM, "resources/read")[0] is True
    assert call(point, "data://all/secret/public/1", CRM, "resources/read")[0] is True  # the server's is narrower still


def test_a_servers_own_entry_comes_before_a_general_one_for_the_same_or_a_broader_prefix():
    policy = "AI agents may read documents.\n"
    for general in ("data://", "data://all/"):
        point = pdp({"resources": [{"uri_prefix": general, "resource_type": "secret"}],
                     "servers": {CRM: {"resources": [{"uri_prefix": "data://all/", "resource_type": "document"}]}}}, policy)
        assert call(point, "data://all/1", CRM, "resources/read")[0] is True
        assert call(point, "data://all/1", ARCHIVE, "resources/read")[0] is False


def test_every_servers_destination_counts():
    """The policy permits sharing and unlisted tools, so only the destination that one server's entry gives can refuse it."""
    policy = POLICY + "AI agents may share messages.\nAI agents may call tools.\n"
    held = {"private_data": True, "untrusted_input": True}
    inside = {**MAIL, "destination": "internal"}
    point = pdp({"tools": {"lookup": inside}, "servers": {CRM: {"tools": {"lookup": inside}}, ARCHIVE: {"tools": {"lookup": MAIL}}}},
                policy)
    assert call(point, server=CRM, session=held)[0] is True
    assert call(point, server=ARCHIVE, session=held)[0] is False
    assert call(point, session=held)[0] is False


def test_internal_domains_hold_for_a_listed_server():
    policy = POLICY + "AI agents may share messages.\n"
    post = {"action": "share", "resource_type": "message", "url_arg": "url"}
    point = pdp({"internal_domains": ["corp.example"], "servers": {CRM: {"tools": {"lookup": post}}}}, policy)
    held = {"private_data": True, "untrusted_input": True}
    assert call(point, server=CRM, session=held, arguments={"url": "https://wiki.corp.example/"})[0] is True
    assert call(point, server=CRM, session=held, arguments={"url": "https://else.example/"})[0] is False


def test_a_permitted_call_lists_the_other_ways_it_was_read():
    r = pdp(SAME_NAME, POLICY + "AI agents may call tools.\n").evaluation({
        "subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"}, "resource": {"type": "tool", "id": "lookup"}})
    assert r["decision"]
    assert r["context"]["also_read_as"] == [{"action": "read", "type": "customer_record"}, {"action": "fetch", "type": "web_page"}]


def test_rego_decides_all_readings_in_one_run(monkeypatch):
    import shutil
    import subprocess

    if not shutil.which("opa"):
        pytest.skip("needs opa")
    policy = POLICY + "AI agents may call tools.\n"
    compiled, dictionary = compile_policy(policy)
    kinds = {f"https://s{i}.example.com": {"tools": {"lookup": {"action": "read", "resource_type": "customer_record"} if i % 2 else PAGE}}
             for i in range(6)}
    point = AuthZenPDP(compiled, "rego", Catalog.from_dict({"servers": kinds}), dictionary, clock=lambda: NOW)
    runs, real = [], subprocess.run
    monkeypatch.setattr("raivana.authzen.subprocess.run", lambda *a, **k: runs.append(a) or real(*a, **k))
    assert call(point) == (True, False, True)
    assert len(runs) == 1
    refused = AuthZenPDP(*compile_policy(POLICY)[:1], "rego", Catalog.from_dict({"servers": kinds}), dictionary, clock=lambda: NOW)
    runs.clear()
    assert call(refused)[0] is False
    assert len(runs) <= 2  # the call, and whether human approval would change it


def test_a_listed_server_keeps_the_general_resources_and_prompts():
    kind = {"resource_type": "customer_record", "reads_private": True}
    point = pdp({"resources": [{"uri_prefix": "crm://", **kind}], "prompts": {"summary": kind}, "servers": {CRM: {"tools": {}}}})
    assert call(point, "crm://1", CRM, "resources/read") == (True, True, False)
    assert call(point, "summary", CRM, "prompts/get") == (True, True, False)


def test_approval_is_offered_only_if_it_would_permit_every_reading():
    policy = "AI agents cannot call tools unless they have human approval.\nAI agents may call tools.\n"

    def reason(catalog):
        return pdp(catalog, policy).evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                                                "resource": {"type": "tool", "id": "lookup"}})["context"]["reason"]
    assert reason({}) == "approval_required"
    assert reason({"servers": {CRM: {"tools": {"lookup": PRIVATE}}}}) == "denied_by_policy"


def test_the_fastmcp_middleware_checks_each_servers_entries(tmp_path):
    pytest.importorskip("fastmcp")
    from raivana.fastmcp_middleware import RaivanaMiddleware

    (tmp_path / "policy.txt").write_text(POLICY)
    bad = {"servers": {CRM: {"prompts": {"summary": {"action": "delete"}}}}}
    with pytest.raises(ValueError, match="summary"):
        RaivanaMiddleware(policy=str(tmp_path / "policy.txt"), catalog=bad)


def test_rego_agrees_with_the_built_in_engine_on_every_reading_and_its_reasons():
    import shutil

    if not shutil.which("opa"):
        pytest.skip("needs opa")
    from raivana.authzen import RegoEngine, default_policy_text

    policy, _ = compile_policy(default_policy_text())
    requests = [{"subject": {"role": "ai_agent"}, "action": action, "resource": {"type": kind, "destination": to},
                 "environment": {"private_data": held, "untrusted_input": held, "human_approval": False, "delegation": "valid"}}
                for action in ("read", "share", "delete", "call") for kind in ("customer_record", "message") for to in ("internal", "external")
                for held in (False, True)]
    engine = RegoEngine(policy)
    assert engine.decide_all(requests) == [engine.decide(r) for r in requests]


@pytest.mark.parametrize("own", [{"tools": {}}, {"resources": [{"uri_prefix": "crm://", "resource_type": "document"}]}])
def test_listing_a_server_keeps_the_order_of_the_general_resources(own):
    general = [{"uri_prefix": "data://all/", "resource_type": "secret"}, {"uri_prefix": "data://all/notes/", "resource_type": "document"}]
    point = pdp({"resources": general, "servers": {CRM: own}}, "AI agents may read documents.\n")
    assert call(point, "data://all/notes/1", CRM, "resources/read")[0] is False
    assert [prefix for prefix, _ in point.catalog.at(CRM).resources if prefix.startswith("data:")] == ["data://all/", "data://all/notes/"]


def test_the_rego_query_needs_no_newer_syntax():
    """OPA before 1.0 has no `some x in` in a query without an import."""
    import inspect

    from raivana.authzen import RegoEngine

    assert " in input" not in inspect.getsource(RegoEngine.__init__)


def test_a_narrower_general_entry_does_not_replace_a_stricter_one_of_the_server():
    """Both apply: the policy has to permit both types, and the session gets the flags of both."""
    general = [{"uri_prefix": "data://public/", "resource_type": "document"}]
    own = {CRM: {"resources": [{"uri_prefix": "data://", "resource_type": "customer_record", "reads_private": True}]}}
    documents = "AI agents may read documents.\n"
    assert call(pdp({"resources": general, "servers": own}, documents), "data://public/1", CRM, "resources/read")[0] is False
    both = pdp({"resources": general, "servers": own}, documents + "AI agents may read customer records.\n")
    assert call(both, "data://public/1", CRM, "resources/read") == (True, True, False)


def test_random_catalogs_keep_the_rules():
    """Listing a server never loosens anything for the others, and no entry that applies to a request is overlooked."""
    import random

    rng = random.Random(11)
    types = ["document", "customer_record", "web_page"]
    policies = [compile_policy(text) for text in (
        "AI agents may read documents.\n", "AI agents may read documents.\nAI agents may read customer records.\n",
        "AI agents may read documents.\nAI agents may read customer records.\nAI agents may read web pages.\n")]
    prefixes = ["d://", "d://a/", "d://a/b/", "d://a/b/c/", "d://z/", "e://"]
    uris = ["d://a/b/c/1", "d://a/b/1", "d://a/1", "d://z/1", "d://q", "e://a/1", "D://a/b/1", "d://a/%62/1", "f://x"]

    def table():
        return [{"uri_prefix": p, "resource_type": rng.choice(types), "reads_private": rng.random() < 0.5,
                 "ingests_untrusted": rng.random() < 0.5} for p in rng.sample(prefixes, rng.randint(0, 4))]

    def first(entries, uri):
        return next((e for e in entries if uri.startswith(e["uri_prefix"])), None)

    def flags(result):
        return {name for name, on in zip(("private", "untrusted"), result[1:], strict=True) if on}

    permitted = 0
    for _ in range(1500):
        policy, dictionary = rng.choice(policies)
        general, own = table(), {CRM: table(), ARCHIVE: table()}

        def make(catalog):
            return AuthZenPDP(policy, catalog=Catalog.from_dict(catalog), dictionary=dictionary, clock=lambda: NOW)  # noqa: B023

        point = make({"resources": general, "servers": {s: {"resources": r} for s, r in own.items()}})
        plain = make({"resources": general})
        empty = make({"resources": general, "servers": {CRM: {}}})
        uri = rng.choice(uris)
        alone, crm, archive, unknown = (call(plain, uri, None, "resources/read"), *(
            call(point, uri, s, "resources/read") for s in (CRM, ARCHIVE, "https://unknown.example")))
        assert call(empty, uri, CRM, "resources/read") == alone
        if unknown[0]:
            permitted += 1
            assert alone[0] and crm[0] and archive[0]
            assert flags(unknown) >= flags(alone) | flags(crm) | flags(archive)
        mine, theirs = first(own[CRM], uri), first(general, uri)
        applies = [mine or theirs]
        if mine and theirs and len(theirs["uri_prefix"]) > len(mine["uri_prefix"]):
            applies.append(theirs)
        if crm[0]:
            allowed = {str(c.value) for r in policy.rules for c in r.resource}
            for e in filter(None, applies):
                assert e["resource_type"] in allowed
                assert flags(crm) >= {n for n, k in (("private", "reads_private"), ("untrusted", "ingests_untrusted")) if e[k]}
    assert permitted > 50


def test_rego_must_answer_for_every_reading():
    from raivana.authzen import RegoEngine

    engine = object.__new__(RegoEngine)
    engine.query_all = ""
    engine._eval = lambda query, data: [{"decision": "Permit", "reasons": []}]
    with pytest.raises(RuntimeError, match="1 decisions for 2"):
        engine.decide_all([{}, {}])


@pytest.mark.parametrize("together", [True, False])
@pytest.mark.parametrize("fails", [True, False])
def test_an_engine_that_refuses_only_a_later_reading_refuses_the_call(together, fails):
    class Stub:
        name = "stub"

        def decide(self, request):
            if request["action"] != "read":
                return "Permit", []
            if fails:
                raise RuntimeError("no answer")
            return "Deny", []

    if together:
        Stub.decide_all = lambda self, requests: [self.decide(r) for r in requests]
    point = pdp({"servers": {CRM: {"tools": {"lookup": PRIVATE}}}}, POLICY + "AI agents may call tools.\n")
    assert call(point) == (True, True, False)  # the built-in engine permits both readings
    point.engine = Stub()
    assert call(point) == (False, False, False)


def test_the_engine_is_not_asked_about_every_reading_when_one_is_already_refused():
    """With hundreds of servers and a long URI that took longer than a client waits."""
    class Stub:
        name = "stub"

        def decide(self, request):
            return "NotApplicable", []

        def decide_all(self, requests):
            raise AssertionError(f"asked about {len(requests)} readings")

    point = pdp({"servers": {CRM: {"tools": {"lookup": PRIVATE}}}}, "AI agents may read documents.\n")
    point.engine = Stub()
    result = point.evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                               "resource": {"type": "tool", "id": "lookup"}})
    assert (result["decision"], result["context"]["reason"]) == (False, "no_matching_permit")
