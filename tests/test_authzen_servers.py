"""serve-authzen tells servers apart: effects by server and tool name, and a gateway's token audience."""

from __future__ import annotations

import datetime as dt

import pytest

from raivana.authzen import AuthZenPDP, Catalog, RequestError, compile_policy

CRM, ARCHIVE, GATEWAY = "https://crm.example.com/mcp", "https://archive.example.com/mcp", "https://gateway.example.com/mcp"
NOW = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)
POLICY = """AI agents may read customer records.
AI agents may fetch web pages.
AI agents must not share messages externally when the session holds private data and untrusted input.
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
    point = pdp({"tools": {"lookup": PRIVATE}, "servers": {ARCHIVE: {"tools": {"lookup": MAIL}}}})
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
NEEDS_DELEGATION = "AI agents may read customer records when the delegation is valid.\n"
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
