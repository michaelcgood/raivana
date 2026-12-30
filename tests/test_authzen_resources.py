"""What a resource read or a prompt counts as at the decision point. The PDP doesn't guess how a server reads a URI."""

from __future__ import annotations

import itertools

import pytest

from raivana.authzen import AuthZenPDP, Catalog, EngineUnavailable, compile_policy

POLICY = "AI agents can read customer records.\nAI agents can read web pages.\nDeny by default.\n"
NO_SECRETS = "AI agents cannot read customer records.\nAI agents can read web pages.\nDeny by default.\n"
PRIVATE = {"uri_prefix": "files://data/private/", "resource_type": "customer_record", "reads_private": True}
PUBLIC = {"uri_prefix": "files://data/public/", "resource_type": "web_page"}
REST = {"uri_prefix": "files://", "resource_type": "web_page"}
OTHER = {"uri_prefix": "news://", "resource_type": "web_page", "ingests_untrusted": True}


def ask(method, name, catalog, policy=POLICY, kind="resource"):
    compiled, dictionary = compile_policy(policy)
    pdp = AuthZenPDP(compiled, "builtin", Catalog.from_dict(catalog), dictionary)
    out = pdp.evaluation({"subject": {"type": "user", "id": "u"}, "action": {"name": method},
                          "resource": {"type": kind, "id": name}, "context": {}})
    after = out["context"]["session_after"]
    return out["decision"], after["private_data"], after["untrusted_input"]


def read(uri, *entries, policy=POLICY):
    return ask("resources/read", uri, {"resources": list(entries)}, policy)


@pytest.mark.parametrize("uri", ["files://data/public/a", "files://data/public/a/b.txt", "files://data/public/"])
@pytest.mark.parametrize("policy", [POLICY, NO_SECRETS])
def test_an_ordinary_uri_counts_as_its_own_entry(uri, policy):
    assert read(uri, PRIVATE, PUBLIC, OTHER, policy=policy) == (True, False, False)


def test_a_listed_private_uri_is_private():
    assert read("files://data/private/a", PRIVATE, PUBLIC) == (True, True, False)


ODD = [
    "files://data/public/../private/a", "files://data/public/./a", "files://data/public/%2e%2e/private/a",
    "files://data/public/%252e%252e/private/a", "files://data/public/..\\private\\a", "files://data/public//a",
    "files://data/public/a#x", "files://data/public/a?path=../private/a", "files://data/public/x@y", "files://data/public/a:80",
    "files://data/public/a;b", "files://data/public/a b", "files://data/public/a\n", "files://data/public/\u00e9",
    "files://data/public/a%00", "files://data/public/..",
]


@pytest.mark.parametrize("uri", ODD)
def test_an_unusual_uri_counts_as_every_entry_of_its_scheme(uri):
    assert read(uri, PRIVATE, PUBLIC, OTHER) == (True, True, False)
    assert read(uri, PRIVATE, PUBLIC, policy=NO_SECRETS)[0] is False


@pytest.mark.parametrize("uri", [
    "files://data/%70rivate/a", "FILES://data/private/a", "files:///data/private/a", "files://x@data/private/a",
    "files://x\\@data/private/a", "files://x%5C@data/private/a", "files://data:443/private/a", "files://data./private/a",
    "files://DATA/private/a", "files://data/Private/a", "files:data/private/a", "files://data//private/a",
    "files://127.0.0.1/private/a", "%66iles://data/private/a", " files://data/private/a",
])
@pytest.mark.parametrize("entries", [(PRIVATE, REST), (REST, PRIVATE), (PRIVATE, {**REST, "uri_prefix": ""})])
def test_a_private_entry_inside_a_broad_one_counts(uri, entries):
    allowed, private, _ = read(uri, *entries)
    assert private or not allowed


def test_an_unlisted_uri_counts_as_every_entry_of_its_scheme():
    permit = "AI agents cannot delete customer records.\nPermit by default.\n"
    assert read("files://data/Private/a", PRIVATE, PUBLIC, policy=permit) == (True, True, False)
    assert read("files://data/Private/a", PRIVATE, policy="AI agents cannot read customer records.\nPermit by default.\n")[0] is False
    assert read("misc://x", PRIVATE, OTHER, policy=permit) == (True, False, False)


def test_a_long_uri_is_quick():
    for uri in ("files://data/" + "a" * 500_000, "files://data" + "/a" * 250_000 + "#", "files://data/" + "%25" * 200_000):
        assert read(uri, PRIVATE, REST)[1] is True


def test_subscribing_counts_like_reading():
    assert ask("resources/subscribe", "files://data/public/%2e%2e/private/a", {"resources": [PRIVATE, PUBLIC]}) == (True, True, False)


def test_prompts():
    prompts = {"brief": {"resource_type": "customer_record", "reads_private": True},
               "news": {"resource_type": "web_page", "ingests_untrusted": True}, "plain": {}}
    policy = POLICY.replace("Deny by", "AI agents can read prompts.\nDeny by")

    def get(name, policy=policy):
        return ask("prompts/get", name, {"prompts": prompts}, policy, "prompt")
    assert get("brief") == (True, True, False)
    assert get("news") == (True, False, True)
    assert get("plain") == get("unlisted") == (True, False, False)
    assert get("plain", POLICY)[0] is False


@pytest.mark.parametrize("broad", ["", "http", "h"])
@pytest.mark.parametrize("uri", ["http://intranet/hr", "http://intranet/hr?x=1", "http://intranet:80/hr", "http://intranet/%68r"])
def test_a_broad_entry_without_a_scheme(broad, uri):
    entries = [{**PRIVATE, "uri_prefix": "https://intranet/"}, {**REST, "uri_prefix": broad}]
    assert read(uri, *entries) == (True, True, False)


def counts(catalog, uri):
    return any(p.reads_private for p in (catalog.resource(uri), *catalog.possible_resources(uri)[1]) if p)


def test_an_unusual_spelling_never_counts_as_less():
    prefixes = ["", "f", "f:", "f://", "f://a/", "F://a/", "f://A/p/", "f://a/p/", "f:///a/p/", "file:///a/", "file://a/p/",
                "file:///a/p/", "g://"]
    checked = 0
    for private, broad in itertools.product(prefixes, prefixes):
        catalog = Catalog.from_dict({"resources": [{**PRIVATE, "uri_prefix": private}, {**REST, "uri_prefix": broad}]})
        for uri in ("f://a/x", "f://a/p/x", "file:///a/x", "file:///a/p/x", "g://a/p"):
            if counts(catalog, uri):
                checked += 1
                assert all(counts(catalog, uri + odd) for odd in ("?x=1", "#x", "/../y", "%20")), (private, broad, uri)
    assert checked > 100


def test_an_entry_inside_another_in_a_different_letter_case():
    assert read("files://data/docs/secret/a", {**PUBLIC, "uri_prefix": "files://data/docs/"},
                {**PRIVATE, "uri_prefix": "files://data/Docs/secret/"}) == (True, True, False)


def test_local_files_are_kept_apart():
    docs, hr = {**PUBLIC, "uri_prefix": "file:///srv/docs/"}, {**PRIVATE, "uri_prefix": "file:///srv/hr/"}
    for policy in (POLICY, NO_SECRETS):
        assert read("file:///srv/docs/a.txt", docs, hr, policy=policy) == (True, False, False)
    assert read("file:///srv/docs/../hr/a", docs, hr) == (True, True, False)
    assert read("file:///srv/docs//a", docs, hr) == (True, True, False)
    assert read("file:///srv/hr/a", {**PUBLIC, "uri_prefix": "file:///srv/"}, {**PRIVATE, "uri_prefix": "file://srv/hr/"})[1] is True


@pytest.mark.parametrize("engine", ["builtin", "rego", "cedar"])
def test_approval_is_offered_only_if_it_would_help(engine):
    text = ("AI agents cannot read web pages without human approval.\nAI agents can read web pages.\n{}"
            "Deny by default.\n")
    for more, offered in (("", False), ("AI agents can read customer records.\n", True)):
        compiled, dictionary = compile_policy(text.format(more))
        try:
            pdp = AuthZenPDP(compiled, engine, Catalog.from_dict({"resources": [PRIVATE, PUBLIC]}), dictionary)
        except EngineUnavailable as e:
            pytest.skip(str(e))
        body = {"subject": {"type": "user", "id": "u"}, "action": {"name": "resources/read"},
                "resource": {"type": "resource", "id": "files://data/public/a?x"}, "context": {}}
        out = pdp.evaluation(body)
        assert (out["decision"], "access_request" in out["context"]) == (False, offered)
        body["context"] = {"approval": {"status": "approved"}}
        assert pdp.evaluation(body)["decision"] is offered


@pytest.mark.parametrize("prefix", [
    "file:/srv/docs/hr/", "file://localhost/srv/docs/hr/", "file://srv/docs/hr/", "FILE:///srv/docs/hr/", "file:///srv/docs/%68r/",
    "file:///srv//docs/hr/", "file:///srv/docs/./hr/", "file:///srv/x/../docs/hr/", "file:srv/docs/hr/",
])
@pytest.mark.parametrize("broad", ["file:///srv/docs/", "file:///", "file://", "file:"])
def test_a_private_entry_in_another_form_counts(prefix, broad):
    for entries in (({**PRIVATE, "uri_prefix": prefix}, {**REST, "uri_prefix": broad}),
                    ({**REST, "uri_prefix": broad}, {**PRIVATE, "uri_prefix": prefix})):
        assert read("file:///srv/docs/hr/a", *entries) == (True, True, False)


def test_a_broad_private_entry_after_a_narrower_public_one():
    for broad in ("file:///", "file://", "file:", ""):
        assert read("file:///srv/docs/a", {**PUBLIC, "uri_prefix": "file:///srv/docs/"}, {**PRIVATE, "uri_prefix": broad}) == (
            True, False, False)


def test_a_scheme_in_capitals_counts_as_the_ordinary_one():
    policy = POLICY.replace("Deny by", "AI agents can read mcp resources.\nDeny by")
    entries = {**PRIVATE, "uri_prefix": "https://intranet/"}, {**REST, "uri_prefix": "http"}
    for uri in ("http://intranet/hr", "HTTP://intranet/hr", "HTTPS://intranet/hr"):
        assert read(uri, *entries, policy=policy) == (True, True, False)


def test_an_entry_without_a_scheme_covers_the_schemes_it_starts():
    policy = "AI agents cannot delete customer records.\nPermit by default.\n"
    entry = {**PRIVATE, "uri_prefix": "HTTP"}
    assert read("http://x/a", entry, policy=policy)[1] is True
    assert read("ftp://x/a", entry, policy=policy)[1] is False


def test_windows_drives():
    docs, hr = {**PUBLIC, "uri_prefix": "file:///C:/docs/"}, {**PRIVATE, "uri_prefix": "file:///C:/hr/"}
    assert read("file:///C:/docs/a.txt", docs, hr, policy=NO_SECRETS) == (True, False, False)
    assert read("file:///c:/hr/a.txt", docs, hr)[0] is False
    assert read("file:///C:/docs/a.txt:x", docs, hr) == read("file:///C:/docs/.../a", docs, hr) == (True, True, False)
