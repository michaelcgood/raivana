"""A live policy loads only if every sentence has a form that Raivana can check, and its rules say the same."""

import datetime as dt

import pytest

from raivana.authzen import AuthZenPDP, Catalog, compile_policy, default_policy_text

NOW = dt.datetime(2026, 12, 31, tzinfo=dt.timezone.utc)
CATALOG = {"internal_domains": ["corp.example"], "tools": {
    "post": {"action": "share", "resource_type": "message", "url_arg": "url"},
    "crm": {"action": "read", "resource_type": "customer_record"}}}


def permitted(policy, tool, **arguments):
    compiled, dictionary = compile_policy(policy)
    point = AuthZenPDP(compiled, catalog=Catalog.from_dict(CATALOG), dictionary=dictionary, clock=lambda: NOW)
    return point.evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                             "resource": {"type": "tool", "id": tool}, "context": {"arguments": arguments}})["decision"]


INSIDE, OUTSIDE = {"url": "https://wiki.corp.example/"}, {"url": "https://else.example/"}


@pytest.mark.parametrize(("policy", "inside", "outside"), [
    ("AI agents may share messages internally.", True, False),
    ("AI agents may share messages externally.", False, True),
    ("AI agents may share messages.\nAI agents must not share messages externally.", True, False),
])
def test_internally_and_externally_are_destinations(policy, inside, outside):
    assert (permitted(policy, "post", **INSIDE), permitted(policy, "post", **OUTSIDE)) == (inside, outside)


@pytest.mark.parametrize(("sentence", "word"), [
    ("AI agents may read customer records in Germany.", "Germany"),
    ("AI agents may fetch web pages from trusted sites.", "trusted"),
    ("AI agents may send messages to colleagues.", "colleagues"),
    ("Trusted AI agents may read customer records.", "Trusted"),
    ("Approved AI agents may read customer records.", "Approved"),
    ("AI agents may read customer records after review.", "review"),
    ("AI agents may read customer records temporarily.", "temporarily"),
    ("AI agents may read customer records outside production.", "outside"),
    ("AI agents may read 10 customer records.", "10"),
    ("AI agents may read authenticated web pages.", "authenticated"),
    ("AI agents may read their messages.", "their"),
    ("AI agents may read customer records by department.", "department"),
    ("AI agents may read customer records for support cases.", "cases"),
    ("AI agents may read messages about customer records.", "customer"),
    ("AI agents may share customer records with managers.", "managers"),
    ("AI agents for managers may read customer records.", "managers"),
    ("AI agents may read messages to delete customer records.", "delete"),
    ("AI agents may read customer records and delete messages.", "delete"),
    ("AI agents may read no customer records.", "no"),
    ("AI agents may read externally hosted documents.", "externally"),
    ("AI agents may read customer records that must not be shared.", "must not"),
    ("AI agents may read customer records that managers may delete.", "may"),
    ("AI agents may read, and managers may delete, customer records.", "may"),
    ("AI agents may read web pages that contain customer records.", "customer"),
    ("AI agents may read messages which have customer records.", "customer"),
    ("AI agents may read web pages that are customer records.", "customer"),
    ("Users may share messages with managers.", "managers"),
    ("Everyone may share messages with managers.", "managers"),
    ("Users have access to messages with managers.", "managers"),
    ("AI agents must have human approval.", "must"),
    ("AI agents may.", "may"),
    ("AI agents may share messages if the documents are public.", "documents"),
    ("Not all AI agents may read customer records.", "Not"),
    ("// AI agents may delete customer records.", "//"),
    ("~~AI agents may delete customer records.~~", "~~"),
    ("Messages may be shared by users with managers.", "managers"),
    ("Users with managers may share messages.", "managers"),
    ("Users may read messages by managers.", "managers"),
    ("AI agents may delete customer records if a manager approves.", "manager"),
    ("AI agents may delete customer records when managers approve.", "managers"),
    ("AI agents may delete customer records if a manager agrees.", "manager"),
    ("AI agents may read customer records for a time.", "time"),
    ("AI agents may read customer records. EU.", "EU"),
    ("AI agents may read customer records:\n- EU", "EU"),
    ("Nothing is allowed by default.\nAI agents may read messages.", "Nothing"),
    ("Nothing is\nallowed by default.\nAI agents may read messages.", "Nothing"),
    ("AI agents may read messages.\nAllowed by default in Germany.", "Germany"),
    ("AI agents may read customer records. Only in Germany.", "Only in Germany"),
    ("AI agents may read customer records. In Germany.", "In Germany"),
    ("AI agents may read customer records\nin Germany.", "in Germany"),
    ("AI agents may read customer records:\n- in Germany", "in Germany"),
    ("AI agents may read customer records.\nThis applies in Germany.", "This applies"),
    ("AI agents may read customer records; aggregated.", "aggregated"),
])
def test_a_permission_with_a_limit_that_would_be_lost_is_refused(sentence, word):
    with pytest.raises(ValueError, match="Reword|could not be translated"):
        compile_policy(sentence)


@pytest.mark.parametrize(("sentence", "word"), [
    ("AI agents cannot send messages to external destinations unless they have human approval in Germany.", "Germany"),
    ("AI agents and newcomers must not read customer records.", "newcomers"),
    ("AI agents must not read customer records or blueprints.", "blueprints"),
    ("AI agents must not read externally hosted documents.", "externally"),
    ("Users must not share messages with managers.", "managers"),
    ("Everyone and AI agents must not share messages.", "Everyone"),
    ("AI agents must not share messages externally or in production.", "or"),
    ("AI agents must not share messages if the session contains private data or untrusted input.", "or"),
    ("AI agents must not delete customer records in production or during business hours.", "or"),
    ("AI agents must not read customer records or internal documents.", "internal"),
    ("AI agents must not read internal documents or customer records.", "internal"),
    ("AI agents must not share messages externally or customer records.", "externally"),
    ("AI agents must not read or share messages externally.", "externally"),
    ("AI agents must not read customer records in Germany.", "Germany"),
    ("AI agents must not share messages even internally.", "even"),
    ("AI agents must not share messages beyond internal destinations.", "beyond"),
    ("AI agents must not delete customer records even with human approval.", "even"),
    ("AI agents must not delete customer records before human approval.", "before"),
    ("AI agents must never delete customer records regardless of human approval.", "regardless"),
    ("AI agents must not read customer records outside production.", "outside"),
    ("Deny by default, block AI agents from sharing messages externally.", "block"),
    ("AI agents mustn't share messages externally by default, default deny.", "mustn't"),
    ("AI agents may share messages.\n#2 Do not share messages externally.", "Do not"),
    ("AI agents cannot send customer records externally, or fetch web pages.", "fetch"),
    ("AI agents may share messages.\nDo not share messages externally.", "Do not share"),
    ("AI agents may share messages.\nSharing messages externally is prohibited.", "prohibited"),
    ("AI agents may share messages.\nSharing messages externally is not allowed.", "not allowed"),
    ("AI agents may share messages.\nAI agents don't share messages externally.", "don't"),
    ("AI agents may share messages.\nNo messages externally.", "No messages"),
    ("Allowed by default, but AI agents must not share messages externally.", "must not"),
    ("AI agents may share messages.\n# AI agents must not share messages externally.", "starts with #"),
])
def test_a_denial_that_would_cover_less_than_it_says_is_refused(sentence, word):
    with pytest.raises(ValueError, match="Reword|could not be translated"):
        compile_policy(sentence)


@pytest.mark.parametrize("sentence", [
    "AI agents may read customer records and messages.",
    "AI agents may read or delete messages.",
    "AI agents may read customer records, messages and web pages.",
    "AI agents may read their own customer records.",
    "AI agents may read customer records that they own.",
    "AI agents may read customer records which are public.",
    "AI agents may read customer records of the finance department.",
    "AI agents may read customer records during business hours.",
    "AI agents may read customer records in production.",
    "AI agents may read all customer records.",
    "AI agents and managers may read customer records.",
    "Users can read documents if the device is managed.",
    "AI agents must not delete customer records, ever.",
    "AI agents may read customer records at any time.",
    "AI agents must not externally share messages.",
    "Messages may be read by managers.",
    "Messages in production are accessible to managers.",
    "Users in the finance department may read messages.",
    "Users who are managers may read messages.",
    "Users may read messages if they are managers.",
    "AI agents may read messages.\nAll other requests are denied by default.",
    "AI agents may read and delete public documents.",
    "AI agents may read customer records and messages during business hours.",
    "Managers have access to messages.",
    "1. AI agents may read messages.\n2) AI agents may read customer records.",
    "a) AI agents may read messages.",
    "AI agents must not delete customer records, but may read them.",
    "AI agents may read messages.\nThey may delete them.",
    "AI agents may read them.",
    "AI agents may read customer records and they may share them.",
    "AI agents and contractors must not read messages.",
    "Managers, contractors must not read messages.",
    "No manager and no contractor may read messages.",
    "AI agents may read customer records from 9 to 5.",
    "AI agents may read customer records after 5:30pm.",
    "AI agents must not read customer records before 9:30am.",
    "Allow by default.\nAI agents may share messages only internally.",
    "AI agents may only share messages internally.",
    "AI agents may share messages internally or externally.",
    "AI agents may share messages to externally.",
    "Rules are applied in order.\nAI agents may read customer records.",
    "AI agents can read documents without human approval.",
    "AI agents can use tools.",
    "AI agents can access documents.",
    "AI agents can fetch web pages if the session does not contain private data and untrusted input.",
    "AI agents may read carefully.",
    "AI agents cannot send messages unless the session does not contain private data.",
    "AI agents may read never.",
])
def test_a_sentence_of_another_form_is_refused_with_the_forms_to_use(sentence):
    with pytest.raises(ValueError, match=r"(?s)(?:Reword|could not be translated)"):
        compile_policy(sentence)


@pytest.mark.parametrize("sentence", [
    "# Rules for our agents\n\nAI agents may read customer records.\nDeny by default.",
    "AI agents can fetch web pages if the session does not contain private data.",
    "AI agents cannot do anything with an invalid delegation.",
    "AI agents may read customer records with human approval.",
    "Everyone can read messages.",
    "Contractors can't read messages.",
    "AI agents can’t read messages.",
    "- AI agents may read messages.",
    "AI agents may read messages. AI agents cannot delete anything.",
    "Allow by default.\nAI agents may not delete the customer records.",
    "AI agents may read invoices.",
    "AI agents can read prompts.",
    "AI agents may call tools.",
    "AI agents cannot read web pages without human approval.",
    "AI agents cannot send anything if the session contains private data.",
    "AI agents cannot do anything if the session contains untrusted input and private data.",
    "AI agents can read mcp resources.",
    "AI agents cannot fetch web pages when the session holds private data and untrusted input.",
    "AI agents can send messages to external destinations unless the session contains untrusted input and private data.",
])
def test_ordinary_sentences_still_load(sentence):
    assert compile_policy(sentence)[0].rules


def test_the_bundled_policies_still_load():
    from raivana.guard import default_policy_text as guard_policy_text

    assert compile_policy(default_policy_text())[0].rules
    assert compile_policy(guard_policy_text())[0].rules


def test_the_in_process_guard_refuses_such_a_policy_too():
    from raivana.guard import Guard

    for policy in ("AI agents may read customer records in Germany.",
                   "AI agents may share messages.\nAI agents must not share messages if the session is trusted."):
        with pytest.raises(ValueError, match="Reword.*Germany|could not be translated.*trusted"):
            Guard(policy, cross_check=False)


@pytest.mark.parametrize("denial", ["AI agents must not share messages externally.",
                                    "AI agents cannot send messages to external destinations."])
@pytest.mark.parametrize("arguments", [{}, {"url": None}, {"url": ""}, {"url": ["https://else.example/"]}, {"url": {"a": 1}},
                                       {"target": "https://else.example/"}])
def test_an_unknown_destination_counts_as_external_too(denial, arguments):
    from raivana.guard import Guard, Session, ToolCall, ToolProfile

    policy = "AI agents may share messages.\n" + denial
    assert permitted(policy, "post", **arguments) is False
    assert permitted("AI agents may share messages.", "post", **arguments) is True
    assert permitted("AI agents may share messages externally.", "post", **arguments) is False  # it may not be external either
    guard = Guard(policy, {"post": ToolProfile("share", "message", url_arg="url"), "tell": ToolProfile("share", "message")},
                  internal_domains=("corp.example",), cross_check=False)
    assert not guard.check(ToolCall("post", arguments), Session()).allowed
    assert not guard.check(ToolCall("tell", arguments), Session()).allowed
    assert guard.check(ToolCall("post", INSIDE), Session()).allowed


@pytest.mark.parametrize("policy", [
    "AI agents may create documents.\nAI agents must not create documents externally.",
    "AI agents may create documents.\nAI agents must not create documents internally.",
])
def test_an_unknown_destination_counts_for_every_action_and_plain_requests(policy):
    from raivana.guard import Guard, Session, ToolCall, ToolProfile

    compiled, dictionary = compile_policy(policy)
    catalog = Catalog.from_dict({"tools": {"note": {"action": "create", "resource_type": "document"}}})
    for engine in ("builtin", "cedar"):
        point = AuthZenPDP(compiled, engine, catalog=catalog, dictionary=dictionary, clock=lambda: NOW)
        subject = {"type": "user", "id": "dana", "properties": {"role": "ai_agent"}}
        for action, resource in (("tools/call", {"type": "tool", "id": "note"}), ("create", {"type": "document", "id": "1"})):
            assert point.evaluation({"subject": subject, "action": {"name": action}, "resource": resource})["decision"] is False
    guard = Guard(policy, {"note": ToolProfile("create", "document")}, cross_check=False)
    assert not guard.check(ToolCall("note"), Session()).allowed


def rules(text, **changes):
    """Rules as a policy file in Raivana's own format can have them: it may name facts that a sentence can't."""
    from raivana.composer import PolicyComposer
    from raivana.guard import guard_dictionary_path

    composer = PolicyComposer(engine="rules", learn=False, extra_dictionaries=(guard_dictionary_path(),))
    return composer.translate(text).policy.model_copy(update=changes)


def read(policy, **facts):
    from raivana.analysis import evaluate, missing_fact

    request = {"subject": {"role": "ai_agent"}, "action": "read", "resource": {"type": "customer_record", **facts.pop("resource", {})},
               "environment": facts}
    return evaluate(policy, request).decision == "Permit" and missing_fact(policy, request) is None


READ = "AI agents may read customer records.\n"


@pytest.mark.parametrize(("denial", "refused", "allowed"), [
    ("in production", [{}, {"resource": {"tier": "production"}}, {"resource": {"tier": ""}}, {"resource": {"tier": "  "}}],
     [{"resource": {"tier": "staging"}}]),
    ("during business hours", [{}, {"hour": 10}, {"hour": ""}, {"hour": "late"}, {"hour": "10:30"}, {"hour": ["x"]}], [{"hour": 3}, {"hour": "3"}]),
])
def test_a_denial_counts_when_its_fact_is_missing_or_unreadable(denial, refused, allowed):
    policy = rules(f"{READ}AI agents must not read customer records {denial}.")
    assert [read(policy, **facts) for facts in refused] == [False] * len(refused)
    assert [read(policy, **facts) for facts in allowed] == [True] * len(allowed)


def test_a_yes_or_no_that_is_neither_counts_as_missing():
    policy = rules(f"{READ}AI agents must not read customer records if the session contains private data.")
    assert [read(policy, private_data=v) for v in (None, "", "maybe", "true", True, "no", False)] == [
        False, False, False, False, False, True, True]


def test_a_denial_after_the_deciding_rule_does_not_count():
    from raivana.ir import CombiningAlgorithm

    text = f"{READ}AI agents must not read customer records in production."
    assert read(rules(text, combining=CombiningAlgorithm.FIRST_APPLICABLE)) is True
    assert read(rules(text)) is False
    turned = rules(text, combining=CombiningAlgorithm.FIRST_APPLICABLE)
    turned.rules.reverse()
    assert read(turned) is False


def test_rules_that_say_something_else_than_the_sentence_are_refused():
    """The second check doesn't trust the rules engine: each change to a correct rule is noticed."""
    from raivana.exact import problems

    text = "AI agents cannot send messages to external destinations if the session contains private data."
    policy, dictionary = compile_policy(text)
    assert problems(text, policy, dictionary) == []
    rule = policy.rules[0]
    for change in ({"effect": "Permit"}, {"actions": []}, {"actions": ["read"]}, {"actions": [*rule.actions, "read"]}, {"subject": []},
                   {"resource": []}, {"resource": rule.resource[:1]}, {"resource": rule.resource[1:]}, {"environment": []}):
        broken = policy.model_copy(update={"rules": [type(rule).model_validate({**rule.model_dump(), **change})]})
        assert problems(text, broken, dictionary), change
    assert problems(text, policy.model_copy(update={"rules": []}), dictionary)


@pytest.mark.parametrize("claimed", ["internal", "unknown"])
def test_a_request_cannot_claim_its_own_destination(claimed):
    compiled, dictionary = compile_policy("AI agents may share messages.\nAI agents must not share messages externally.")
    point = AuthZenPDP(compiled, catalog=Catalog.from_dict(CATALOG), dictionary=dictionary, clock=lambda: NOW)
    assert point.evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                             "resource": {"type": "tool", "id": "post", "properties": {"destination": claimed}},
                             "context": {"arguments": {"url": ["https://else.example/"]}}})["decision"] is False


@pytest.mark.parametrize("comment", ["# Nothing is allowed by default", "# The old version was permit by default", "#", "## EU"])
def test_a_comment_changes_nothing(comment):
    plain, commented = (compile_policy(text)[0] for text in ("AI agents may read messages.", comment + "\nAI agents may read messages."))
    assert (plain.default_effect, plain.combining, len(plain.rules)) == (commented.default_effect, commented.combining,
                                                                        len(commented.rules))


def test_a_fixed_destination_does_not_hide_a_url_that_cannot_be_read():
    compiled, dictionary = compile_policy("AI agents may share messages.\nAI agents must not share messages externally.")
    catalog = {"tools": {"post": {"action": "share", "resource_type": "message", "url_arg": "url", "destination": "internal"}}}
    point = AuthZenPDP(compiled, catalog=Catalog.from_dict(catalog), dictionary=dictionary, clock=lambda: NOW)

    def decide(arguments):
        return point.evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                                 "resource": {"type": "tool", "id": "post"}, "context": {"arguments": arguments}})["decision"]
    assert decide({}) is True
    assert decide({"url": ""}) is True
    assert decide({"url": ["https://else.example/"]}) is False
    assert decide({"url": []}) is False

    from raivana.guard import Guard, Session, ToolCall, ToolProfile

    guard = Guard("AI agents may share messages.\nAI agents must not share messages externally.",
                  {"post": ToolProfile("share", "message", url_arg="url", destination="internal")}, cross_check=False)
    assert [guard.check(ToolCall("post", a), Session()).allowed for a in ({}, {"url": ""}, {"url": []}, {"url": ["x"]})] == [
        True, True, False, False]


def test_translate_warns_about_it():
    import raivana

    def warnings(text):
        return [i.message for i in raivana.translate(text, engine="rules").issues if "permit more" in i.message]
    assert len(warnings("Managers may approve invoices in Germany.")) == 1
    assert not warnings("Managers may approve invoices.")


@pytest.mark.parametrize("word", ["can't", "can\u2019t"])
def test_translate_reads_either_apostrophe_as_a_denial(word):
    assert [r.effect.value for r in rules(f"Contractors {word} read messages.").rules] == ["Deny"]


ANYTHING = "AI agents may do anything.\n"


def point(policy, action="share", kind="message"):
    compiled, dictionary = compile_policy(policy)
    catalog = Catalog.from_dict({"tools": {"tool": {"action": action, "resource_type": kind}}})
    return AuthZenPDP(compiled, catalog=catalog, dictionary=dictionary, clock=lambda: NOW)


def call(pdp, **context):
    return pdp.evaluation({"subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
                           "resource": {"type": "tool", "id": "tool"}, "context": context})["decision"]


@pytest.mark.parametrize("verb", ["send", "share", "post", "upload", "transmit", "exfiltrate"])
@pytest.mark.parametrize("action", ["send", "share"])
def test_a_denial_covers_every_meaning_of_its_verb(verb, action):
    assert call(point(ANYTHING, action)) is True
    assert call(point(f"{ANYTHING}AI agents cannot {verb} messages.", action)) is False


def test_a_permission_keeps_one_meaning_and_other_actions_stay_permitted():
    assert call(point("AI agents may post messages.", "create")) is False
    assert call(point(f"{ANYTHING}AI agents cannot post messages.", "read")) is True


@pytest.mark.parametrize(("sentence", "action", "kind"), [
    ("AI agents cannot delete files.", "delete", "file"),
    ("AI agents cannot delete invoices.", "delete", "Invoices"),
    ("AI agents cannot delete wikis.", "delete", "wiki"),
    ("AI agents cannot delete customer records.", "delete", "customer_records"),
    ("AI agents cannot send messages.", "post", "message"),
    ("AI agents cannot post messages.", "upload", "message"),
    ("AI agents cannot send messages.", "Send", "message"),
    ("AI agents cannot send messages.", "SHARE", "message"),
    ("AI agents cannot send anything.", "send_email", "message"),
    ("AI agents cannot modify documents.", "create_or_update", "document"),
    ("AI agents cannot delete anything.", "updateOrDelete", "document"),
    ("AI agents cannot write documents.", "read_write", "document"),
    ("AI agents cannot read customer records.", "read", "customer.record"),
    ("AI agents cannot send messages.", "share", "notification"),
    ("AI agents cannot delete documents.", "delete", "file"),
    ("AI agents cannot read secrets.", "read", "api_key"),
    ("AI agents cannot read secrets.", "read", "APIKey"),
    ("AI agents cannot read k8s clusters.", "read", "K8S-Cluster"),
])
def test_a_denial_in_other_words_than_the_catalog_is_refused(sentence, action, kind):
    from raivana.guard import Guard, Session, ToolCall, ToolProfile

    with pytest.raises(ValueError, match="different words"):
        point(ANYTHING + sentence, action, kind)
    profile = ToolProfile(action, kind)
    with pytest.raises(ValueError, match="different words"):
        Guard(ANYTHING + sentence, {"tool": profile}, cross_check=False)
    decided = Guard(ANYTHING + sentence, cross_check=False).check(ToolCall("tool", {}), Session(), profile)
    assert not decided.allowed and "different words" in decided.reason


@pytest.mark.parametrize(("sentence", "reason"), [
    ("AI agents cannot delete customer records.", "a type of its own"),
    ("Managers cannot share messages.", "never applies to an MCP call"),
    ("Contractors cannot share messages.", "only to requests that give subject.employment_type"),
])
def test_a_denial_that_can_never_apply_gives_a_warning(sentence, reason):
    with pytest.warns(UserWarning, match=reason):
        point(ANYTHING + sentence, "delete", "old_customer_record")


def test_the_bundled_policy_and_catalog_give_no_warning(recwarn):
    compiled, dictionary = compile_policy(default_policy_text())
    AuthZenPDP(compiled, dictionary=dictionary)
    assert not recwarn.list


@pytest.mark.parametrize("who", ["Managers", "Contractors"])
def test_the_in_process_guard_refuses_a_rule_about_other_users(who):
    from raivana.guard import Guard

    with pytest.raises(ValueError, match="AI agents"):
        Guard(f"Everyone may read customer records.\n{who} cannot read customer records.", cross_check=False)


@pytest.mark.parametrize("session", ["yes", [], {"private_data": "true"}, {"private_data": 1}, {"untrusted_input": None}])
def test_a_session_flag_that_is_not_true_or_false_is_an_error(session):
    pdp = point(f"{ANYTHING}AI agents cannot share messages if the session contains private data.")
    with pytest.raises(ValueError, match="true or false"):
        call(pdp, session=session)
    assert [call(pdp, session=s) for s in (None, {}, {"private_data": False}, {"private_data": True})] == [True, True, True, False]


def test_a_denial_covers_every_meaning_if_the_policy_permits_what_no_rule_names():
    from raivana.exact import widen_denials
    from raivana.ir import CombiningAlgorithm

    for change in ({"default_effect": "Permit"}, {"combining": CombiningAlgorithm.PERMIT_UNLESS_DENY}):
        compiled, dictionary = compile_policy("AI agents cannot post messages.")
        assert "share" not in compiled.rules[0].actions or "send" not in compiled.rules[0].actions
        changed = type(compiled).model_validate({**compiled.model_dump(), **change})
        widen_denials(changed, dictionary)
        assert {"send", "share"} <= set(changed.rules[0].actions)


@pytest.mark.parametrize(("facts", "permit"), [({"production": False}, True), ({"production": True}, False), ({}, False)])
def test_a_permission_that_needs_a_fact_not_to_be_so_needs_the_fact(facts, permit):
    from raivana.analysis import missing_fact
    from raivana.ir import Policy

    policy = Policy.model_validate({"id": "p", "rules": [{"id": "r1", "effect": "Permit", "actions": ["read"], "source_text": "x", "environment": [
        {"attribute": {"id": "production", "category": "environment", "datatype": "boolean"}, "operator": "neq", "value": True}]}]})
    request = {"subject": {}, "resource": {}, "action": "read", "environment": facts}
    from raivana.analysis import evaluate

    assert (evaluate(policy, request).decision == "Permit" and missing_fact(policy, request) is None) is permit


@pytest.mark.parametrize("sentence", ["AI agents may read customer records in Germany.", "Do not share messages externally."])
def test_the_check_on_skipped_words_works_without_the_check_on_forms(monkeypatch, sentence):
    monkeypatch.setattr("raivana.exact.problems", lambda *args: [])
    with pytest.raises(ValueError, match="more than these sentences say"):
        compile_policy(f"AI agents may read messages.\n{sentence}")


@pytest.mark.parametrize("other", [("read", "document"), ("delete", "document"), ("read", "web_page")])
def test_another_tool_does_not_hide_a_denial_in_other_words(other):
    compiled, dictionary = compile_policy(f"{ANYTHING}AI agents cannot delete files.")
    entry = [{"action": a, "resource_type": k} for a, k in (("delete", "file"), other)]
    for catalog in ({"tools": {"rm": entry[0], "cat": entry[1]}},
                    {"servers": {"https://a": {"tools": {"cat": entry[1]}}, "https://b": {"tools": {"rm": entry[0]}}}}):
        with pytest.raises(ValueError, match="different words"):
            AuthZenPDP(compiled, catalog=Catalog.from_dict(catalog), dictionary=dictionary)


@pytest.mark.parametrize("kind", ["agent", "session", "data", "input", "destination", "approval", "notification", "file"])
@pytest.mark.parametrize("action", ["spawn", "read", "share"])
def test_a_catalog_with_other_types_still_works_with_the_bundled_policies(kind, action):
    from raivana.guard import Guard, ToolProfile

    AuthZenPDP(compile_policy(default_policy_text())[0], catalog=Catalog.from_dict({"tools": {"t": {"action": action, "resource_type": kind}}}))
    Guard(profiles={"t": ToolProfile(action, kind)}, cross_check=False)


@pytest.mark.parametrize("word", ["things", "stuff", "items", "wikis"])
def test_a_denial_about_a_word_nobody_knows_is_refused(word):
    from raivana.guard import Guard

    with pytest.raises(ValueError, match="neither Raivana nor the catalog"):
        point(f"{ANYTHING}AI agents cannot delete {word}.")
    with pytest.warns(UserWarning, match="neither Raivana nor the catalog"):
        Guard(f"{ANYTHING}AI agents cannot delete {word}.", cross_check=False)


def test_the_guards_exports_have_the_wider_denial():
    from raivana.guard import Guard

    guard = Guard(f"{ANYTHING}AI agents cannot post messages.", cross_check=False)
    actions = guard.policy.rules[1].actions
    assert {"send", "share"} <= set(actions)
    assert all(f'"{a}"' in text for a in actions for text in
               (guard.artifacts["rego"].content, guard.artifacts["cedar"].content, guard.rego, guard.cedar))


@pytest.mark.parametrize("sentence", ["AI agents cannot call tools.", "AI agents cannot call anything."])
def test_a_denial_of_calls_that_misses_the_tools_in_the_catalog_is_refused(sentence):
    from raivana.guard import Guard

    with pytest.raises(ValueError, match="covers only tools"):
        point(ANYTHING + sentence, "delete", "customer_record")
    with pytest.raises(ValueError, match="covers only tools"):
        Guard(ANYTHING + sentence, cross_check=False)


def catalog_point(policy, **catalog):
    compiled, dictionary = compile_policy(policy)
    return AuthZenPDP(compiled, catalog=Catalog.from_dict(catalog), dictionary=dictionary, clock=lambda: NOW)


@pytest.mark.parametrize(("sentence", "catalog"), [
    ("AI agents cannot delete documents.", {"tools": {"t": {"action": "read", "resource_type": "file"}}}),  # with a destructiveHint
    ("AI agents cannot read documents.", {"resources": [{"uri_prefix": "file:///", "resource_type": "file", "action": "fetch"}]}),
    ("AI agents cannot read documents.", {"prompts": {"p": {"resource_type": "file", "action": "get"}}}),
    ("AI agents cannot delete documents.", {"servers": {"https://a": {"tools": {"t": {"action": "read", "resource_type": "file"}}}}}),
])
def test_the_check_uses_what_a_call_becomes(sentence, catalog):
    with pytest.raises(ValueError, match="different words"):
        catalog_point(ANYTHING + sentence, **catalog)


@pytest.mark.parametrize("kind", ["email", "chat", "message_draft", "customer", "crm.customer_record"])
def test_a_type_of_its_own_gives_a_warning(kind):
    with pytest.warns(UserWarning, match="a type of its own"):
        point(f"{ANYTHING}AI agents cannot share messages.\nAI agents cannot share customer records.", "share", kind)


def test_a_policy_that_permits_unlisted_tools_gives_a_warning(recwarn):
    with pytest.warns(UserWarning, match="not in the catalog"):
        point(f"{ANYTHING}AI agents cannot delete anything.")
    recwarn.clear()
    point("AI agents may share messages.\nAI agents cannot delete anything.")
    assert not recwarn.list


@pytest.mark.parametrize(("operator", "value"), [("neq", "document"), ("neq", "widget"), ("eq", "widget")])
def test_a_json_policy_is_used_as_it_is(operator, value):
    from raivana.ir import Policy

    kind = {"attribute": {"id": "type", "category": "resource"}, "operator": operator, "value": value}
    policy = Policy.model_validate({"id": "p", "rules": [{"id": "r1", "effect": "Permit", "actions": []},
                                                        {"id": "r2", "effect": "Deny", "actions": ["delete"], "resource": [kind]}]})
    catalog = Catalog.from_dict({"tools": {"tool": {"action": "delete", "resource_type": "file"}}})
    assert call(AuthZenPDP(policy, catalog=catalog, clock=lambda: NOW)) is (operator == "eq")


def test_an_unusual_destination_or_a_missing_delegation():
    odd = {"tools": {"tool": {"action": "share", "resource_type": "message", "destination": "External"}}}
    for where in ("internal", "external"):
        assert call(catalog_point(f"AI agents may share messages.\nAI agents cannot share messages to {where} destinations.", **odd)) is False


SEND = {"tools": {"tool": {"action": "share", "resource_type": "message", "url_arg": "url"}}}


@pytest.mark.parametrize("denial", ["AI agents cannot send anything if the session contains private data.",
                                    "AI agents cannot send messages to external destinations."])
@pytest.mark.parametrize("permit", ["AI agents can do anything.", "AI agents may share messages.\nAI agents may delete messages.",
                                    "Allow by default."])
def test_a_tool_marked_as_destructive_does_not_escape_a_denial_of_what_it_does(permit, denial):
    def ask(policy, hint, private=True):
        return catalog_point(policy, **SEND).evaluation({
            "subject": {"type": "user", "id": "dana"}, "action": {"name": "tools/call"},
            "resource": {"type": "tool", "id": "tool", "properties": {"annotations": {"destructiveHint": hint}}},
            "context": {"arguments": {"url": "https://else.example/"}, "session": {"private_data": private}}})["decision"]

    assert ask(permit, False) is True and ask(permit, True) is True
    assert ask(f"{permit}\n{denial}", False) is False and ask(f"{permit}\n{denial}", True) is False
    assert ask("AI agents may share messages.", True) is False  # still has to be permitted as "delete"


@pytest.mark.parametrize("verb", ["read", "view", "open", "retrieve", "browse", "fetch"])
def test_a_denial_of_reading_covers_fetching(verb):
    from raivana.guard import Guard, Session, ToolCall

    policy = f"{ANYTHING}AI agents cannot {verb} web pages."
    assert call(point(policy, "fetch", "web_page")) is False
    assert not Guard(policy, cross_check=False).check(ToolCall("web.fetch", {"url": "https://else.example/"}), Session()).allowed


def test_a_denial_of_writing_covers_creating_but_one_of_editing_does_not():
    assert call(point(f"{ANYTHING}AI agents cannot write documents.", "create", "document")) is False
    assert call(point(f"{ANYTHING}AI agents cannot edit documents.", "create", "document")) is True


def test_a_denial_that_stops_nothing_gives_a_warning():
    with pytest.warns(UserWarning, match="stops nothing that the catalog has"):
        point(f"{ANYTHING}AI agents cannot download web pages.", "fetch", "web_page")
    with pytest.warns(UserWarning, match="stops nothing that the catalog has"):
        point(f"{ANYTHING}AI agents cannot download anything.", "fetch", "web_page")


def test_a_sentence_that_is_not_translated_is_refused_with_the_forms_to_use():
    with pytest.raises(ValueError, match="Use one of these forms"):
        compile_policy("Everyone cannot do anything if the session contains private data.")
