"""Cloud-boundary LLM providers (Bedrock / Vertex): real SDK clients, mocked HTTP transport, no network."""

import json

import pytest

anthropic = pytest.importorskip("anthropic")
httpx2 = pytest.importorskip("httpx2")

from raivana import PolicyComposer  # noqa: E402
from raivana.engines.llm import (  # noqa: E402
    LLMUsage,
    base_model_id,
    make_client,
    provider_model_id,
    provider_status,
)

RESULT = {
    "sentences": [{"index": 0, "is_rule": True, "confidence": 0.9, "rules": [{
        "effect": "Deny", "actions": [], "explanation": "Interns may not touch production databases.",
        "conditions": [
            {"category": "subject", "attribute": "role", "datatype": "string", "operator": "eq",
             "values": ["intern"], "ref_category": None, "ref_attribute": None},
            {"category": "resource", "attribute": "type", "datatype": "string", "operator": "eq",
             "values": ["database"], "ref_category": None, "ref_attribute": None},
            {"category": "resource", "attribute": "environment", "datatype": "string", "operator": "eq",
             "values": ["production"], "ref_category": None, "ref_attribute": None}]}]}],
    "new_attributes": [], "default_effect": None, "combining": None, "ambiguities": [],
}
TEXT = "Interns should keep their hands off production databases, full stop."


def _transport(seen: list, response_model: str):
    def handler(request):
        seen.append(request)
        return httpx2.Response(200, json={
            "id": "msg_test", "type": "message", "role": "assistant", "model": response_model,
            "content": [{"type": "text", "text": json.dumps(RESULT)}],
            "stop_reason": "end_turn", "stop_sequence": None,
            "usage": {"input_tokens": 120, "output_tokens": 80, "cache_read_input_tokens": 4000,
                      "cache_creation_input_tokens": 0}})
    return anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler))


def test_model_id_mapping():
    assert provider_model_id("claude-sonnet-5-5", "bedrock") == "anthropic.claude-sonnet-5-5"
    assert provider_model_id("us.anthropic.claude-sonnet-5-5", "bedrock") == "us.anthropic.claude-sonnet-5-5"
    arn = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/abc"
    assert provider_model_id(arn, "bedrock") == arn
    assert provider_model_id("claude-sonnet-5-5", "vertex") == "claude-sonnet-5-5"
    assert provider_model_id("claude-sonnet-5-5", "anthropic") == "claude-sonnet-5-5"
    assert base_model_id("us.anthropic.claude-opus-5-5") == "claude-opus-5-5"
    # Cost estimates use first-party list prices whatever id the provider echoes back.
    assert LLMUsage("anthropic.claude-sonnet-5-5", 1_000_000).cost_usd == LLMUsage("claude-sonnet-5-5", 1_000_000).cost_usd


def test_bedrock_request_stays_on_mantle_endpoint():
    seen: list = []
    client = anthropic.AnthropicBedrockMantle(aws_region="eu-west-1", aws_access_key="AKIATEST",
                                              aws_secret_key="secret",
                                              http_client=_transport(seen, "anthropic.claude-sonnet-5-5"))
    res = PolicyComposer(engine="claude", provider="bedrock", llm_client=client, learn=False).translate(TEXT)
    assert len(seen) == 1
    req = seen[0]
    assert str(req.url) == "https://bedrock-mantle.eu-west-1.api.aws/anthropic/v1/messages"
    assert "authorization" in req.headers and "x-amz-date" in req.headers  # SigV4, no Anthropic key
    assert "x-api-key" not in req.headers
    body = json.loads(req.content)
    assert body["model"] == "anthropic.claude-sonnet-5-5"
    assert "format" in body["output_config"]                    # structured output schema sent
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}
    assert "fallbacks" not in body                              # first-party-only beta never sent
    assert res.sentences[0].engine == "claude" and len(res.policy.rules) == 1
    assert res.usage[0].provider == "bedrock" and res.usage[0].model == "claude-sonnet-5-5"
    assert not res.usage[0].fallback


def test_vertex_request_targets_customer_project():
    seen: list = []
    client = anthropic.AnthropicVertex(project_id="acme-sec", region="us-east5", access_token="token",
                                       http_client=_transport(seen, "claude-sonnet-5-5"))
    res = PolicyComposer(engine="claude", provider="vertex", llm_client=client, learn=False).translate(TEXT)
    req = seen[0]
    assert str(req.url).endswith(
        "/projects/acme-sec/locations/us-east5/publishers/anthropic/models/claude-sonnet-5-5:rawPredict")
    body = json.loads(req.content)
    assert "model" not in body and body["anthropic_version"]
    assert "fallbacks" not in body and "format" in body["output_config"]
    assert len(res.policy.rules) == 1 and res.usage[0].provider == "vertex"


def test_provider_status_and_client_factory(monkeypatch):
    for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "AWS_REGION", "AWS_DEFAULT_REGION",
              "GOOGLE_CLOUD_PROJECT", "ANTHROPIC_VERTEX_PROJECT_ID", "RAIVANA_PROVIDER"):
        monkeypatch.delenv(k, raising=False)
    assert provider_status("anthropic")[0] is False
    ok, detail = provider_status("bedrock")
    assert not ok and "AWS_REGION" in detail
    ok, detail = provider_status("vertex")
    assert not ok and "GOOGLE_CLOUD_PROJECT" in detail
    assert provider_status("nope")[0] is False

    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "test-token")  # bearer auth: boto3 not required
    assert provider_status("bedrock") == (True, "bedrock (ap-southeast-2)")
    c = make_client("bedrock")
    assert "bedrock-mantle.ap-southeast-2" in str(c.base_url)

    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "acme-sec")
    c = make_client("vertex")
    assert "aiplatform.googleapis.com" in str(c.base_url)

    # Auto engine stays offline until the chosen provider is ready.
    monkeypatch.delenv("AWS_REGION")
    assert PolicyComposer(engine="auto", provider="bedrock").effective_engine == "rules"
