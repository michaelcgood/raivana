"""Secret redaction and the output guard. Fake secrets are assembled at runtime so none exists as a literal."""

import json

import pytest

from raivana.nhi import redact
from raivana.nhi.evaluator import write_json
from raivana.nhi.models import EntityType, Inventory, NHIEntity

STRIPE = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GHP = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
AWS_ID = "AKIA" + "IOSFODNN7EXAMPL1"
ANTH = "sk-" + "ant-" + "api03-" + "Zx9" * 10
PEM = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END " + "PRIVATE KEY-----"


@pytest.fixture(autouse=True)
def _salt(tmp_path, monkeypatch):
    monkeypatch.setenv("RAIVANA_HOME", str(tmp_path))
    redact.reset_salt_cache()
    yield
    redact.reset_salt_cache()


@pytest.mark.parametrize("key,value,kind", [
    ("STRIPE_SECRET_KEY", STRIPE, "stripe_live_key"),
    ("GITHUB_PERSONAL_ACCESS_TOKEN", GHP, "github_token"),
    ("AWS_ACCESS_KEY_ID", AWS_ID, "aws_access_key_id"),
    ("ANTHROPIC_API_KEY", ANTH, "anthropic_api_key"),
    ("SSH_KEY", PEM, "private_key"),
    ("DB_PASSWORD", "hunter2hunter", "generic_secret"),
])
def test_known_secrets_are_redacted(key, value, kind):
    safe, found = redact.inspect(f"env.{key}", key, value)
    assert value not in safe and kind in safe
    assert found and found[0].kind == kind and found[0].length == len(value.strip())
    assert len(found[0].fingerprint) == 12


@pytest.mark.parametrize("value,secret", [
    ("postgresql://ledger:S3cretPassw0rd@prod-db.internal:5432/ledger", "S3cretPassw0rd"),
    ("Bearer abcDEF123456ghiJKL", "abcDEF123456ghiJKL"),
    ("--api-key=Zx81kfj2LLqpw9", "Zx81kfj2LLqpw9"),
    ("https://api.example.com/mcp?token=abcd1234efgh5678&region=us", "abcd1234efgh5678"),
])
def test_embedded_secrets_keep_context(value, secret):
    safe, found = redact.inspect("args[0]", None, value)
    assert found and secret not in safe and "<redacted:" in safe
    assert safe.replace(safe[safe.index("<redacted:"):safe.index(">") + 1], secret) == value  # only the secret changed


@pytest.mark.parametrize("key,value", [
    ("GITHUB_TOKEN", "${input:github_token}"),
    ("API_KEY", "${env:STRIPE_KEY}"),
    ("Authorization", "Bearer ${SENTRY_AUTH_TOKEN}"),
    ("TOKEN", "op://vault/item/token"),
    ("API_KEY", "your-api-key-here"),
    ("API_KEY", "<YOUR_KEY>"),
    ("LOG_LEVEL", "debug"),
    ("ALLOWED_DIR", "/Users/dana/projects"),
    ("app_id", "1f3c9a2e-1111-4444-9999-abcdefabcdef"),
    ("password_last_used", "2026-01-01T00:00:00Z"),
])
def test_references_and_non_secrets_pass_through(key, value):
    safe, found = redact.inspect(key, key, value)
    assert safe == value and not found


def test_fingerprint_is_stable_per_machine_and_salted(tmp_path, monkeypatch):
    a = redact.fingerprint(STRIPE)
    assert redact.fingerprint(STRIPE) == a
    assert (tmp_path / "nhi_salt").is_file()
    monkeypatch.setenv("RAIVANA_HOME", str(tmp_path / "other"))
    redact.reset_salt_cache()
    assert redact.fingerprint(STRIPE) != a  # useless without the salt


def test_guard_blocks_raw_secret_and_writes_nothing(tmp_path):
    e = NHIEntity(id="x", name="leaky", source="mcp", type=EntityType.MCP_SERVER, metadata={"env": {"K": STRIPE}})
    inv = Inventory(generated_at="2026-12-01T00:00:00Z", generator="t", entities=[e])
    out = tmp_path / "inv.json"
    with pytest.raises(redact.SecretLeakError) as err:
        write_json(inv, out, "inventory")
    assert not out.exists()
    assert STRIPE not in str(err.value) and "$.entities[0].metadata.env.K" in str(err.value)


def test_guard_accepts_markers_and_hints(tmp_path):
    safe, _ = redact.inspect("env.K", "K", STRIPE)
    e = NHIEntity(id="okta:api_token:00T1abc", name="ok", source="okta", type=EntityType.OKTA_API_TOKEN,
                  metadata={"env": {"K": safe}, "note": "api token 00T9...help created 2026-05-05"})
    inv = Inventory(generated_at="2026-12-01T00:00:00Z", generator="t", entities=[e])
    p = write_json(inv, tmp_path / "inv.json", "inventory")
    assert STRIPE not in p.read_text() and json.loads(p.read_text())["entities"][0]["metadata"]["env"]["K"] == safe
