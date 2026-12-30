"""Secret detection and redaction. The only module that ever sees a raw secret value.

Three guarantees the rest of the NHI workflow relies on:

1. `inspect(key, value)` decides whether a value is a secret and returns metadata only
   (kind, length, keyed fingerprint). Raw values are never stored, logged or returned.
2. `redact_text(text)` replaces every embedded secret with a `<redacted:kind:fingerprint>` marker,
   so commands, URLs and arguments can be kept for evidence.
3. `assert_clean(obj)` re-scans any JSON-able object right before it is written to disk and raises
   `SecretLeakError` (naming only the JSON path) if anything still looks like a secret.

Fingerprints are HMAC-SHA256 with a random per-machine salt kept in `~/.raivana/nhi_salt`. The same secret
gets the same fingerprint on rescans of the same machine (so "this key appears in three configs" works), but
the fingerprint is useless to anyone without that salt: it cannot be brute-forced offline from an inventory.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import secrets as _secrets
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .models import RedactedSecret

MARKER_RE = re.compile(r"<redacted:[a-z0-9_]+:[0-9a-f]{12}>")

# (kind, pattern). Order matters: more specific first. Every pattern must match the secret value itself.
PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}")),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("stripe_test_key", re.compile(r"\b(?:sk|rk)_test_[A-Za-z0-9]{16,}")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}")),
    ("sendgrid_key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("okta_api_token", re.compile(r"\b00[A-Za-z0-9_\-]{40}\b")),
]

# scheme://user:password@host -- the password group is the secret.
URL_PASSWORD_RE = re.compile(r"(?<![a-z0-9+.\-])[0-9+.\-]*(?P<scheme>[a-z][a-z0-9+.\-]*)://(?P<user>[^:/@\s]*):(?P<pw>[^@/\s]+)@", re.I)
# Authorization: Bearer <token> / Basic <b64>
AUTH_HEADER_RE = re.compile(r"\b(?P<scheme>Bearer|bearer|BEARER|Basic|basic|Token|SSWS)\s+(?P<tok>[A-Za-z0-9._~+/=\-]{8,})")
# --api-key=xxx / --token xxx / password=xxx inside a single argument. The first line only saves time: a name starts where
# its word starts, and has a value after it. Without it, a long word takes minutes.
INLINE_KV_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(?=[A-Za-z0-9_\-]+=[^\s&;,'\"]{6})"
    r"(?P<k>(?:--?)?[A-Za-z0-9_\-]*(?:secret|token|passw(?:or)?d|pwd|api[_\-]?key|apikey|access[_\-]?key|"
    r"private[_\-]?key|auth|credential)[A-Za-z0-9_\-]*)(?P<sep>=)(?P<v>[^\s&;,'\"]{6,})", re.I)

SECRETISH_KEY_RE = re.compile(
    r"(secret|token|passw(or)?d|pwd|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|auth(orization)?$|"
    r"credential|bearer|session[_\-]?key|signing[_\-]?key|client[_\-]?secret|dsn$|connection[_\-]?string|conn[_\-]?str)",
    re.I)
# Our own schema fields that contain the trigger words but never hold secret values.
SAFE_KEYS = {"fingerprint", "kind", "location", "id_hint", "credential_kind", "token_name", "auth_type",
             "env_var_names", "header_names", "secret_env_vars", "authorization_type", "token_type"}

REFERENCE_RE = re.compile(
    r"^\s*(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|%[A-Za-z_][A-Za-z0-9_]*%|"
    r"(op|vault|aws-sm|gcp-sm|azure-kv|keychain|env|secret|input)://?\S+|\$\{(env|input):[^}]+\})\s*$", re.I)
PLACEHOLDER_RE = re.compile(
    r"^(<[^>]*>|x{4,}|\*{3,}|\.{3,}|your[_\- ].*|.*(placeholder|changeme|replace[_\- ]?me|example|dummy|redacted|"
    r"insert[_\- ]).*|todo|none|null|true|false|-+)$", re.I)


class SecretLeakError(RuntimeError):
    """Raised when an object about to be written still contains something that looks like a secret."""


# --------------------------------------------------------------------------- fingerprinting
_salt_cache: bytes | None = None


def _salt() -> bytes:
    global _salt_cache
    if _salt_cache is not None:
        return _salt_cache
    home = Path(os.environ.get("RAIVANA_HOME", Path.home() / ".raivana"))
    path = home / "nhi_salt"
    try:
        if path.is_file():
            _salt_cache = bytes.fromhex(path.read_text(encoding="ascii").strip())
            return _salt_cache
        home.mkdir(parents=True, exist_ok=True)
        salt = _secrets.token_bytes(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(salt.hex())
        _salt_cache = salt
    except (OSError, ValueError):
        _salt_cache = _secrets.token_bytes(32)  # unwritable home: fingerprints are stable for this run only
    return _salt_cache


def reset_salt_cache() -> None:  # for tests
    global _salt_cache
    _salt_cache = None


def fingerprint(value: str) -> str:
    return hmac.new(_salt(), value.encode("utf-8"), hashlib.sha256).hexdigest()[:12]


def marker(kind: str, value: str) -> str:
    return f"<redacted:{kind}:{fingerprint(value)}>"


# --------------------------------------------------------------------------- detection
def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_reference(value: str) -> bool:
    """True for values that point at a secret instead of containing one (${env:X}, op://, $VAR, ...)."""
    return bool(REFERENCE_RE.match(value))


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_RE.match(value.strip()))


def looks_random(value: str, min_len: int = 12) -> bool:
    v = value.strip()
    if len(v) < min_len or " " in v or is_reference(v) or is_placeholder(v):
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", v):  # an environment-variable name, not a value
        return False
    if re.fullmatch(r"https?://\S+", v) and not URL_PASSWORD_RE.search(v):
        return False
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v):
        return False  # a GUID (Entra app id, tenant id) is an identifier
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 2 and entropy(v) >= 3.0


@dataclass
class Hit:
    kind: str
    start: int
    end: int

    def value(self, text: str) -> str:
        return text[self.start:self.end]


def find_secrets(text: str) -> list[Hit]:
    """Locate secret substrings inside free text. Non-overlapping, sorted by position."""
    hits: list[Hit] = []
    for kind, pat in PATTERNS:
        for m in pat.finditer(text):
            hits.append(Hit(kind, m.start(), m.end()))
    for m in URL_PASSWORD_RE.finditer(text):
        pw = m.group("pw")
        if not is_reference(pw) and not is_placeholder(pw) and not MARKER_RE.fullmatch(pw):
            hits.append(Hit(f"{m.group('scheme').lower().split('+')[0]}_url_password", m.start("pw"), m.end("pw")))
    for m in AUTH_HEADER_RE.finditer(text):
        tok = m.group("tok")
        if not is_reference(tok) and not is_placeholder(tok) and "..." not in tok:
            hits.append(Hit(f"{m.group('scheme').lower()}_credential", m.start("tok"), m.end("tok")))
    for m in INLINE_KV_RE.finditer(text):
        v = m.group("v")
        if not is_reference(v) and not is_placeholder(v) and not v.startswith("<redacted:") and \
                (looks_random(v, 8) or len(v) >= 8):
            hits.append(Hit("inline_secret", m.start("v"), m.end("v")))
    # URL query parameters named like secrets (?api_key=..., &token=...)
    for m in re.finditer(r"https?://[^\s'\"]+", text):
        url = m.group(0)
        try:
            query = urlsplit(url).query
        except ValueError:
            continue
        offset = m.start() + url.find("?") + 1 if "?" in url else -1
        if offset < 0:
            continue
        pos = offset
        for k, v in parse_qsl(query, keep_blank_values=True):
            idx = text.find(v, pos) if v else -1
            if idx >= 0 and SECRETISH_KEY_RE.search(k) and v and not is_reference(v) and not is_placeholder(v):
                hits.append(Hit("url_query_secret", idx, idx + len(v)))
            if idx >= 0:
                pos = idx + len(v)
    # drop hits inside existing markers, then de-overlap (keep earliest, then longest)
    markers = [(m.start(), m.end()) for m in MARKER_RE.finditer(text)]
    hits = [h for h in hits if not any(a <= h.start and h.end <= b for a, b in markers)]
    hits.sort(key=lambda h: (h.start, -(h.end - h.start)))
    out: list[Hit] = []
    for h in hits:
        if out and h.start < out[-1].end:
            continue
        out.append(h)
    return out


def classify(key: str | None, value: str) -> str | None:
    """Return a secret kind if `value` (stored under `key`) is a secret, else None."""
    if not isinstance(value, str) or not value.strip() or MARKER_RE.fullmatch(value.strip()):
        return None
    v = value.strip()
    if is_reference(v) or is_placeholder(v):
        return None
    hits = find_secrets(v)
    if hits:
        # whole value is one known token -> that kind; otherwise the value merely embeds a secret
        return hits[0].kind
    # "Bearer ${TOKEN}", "Basic {{creds}}": once references and the auth scheme are removed, nothing secret is left
    rest = re.sub(r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|%[A-Za-z_][A-Za-z0-9_]*%", "", v)
    if rest != v:
        rest = re.sub(r"^(Bearer|Basic|Token|SSWS)\b", "", rest.strip(), flags=re.I).strip(" :")
        if len(rest) < 6:
            return None
    if key and SECRETISH_KEY_RE.search(key) and key.lower() not in SAFE_KEYS:
        if re.fullmatch(r"[A-Z][A-Z0-9_]*", v) and len(v) < 40:
            return None  # names another environment variable
        if re.fullmatch(r"[\d\-:T. +Z]+", v):
            return None  # a timestamp or number (password_last_used, token_ttl, ...)
        if len(v) >= 6:  # even a dictionary word under a password/token key is a credential
            return "generic_secret"
    return None


def inspect(location: str, key: str | None, value: str) -> tuple[str, list[RedactedSecret]]:
    """Redact `value`. Returns (safe_value, secrets_found). safe_value never contains the raw secret."""
    if not isinstance(value, str):
        return value, []
    found: list[RedactedSecret] = []
    hits = find_secrets(value)
    if hits:
        parts, last = [], 0
        for h in hits:
            raw = h.value(value)
            parts.append(value[last:h.start])
            parts.append(marker(h.kind, raw))
            found.append(RedactedSecret(location=location, kind=h.kind, length=len(raw), fingerprint=fingerprint(raw)))
            last = h.end
        parts.append(value[last:])
        return "".join(parts), found
    kind = classify(key, value)
    if kind:
        raw = value.strip()
        return marker(kind, raw), [RedactedSecret(location=location, kind=kind, length=len(raw),
                                                  fingerprint=fingerprint(raw))]
    return value, []


def redact_text(text: str) -> str:
    return inspect("text", None, text)[0]


# --------------------------------------------------------------------------- output guard
def _walk(obj: Any, path: str = "$", key: str | None = None) -> Iterator[tuple[str, str | None, str]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{path}.{k}", str(k))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{path}[{i}]", key)
    elif isinstance(obj, str):
        yield path, key, obj


def leaks(obj: Any) -> list[str]:
    """JSON paths of strings in `obj` that still look like secrets (values are never returned)."""
    bad = []
    for path, key, value in _walk(obj):
        stripped = MARKER_RE.sub("", value)
        if find_secrets(stripped):
            bad.append(path)
        elif key and key.lower() not in SAFE_KEYS and SECRETISH_KEY_RE.search(key) and classify(key, stripped):
            bad.append(path)
    return bad


def assert_clean(obj: Any, what: str = "output") -> None:
    bad = leaks(obj)
    if bad:
        shown = ", ".join(bad[:5]) + (f" and {len(bad) - 5} more" if len(bad) > 5 else "")
        raise SecretLeakError(f"Refusing to write {what}: possible unredacted secret at {shown}. "
                              "Nothing was written. Please report this as a Raivana bug.")
