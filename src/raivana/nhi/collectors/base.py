"""Shared plumbing for read-only collectors.

`ReadOnlyHTTP` is the only HTTP client the collectors use. It issues GET requests only (plus, when a collector
explicitly declares one, a single OAuth token POST to obtain a read token). Any attempt to send another method
raises `ReadOnlyViolation` before a socket is opened. Error messages never include headers or query strings.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from ..models import CollectorStatus, NHIEntity

USER_AGENT = "raivana-nhi-scan (read-only)"


class ReadOnlyViolation(RuntimeError):
    """A collector tried to call something that could change state. Always a bug."""


class CollectorError(RuntimeError):
    """A collector could not run (missing credentials, permission denied, network). Message is safe to print."""


@dataclass
class CollectorResult:
    name: str
    entities: list[NHIEntity] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: str | None = None

    def status(self) -> CollectorStatus:
        if self.error:
            return CollectorStatus(collector=self.name, status="error", entities=len(self.entities), detail=self.error)
        if self.warnings:
            return CollectorStatus(collector=self.name, status="partial", entities=len(self.entities),
                                   detail="; ".join(self.warnings[:5]))
        return CollectorStatus(collector=self.name, status="ok", entities=len(self.entities))


def _safe_url(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return f"{p.scheme}://{p.netloc}{p.path}"


class HTTPError(CollectorError):
    def __init__(self, status: int, url: str, message: str = "") -> None:
        self.status = status
        super().__init__(f"HTTP {status} from {_safe_url(url)}" + (f": {message}" if message else ""))


class ReadOnlyHTTP:
    """Minimal JSON-over-HTTP client that refuses to do anything except read."""

    def __init__(self, base_url: str, headers: dict[str, str] | None = None, timeout: float = 30.0,
                 allowed_post_urls: tuple[str, ...] = (), opener: Any = None) -> None:
        self.base_url = base_url.rstrip("/")
        self._headers = {"Accept": "application/json", "User-Agent": USER_AGENT, **(headers or {})}
        self.timeout = timeout
        self.allowed_post_urls = allowed_post_urls
        self._open = opener or urllib.request.urlopen
        self.calls: list[tuple[str, str]] = []  # (method, path) - for tests and audit trail

    def set_header(self, key: str, value: str) -> None:
        self._headers[key] = value

    def _url(self, path: str, params: dict[str, Any] | None = None) -> str:
        url = path if path.startswith("http") else f"{self.base_url}/{path.lstrip('/')}"
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        return url

    def request(self, method: str, path: str, params: dict[str, Any] | None = None,
                data: dict[str, str] | None = None) -> tuple[Any, dict[str, str]]:
        method = method.upper()
        url = self._url(path, params)
        if method != "GET" and not (method == "POST" and _safe_url(url) in self.allowed_post_urls):
            raise ReadOnlyViolation(f"refusing {method} {_safe_url(url)}: collectors are read-only")
        self.calls.append((method, _safe_url(url)))
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        req = urllib.request.Request(url, data=body, method=method, headers=self._headers)
        for attempt in range(4):
            try:
                with self._open(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    return (json.loads(raw) if raw else None), headers
            except urllib.error.HTTPError as e:
                if e.code == 429 and attempt < 3:
                    retry = e.headers.get("Retry-After") if e.headers else None
                    time.sleep(min(float(retry) if retry and retry.isdigit() else 2 ** attempt, 30))
                    continue
                msg = ""
                try:
                    payload = json.loads(e.read() or b"{}")
                    msg = str(payload.get("message") or payload.get("errorSummary") or
                              (payload.get("error") or {}).get("message", "") if isinstance(payload, dict) else "")
                except Exception:  # noqa: BLE001
                    pass
                raise HTTPError(e.code, url, msg[:200]) from None
            except urllib.error.URLError as e:
                raise CollectorError(f"cannot reach {_safe_url(url)}: {e.reason}") from None
        raise HTTPError(429, url, "rate limited")

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return self.request("GET", path, params)[0]

    def paginate(self, path: str, params: dict[str, Any] | None = None, items_key: str | None = None,
                 limit: int = 10_000) -> Iterator[Any]:
        """Follow RFC 5988 `Link: rel=next` (GitHub, Okta) or `@odata.nextLink` (Microsoft Graph)."""
        url: str | None = self._url(path, params)
        n = 0
        while url:
            data, headers = self.request("GET", url)
            items = data.get(items_key, []) if (items_key and isinstance(data, dict)) else (data or [])
            for item in items:
                yield item
                n += 1
                if n >= limit:
                    return
            url = None
            if isinstance(data, dict) and data.get("@odata.nextLink"):
                url = data["@odata.nextLink"]
            else:
                m = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("link", ""))
                url = m.group(1) if m else None


class ReadOnlyClient:
    """Wraps an SDK client (boto3) and only lets list_*/get_*/describe_* operations and paginators through."""

    ALLOWED = re.compile(r"^(list_|get_|describe_|generate_credential_report$|can_paginate$|get_paginator$)")

    def __init__(self, client: Any) -> None:
        self._client = client
        self.calls: list[str] = []

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_") or name in ("meta", "exceptions"):
            return getattr(self._client, name)
        if not self.ALLOWED.match(name):
            raise ReadOnlyViolation(f"refusing to call {name}: collectors are read-only")
        self.calls.append(name)
        attr = getattr(self._client, name)
        if name == "get_paginator":
            def paginator(op: str) -> Any:
                if not self.ALLOWED.match(op):
                    raise ReadOnlyViolation(f"refusing to paginate {op}: collectors are read-only")
                return attr(op)
            return paginator
        return attr


# --------------------------------------------------------------------------- helpers
def parse_dt(value: Any) -> _dt.datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, _dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
    if isinstance(value, (int, float)):
        return _dt.datetime.fromtimestamp(value, tz=_dt.timezone.utc)
    s = str(value).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)  # Graph returns 7 fractional digits
    try:
        d = _dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)


def now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def short_id(value: str, keep: int = 4) -> str:
    """A non-reversible display hint for an identifier: first 4 and last `keep` characters."""
    if not value:
        return ""
    return value if len(value) <= 8 else f"{value[:4]}...{value[-keep:]}"


OWNER_TAG_KEYS = ("owner", "owner_email", "owneremail", "technical_owner", "technicalowner", "contact",
                  "created_by", "createdby", "team", "maintainer", "steward")


def owner_from_tags(tags: dict[str, str] | list[dict[str, str]] | None) -> str | None:
    if not tags:
        return None
    if isinstance(tags, list):
        tags = {t.get("Key", t.get("key", "")): t.get("Value", t.get("value", "")) for t in tags}
    lowered = {k.lower().replace("-", "_").replace(" ", "_"): v for k, v in tags.items()}
    for key in OWNER_TAG_KEYS:
        if lowered.get(key):
            return lowered[key]
    return None


AI_HINT_RE = re.compile(
    r"(^|[^a-z])(ai|llm|gpt|agent|agents|agentic|copilot|claude|anthropic|openai|cursor|devin|codex|bedrock|"
    r"sagemaker|langchain|langgraph|crewai|autogen|mcp|chatbot|assistant|rag|coderabbit|sweep|tabnine|"
    r"codeium|windsurf|aider|genai|gemini|vertex)([^a-z]|$)", re.I)
TIER_RE = [
    ("production", re.compile(r"(^|[^a-z])(prod|production|prd|live)([^a-z]|$)", re.I)),
    ("staging", re.compile(r"(^|[^a-z])(staging|stage|stg|preprod|uat)([^a-z]|$)", re.I)),
    ("development", re.compile(r"(^|[^a-z])(dev|development|sandbox|test|qa)([^a-z]|$)", re.I)),
]


def looks_ai(*texts: str | None) -> bool:
    return any(t and AI_HINT_RE.search(t) for t in texts)


def tier_of(*texts: str | None) -> str | None:
    for tier, pat in TIER_RE:
        if any(t and pat.search(t) for t in texts):
            return tier
    return None
