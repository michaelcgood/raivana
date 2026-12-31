"""The host a URL leads to, or an error when programs don't agree on it."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def url_host(url: str) -> str:
    """The host in lower case, or "" if the text names none. Raises ValueError if it is unclear.

    Python takes `https://a.example\\@b.example/` to b.example, while browsers and most HTTP clients go to a.example. So a host
    that could be read in two ways is an error, not a guess. Python and browsers also drop tabs and line breaks from a URL, so
    the check looks at the text without them, and one before the end of the host is an error too. An IPv6 address comes without
    its zone."""
    clean = CONTROL.sub("", url).strip(" ")
    start = re.match(r"[^/?#]*//([^/?#]*)", clean)  # without this, urlparse finds no host
    host = (urlparse(clean).hostname or "").lower() if start else ""
    if not start or not host:
        return ""
    login, _, address = start[1].rpartition("@")
    if not url.strip(" \t\r\n").startswith(start[0]) or re.search(r"[\\\s]", start[1]) or "@" in login:
        raise ValueError("the host in the URL is unclear")
    if address.startswith("["):
        host = host.partition("%")[0]  # the zone in "[fe80::1%25en0]" isn't part of the address, and could be any text
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError("the host in the URL is unclear") from None
        return host
    if "%" in address or ":" in host:
        raise ValueError("the host in the URL is unclear")
    return host
