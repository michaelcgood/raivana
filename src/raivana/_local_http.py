"""Which Host headers a server on this machine answers to.

A web page can point its own domain at 127.0.0.1 (DNS rebinding). Its requests then reach a server that listens on this
machine only, but they still carry the page's domain in the Host header, so the server can tell them apart.
"""

from __future__ import annotations

import ipaddress
import re
import socket

LOCAL_NAMES = ("127.0.0.1", "localhost", "::1")


def listens_locally(host: str) -> bool:
    """True when `host`, however it is written (`LOCALHOST`, `127.1`, `0:0:0:0:0:0:0:1`), only means this machine."""
    try:
        found = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return False
    return bool(found) and all(ipaddress.ip_address(str(a[4][0]).split("%")[0]).is_loopback for a in found)


def plain_name(name: str) -> str:
    return name.strip().lower().strip("[]").rstrip(".")


def addressed_here(header: str | None, *names: str) -> bool:
    """True when a Host header names this machine, or one of `names`; the port does not matter."""
    m = re.fullmatch(r"(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(:\d+)?", (header or "").strip().lower())
    return m is not None and plain_name(m.group(1)) in {plain_name(n) for n in (*LOCAL_NAMES, *names) if n}
