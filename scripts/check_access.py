"""Which access-control entries need another reading? Report only: it changes nothing.

    python scripts/check_access.py

For each cited line in docs/site/access.json, fetches the file from the server's default branch today and looks for the
same line. A line that is gone does not mean the answer is wrong, only that a person should read it again. A line that
is still there does not prove the answer: a new setting elsewhere can change it.
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "docs" / "site" / "access.json"
CITED = re.compile(r"https://github\.com/([^/]+/[^/]+)/blob/([0-9a-f]{40})/([^#]+)#L(\d+)")


def fetch(url: str) -> str | None:
    """The file, or None if it no longer exists. Any other failure is raised, so an outage can't look like a change."""
    try:
        with urllib.request.urlopen(url, timeout=30) as reply:  # noqa: S310 - always https://raw.githubusercontent.com
            return reply.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return None
        raise


def changed(entry: dict, get: Callable[[str], str | None] = fetch) -> list[str]:
    """The questions whose cited line is no longer in the file."""
    out = []
    for key, fact in entry["facts"].items():
        cited = CITED.fullmatch(fact.get("evidence", ""))
        if not cited:
            continue  # nothing cited, or the vendor's documentation
        server, commit, path, number = cited.groups()
        base = f"https://raw.githubusercontent.com/{server}"
        then, now = get(f"{base}/{commit}/{path}"), get(f"{base}/HEAD/{path}")
        if then is None:
            out.append(f"{key} (the commit we read is gone)")
        elif now is None or then.splitlines()[int(number) - 1].strip() not in now:
            out.append(key)
    return out


def main() -> int:
    data = json.loads(DATA.read_text(encoding="utf-8"))

    def check(entry: dict) -> tuple[dict, list[str], str]:
        try:
            return entry, changed(entry), ""
        except (OSError, IndexError) as err:
            return entry, [], str(err)

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(check, data))
    stale = [(x, keys) for x, keys, _ in results if keys]
    failed = [(x, err) for x, _, err in results if err]
    print(f"## Access database: {len(stale)} of {len(data)} entries need another reading\n")
    for x, keys in stale:
        print(f"- {x['server']}: {', '.join(keys)}")
    for x, err in failed:
        print(f"- could not check {x['server']}: {err}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
