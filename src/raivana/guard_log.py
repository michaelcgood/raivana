"""Read the guard's decision log: what it refused, what the session held by then, and whether a line was changed."""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from typing import Any

from ._hook_runtime import open_private

WHY = {"no-egress-after-private-and-untrusted": "can send data out",
       "strict-unlabeled-server": "strict mode: nothing says what this server can do"}


def log_folder() -> str:
    return os.environ.get("RAIVANA_HOOK_STATE_DIR") or os.path.join(os.path.expanduser("~"), ".raivana", "state")


def read_log(folder: str) -> tuple[list[dict[str, Any]], int]:
    """(entries, oldest first; how many lines are damaged or do not follow from the line before). A refusal also gets
    `private_from` and `untrusted_from`: the earlier calls of its session that brought those in."""
    entries: list[dict[str, Any]] = []
    held: dict[Any, dict[str, list[str]]] = {}
    prev, bad = None, 0
    for name in ("decisions.previous.jsonl", "decisions.jsonl"):
        try:
            with os.fdopen(open_private(os.path.join(folder, name), os.O_RDONLY), "rb") as fh:
                lines = fh.read().splitlines()
        except FileNotFoundError:
            continue
        for line in lines:
            try:
                entry = json.loads(line)
                stated = entry.pop("hash")
                body = json.dumps(entry, sort_keys=True)
                if not (isinstance(stated, str) and isinstance(entry["prev"], str)
                        and all(isinstance(entry.get(k, ""), str) for k in ("ts", "session", "tool", "decision", "rule"))
                        and isinstance(entry.get("legs", []), list)):
                    raise ValueError
            except (ValueError, KeyError, TypeError, AttributeError):
                prev, bad = hashlib.sha256(line).hexdigest(), bad + 1
                continue
            intact = stated == hashlib.sha256((entry["prev"] + body).encode()).hexdigest()
            if not intact or prev not in (None, entry["prev"]):  # the first line may follow a log that is gone
                bad += 1
            prev = stated
            del entry["prev"]
            sources, tool = held.setdefault(entry.get("session"), {"P": [], "U": []}), entry.get("tool", "")
            if entry.get("decision") == "reset":
                held.pop(entry.get("session"))
            elif entry.get("decision") == "forked":  # what it brought along from the session it was forked from
                for leg, key in (("P", "private_from"), ("U", "untrusted_from")):
                    carried = entry.get(key)
                    sources[leg] += [t for t in (carried if isinstance(carried, list) else []) if t not in sources[leg]]
            elif entry.get("decision") == "allow":
                for leg, found in sources.items():
                    if leg in entry.get("legs", []) and tool not in found:
                        found.append(tool)
            elif entry.get("rule") == "no-egress-after-private-and-untrusted":
                for leg, key in (("P", "private_from"), ("U", "untrusted_from")):
                    if not isinstance(entry.get(key), list):  # older guards left it to this log to say
                        entry[key] = list(sources[leg]) or ([tool] if leg == "P" and "P" in entry.get("legs", []) else [])
            entries.append(entry)
    return entries, bad


def plain(text: Any) -> str:
    """Tool names come from other programs: no control characters in the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def when(ts: str) -> str:
    try:
        return datetime.datetime.fromisoformat(ts).astimezone().strftime("%Y-%m-%d %H:%M")
    except (ValueError, OverflowError):
        return plain(ts)


def lines_for(entry: dict[str, Any]) -> list[str]:
    word = {"deny": "refused", "allow": "allowed", "reset": "started over", "forked": "forked"}.get(entry.get("decision", ""), "?")
    out = [f"{when(entry.get('ts', ''))}  {plain(entry.get('session', ''))[:8]}  {word}  {plain(entry.get('tool', ''))}".rstrip()]
    if entry.get("decision") == "deny":
        out.append("    " + WHY.get(entry.get("rule", ""), plain(entry.get("rule", ""))))
    if entry.get("decision") == "forked" and not (entry.get("private_from") or entry.get("untrusted_from")):
        out.append("    the session it was forked from held nothing yet")
    elif entry.get("decision") in ("deny", "forked"):
        for key, what in (("private_from", "private data"), ("untrusted_from", "untrusted input")):
            if key in entry:
                names = entry[key]
                more = f" and {len(names) - 3} more" if len(names) > 3 else ""
                out.append(f"    {what} from " + (", ".join(plain(n) for n in names[:3]) + more if names else
                                                  "a call that is no longer in the log"))
    return out


def summary(entries: list[dict[str, Any]], days: int, now: datetime.datetime) -> dict[str, Any]:
    """Counts for the last `days` calendar days here, today included. Safe to share: no tool, server, file or session
    names, and no other text from the log."""
    today = now.astimezone().date()
    start = today - datetime.timedelta(days=days - 1)
    dated = []
    for entry in entries:
        try:
            at = datetime.datetime.fromisoformat(entry.get("ts", ""))
            day = (at if at.tzinfo else at.replace(tzinfo=datetime.timezone.utc)).astimezone().date()
        except (ValueError, OverflowError):
            continue
        if day <= today:  # a later one comes from a clock that was wrong
            dated.append((day, entry))
    calls = [(day, e) for day, e in dated if day >= start and e.get("decision") in ("allow", "deny")]
    refused = [e.get("rule") for _, e in calls if e["decision"] == "deny"]
    first = min((day for day, _ in dated), default=None)
    return {
        "days": days,
        "log_starts": first.isoformat() if first and first > start else None,
        "active_days": len({day for day, _ in calls}),
        "sessions": len({e.get("session") for _, e in calls}),
        "calls": len(calls),
        "refused": len(refused),
        "refused_send": refused.count("no-egress-after-private-and-untrusted"),
        "refused_strict": refused.count("strict-unlabeled-server"),
    }


def summary_lines(s: dict[str, Any]) -> list[str]:
    out = [f"Raivana guard, last {s['days']} day{'' if s['days'] == 1 else 's'}"
           + (f" (the log starts {s['log_starts']})" if s["log_starts"] else ""),
           f"  days with activity  {s['active_days']}",
           f"  sessions            {s['sessions']}",
           f"  calls counted       {s['calls']}",
           f"  refused             {s['refused']}"]
    if s["refused_send"]:
        out.append(f"    could send data out after private data and untrusted input: {s['refused_send']}")
    if s["refused_strict"]:
        out.append(f"    strict mode, nothing says what the server can do: {s['refused_strict']}")
    return out
