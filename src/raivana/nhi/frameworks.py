"""OWASP taxonomy mapping for NHI audit findings: the one place framework IDs and titles live.

Two frameworks:

* OWASP Non-Human Identities Top 10 (2025), https://owasp.org/www-project-non-human-identities-top-10/
* OWASP Top 10 for Agentic Applications (2026), https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/ (Agentic Security Initiative, "ASI")

Each audit check maps to the NHI risks it detects, and, when the identity is an AI agent or MCP server, to the
agentic risks it detects. The mapping is fixed and has no inputs other than the check, the entity and its flags,
so a finding always carries the same IDs. Risks no check covers are listed as uncovered in the report's coverage
table: the mapping claims only what an automated check actually tests.

To change a title or add a mapping, edit the constants below; nothing else hard-codes an ID.
"""

from __future__ import annotations

import re

from .models import AuditResult, EntityType, FrameworkRef, NHIEntity

OWASP_NHI = "owasp-nhi-2025"
OWASP_AGENTIC = "owasp-agentic-2026"
FRAMEWORK_NAMES = {
    OWASP_NHI: "OWASP Non-Human Identities Top 10 (2025)",
    OWASP_AGENTIC: "OWASP Top 10 for Agentic Applications (2026)",
}
FRAMEWORK_URLS = {
    OWASP_NHI: "https://owasp.org/www-project-non-human-identities-top-10/",
    OWASP_AGENTIC: "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/",
}

NHI_TOP10: dict[str, str] = {
    "NHI1:2025": "Improper Offboarding",
    "NHI2:2025": "Secret Leakage",
    "NHI3:2025": "Vulnerable Third-Party NHI",
    "NHI4:2025": "Insecure Authentication",
    "NHI5:2025": "Overprivileged NHI",
    "NHI6:2025": "Insecure Cloud Deployment Configurations",
    "NHI7:2025": "Long-Lived Secrets",
    "NHI8:2025": "Environment Isolation",
    "NHI9:2025": "NHI Reuse",
    "NHI10:2025": "Human Use of NHI",
}

AGENTIC_TOP10: dict[str, str] = {
    "ASI01:2026": "Agent Goal Hijack",
    "ASI02:2026": "Tool Misuse and Exploitation",
    "ASI03:2026": "Identity and Privilege Abuse",
    "ASI04:2026": "Agentic Supply Chain Vulnerabilities",
    "ASI05:2026": "Unexpected Code Execution (RCE)",
    "ASI06:2026": "Memory & Context Poisoning",
    "ASI07:2026": "Insecure Inter-Agent Communication",
    "ASI08:2026": "Cascading Failures",
    "ASI09:2026": "Human-Agent Trust Exploitation",
    "ASI10:2026": "Rogue Agents",
}

# check -> NHI Top 10 IDs (every identity)
CHECK_NHI: dict[str, tuple[str, ...]] = {
    "owner_required": ("NHI1:2025",),
    "max_idle": ("NHI1:2025",),
    "expired_credentials": ("NHI1:2025",),
    "no_plaintext_secrets": ("NHI2:2025",),
    "pinned_packages": ("NHI3:2025",),
    "least_privilege": ("NHI5:2025",),
    "write_scope": ("NHI5:2025",),
    "access_rule": ("NHI5:2025",),
    "max_credential_age": ("NHI7:2025",),
    "must_expire": ("NHI7:2025",),
}

# check -> Agentic Top 10 IDs (only when the identity is an AI agent or an MCP server)
CHECK_AGENTIC: dict[str, tuple[str, ...]] = {
    "no_plaintext_secrets": ("ASI03:2026",),
    "least_privilege": ("ASI03:2026",),
    "access_rule": ("ASI03:2026",),
    "write_scope": ("ASI02:2026",),
    "pinned_packages": ("ASI04:2026",),
}
# extra Agentic IDs for MCP servers (tools an agent calls directly)
MCP_AGENTIC: dict[str, tuple[str, ...]] = {
    "least_privilege": ("ASI02:2026",),
    "access_rule": ("ASI02:2026",),
}
# an MCP server flagged as exposing shell execution adds ASI05 to its write-scope finding
EXEC_FLAG_AGENTIC = ("ASI05:2026",)

# Risks addressed at runtime by `raivana guard` (the MCP tool-call policy check, see `raivana demo-trifecta`),
# not by the inventory audit. Shown in the coverage table so the two layers are not confused.
RUNTIME_GUARD: dict[str, str] = {
    "ASI01:2026": "runtime: raivana guard blocks egress after untrusted input",
    "ASI02:2026": "runtime: raivana guard checks every MCP tool call",
}


def _ref(fid: str) -> FrameworkRef:
    if fid in NHI_TOP10:
        return FrameworkRef(framework=OWASP_NHI, id=fid, title=NHI_TOP10[fid])
    return FrameworkRef(framework=OWASP_AGENTIC, id=fid, title=AGENTIC_TOP10[fid])


def is_agentic(e: NHIEntity | None) -> bool:
    return e is not None and (e.role == "ai_agent" or e.type == EntityType.MCP_SERVER)


def map_finding(check: str | None, entity: NHIEntity | None) -> list[FrameworkRef]:
    """Framework references for a finding of `check` on `entity`, NHI first, in a stable order."""
    if not check:
        return []
    ids = list(CHECK_NHI.get(check, ()))
    if is_agentic(entity):
        ids += CHECK_AGENTIC.get(check, ())
        if entity is not None and entity.type == EntityType.MCP_SERVER:
            ids += MCP_AGENTIC.get(check, ())
            if check == "write_scope" and "arbitrary_execution" in entity.metadata.get("flags", []):
                ids += EXEC_FLAG_AGENTIC
    order = {k: i for i, k in enumerate([*NHI_TOP10, *AGENTIC_TOP10])}
    return [_ref(i) for i in sorted(dict.fromkeys(ids), key=order.__getitem__)]


def checks_for(fid: str) -> list[str]:
    """The audit checks that can produce a finding under framework ID `fid`."""
    table = CHECK_NHI if fid in NHI_TOP10 else CHECK_AGENTIC
    out = [c for c, ids in table.items() if fid in ids]
    if fid in AGENTIC_TOP10:
        out += [c for c, ids in MCP_AGENTIC.items() if fid in ids and c not in out]
        if fid in EXEC_FLAG_AGENTIC and "write_scope" not in out:
            out.append("write_scope")
    return out


def coverage(findings: list) -> dict[str, list[dict]]:
    """Per framework: every ID with its title, finding count, the checks that cover it and runtime coverage."""
    counts: dict[str, int] = {}
    for f in findings:
        for ref in f.frameworks:
            counts[ref.id] = counts.get(ref.id, 0) + 1
    return {
        fw: [{"id": fid, "title": title, "findings": counts.get(fid, 0), "checks": checks_for(fid),
              "runtime": RUNTIME_GUARD.get(fid, "")} for fid, title in table.items()]
        for fw, table in ((OWASP_NHI, NHI_TOP10), (OWASP_AGENTIC, AGENTIC_TOP10))
    }


def annotate(result: AuditResult) -> AuditResult:
    """Fill `check`, `check_params` and `frameworks` on findings from a schema 1.0 file (which lacks them).

    The check is recovered from the rule title (titles are unique per check) and its day limits from the clause
    text, defaulting to the baseline values. Findings that already carry the fields are left untouched.
    """
    from .baseline import CHECK_TITLES, baseline_rules

    by_title = {t: c for c, t in CHECK_TITLES.items()}
    base_params = {r.check: r.params for r in baseline_rules()}
    ents = {e.id: e for e in result.entities}
    for f in result.findings:
        if f.check is None:
            f.check = by_title.get(f.rule_title)
            if f.check and not f.check_params and base_params.get(f.check):
                key = next(iter(base_params[f.check]))
                m = re.search(r"(\d+)\s*days?", f.clause)
                f.check_params = {key: int(m.group(1)) if m else base_params[f.check][key]}
        if not f.frameworks:
            f.frameworks = map_finding(f.check, ents.get(f.entity_id))
    return result
