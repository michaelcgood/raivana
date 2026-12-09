"""Offline NHI checks and the default baseline ruleset. Zero LLM calls, deterministic for a given `as_of`.

A *check* is a pure function `(entity, params, ctx) -> Violation | None`. A *rule* binds a check to a policy
statement, parameters and a scope (which entities it applies to). The baseline ruleset and clauses parsed from a
customer's written policy both produce rules, so the same check code enforces both.
"""

from __future__ import annotations

import datetime as _dt
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .models import EntityType, NHIEntity, Severity

LIVE_SECRET_KINDS = {"stripe_live_key", "aws_access_key_id", "github_pat", "github_token", "private_key",
                     "anthropic_api_key", "openai_api_key", "slack_token", "slack_webhook", "gitlab_pat",
                     "okta_api_token", "sendgrid_key", "npm_token", "google_api_key"}
EXPIRABLE = {"fine_grained_pat", "classic_pat", "client_secret", "api_token", "oauth_token", "access_key"}


@dataclass
class Ctx:
    as_of: _dt.datetime


@dataclass
class Violation:
    severity: Severity
    evidence: list[str]
    remediation: str
    action: str


@dataclass
class Scope:
    roles: set[str] | None = None  # None = every role
    types: set[EntityType] | None = None
    exclude_types: set[EntityType] = field(default_factory=set)
    tier: str | None = None  # only entities touching this tier

    def applies(self, e: NHIEntity) -> bool:
        if self.types is not None and e.type not in self.types:
            return False
        if e.type in self.exclude_types:
            return False
        if self.roles is not None and e.role not in self.roles:
            return False
        if self.tier and not (touches_tier(e, self.tier) or (self.tier == "production" and e.is_wildcard)):
            return False
        return True

    def describe(self) -> str:
        parts = []
        if self.roles:
            parts.append("roles: " + ", ".join(sorted(self.roles)))
        if self.types:
            parts.append("types: " + ", ".join(sorted(t.value for t in self.types)))
        if self.tier:
            parts.append(f"tier: {self.tier}")
        return "; ".join(parts) or "all non-human identities"


@dataclass
class RuleSpec:
    id: str
    title: str
    statement: str
    check: str
    params: dict[str, Any] = field(default_factory=dict)
    scope: Scope = field(default_factory=Scope)
    origin: str = "baseline"


# --------------------------------------------------------------------------- helpers
def touches_tier(e: NHIEntity, tier: str) -> bool:
    return any(p.tier == tier for p in e.permissions) or e.metadata.get("environment") == tier


def _days(a: _dt.datetime | None, b: _dt.datetime) -> int | None:
    if a is None:
        return None
    return (b - a).days


def _d(x: _dt.datetime | None) -> str:
    return x.date().isoformat() if x else "never"


def _priv_scopes(e: NHIEntity, limit: int = 4) -> str:
    scopes = [p.scope or f"{p.action} {p.resource_type}" for p in e.permissions
              if p.action == "admin" or p.wildcard]
    uniq = list(dict.fromkeys(scopes))
    return ", ".join(uniq[:limit]) + (f" (+{len(uniq) - limit} more)" if len(uniq) > limit else "")


def _where(e: NHIEntity) -> str:
    if e.source == "mcp":
        return f"{e.metadata.get('client')} config {e.metadata.get('config_path')}"
    return e.source.upper() if e.source in ("aws",) else e.source.capitalize()


# --------------------------------------------------------------------------- checks
def check_owner(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    if e.owner and e.owner.strip() and e.owner.strip().lower() not in ("unknown", "none", "n/a", "tbd"):
        return None
    priv = e.privilege
    sev = Severity.CRITICAL if priv == "admin" and touches_tier(e, "production") else \
        Severity.HIGH if priv in ("admin", "write") else Severity.MEDIUM
    ev = [f"No owner recorded for {e.type.value} '{e.name}' ({_where(e)})."]
    if e.source == "aws":
        ev.append("No Owner/owner/Contact tag on the IAM principal.")
    if priv != "none":
        ev.append(f"Privilege level: {priv}" + (f" ({_priv_scopes(e)})" if priv == "admin" else "") + ".")
    if e.last_used:
        ev.append(f"Last used {_d(e.last_used)}, so the identity is live while nobody is accountable for it.")
    return Violation(sev, ev, "Assign a named human owner (tag Owner=<email> or record it in the IdP); if no one "
                              "claims it within 7 days, disable it.", "assign_owner")


def check_least_privilege(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    bad = [x for x in e.permissions if x.action == "admin" or (x.wildcard and x.action != "read")]
    if not bad:
        return None
    admin = any(x.action == "admin" for x in bad)
    prod = any(x.tier == "production" for x in bad)
    if admin and (e.role == "ai_agent" or (prod and not e.owner)):
        sev = Severity.CRITICAL
    elif admin or e.role == "ai_agent":
        sev = Severity.HIGH
    else:
        sev = Severity.MEDIUM
    scopes = list(dict.fromkeys(x.scope or f"{x.action} on {x.resource_type}" for x in bad))
    ev = [f"{'Administrator' if admin else 'Wildcard'} grant(s) on {e.role.replace('_', ' ')} '{e.name}': "
          + ", ".join(scopes[:5]) + (f" (+{len(scopes) - 5} more)" if len(scopes) > 5 else "") + "."]
    res = sorted({"all resources" if x.resource in ("*", "") else x.resource for x in bad})
    if res:
        ev.append("Resources covered: " + ", ".join(res[:4]) + (" ..." if len(res) > 4 else "") + ".")
    if e.source == "mcp" and e.metadata.get("filesystem_roots"):
        ev.append("Filesystem roots exposed to the agent: " + ", ".join(e.metadata["filesystem_roots"]) + ".")
    return Violation(sev, ev, "Replace the broad grant with a least-privilege policy limited to the specific actions "
                              "and resources the workload uses (generate one from 90 days of access logs, e.g. IAM "
                              "Access Analyzer), then remove the admin/wildcard grant.", "scope_down")


def check_credential_age(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    limit = int(p.get("days", 90))
    old = [(c, _days(c.created_at, ctx.as_of)) for c in e.credentials
           if c.status == "active" and c.kind not in ("public_key", "certificate") and c.created_at]
    old = [(c, d) for c, d in old if d is not None and d > limit]
    if not old:
        return None
    worst = max(d for _, d in old)
    sev = Severity.HIGH if (worst > 365 or e.privilege == "admin") else Severity.MEDIUM
    ev = [f"{c.kind.replace('_', ' ')} {c.id_hint or ''} created {_d(c.created_at)}: {d} days old "
          f"(limit {limit})".replace("  ", " ") + "." for c, d in old[:4]]
    return Violation(sev, ev, f"Rotate the credential now (issue a new one, update the consumer, then delete the old "
                              f"one) and schedule automatic rotation every {limit} days or move the workload to "
                              "short-lived federated credentials.", "rotate")


def check_idle(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    limit = int(p.get("days", 90))
    ev = []
    for c in e.credentials:
        if c.status != "active" or c.kind == "public_key":
            continue
        age = _days(c.created_at, ctx.as_of)
        idle = _days(c.last_used, ctx.as_of)
        if c.last_used is None and age is not None and age > limit and e.source == "aws":
            ev.append(f"{c.kind.replace('_', ' ')} {c.id_hint} has never been used ({age} days since creation).")
        elif idle is not None and idle > limit:
            ev.append(f"{c.kind.replace('_', ' ')} {c.id_hint} last used {_d(c.last_used)} ({idle} days ago).")
    if not e.credentials and e.last_used is not None:
        idle = _days(e.last_used, ctx.as_of)
        if idle is not None and idle > limit:
            ev.append(f"Identity last used {_d(e.last_used)} ({idle} days ago).")
    if not ev:
        return None
    sev = Severity.HIGH if e.privilege == "admin" else Severity.MEDIUM
    return Violation(sev, ev, f"Disable the unused credential/identity now and delete it after a {min(limit, 30)}-day "
                              "grace period if nothing breaks.", "revoke")


def check_expiry(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    max_life = int(p.get("max_lifetime_days", 365))
    ev = []
    for c in e.credentials:
        if c.status != "active" or c.kind not in EXPIRABLE:
            continue
        if c.kind == "access_key":
            continue  # IAM access keys cannot expire; covered by the age check
        if c.kind == "api_token" and c.expires_at is not None:
            continue  # Okta API token expiry is a rolling inactivity window, not a lifetime
        if c.expires_at is None:
            ev.append(f"{c.kind.replace('_', ' ')} {c.id_hint} never expires.".replace("  ", " "))
        elif c.created_at and (c.expires_at - c.created_at).days > max_life:
            ev.append(f"{c.kind.replace('_', ' ')} {c.id_hint} is valid for {(c.expires_at - c.created_at).days} "
                      f"days (until {_d(c.expires_at)}; limit {max_life}).".replace("  ", " "))
    if not ev:
        return None
    sev = Severity.HIGH if e.privilege == "admin" else Severity.MEDIUM
    return Violation(sev, ev, f"Reissue the credential with an expiry of at most {max_life} days (shorter for "
                              "privileged access) and track renewal with the owner.", "set_expiry")


def check_expired_left(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    ev = [f"{c.kind.replace('_', ' ')} {c.id_hint} expired {_d(c.expires_at)} but is still attached."
          for c in e.credentials if c.expires_at and c.expires_at < ctx.as_of and c.kind != "public_key"]
    if not ev:
        return None
    return Violation(Severity.LOW, ev, "Delete expired secrets and certificates so the inventory reflects what is "
                                       "actually in use.", "revoke")


def check_plaintext(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    if not e.has_plaintext_secret:
        return None
    kinds = {s.kind for s in e.secrets}
    prod = touches_tier(e, "production") or any("live" in k for k in kinds)
    sev = Severity.CRITICAL if (kinds & LIVE_SECRET_KINDS or (prod and any(k.endswith("_url_password")
                                                                            for k in kinds))) else Severity.HIGH
    ev = [f"{s.kind.replace('_', ' ')} stored in plaintext at {s.location} in {_where(e)} "
          f"(fingerprint {s.fingerprint}, {s.length} chars; value redacted)." for s in e.secrets[:5]]
    return Violation(sev, ev, "Revoke and reissue the exposed secret (assume it is compromised: it sits in a "
                              "plaintext file readable by every process on the machine), then reference it from the "
                              "OS keychain or a secrets manager (e.g. ${env:VAR} loaded from 1Password/Vault) "
                              "instead of the config file.", "move_to_vault")


def check_write_scope(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    flags = set(e.metadata.get("flags", []))
    w = [x for x in e.permissions if x.action in ("write", "delete", "admin", "execute")]
    if e.type == EntityType.DEPLOY_KEY and not w:
        return None
    if e.type == EntityType.MCP_SERVER and not (w or "write_capable" in flags):
        return None
    if e.type not in (EntityType.DEPLOY_KEY, EntityType.MCP_SERVER) and not w:
        return None
    destructive = [x for x in w if x.action in ("delete", "admin", "execute")]
    prod = any(x.tier == "production" for x in w)
    sev = Severity.HIGH if (prod or "arbitrary_execution" in flags or "broad_filesystem" in flags or destructive) \
        else Severity.MEDIUM
    ev = [f"{e.type.value.replace('_', ' ')} '{e.name}' can "
          + ", ".join(sorted({x.action for x in w})) + " on "
          + ", ".join(sorted({(x.resource if x.resource not in ('*', '') else x.resource_type)
                              + (f" [{x.tier}]" if x.tier else "") for x in w})[:4]) + "."]
    if "arbitrary_execution" in flags:
        ev.append("Server exposes shell/command execution on the workstation.")
    if e.type == EntityType.DEPLOY_KEY:
        ev.append(f"Deploy key has write access to {e.metadata.get('repo')} (read_only=false).")
    return Violation(sev, ev, "Reconfigure as read-only (read-only flag, read-only DB role, read-only deploy key) "
                              "or document an approved exception with an owner and expiry.", "scope_down")


def check_pinned(e: NHIEntity, p: dict[str, Any], ctx: Ctx) -> Violation | None:
    if e.type != EntityType.MCP_SERVER or e.metadata.get("pinned") is not False:
        return None
    sev = Severity.HIGH if e.can_write else Severity.MEDIUM
    return Violation(sev, [f"'{e.metadata.get('command')} {e.metadata.get('package')}' runs whatever version the "
                           f"registry serves at launch (no version pin), with the agent's privileges."],
                     "Pin an exact, reviewed version (e.g. package@1.4.2 or uvx pkg==1.4.2), or a container digest; "
                     "update deliberately after review.", "pin")


CHECKS: dict[str, Callable[[NHIEntity, dict[str, Any], Ctx], Violation | None]] = {
    "owner_required": check_owner,
    "least_privilege": check_least_privilege,
    "max_credential_age": check_credential_age,
    "max_idle": check_idle,
    "must_expire": check_expiry,
    "expired_credentials": check_expired_left,
    "no_plaintext_secrets": check_plaintext,
    "write_scope": check_write_scope,
    "pinned_packages": check_pinned,
}

CHECK_TITLES = {
    "owner_required": "Unowned non-human identity",
    "least_privilege": "Over-privileged (admin / wildcard) grant",
    "max_credential_age": "Credential older than rotation limit",
    "max_idle": "Unused credential or identity",
    "must_expire": "Non-expiring or long-lived credential",
    "expired_credentials": "Expired credential left attached",
    "no_plaintext_secrets": "Plaintext secret in local AI client config",
    "write_scope": "Write / destructive scope on MCP server or deploy key",
    "pinned_packages": "Unpinned MCP server package",
    "access_rule": "Access violates written policy",
}

NON_MCP = {EntityType.MCP_SERVER}


def baseline_rules() -> list[RuleSpec]:
    return [
        RuleSpec("NHI-B01", CHECK_TITLES["owner_required"],
                 "Every service account, app, key and token must have a named, accountable human owner.",
                 "owner_required", scope=Scope(exclude_types=NON_MCP)),
        RuleSpec("NHI-B02", CHECK_TITLES["least_privilege"],
                 "AI agents and automation must not hold administrator or wildcard (*) permissions.",
                 "least_privilege"),
        RuleSpec("NHI-B03", CHECK_TITLES["max_credential_age"],
                 "Long-lived credentials must be rotated at least every 90 days.", "max_credential_age",
                 {"days": 90}),
        RuleSpec("NHI-B04", CHECK_TITLES["max_idle"],
                 "Credentials and identities unused for 90 days must be disabled.", "max_idle", {"days": 90}),
        RuleSpec("NHI-B05", CHECK_TITLES["must_expire"],
                 "Tokens and client secrets must expire within 365 days.", "must_expire", {"max_lifetime_days": 365}),
        RuleSpec("NHI-B06", CHECK_TITLES["no_plaintext_secrets"],
                 "Secrets must never be stored in plaintext in AI client or MCP server configuration.",
                 "no_plaintext_secrets"),
        RuleSpec("NHI-B07", CHECK_TITLES["write_scope"],
                 "MCP servers and deploy keys must be read-only unless an exception is approved.", "write_scope",
                 scope=Scope(types={EntityType.MCP_SERVER, EntityType.DEPLOY_KEY})),
        RuleSpec("NHI-B08", CHECK_TITLES["pinned_packages"],
                 "MCP servers must run pinned, reviewed package versions.", "pinned_packages",
                 scope=Scope(types={EntityType.MCP_SERVER})),
        RuleSpec("NHI-B09", CHECK_TITLES["expired_credentials"],
                 "Expired credentials must be removed.", "expired_credentials"),
    ]
