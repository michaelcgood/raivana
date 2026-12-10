"""Okta collector: API tokens and OAuth service apps (client-credentials apps). GET requests only.

Configuration: `OKTA_ORG_URL` (https://acme.okta.com) and `OKTA_API_TOKEN` (a token from a read-only admin,
e.g. the "Read-only Administrator" role).
"""

from __future__ import annotations

import os

from ..models import Credential, EntityType, NHIEntity, Permission
from .base import CollectorError, CollectorResult, HTTPError, ReadOnlyHTTP, looks_ai, parse_dt, short_id

ADMIN_SCOPES = {"okta.users.manage", "okta.groups.manage", "okta.apps.manage", "okta.roles.manage",
                "okta.authorizationServers.manage", "okta.policies.manage", "okta.factors.manage",
                "okta.idps.manage", "okta.orgs.manage", "okta.clients.manage", "okta.apiTokens.manage",
                "okta.userTypes.manage", "okta.domains.manage"}
SUPER_ROLES = {"SUPER_ADMIN", "ORG_ADMIN", "APP_ADMIN", "USER_ADMIN", "API_ACCESS_MANAGEMENT_ADMIN",
               "GROUP_MEMBERSHIP_ADMIN"}


def scope_permission(scope: str) -> Permission:
    parts = scope.split(".")
    rtype = parts[1] if len(parts) > 2 else "directory"
    if scope in ADMIN_SCOPES or scope.endswith(".manage"):
        return Permission(action="admin" if scope in ADMIN_SCOPES else "write", resource_type=rtype,
                          resource="okta", scope=scope, tier="production")
    return Permission(action="read", resource_type=rtype, resource="okta", scope=scope, tier="production")


class OktaCollector:
    def __init__(self, org_url: str | None = None, token: str | None = None, http: ReadOnlyHTTP | None = None) -> None:
        org_url = org_url or os.environ.get("OKTA_ORG_URL") or os.environ.get("OKTA_DOMAIN")
        token = token or os.environ.get("OKTA_API_TOKEN")
        if http is None:
            if not org_url or not token:
                raise CollectorError("set OKTA_ORG_URL and OKTA_API_TOKEN (read-only admin) to scan Okta")
            if not org_url.startswith("http"):
                org_url = f"https://{org_url}"
            http = ReadOnlyHTTP(org_url, {"Authorization": f"SSWS {token}"})
        self.http = http
        self.warnings: list[str] = []
        self._users: dict[str, str | None] = {}

    def _login(self, user_id: str | None) -> str | None:
        if not user_id:
            return None
        if user_id not in self._users:
            try:
                u = self.http.get(f"/api/v1/users/{user_id}")
                self._users[user_id] = (u.get("profile") or {}).get("login")
            except HTTPError:
                self._users[user_id] = user_id
        return self._users[user_id]

    def api_tokens(self) -> list[NHIEntity]:
        out = []
        for t in self.http.paginate("/api/v1/api-tokens"):
            name = t.get("name") or t.get("id")
            owner = self._login(t.get("userId"))
            out.append(NHIEntity(
                id=f"okta:api_token:{t.get('id')}", name=name, source="okta", type=EntityType.OKTA_API_TOKEN,
                role="ai_agent" if looks_ai(name) else "service_account", owner=owner,
                created_at=parse_dt(t.get("created")), last_used=parse_dt(t.get("lastUpdated")),
                expires_at=parse_dt(t.get("expiresAt")),
                # Okta API tokens inherit every admin permission of the user who created them.
                permissions=[Permission(action="admin", resource_type="directory", resource="okta",
                                        scope="inherits creator's admin roles", tier="production", wildcard=True)],
                credentials=[Credential(kind="api_token", id_hint=short_id(str(t.get("id"))),
                                        created_at=parse_dt(t.get("created")),
                                        expires_at=parse_dt(t.get("expiresAt")))],
                metadata={"client_name": t.get("clientName"), "token_window": t.get("tokenWindow"),
                          "network": (t.get("network") or {}).get("connection"),
                          "owner_is_creator": True}))
        return out

    def service_apps(self) -> list[NHIEntity]:
        out = []
        for app in self.http.paginate("/api/v1/apps", {"limit": 200, "filter": 'status eq "ACTIVE"'}):
            oauth = ((app.get("settings") or {}).get("oauthClient") or {})
            if oauth.get("application_type") != "service":
                continue
            app_id = app.get("id")
            client_id = (app.get("credentials") or {}).get("oauthClient", {}).get("client_id") or app_id
            label = app.get("label") or app.get("name")
            scopes: list[str] = []
            try:
                scopes = [g.get("scopeId") for g in self.http.paginate(f"/api/v1/apps/{app_id}/grants")
                          if g.get("status", "ACTIVE") == "ACTIVE"]
            except HTTPError as e:
                self.warnings.append(f"grants for {label}: HTTP {e.status}")
            roles: list[str] = []
            try:
                roles = [r.get("type") for r in (self.http.get(f"/oauth2/v1/clients/{client_id}/roles") or [])]
            except HTTPError:
                pass
            secrets: list[Credential] = []
            try:
                for s in self.http.get(f"/api/v1/apps/{app_id}/credentials/secrets") or []:
                    secrets.append(Credential(kind="client_secret", id_hint=short_id(str(s.get("id"))),
                                              status=str(s.get("status", "ACTIVE")).lower(),
                                              created_at=parse_dt(s.get("created"))))
            except HTTPError:
                pass
            try:
                for k in self.http.get(f"/api/v1/apps/{app_id}/credentials/jwks") or []:
                    secrets.append(Credential(kind="public_key", id_hint=short_id(str(k.get("kid") or k.get("id"))),
                                              status=str(k.get("status", "ACTIVE")).lower(),
                                              created_at=parse_dt(k.get("created"))))
            except HTTPError:
                pass
            perms = [scope_permission(s) for s in scopes if s]
            perms += [Permission(action="admin", resource_type="directory", resource="okta", scope=f"role:{r}",
                                 tier="production", wildcard=r in ("SUPER_ADMIN", "ORG_ADMIN")) for r in roles if r]
            out.append(NHIEntity(
                id=f"okta:app:{app_id}", name=label, source="okta", type=EntityType.OKTA_SERVICE_APP,
                role="ai_agent" if looks_ai(label) else "service_account",
                owner=(app.get("profile") or {}).get("owner") if isinstance(app.get("profile"), dict) else None,
                created_at=parse_dt(app.get("created")), last_used=None, permissions=perms, credentials=secrets,
                metadata={"client_id_hint": short_id(str(client_id)), "scopes": scopes, "admin_roles": roles,
                          "token_endpoint_auth_method": oauth.get("token_endpoint_auth_method"),
                          "super_admin": bool(set(roles) & {"SUPER_ADMIN", "ORG_ADMIN"})}))
        return out


def collect(http: ReadOnlyHTTP | None = None) -> CollectorResult:
    res = CollectorResult("okta")
    try:
        c = OktaCollector(http=http)
        for label, fn in (("API tokens", c.api_tokens), ("service apps", c.service_apps)):
            try:
                res.entities += fn()
            except HTTPError as e:
                if e.status not in (401, 403):
                    raise
                c.warnings.append(f"{label}: not readable with this token (HTTP {e.status})")
        res.warnings += c.warnings
    except CollectorError as e:
        res.error = str(e)
    return res

