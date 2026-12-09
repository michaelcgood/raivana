"""Microsoft Entra ID collector: App Registrations and Service Principals via Microsoft Graph. Read-only.

Configuration, either:
  * `ENTRA_ACCESS_TOKEN` - a Graph token you obtained yourself, or
  * `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET` - an app with `Application.Read.All` and
    `Directory.Read.All` (application permissions). The only POST this collector ever sends is the OAuth
    client-credentials token request to login.microsoftonline.com.
"""

from __future__ import annotations

import os
from typing import Any

from ..models import Credential, EntityType, NHIEntity, Permission
from .base import CollectorError, CollectorResult, HTTPError, ReadOnlyHTTP, looks_ai, now, parse_dt, short_id, tier_of

GRAPH = "https://graph.microsoft.com"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
HIGH_PRIV_GRAPH = {
    "Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All", "Application.ReadWrite.OwnedBy", "User.ReadWrite.All", "Group.ReadWrite.All",
    "GroupMember.ReadWrite.All", "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite.All", "Sites.ReadWrite.All",
    "Sites.FullControl.All", "Domain.ReadWrite.All", "Policy.ReadWrite.ConditionalAccess",
    "PrivilegedAccess.ReadWrite.AzureAD", "UserAuthenticationMethod.ReadWrite.All", "Directory.AccessAsUser.All",
    "full_access_as_app", "Exchange.ManageAsApp"}
ADMIN_GRAPH = {"Directory.ReadWrite.All", "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
               "Application.ReadWrite.All", "PrivilegedAccess.ReadWrite.AzureAD", "Policy.ReadWrite.ConditionalAccess",
               "Directory.AccessAsUser.All", "UserAuthenticationMethod.ReadWrite.All"}
PRIV_DIRECTORY_ROLES = {"Global Administrator", "Privileged Role Administrator", "Application Administrator",
                        "Cloud Application Administrator", "User Administrator", "Exchange Administrator",
                        "SharePoint Administrator", "Security Administrator", "Privileged Authentication Administrator",
                        "Intune Administrator", "Conditional Access Administrator"}


def graph_permission(name: str) -> Permission:
    rtype = name.split(".")[0].lower() if "." in name else "directory"
    if name in ADMIN_GRAPH:
        action = "admin"
    elif "ReadWrite" in name or name.endswith((".Send", ".FullControl.All")) or name in HIGH_PRIV_GRAPH:
        action = "write"
    else:
        action = "read"
    return Permission(action=action, resource_type=rtype, resource="Microsoft Graph", scope=name,
                      tier="production", wildcard=name.endswith(".All") and action != "read")


class EntraCollector:
    def __init__(self, http: ReadOnlyHTTP | None = None) -> None:
        if http is None:
            token = os.environ.get("ENTRA_ACCESS_TOKEN") or self._client_credentials_token()
            http = ReadOnlyHTTP(GRAPH, {"Authorization": f"Bearer {token}", "ConsistencyLevel": "eventual"})
        self.http = http
        self.warnings: list[str] = []
        self._graph_roles: dict[str, str] | None = None

    @staticmethod
    def _client_credentials_token() -> str:
        tenant, cid, secret = (os.environ.get(k) for k in ("ENTRA_TENANT_ID", "ENTRA_CLIENT_ID", "ENTRA_CLIENT_SECRET"))
        if not (tenant and cid and secret):
            raise CollectorError("set ENTRA_ACCESS_TOKEN, or ENTRA_TENANT_ID + ENTRA_CLIENT_ID + ENTRA_CLIENT_SECRET "
                                 "(Application.Read.All, Directory.Read.All) to scan Entra ID")
        url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
        auth = ReadOnlyHTTP(url, allowed_post_urls=(url,))
        data, _ = auth.request("POST", url, data={"grant_type": "client_credentials", "client_id": cid,
                                                  "client_secret": secret,
                                                  "scope": "https://graph.microsoft.com/.default"})
        if not data or "access_token" not in data:
            raise CollectorError("Entra token request did not return an access token")
        return data["access_token"]

    def _role_names(self) -> dict[str, str]:
        if self._graph_roles is None:
            self._graph_roles = {}
            try:
                sp = self.http.get(f"/v1.0/servicePrincipals(appId='{GRAPH_APP_ID}')",
                                   {"$select": "id,appRoles,oauth2PermissionScopes"})
                for r in sp.get("appRoles", []) + sp.get("oauth2PermissionScopes", []):
                    self._graph_roles[r["id"]] = r.get("value") or r["id"]
                self._graph_roles["__sp_id__"] = sp.get("id", "")
            except HTTPError as e:
                self.warnings.append(f"could not resolve Graph permission names (HTTP {e.status})")
        return self._graph_roles

    @staticmethod
    def _secrets(app: dict[str, Any]) -> list[Credential]:
        out = []
        for p in app.get("passwordCredentials") or []:
            end = parse_dt(p.get("endDateTime"))
            out.append(Credential(kind="client_secret", id_hint=p.get("hint") and f"{p['hint']}..." or
                                  short_id(str(p.get("keyId"))), created_at=parse_dt(p.get("startDateTime")),
                                  expires_at=end, status="expired" if end and end < now() else "active"))
        for k in app.get("keyCredentials") or []:
            end = parse_dt(k.get("endDateTime"))
            out.append(Credential(kind="certificate", id_hint=short_id(str(k.get("keyId"))),
                                  created_at=parse_dt(k.get("startDateTime")), expires_at=end,
                                  status="expired" if end and end < now() else "active"))
        return out

    @staticmethod
    def _owner(obj: dict[str, Any]) -> str | None:
        owners = [o.get("userPrincipalName") or o.get("mail") or o.get("displayName")
                  for o in obj.get("owners") or [] if o.get("@odata.type", "").endswith("user")]
        return ", ".join(o for o in owners if o) or None

    def applications(self) -> list[NHIEntity]:
        names = self._role_names()
        out = []
        for app in self.http.paginate("/v1.0/applications", {
                "$select": "id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials,"
                           "requiredResourceAccess,signInAudience,tags,notes", "$expand": "owners", "$top": 100},
                "value"):
            perms = []
            for rra in app.get("requiredResourceAccess") or []:
                if rra.get("resourceAppId") != GRAPH_APP_ID:
                    continue
                for ra in rra.get("resourceAccess") or []:
                    if ra.get("type") == "Role":  # application permission (no signed-in user)
                        perms.append(graph_permission(names.get(ra["id"], ra["id"])))
            creds = self._secrets(app)
            label = app.get("displayName") or app.get("appId")
            out.append(NHIEntity(
                id=f"entra:app:{app.get('appId')}", name=label, source="entra", type=EntityType.ENTRA_APP,
                role="ai_agent" if looks_ai(label, " ".join(app.get("tags") or [])) else "service_account",
                owner=self._owner(app), created_at=parse_dt(app.get("createdDateTime")),
                expires_at=max((c.expires_at for c in creds if c.expires_at), default=None),
                permissions=perms, credentials=creds,
                metadata={"app_id": app.get("appId"), "sign_in_audience": app.get("signInAudience"),
                          "requested_graph_roles": [p.scope for p in perms], "environment": tier_of(label),
                          "note": "requested permissions; see the matching service principal for granted ones"}))
        return out

    def service_principals(self) -> list[NHIEntity]:
        names = self._role_names()
        graph_sp = names.get("__sp_id__")
        out = []
        for sp in self.http.paginate("/v1.0/servicePrincipals", {
                "$filter": "servicePrincipalType eq 'Application'",
                "$select": "id,appId,displayName,createdDateTime,passwordCredentials,keyCredentials,"
                           "appOwnerOrganizationId,accountEnabled,tags,servicePrincipalType",
                "$expand": "owners", "$top": 100}, "value"):
            if not sp.get("accountEnabled", True):
                continue
            sp_id = sp["id"]
            perms: list[Permission] = []
            try:
                for a in self.http.paginate(f"/v1.0/servicePrincipals/{sp_id}/appRoleAssignments", None, "value"):
                    if graph_sp and a.get("resourceId") != graph_sp:
                        perms.append(Permission(action="read", resource_type="api",
                                                resource=a.get("resourceDisplayName") or "api",
                                                scope=names.get(a.get("appRoleId"), str(a.get("appRoleId")))))
                        continue
                    perms.append(graph_permission(names.get(a.get("appRoleId"), str(a.get("appRoleId")))))
            except HTTPError as e:
                self.warnings.append(f"app role assignments for {sp.get('displayName')}: HTTP {e.status}")
            roles: list[str] = []
            try:
                for m in self.http.paginate(f"/v1.0/servicePrincipals/{sp_id}/memberOf", None, "value"):
                    if m.get("@odata.type", "").endswith("directoryRole"):
                        roles.append(m.get("displayName"))
            except HTTPError:
                pass
            perms += [Permission(action="admin", resource_type="directory", resource="Entra ID",
                                 scope=f"directory role: {r}", tier="production",
                                 wildcard=r == "Global Administrator") for r in roles if r in PRIV_DIRECTORY_ROLES]
            creds = self._secrets(sp)
            label = sp.get("displayName") or sp.get("appId")
            third_party = bool(sp.get("appOwnerOrganizationId")) and sp.get("appOwnerOrganizationId") != \
                os.environ.get("ENTRA_TENANT_ID")
            out.append(NHIEntity(
                id=f"entra:sp:{sp.get('appId')}", name=label, source="entra", type=EntityType.SERVICE_PRINCIPAL,
                role="ai_agent" if looks_ai(label, " ".join(sp.get("tags") or [])) else
                ("integration" if third_party else "service_account"),
                owner=self._owner(sp), created_at=parse_dt(sp.get("createdDateTime")),
                expires_at=max((c.expires_at for c in creds if c.expires_at), default=None),
                permissions=perms, credentials=creds,
                metadata={"app_id": sp.get("appId"), "directory_roles": roles, "third_party": third_party,
                          "granted_graph_roles": [p.scope for p in perms if p.resource == "Microsoft Graph"],
                          "environment": tier_of(label)}))
        self._sign_ins(out)
        return out

    def _sign_ins(self, entities: list[NHIEntity]) -> None:
        """Last sign-in per service principal (needs Entra ID P1/P2 + AuditLog.Read.All; skipped otherwise)."""
        by_app = {e.metadata.get("app_id"): e for e in entities}
        try:
            for row in self.http.paginate("/beta/reports/servicePrincipalSignInActivities", None, "value",
                                          limit=5000):
                e = by_app.get(row.get("appId"))
                if e:
                    e.last_used = parse_dt((row.get("lastSignInActivity") or {}).get("lastSignInDateTime"))
        except HTTPError as e:
            self.warnings.append(f"service principal sign-in activity unavailable (HTTP {e.status}); "
                                 "last-used dates omitted")


def collect(http: ReadOnlyHTTP | None = None) -> CollectorResult:
    res = CollectorResult("entra")
    try:
        c = EntraCollector(http=http)
        res.entities += c.applications()
        res.entities += c.service_principals()
        res.warnings += c.warnings
    except CollectorError as e:
        res.error = str(e)
    return res

