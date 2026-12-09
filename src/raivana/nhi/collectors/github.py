"""GitHub organization collector: GitHub App installations, fine-grained PATs, SSO-authorized credentials
(classic PATs, OAuth app tokens) and repository deploy keys. GET requests only.

Token: `GITHUB_TOKEN` (or `RAIVANA_GITHUB_TOKEN`). A classic token with `read:org` + `repo` (read) is enough for
installations and deploy keys; fine-grained PAT listing needs a GitHub App token with "Personal access tokens"
read permission and credential authorizations need an org owner on an SSO-enabled org. Endpoints the token cannot
read are skipped with a warning rather than failing the scan.
"""

from __future__ import annotations

import os
from typing import Any

from ..models import Credential, EntityType, NHIEntity, Permission
from .base import CollectorError, CollectorResult, HTTPError, ReadOnlyHTTP, looks_ai, parse_dt, short_id, tier_of

API = "https://api.github.com"
ADMIN_PERMS = {"administration", "organization_administration", "members", "organization_user_blocking",
               "organization_secrets", "secrets", "workflows", "organization_self_hosted_runners"}
BROAD_OAUTH_SCOPES = {"repo", "admin:org", "admin:repo_hook", "admin:org_hook", "delete_repo", "write:packages",
                      "delete:packages", "admin:public_key", "admin:gpg_key", "workflow", "admin:enterprise",
                      "site_admin", "write:org"}


def permissions_from_app(perms: dict[str, str], all_repos: bool, org: str) -> list[Permission]:
    out = []
    for name, level in sorted((perms or {}).items()):
        rtype = "repository" if name in ("contents", "pull_requests", "issues", "actions", "checks", "statuses",
                                         "deployments", "workflows", "packages", "pages") else "organization"
        resource = f"{org}/*" if all_repos else f"{org} (selected repos)"
        if level == "admin" or (level == "write" and name in ADMIN_PERMS):
            out.append(Permission(action="admin", resource_type=rtype, resource=resource, scope=f"{name}:{level}",
                                  wildcard=all_repos))
        elif level == "write":
            out.append(Permission(action="write", resource_type=rtype, resource=resource, scope=f"{name}:{level}",
                                  wildcard=all_repos))
        else:
            out.append(Permission(action="read", resource_type=rtype, resource=resource, scope=f"{name}:{level}",
                                  wildcard=all_repos))
    return out


def permissions_from_scopes(scopes: list[str], org: str) -> list[Permission]:
    out = []
    for s in scopes:
        if s in ("admin:org", "admin:enterprise", "site_admin", "delete_repo", "admin:repo_hook", "admin:org_hook"):
            out.append(Permission(action="admin", resource_type="organization", resource=org, scope=s, wildcard=True))
        elif s in ("repo", "workflow", "write:packages", "write:org", "public_repo"):
            out.append(Permission(action="write", resource_type="repository", resource=f"{org}/*", scope=s,
                                  wildcard=True))
        else:
            out.append(Permission(action="read", resource_type="repository", resource=org, scope=s))
    return out


class GitHubCollector:
    def __init__(self, org: str, token: str | None = None, http: ReadOnlyHTTP | None = None,
                 max_repos: int = 500) -> None:
        token = token or os.environ.get("RAIVANA_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if http is None:
            if not token:
                raise CollectorError("set GITHUB_TOKEN (read:org + repo read) to scan GitHub")
            http = ReadOnlyHTTP(os.environ.get("GITHUB_API_URL", API), {
                "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28"})
        self.http = http
        self.org = org
        self.max_repos = max_repos
        self.warnings: list[str] = []

    def _try(self, label: str, fn: Any) -> list[NHIEntity]:
        try:
            return fn()
        except HTTPError as e:
            if e.status in (401, 403, 404):
                self.warnings.append(f"{label}: not readable with this token (HTTP {e.status})")
                return []
            raise

    def installations(self) -> list[NHIEntity]:
        out = []
        for inst in self.http.paginate(f"/orgs/{self.org}/installations", {"per_page": 100}, "installations"):
            slug = inst.get("app_slug") or str(inst.get("app_id"))
            all_repos = inst.get("repository_selection") == "all"
            out.append(NHIEntity(
                id=f"github:{self.org}:app:{slug}", name=slug, source="github", type=EntityType.GITHUB_APP,
                role="ai_agent" if looks_ai(slug) else "integration",
                created_at=parse_dt(inst.get("created_at")), last_used=None,
                permissions=permissions_from_app(inst.get("permissions") or {}, all_repos, self.org),
                metadata={"org": self.org, "app_id": inst.get("app_id"), "installation_id": inst.get("id"),
                          "repository_selection": inst.get("repository_selection"),
                          "suspended": bool(inst.get("suspended_at")), "events": inst.get("events", [])[:20],
                          "updated_at": inst.get("updated_at")}))
        return out

    def fine_grained_pats(self) -> list[NHIEntity]:
        out = []
        for t in self.http.paginate(f"/orgs/{self.org}/personal-access-tokens", {"per_page": 100}):
            owner = (t.get("owner") or {}).get("login")
            name = t.get("token_name") or f"pat-{t.get('token_id') or t.get('id')}"
            perms: list[Permission] = []
            for group in ("organization", "repository"):
                perms += permissions_from_app((t.get("permissions") or {}).get(group, {}),
                                              t.get("repository_selection") == "all", self.org)
            out.append(NHIEntity(
                id=f"github:{self.org}:pat:{t.get('id')}", name=name, source="github",
                type=EntityType.PERSONAL_ACCESS_TOKEN, role="ai_agent" if looks_ai(name) else "human_proxy",
                owner=owner, created_at=parse_dt(t.get("access_granted_at")),
                last_used=parse_dt(t.get("token_last_used_at")), expires_at=parse_dt(t.get("token_expires_at")),
                permissions=perms,
                credentials=[Credential(kind="fine_grained_pat", id_hint=str(t.get("token_id") or ""),
                                        created_at=parse_dt(t.get("access_granted_at")),
                                        last_used=parse_dt(t.get("token_last_used_at")),
                                        expires_at=parse_dt(t.get("token_expires_at")))],
                metadata={"org": self.org, "token_expired": bool(t.get("token_expired")),
                          "repository_selection": t.get("repository_selection")}))
        return out

    def credential_authorizations(self) -> list[NHIEntity]:
        out = []
        for c in self.http.paginate(f"/orgs/{self.org}/credential-authorizations", {"per_page": 100}):
            ctype = str(c.get("credential_type", "")).lower()
            if "ssh" in ctype:
                continue
            scopes = c.get("scopes") or []
            login = c.get("login")
            is_oauth = "oauth" in ctype or bool(c.get("authorized_credential_title")) and "token" not in ctype
            label = c.get("authorized_credential_note") or c.get("authorized_credential_title") or \
                f"{ctype or 'credential'} {short_id(str(c.get('token_last_eight') or c.get('credential_id')))}"
            out.append(NHIEntity(
                id=f"github:{self.org}:cred:{c.get('credential_id')}", name=label, source="github",
                type=EntityType.OAUTH_APP if is_oauth else EntityType.PERSONAL_ACCESS_TOKEN,
                role="ai_agent" if looks_ai(label) else "human_proxy", owner=login,
                created_at=parse_dt(c.get("credential_authorized_at")),
                last_used=parse_dt(c.get("credential_accessed_at")),
                expires_at=parse_dt(c.get("authorized_credential_expires_at")),
                permissions=permissions_from_scopes(scopes, self.org),
                credentials=[Credential(kind="oauth_token" if is_oauth else "classic_pat",
                                        id_hint=f"...{c.get('token_last_eight')}" if c.get("token_last_eight") else "",
                                        created_at=parse_dt(c.get("credential_authorized_at")),
                                        last_used=parse_dt(c.get("credential_accessed_at")),
                                        expires_at=parse_dt(c.get("authorized_credential_expires_at")))],
                metadata={"org": self.org, "scopes": scopes, "credential_type": c.get("credential_type"),
                          "broad_scopes": sorted(set(scopes) & BROAD_OAUTH_SCOPES)}))
        return out

    def deploy_keys(self) -> list[NHIEntity]:
        out = []
        for repo in self.http.paginate(f"/orgs/{self.org}/repos", {"per_page": 100, "type": "all"},
                                       limit=self.max_repos):
            full = repo.get("full_name")
            if repo.get("archived"):
                continue
            try:
                keys = list(self.http.paginate(f"/repos/{full}/keys", {"per_page": 100}))
            except HTTPError as e:
                if e.status in (403, 404):
                    continue
                raise
            for k in keys:
                writable = not k.get("read_only", True)
                tier = tier_of(full, k.get("title"))
                out.append(NHIEntity(
                    id=f"github:{full}:deploy_key:{k.get('id')}", name=f"{full}: {k.get('title') or k.get('id')}",
                    source="github", type=EntityType.DEPLOY_KEY,
                    role="ai_agent" if looks_ai(k.get("title")) else "service_account",
                    owner=k.get("added_by"), created_at=parse_dt(k.get("created_at")),
                    last_used=parse_dt(k.get("last_used")),
                    permissions=[Permission(action="write" if writable else "read", resource_type="repository",
                                            resource=full, tier=tier, scope="deploy key (write)" if writable
                                            else "deploy key (read)")],
                    credentials=[Credential(kind="deploy_key", id_hint=str(k.get("id")),
                                            created_at=parse_dt(k.get("created_at")),
                                            last_used=parse_dt(k.get("last_used")))],
                    metadata={"repo": full, "read_only": not writable, "verified": k.get("verified"),
                              "repo_visibility": repo.get("visibility")}))
        return out


def collect(org: str | None = None, http: ReadOnlyHTTP | None = None) -> CollectorResult:
    res = CollectorResult("github")
    org = org or os.environ.get("RAIVANA_GITHUB_ORG") or os.environ.get("GITHUB_ORG")
    if not org:
        res.error = "pass --github-org ORG (or set RAIVANA_GITHUB_ORG)"
        return res
    try:
        c = GitHubCollector(org, http=http)
        res.entities += c._try("GitHub App installations", c.installations)
        res.entities += c._try("fine-grained personal access tokens", c.fine_grained_pats)
        res.entities += c._try("SSO credential authorizations", c.credential_authorizations)
        res.entities += c._try("deploy keys", c.deploy_keys)
        res.warnings += c.warnings
    except CollectorError as e:
        res.error = str(e)
    return res
