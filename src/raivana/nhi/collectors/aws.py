"""AWS IAM collector: IAM users with access keys, and roles used by automation / AI agents. Read-only.

Uses only IAM List*/Get* calls through `ReadOnlyClient`. Minimum permissions: the AWS managed policy
`SecurityAudit` (or `IAMReadOnlyAccess`). Access key ids are shortened to a hint; secret keys are never
returned by IAM in the first place.
"""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

from ..models import Credential, EntityType, NHIEntity, Permission
from .base import (
    CollectorError,
    CollectorResult,
    ReadOnlyClient,
    looks_ai,
    owner_from_tags,
    parse_dt,
    short_id,
    tier_of,
)

ADMIN_MANAGED = {"AdministratorAccess", "PowerUserAccess", "IAMFullAccess", "AWSOrganizationsFullAccess"}
WRITE_VERBS = ("Put", "Create", "Update", "Modify", "Attach", "Detach", "Add", "Remove", "Set", "Start", "Stop",
               "Run", "Invoke", "Send", "Publish", "Write", "Upload", "Import", "Restore", "Associate", "Tag",
               "Untag", "Pass", "Assume", "Enable", "Disable", "Reboot", "Copy", "Replace")
DELETE_VERBS = ("Delete", "Terminate", "Purge", "Remove", "Deregister", "Revoke", "Drop")
SERVICE_RESOURCE = {"s3": "bucket", "rds": "database", "dynamodb": "database", "redshift": "database",
                    "secretsmanager": "secret", "kms": "key", "iam": "identity", "ec2": "server", "lambda": "function",
                    "bedrock": "ai_model", "sagemaker": "ai_model", "sts": "identity", "ssm": "configuration",
                    "eks": "cluster", "ecs": "cluster", "logs": "audit_log", "cloudtrail": "audit_log"}
AUTOMATION_PRINCIPALS = ("lambda.amazonaws.com", "ecs-tasks.amazonaws.com", "ec2.amazonaws.com",
                         "bedrock.amazonaws.com", "sagemaker.amazonaws.com", "codebuild.amazonaws.com",
                         "states.amazonaws.com", "glue.amazonaws.com", "batch.amazonaws.com")
OIDC_CI = ("token.actions.githubusercontent.com", "gitlab.com", "app.terraform.io", "oidc.circleci.com")
AI_PRINCIPALS = ("bedrock.amazonaws.com", "sagemaker.amazonaws.com")


def _as_list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else ([v] if v is not None else [])


def _doc(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(urllib.parse.unquote(raw))
    except (TypeError, ValueError):
        return {}


def statements_to_permissions(doc: dict[str, Any], policy_name: str, tier_hint: str | None) -> list[Permission]:
    perms: list[Permission] = []
    for st in _as_list(doc.get("Statement")):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in _as_list(st.get("Action"))]
        resources = [str(r) for r in _as_list(st.get("Resource"))] or ["*"]
        if st.get("NotAction"):
            actions = ["*"]  # Allow + NotAction is effectively a broad grant
        res_wild = any(r == "*" for r in resources)
        res = "*" if res_wild else ", ".join(resources[:3]) + (" ..." if len(resources) > 3 else "")
        tier = tier_of(res) or tier_hint
        for a in actions:
            svc, _, op = a.partition(":")
            if a == "*" or (svc == "*"):
                perms.append(Permission(action="admin", resource_type="any", resource=res, tier=tier,
                                        scope=f"{policy_name}: {a}", wildcard=True))
                continue
            rtype = SERVICE_RESOURCE.get(svc.lower(), svc.lower())
            if op == "*":
                perms.append(Permission(action="admin" if svc.lower() in ("iam", "sts", "organizations") else "write",
                                        resource_type=rtype, resource=res, tier=tier, scope=f"{policy_name}: {a}",
                                        wildcard=True))
                perms.append(Permission(action="delete", resource_type=rtype, resource=res, tier=tier,
                                        scope=f"{policy_name}: {a}", wildcard=True))
            elif op.startswith(DELETE_VERBS):
                perms.append(Permission(action="delete", resource_type=rtype, resource=res, tier=tier,
                                        scope=f"{policy_name}: {a}", wildcard=res_wild))
            elif op.startswith(WRITE_VERBS) or "*" in op:
                perms.append(Permission(action="write", resource_type=rtype, resource=res, tier=tier,
                                        scope=f"{policy_name}: {a}", wildcard=res_wild))
            else:
                perms.append(Permission(action="read", resource_type=rtype, resource=res, tier=tier,
                                        scope=f"{policy_name}: {a}", wildcard=res_wild))
    return _dedupe(perms)


def _dedupe(perms: list[Permission]) -> list[Permission]:
    seen, out = set(), []
    for p in perms:
        k = (p.action, p.resource_type, p.resource, p.tier, p.wildcard)
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


class AWSCollector:
    def __init__(self, session: Any = None, profile: str | None = None, max_roles: int = 2000) -> None:
        if session is None:
            try:
                import boto3
            except ImportError as e:
                raise CollectorError('the AWS collector needs boto3: pip install "raivana[aws]"') from e
            session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        self.iam = ReadOnlyClient(session.client("iam"))
        self.max_roles = max_roles
        self._policy_cache: dict[str, list[Permission]] = {}
        self.warnings: list[str] = []

    def _pages(self, op: str, key: str, **kw: Any) -> list[Any]:
        out: list[Any] = []
        for page in self.iam.get_paginator(op).paginate(**kw):
            out.extend(page.get(key, []))
        return out

    def _managed(self, arn: str, name: str, tier_hint: str | None) -> list[Permission]:
        if name in ADMIN_MANAGED:
            return [Permission(action="admin", resource_type="any", resource="*", scope=name, wildcard=True,
                               tier=tier_hint)]
        if arn not in self._policy_cache:
            try:
                pol = self.iam.get_policy(PolicyArn=arn)["Policy"]
                ver = self.iam.get_policy_version(PolicyArn=arn, VersionId=pol["DefaultVersionId"])
                self._policy_cache[arn] = statements_to_permissions(_doc(ver["PolicyVersion"]["Document"]), name,
                                                                    None)
            except Exception as e:  # noqa: BLE001
                self.warnings.append(f"could not read policy {name}: {type(e).__name__}")
                self._policy_cache[arn] = []
        return [p.model_copy(update={"tier": p.tier or tier_hint}) for p in self._policy_cache[arn]]

    def _attached(self, kind: str, name: str, tier_hint: str | None) -> tuple[list[Permission], list[str]]:
        perms: list[Permission] = []
        names: list[str] = []
        key = {"user": "UserName", "role": "RoleName", "group": "GroupName"}[kind]
        cap = kind.capitalize()
        for p in self._pages(f"list_attached_{kind}_policies", "AttachedPolicies", **{key: name}):
            names.append(p["PolicyName"])
            perms += self._managed(p["PolicyArn"], p["PolicyName"], tier_hint)
        for pname in self._pages(f"list_{kind}_policies", "PolicyNames", **{key: name}):
            names.append(f"{pname} (inline)")
            try:
                doc = getattr(self.iam, f"get_{kind}_policy")(**{key: name, "PolicyName": pname})["PolicyDocument"]
                perms += statements_to_permissions(_doc(doc), pname, tier_hint)
            except Exception as e:  # noqa: BLE001
                self.warnings.append(f"could not read inline policy {pname} on {cap} {name}: {type(e).__name__}")
        return perms, names

    def users(self) -> list[NHIEntity]:
        out = []
        for u in self._pages("list_users", "Users"):
            name = u["UserName"]
            keys = self._pages("list_access_keys", "AccessKeyMetadata", UserName=name)
            if not keys:
                continue  # console-only humans are out of scope: no programmatic credential
            creds = []
            for k in keys:
                last = None
                try:
                    lu = self.iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"])["AccessKeyLastUsed"]
                    last = parse_dt(lu.get("LastUsedDate"))
                except Exception:  # noqa: BLE001
                    pass
                creds.append(Credential(kind="access_key", id_hint=short_id(k["AccessKeyId"]),
                                        status=str(k.get("Status", "Active")).lower(),
                                        created_at=parse_dt(k.get("CreateDate")), last_used=last))
            tags = self._pages("list_user_tags", "Tags", UserName=name)
            tier = tier_of(name, *(t.get("Value", "") for t in tags))
            perms, policies = self._attached("user", name, tier)
            groups = self._pages("list_groups_for_user", "Groups", UserName=name)
            for g in groups:
                gp, gnames = self._attached("group", g["GroupName"], tier)
                perms += gp
                policies += [f"{n} (via group {g['GroupName']})" for n in gnames]
            active = [c for c in creds if c.status == "active"]
            last_used = max((c.last_used for c in creds if c.last_used), default=None)
            out.append(NHIEntity(
                id=u["Arn"], name=name, source="aws", type=EntityType.IAM_USER,
                role="ai_agent" if looks_ai(name, *(t.get("Value", "") for t in tags)) else "service_account",
                owner=owner_from_tags(tags), created_at=parse_dt(u.get("CreateDate")), last_used=last_used,
                permissions=_dedupe(perms), credentials=creds,
                metadata={"account_id": u["Arn"].split(":")[4], "policies": policies,
                          "groups": [g["GroupName"] for g in groups], "active_access_keys": len(active),
                          "console_access": "PasswordLastUsed" in u, "tags": {t["Key"]: t["Value"] for t in tags},
                          "environment": tier}))
        return out

    def roles(self) -> list[NHIEntity]:
        out = []
        for r in self._pages("list_roles", "Roles")[: self.max_roles]:
            if r.get("Path", "/").startswith("/aws-service-role/") or r.get("Path", "/").startswith("/aws-reserved/"):
                continue
            name = r["RoleName"]
            trust = _doc(r.get("AssumeRolePolicyDocument"))
            services, federated = [], []
            for st in _as_list(trust.get("Statement")):
                pr = (st or {}).get("Principal", {})
                if isinstance(pr, dict):
                    services += [str(s) for s in _as_list(pr.get("Service"))]
                    federated += [str(f) for f in _as_list(pr.get("Federated"))]
            ci = [f for f in federated if any(o in f for o in OIDC_CI)]
            automation = [s for s in services if s in AUTOMATION_PRINCIPALS]
            ai = looks_ai(name, r.get("Description", "")) or any(s in AI_PRINCIPALS for s in services)
            if not (automation or ci or ai):
                continue  # human SSO / cross-account roles are out of scope
            try:
                detail = self.iam.get_role(RoleName=name)["Role"]
            except Exception:  # noqa: BLE001
                detail = r
            tags = detail.get("Tags") or self._pages("list_role_tags", "Tags", RoleName=name)
            tier = tier_of(name, *(t.get("Value", "") for t in tags))
            perms, policies = self._attached("role", name, tier)
            out.append(NHIEntity(
                id=r["Arn"], name=name, source="aws", type=EntityType.IAM_ROLE,
                role="ai_agent" if ai else "service_account", owner=owner_from_tags(tags),
                created_at=parse_dt(r.get("CreateDate")),
                last_used=parse_dt((detail.get("RoleLastUsed") or {}).get("LastUsedDate")),
                permissions=_dedupe(perms),
                metadata={"account_id": r["Arn"].split(":")[4], "policies": policies,
                          "trusted_services": services, "trusted_oidc": [f.rsplit("/", 1)[-1] for f in ci],
                          "tags": {t["Key"]: t["Value"] for t in tags}, "environment": tier,
                          "max_session_hours": round(detail.get("MaxSessionDuration", 3600) / 3600, 1)}))
        return out


def collect(profile: str | None = None, session: Any = None) -> CollectorResult:
    res = CollectorResult("aws")
    try:
        c = AWSCollector(session=session, profile=profile)
        res.entities += c.users()
        res.entities += c.roles()
        res.warnings += c.warnings
    except CollectorError as e:
        res.error = str(e)
    except Exception as e:  # noqa: BLE001 - botocore NoCredentialsError, ClientError(AccessDenied), ...
        code = getattr(e, "response", {}).get("Error", {}).get("Code") if hasattr(e, "response") else None
        res.error = f"AWS: {code or type(e).__name__}" + (
            " - run with credentials that have SecurityAudit or IAMReadOnlyAccess" if code == "AccessDenied" else "")
    return res
