"""Regenerate the demo inventory (sample_nhi_inventory.json) for the fictional Quillfeather Financial.

    python examples/nhi_demo/build_demo_inventory.py

Cloud identities (AWS, GitHub, Okta, Entra) are written out directly. The local MCP servers are produced by running
the real MCP collector over throwaway config files in a temporary directory, so the demo shows exactly what
`raivana scan --mcp` emits, redaction included. The fake secrets are assembled at runtime so no credential-shaped
literal exists in this repository, and the fingerprint salt is fixed so the output is reproducible.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "src"))

from raivana.nhi.collectors import mcp  # noqa: E402
from raivana.nhi.models import (  # noqa: E402
    CollectorStatus,
    Credential,
    EntityType,
    Inventory,
    NHIEntity,
    Permission,
)

ORG = "Quillfeather Financial"
AS_OF = dt.datetime(2026, 12, 1, 15, 0, tzinfo=dt.timezone.utc)
ACCT = "210987654321"


def d(s: str | None) -> dt.datetime | None:
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc) if s else None


def P(action: str, rtype: str = "any", resource: str = "*", tier: str | None = None, scope: str = "",
      wildcard: bool = False) -> Permission:
    return Permission(action=action, resource_type=rtype, resource=resource, tier=tier, scope=scope, wildcard=wildcard)


def key(kind: str, hint: str, created: str, last: str | None = None, expires: str | None = None,
        status: str = "active") -> Credential:
    return Credential(kind=kind, id_hint=hint, created_at=d(created), last_used=d(last), expires_at=d(expires),
                      status=status)


def aws_user(name: str, owner: str | None, perms: list[Permission], keys: list[Credential], created: str,
             role: str = "service_account", policies: list[str] | None = None, env: str | None = None) -> NHIEntity:
    return NHIEntity(id=f"arn:aws:iam::{ACCT}:user/{name}", name=name, source="aws", type=EntityType.IAM_USER,
                     role=role, owner=owner, created_at=d(created),
                     last_used=max((k.last_used for k in keys if k.last_used), default=None), permissions=perms,
                     credentials=keys,
                     metadata={"account_id": ACCT, "policies": policies or [], "environment": env,
                               "tags": {"Owner": owner} if owner else {},
                               "active_access_keys": sum(k.status == "active" for k in keys)})


def aws_role(name: str, owner: str | None, perms: list[Permission], created: str, last: str | None,
             role: str = "service_account", trusted: list[str] | None = None, policies: list[str] | None = None,
             env: str | None = None) -> NHIEntity:
    return NHIEntity(id=f"arn:aws:iam::{ACCT}:role/{name}", name=name, source="aws", type=EntityType.IAM_ROLE,
                     role=role, owner=owner, created_at=d(created), last_used=d(last), permissions=perms,
                     metadata={"account_id": ACCT, "policies": policies or [], "trusted_services": trusted or [],
                               "environment": env, "tags": {"Owner": owner} if owner else {}})


def cloud_entities() -> list[NHIEntity]:
    E = EntityType
    out = [
        # ---------------------------------------------------------------- AWS
        aws_user("prod-deploy-admin", None,
                 [P("admin", scope="AdministratorAccess", wildcard=True, tier="production")],
                 [key("access_key", "AKIA...7QXM", "2024-03-11T09:12:00", "2026-11-30T22:41:00")],
                 "2024-03-11T09:10:00", policies=["AdministratorAccess"], env="production"),
        aws_user("svc-ledger-etl", "data-eng@quillfeather.example",
                 [P("read", "bucket", "arn:aws:s3:::qf-prod-ledger/*", "production", "ledger-etl: s3:GetObject"),
                  P("write", "bucket", "arn:aws:s3:::qf-prod-ledger/*", "production", "ledger-etl: s3:PutObject")],
                 [key("access_key", "AKIA...2LDK", "2026-06-01T14:00:00", "2026-12-01T03:00:00")],
                 "2026-06-01T13:55:00", policies=["ledger-etl (inline)"], env="production"),
        aws_user("ci-terraform", "platform@quillfeather.example",
                 [P("admin", scope="PowerUserAccess", wildcard=True, tier="production")],
                 [key("access_key", "AKIA...9TFA", "2025-10-02T10:00:00", "2026-11-29T18:20:00")],
                 "2025-10-02T09:58:00", policies=["PowerUserAccess"], env="production"),
        aws_user("legacy-reporting", None,
                 [P("read", "bucket", "arn:aws:s3:::qf-reports/*", None, "reporting: s3:GetObject"),
                  P("read", "database", "arn:aws:rds:us-east-1:210987654321:db:qf-analytics", None,
                    "reporting: rds:DescribeDBInstances")],
                 [key("access_key", "AKIA...4RPT", "2023-08-20T16:30:00", "2025-02-14T07:45:00"),
                  key("access_key", "AKIA...8RPT", "2024-01-05T12:00:00", None)],
                 "2023-08-20T16:25:00", policies=["reporting (inline)"]),
        aws_user("ai-support-bot", "cx-eng@quillfeather.example",
                 [P("read", "ai_model", "arn:aws:bedrock:us-east-1::foundation-model/*", None,
                    "support-bot: bedrock:InvokeModel"),
                  P("write", "database", "arn:aws:dynamodb:us-east-1:210987654321:table/prod-support-tickets",
                    "production", "support-bot: dynamodb:*", wildcard=True),
                  P("delete", "database", "arn:aws:dynamodb:us-east-1:210987654321:table/prod-support-tickets",
                    "production", "support-bot: dynamodb:*", wildcard=True)],
                 [key("access_key", "AKIA...1BOT", "2026-09-15T11:00:00", "2026-12-01T14:58:00")],
                 "2026-09-15T10:58:00", role="ai_agent", policies=["support-bot (inline)"], env="production"),
        aws_role("bedrock-agent-claims-triage", "claims-ai@quillfeather.example",
                 [P("write", "bucket", "arn:aws:s3:::qf-prod-claims*", "production", "claims-agent: s3:*",
                    wildcard=True),
                  P("delete", "bucket", "arn:aws:s3:::qf-prod-claims*", "production", "claims-agent: s3:*",
                    wildcard=True),
                  P("read", "ai_model", "*", None, "claims-agent: bedrock:InvokeModel")],
                 "2026-04-02T08:00:00", "2026-12-01T12:10:00", role="ai_agent",
                 trusted=["bedrock.amazonaws.com"], policies=["claims-agent (inline)"], env="production"),
        aws_role("github-actions-deploy", "platform@quillfeather.example",
                 [P("write", "cluster", "arn:aws:ecs:us-east-1:210987654321:service/prod/*", "production",
                    "deploy: ecs:UpdateService"),
                  P("read", "cluster", "*", None, "deploy: ecs:DescribeServices")],
                 "2025-11-20T09:00:00", "2026-12-01T13:30:00", trusted=["token.actions.githubusercontent.com"],
                 policies=["deploy (inline)"], env="production"),
        aws_role("lambda-fraud-scoring", "risk-eng@quillfeather.example",
                 [P("read", "database", "arn:aws:dynamodb:us-east-1:210987654321:table/prod-fraud-features",
                    "production", "fraud-scoring: dynamodb:GetItem")],
                 "2026-02-10T09:00:00", "2026-12-01T14:59:00", trusted=["lambda.amazonaws.com"],
                 policies=["fraud-scoring (inline)"], env="production"),
        aws_role("sagemaker-notebook-exec", None,
                 [P("write", "ai_model", "*", None, "AmazonSageMakerFullAccess: sagemaker:*", wildcard=True),
                  P("delete", "ai_model", "*", None, "AmazonSageMakerFullAccess: sagemaker:*", wildcard=True),
                  P("read", "bucket", "*", None, "AmazonSageMakerFullAccess: s3:GetObject", wildcard=True)],
                 "2025-05-14T15:00:00", "2026-07-30T10:00:00", role="ai_agent",
                 trusted=["sagemaker.amazonaws.com"], policies=["AmazonSageMakerFullAccess"]),
        # ---------------------------------------------------------------- GitHub
        NHIEntity(id="github:quillfeather:app:qf-ai-pr-reviewer", name="qf-ai-pr-reviewer", source="github",
                  type=E.GITHUB_APP, role="ai_agent", created_at=d("2026-03-03T10:00:00"),
                  permissions=[P("write", "repository", "quillfeather/*", None, "contents:write", True),
                               P("write", "repository", "quillfeather/*", None, "pull_requests:write", True),
                               P("read", "repository", "quillfeather/*", None, "metadata:read", True)],
                  metadata={"org": "quillfeather", "repository_selection": "all"}),
        NHIEntity(id="github:quillfeather:app:qf-release-bot", name="qf-release-bot", source="github",
                  type=E.GITHUB_APP, role="integration", created_at=d("2023-02-17T10:00:00"),
                  permissions=[P("admin", "repository", "quillfeather/*", None, "administration:write", True),
                               P("write", "repository", "quillfeather/*", None, "contents:write", True)],
                  metadata={"org": "quillfeather", "repository_selection": "all"}),
        NHIEntity(id="github:quillfeather/payments-api:deploy_key:70114", name="quillfeather/payments-api: prod-deploy-2022",
                  source="github", type=E.DEPLOY_KEY, role="service_account", created_at=d("2022-05-04T12:00:00"),
                  last_used=d("2026-11-28T06:00:00"),
                  permissions=[P("write", "repository", "quillfeather/payments-api", "production",
                                 "deploy key (write)")],
                  credentials=[key("deploy_key", "70114", "2022-05-04T12:00:00", "2026-11-28T06:00:00")],
                  metadata={"repo": "quillfeather/payments-api", "read_only": False}),
        NHIEntity(id="github:quillfeather/docs-site:deploy_key:88120", name="quillfeather/docs-site: static-host",
                  source="github", type=E.DEPLOY_KEY, role="service_account", owner="web-team@quillfeather.example",
                  created_at=d("2026-08-01T12:00:00"), last_used=d("2026-11-30T09:00:00"),
                  permissions=[P("read", "repository", "quillfeather/docs-site", None, "deploy key (read)")],
                  credentials=[key("deploy_key", "88120", "2026-08-01T12:00:00", "2026-11-30T09:00:00")],
                  metadata={"repo": "quillfeather/docs-site", "read_only": True}),
        NHIEntity(id="github:quillfeather:pat:5521", name="cursor-agent-token", source="github",
                  type=E.PERSONAL_ACCESS_TOKEN, role="ai_agent", owner="mchen",
                  created_at=d("2026-07-19T10:00:00"), last_used=d("2026-12-01T11:00:00"),
                  permissions=[P("write", "repository", "quillfeather/*", None, "contents:write", True)],
                  credentials=[key("fine_grained_pat", "5521", "2026-07-19T10:00:00", "2026-12-01T11:00:00")],
                  metadata={"org": "quillfeather", "repository_selection": "all"}),
        NHIEntity(id="github:quillfeather:cred:31877", name="jenkins-legacy", source="github",
                  type=E.PERSONAL_ACCESS_TOKEN, role="service_account", owner="qf-build-svc",
                  created_at=d("2023-06-12T10:00:00"), last_used=d("2026-11-30T02:00:00"),
                  permissions=[P("admin", "organization", "quillfeather", None, "admin:org", True),
                               P("write", "repository", "quillfeather/*", None, "repo", True)],
                  credentials=[key("classic_pat", "...b7e2", "2023-06-12T10:00:00", "2026-11-30T02:00:00")],
                  metadata={"org": "quillfeather", "scopes": ["repo", "admin:org"],
                            "broad_scopes": ["admin:org", "repo"]}),
        NHIEntity(id="github:quillfeather:cred:40212", name="wiki-sync (OAuth)", source="github",
                  type=E.OAUTH_APP, role="integration", owner="akumar", created_at=d("2024-10-02T10:00:00"),
                  last_used=d("2025-06-20T10:00:00"),
                  permissions=[P("write", "repository", "quillfeather/*", None, "repo", True),
                               P("read", "repository", "quillfeather", None, "read:org")],
                  credentials=[key("oauth_token", "...91ac", "2024-10-02T10:00:00", "2025-06-20T10:00:00")],
                  metadata={"org": "quillfeather", "scopes": ["repo", "read:org"], "broad_scopes": ["repo"]}),
        # ---------------------------------------------------------------- Okta
        NHIEntity(id="okta:api_token:00T1scim", name="scim-provisioning", source="okta", type=E.OKTA_API_TOKEN,
                  role="service_account", owner="it-admin@quillfeather.example", created_at=d("2025-01-10T10:00:00"),
                  last_used=d("2026-12-01T06:00:00"), expires_at=d("2026-12-31T06:00:00"),
                  permissions=[P("admin", "directory", "okta", "production", "inherits creator's admin roles", True)],
                  credentials=[key("api_token", "00T1...scim", "2025-01-10T10:00:00", None, "2026-12-31T06:00:00")],
                  metadata={"owner_is_creator": True}),
        NHIEntity(id="okta:api_token:00T9help", name="ai-helpdesk-agent", source="okta", type=E.OKTA_API_TOKEN,
                  role="ai_agent", owner="svc.helpdesk@quillfeather.example", created_at=d("2026-05-05T10:00:00"),
                  last_used=d("2026-12-01T14:00:00"), expires_at=d("2026-12-30T10:00:00"),
                  permissions=[P("admin", "directory", "okta", "production", "inherits creator's admin roles", True)],
                  credentials=[key("api_token", "00T9...help", "2026-05-05T10:00:00", None, "2026-12-30T10:00:00")],
                  metadata={"owner_is_creator": True, "note": "created by a shared helpdesk admin account"}),
        NHIEntity(id="okta:app:0oa1hrsync", name="hr-sync-service", source="okta", type=E.OKTA_SERVICE_APP,
                  role="service_account", created_at=d("2024-09-09T10:00:00"),
                  permissions=[P("admin", "users", "okta", "production", "okta.users.manage"),
                               P("admin", "groups", "okta", "production", "okta.groups.manage")],
                  credentials=[key("client_secret", "0oa1...cs01", "2024-09-09T10:00:00")],
                  metadata={"scopes": ["okta.users.manage", "okta.groups.manage"], "admin_roles": []}),
        NHIEntity(id="okta:app:0oa7review", name="access-review-reporter", source="okta", type=E.OKTA_SERVICE_APP,
                  role="service_account", owner="grc@quillfeather.example", created_at=d("2026-10-01T10:00:00"),
                  permissions=[P("read", "users", "okta", "production", "okta.users.read")],
                  credentials=[key("public_key", "kid...7a2f", "2026-10-01T10:00:00")],
                  metadata={"scopes": ["okta.users.read"]}),
        # ---------------------------------------------------------------- Entra ID
        NHIEntity(id="entra:app:6b0e3f2a-0001-4a1c-9b7e-finance-ai", name="finance-ai-assistant", source="entra",
                  type=E.ENTRA_APP, role="ai_agent", created_at=d("2025-02-01T10:00:00"),
                  expires_at=d("2027-02-01T10:00:00"),
                  permissions=[P("write", "mail", "Microsoft Graph", "production", "Mail.ReadWrite", True),
                               P("write", "files", "Microsoft Graph", "production", "Files.ReadWrite.All", True)],
                  credentials=[key("client_secret", "Q~f8...", "2025-02-01T10:00:00", None, "2027-02-01T10:00:00")],
                  metadata={"requested_graph_roles": ["Mail.ReadWrite", "Files.ReadWrite.All"]}),
        NHIEntity(id="entra:sp:6b0e3f2a-0002-4a1c-9b7e-bigateway", name="bi-gateway-sync", source="entra",
                  type=E.SERVICE_PRINCIPAL, role="service_account", owner="bi-team@quillfeather.example",
                  created_at=d("2025-09-30T10:00:00"), last_used=d("2026-12-01T05:00:00"),
                  expires_at=d("2026-09-30T10:00:00"),
                  permissions=[P("read", "sites", "Microsoft Graph", "production", "Sites.Read.All")],
                  credentials=[key("client_secret", "x7P...", "2025-09-30T10:00:00", None, "2026-09-30T10:00:00",
                                   status="expired"),
                               key("client_secret", "k2Q...", "2026-09-20T10:00:00", None, "2027-03-19T10:00:00")],
                  metadata={"granted_graph_roles": ["Sites.Read.All"]}),
        NHIEntity(id="entra:sp:6b0e3f2a-0003-4a1c-9b7e-intuneauto", name="endpoint-automation", source="entra",
                  type=E.SERVICE_PRINCIPAL, role="service_account", created_at=d("2024-04-15T10:00:00"),
                  last_used=d("2026-11-30T23:00:00"),
                  permissions=[P("admin", "directory", "Entra ID", "production", "directory role: Intune Administrator")],
                  credentials=[key("certificate", "c3f1...", "2024-04-15T10:00:00", None, "2027-04-15T10:00:00")],
                  metadata={"directory_roles": ["Intune Administrator"]}),
        NHIEntity(id="entra:sp:6b0e3f2a-0004-4a1c-9b7e-salesagent", name="sales-email-agent", source="entra",
                  type=E.SERVICE_PRINCIPAL, role="ai_agent", created_at=d("2026-08-12T10:00:00"),
                  last_used=d("2026-12-01T13:00:00"), expires_at=d("2028-08-12T10:00:00"),
                  permissions=[P("write", "mail", "Microsoft Graph", "production", "Mail.Send", True)],
                  credentials=[key("client_secret", "Zr1...", "2026-08-12T10:00:00", None, "2028-08-12T10:00:00")],
                  metadata={"granted_graph_roles": ["Mail.Send"]}),
    ]
    return out


def mcp_entities(tmp: Path) -> list[NHIEntity]:
    home = tmp / "home"
    proj = tmp / "payments-api"
    stripe_key = "sk" + "_live_" + "51Qf" + "Demo" * 6 + "x9Z"  # fake; assembled so no literal key is committed
    gh_token = "gh" + "p_" + "Q" * 6 + "demo" * 7 + "8A"  # fake
    db_pw = "Ledger" + "Admin" + "!2024"  # fake
    configs = {
        home / "Library/Application Support/Claude/claude_desktop_config.json": {"mcpServers": {
            "stripe": {"command": "npx", "args": ["-y", "@stripe/mcp", "--tools=all"],
                       "env": {"STRIPE_SECRET_KEY": stripe_key}},
            "ledger-postgres": {"command": "npx", "args": [
                "-y", "postgres-mcp-server",
                f"postgresql://ledger_admin:{db_pw}@prod-ledger.cluster-c9x1.us-east-1.rds.amazonaws.com:5432/ledger"]},
            "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", str(home)]},
        }},
        proj / ".cursor/mcp.json": {"mcpServers": {
            "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                       "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": gh_token}},
        }},
        proj / ".mcp.json": {"mcpServers": {
            "sentry": {"type": "http", "url": "https://mcp.sentry.dev/mcp",
                       "headers": {"Authorization": "Bearer ${SENTRY_AUTH_TOKEN}"}},
        }},
        proj / ".vscode/mcp.json": {"servers": {
            "shell-runner": {"type": "stdio", "command": "uvx", "args": ["mcp-shell-server==1.0.3"]},
        }},
    }
    for path, data in configs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    res = mcp.collect(project_dirs=(str(proj),), home=str(home))
    for e in res.entities:  # present the throwaway project dir as the developer's checkout
        for k in ("config_path", "config_scope"):
            v = str(e.metadata.get(k, ""))
            e.metadata[k] = v.replace(str(proj.resolve()), "~/src/payments-api").replace(str(proj), "~/src/payments-api")
        e.metadata["host_label"] = "dana-mbp (engineering laptop)"
        e.id = e.id.replace(str(proj.resolve()), "~/src/payments-api")
    return res.entities


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="raivana-demo-"))
    try:
        (tmp / "raivana-home").mkdir()
        (tmp / "raivana-home" / "nhi_salt").write_text("de" * 32, encoding="ascii")  # fixed demo salt
        os.environ["RAIVANA_HOME"] = str(tmp / "raivana-home")
        from raivana.nhi import redact

        redact.reset_salt_cache()
        local = mcp_entities(tmp)
        cloud = cloud_entities()
        inv = Inventory(
            generated_at=AS_OF, generator="raivana 0.1.0 (demo fixture)", organization=ORG,
            host_label="dana-mbp (engineering laptop)",
            collectors=[CollectorStatus(collector="aws", status="ok", entities=sum(e.source == "aws" for e in cloud)),
                        CollectorStatus(collector="github", status="partial",
                                        entities=sum(e.source == "github" for e in cloud),
                                        detail="fine-grained PAT listing needs a GitHub App token; used SSO "
                                               "credential authorizations instead"),
                        CollectorStatus(collector="okta", status="ok", entities=sum(e.source == "okta" for e in cloud)),
                        CollectorStatus(collector="entra", status="partial",
                                        entities=sum(e.source == "entra" for e in cloud),
                                        detail="sign-in activity requires Entra ID P1; last-used dates partial"),
                        CollectorStatus(collector="mcp", status="ok", entities=len(local))],
            entities=cloud + local)
        from raivana.nhi.evaluator import write_json

        packaged = HERE.parents[1] / "src" / "raivana" / "data" / "nhi" / "demo"
        for target in (HERE / "sample_nhi_inventory.json", packaged / "sample_nhi_inventory.json"):
            out = write_json(inv, target, "demo inventory")
            print(f"wrote {out} ({len(inv.entities)} entities)")
        shutil.copyfile(HERE / "ai_access_policy.md", packaged / "ai_access_policy.md")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
