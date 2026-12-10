"""Normalized data model for non-human identities (NHIs) and audit findings.

Every collector emits `NHIEntity` objects; the evaluator consumes them and emits `AuditFinding`s.
Nothing in these models ever holds a raw secret: secret-bearing values are replaced by
`RedactedSecret` metadata (kind, location, length, keyed fingerprint) before an entity is built.
"""

from __future__ import annotations

import datetime as _dt
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field

SCHEMA_VERSION = "1.0"  # inventory
FINDINGS_SCHEMA_VERSION = "1.1"  # 1.1: findings carry check, check_params and frameworks (all optional)

Source = Literal["aws", "github", "okta", "entra", "mcp", "manual"]
# Role is what the written policy talks about ("AI agents", "service accounts", ...).
Role = Literal["ai_agent", "service_account", "integration", "human_proxy"]
Action = Literal["read", "write", "delete", "admin", "execute"]
Tier = Literal["production", "staging", "development"]


class EntityType(str, Enum):
    IAM_USER = "iam_user"
    IAM_ROLE = "iam_role"
    GITHUB_APP = "github_app"
    DEPLOY_KEY = "deploy_key"
    OAUTH_APP = "oauth_app"
    PERSONAL_ACCESS_TOKEN = "personal_access_token"
    OKTA_API_TOKEN = "okta_api_token"
    OKTA_SERVICE_APP = "okta_service_app"
    ENTRA_APP = "entra_app_registration"
    SERVICE_PRINCIPAL = "service_principal"
    MCP_SERVER = "mcp_server"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}[self.value]


class Permission(BaseModel):
    """One normalized grant: `action` on a kind of resource, with the raw scope it came from."""

    action: Action
    resource_type: str = "any"  # database, bucket, repository, filesystem, directory, mail, ...
    resource: str = "*"  # ARN / repo / path / API, already redacted
    tier: Tier | None = None
    scope: str = ""  # raw grant name, e.g. AdministratorAccess, contents:write, Directory.ReadWrite.All
    wildcard: bool = False  # grant covers every resource or every action


class RedactedSecret(BaseModel):
    """Metadata about a secret value that was found and removed. The value itself is never stored."""

    location: str  # e.g. "env.STRIPE_API_KEY", "headers.Authorization", "args[3]"
    kind: str  # e.g. stripe_live_key, github_pat, postgres_url_password, generic_high_entropy
    length: int
    fingerprint: str  # HMAC-SHA256 with a per-machine salt, truncated: matches across rescans on one machine only


class Credential(BaseModel):
    """A key, token, client secret or certificate attached to an identity (metadata only)."""

    kind: str  # access_key, client_secret, certificate, api_token, deploy_key, oauth_token, pat
    id_hint: str = ""  # non-secret identifier, shortened (e.g. "AKIA...WXYZ", key id)
    status: str = "active"
    created_at: _dt.datetime | None = None
    last_used: _dt.datetime | None = None
    expires_at: _dt.datetime | None = None


class NHIEntity(BaseModel):
    id: str
    name: str
    source: Source
    type: EntityType
    role: Role = "service_account"
    owner: str | None = None
    created_at: _dt.datetime | None = None
    last_used: _dt.datetime | None = None
    expires_at: _dt.datetime | None = None
    permissions: list[Permission] = Field(default_factory=list)
    credentials: list[Credential] = Field(default_factory=list)
    has_plaintext_secret: bool = False
    secrets: list[RedactedSecret] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_admin(self) -> bool:
        return any(p.action == "admin" for p in self.permissions)

    @property
    def is_wildcard(self) -> bool:
        return any(p.wildcard for p in self.permissions)

    @property
    def can_write(self) -> bool:
        return any(p.action in ("write", "delete", "admin", "execute") for p in self.permissions)

    @property
    def privilege(self) -> Literal["admin", "write", "read", "none"]:
        if self.is_admin or self.is_wildcard:
            return "admin"
        if self.can_write:
            return "write"
        return "read" if self.permissions else "none"


class CollectorStatus(BaseModel):
    collector: str
    status: Literal["ok", "partial", "skipped", "error"]
    entities: int = 0
    detail: str = ""


class Inventory(BaseModel):
    schema_version: str = SCHEMA_VERSION
    generated_at: _dt.datetime
    generator: str
    organization: str | None = None
    host_label: str | None = None  # never the hostname unless the user passes one
    collectors: list[CollectorStatus] = Field(default_factory=list)
    entities: list[NHIEntity] = Field(default_factory=list)

    @classmethod
    def load(cls, path: str) -> Inventory:
        with open(path, encoding="utf-8") as fh:
            return cls.model_validate_json(fh.read())


class FrameworkRef(BaseModel):
    """A framework control a finding maps to, e.g. OWASP NHI Top 10 `NHI5:2025` (see nhi/frameworks.py)."""

    framework: str  # owasp-nhi-2025 | owasp-agentic-2026
    id: str
    title: str


class AuditFinding(BaseModel):
    id: str
    rule_id: str  # e.g. "NHI-B03" (baseline) or "P4" (written policy clause 4)
    rule_title: str
    severity: Severity
    entity_id: str
    entity_name: str
    source: Source
    entity_type: EntityType
    clause: str  # the exact policy text violated (customer clause, or the baseline rule statement)
    clause_origin: Literal["written_policy", "baseline"]
    evidence: list[str]
    remediation: str
    remediation_action: Literal["revoke", "rotate", "assign_owner", "scope_down", "pin", "move_to_vault", "set_expiry",
                                "review"]
    also_violates: list[str] = Field(default_factory=list)  # other rule ids covering the same issue
    check: str | None = None  # the check that produced it (baseline.CHECKS key, or "access_rule"); None in 1.0 files
    check_params: dict[str, Any] = Field(default_factory=dict)  # e.g. {"days": 90}
    frameworks: list[FrameworkRef] = Field(default_factory=list)  # OWASP NHI / Agentic Top 10 mapping


class PolicyClause(BaseModel):
    id: str
    text: str
    status: Literal["checked", "access_rule", "not_checkable"]
    checks: list[str] = Field(default_factory=list)  # check ids / generated rule ids
    note: str = ""


class AuditResult(BaseModel):
    schema_version: str = FINDINGS_SCHEMA_VERSION
    generated_at: _dt.datetime
    generator: str
    organization: str | None = None
    policy_file: str | None = None
    policy_fingerprint: str | None = None
    inventory_generated_at: _dt.datetime | None = None
    baseline: bool = True
    engine: str = "rules"
    collectors: list[CollectorStatus] = Field(default_factory=list)
    clauses: list[PolicyClause] = Field(default_factory=list)
    entities: list[NHIEntity] = Field(default_factory=list)
    findings: list[AuditFinding] = Field(default_factory=list)

    @classmethod
    def load(cls, path: str) -> AuditResult:
        with open(path, encoding="utf-8") as fh:
            return cls.model_validate_json(fh.read())
