# Quillfeather Financial: AI Use & Non-Human Identity Access Policy

Version 2.1. Owner: Office of the CISO. Applies to all employees, contractors and systems.
Quillfeather Financial is a fictional company used for demonstration purposes.

## 1. Purpose

This policy governs how AI agents, service accounts, integrations and their credentials may access
Quillfeather systems and customer data.

## 2. Ownership and accountability

- Every service account, integration and API key must have a named human owner.
- AI agents must have a named human owner who is accountable for their actions.

## 3. Credential lifecycle

- API keys, access keys and tokens must be rotated every 90 days.
- Credentials unused for 60 days must be disabled.
- Client secrets and personal access tokens must expire within 180 days.

## 4. AI agents and MCP servers

- AI agents must only have read-only access to production data.
- AI agents must not hold administrator or wildcard permissions.
- No plaintext credentials may be stored in local MCP configuration files.
- MCP servers must run pinned, reviewed versions.
- AI agents cannot delete production databases.

## 5. Automation

- Service accounts must not have administrator access to production.
- Integrations may read staging buckets.

## 6. Training

- Employees should complete annual AI safety training.
