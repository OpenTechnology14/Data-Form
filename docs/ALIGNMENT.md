# Data Form alignment and deployment decisions

Status: product direction and open questions. This document does not claim these
capabilities are implemented. The current package remains the three-read-tool
adapter described in [coverage](COVERAGE.md).

## Recorded direction

| ID | Decision | Status |
| --- | --- | --- |
| DF-ALIGN-D01 | Hosted operation is the primary intended use, supporting public forms. | Owner direction |
| DF-ALIGN-D02 | OpenTechApp is the reference runnable demonstration; Data Form should expose broader customization over time. | Owner direction; no new deployed demo or parity claim |
| DF-ALIGN-D03 | Local operation includes self-managed Linux servers, alongside development/workstation use. | Owner scope direction; Linux package/deployment acceptance remains unverified |
| DF-ALIGN-D04 | New authentication needs can produce reviewable, code-backed proposals through Agent Reporting facilitation. | Owner workflow direction; proposal drafting does not activate auth changes |

These are strategic product decisions. Routine interface/packaging details are
technical work; database, credential and privileged-operation choices retain
their own explicit contracts. The MCP supplies a controlled interface to the
selected app/backend; its public source repository does not host user accounts
or serve forms by itself.

## Hosted-first user journey — proposed

1. Connect a hosted account and select a permitted workspace/project.
2. Inspect forms, fields, sharing settings and supported actions.
3. Draft a form or change and preview the exact result and access policy.
4. Confirm an authorized change through the server; retain audit and rollback
   information for supported writes.
5. Share the form's intended public URL and inspect submissions through
   authorized account access.

A public form URL and an owner/admin MCP connection have separate permissions.
Public submission must not grant account, submission-list, configuration or
server-management access. Form publication and schema changes are proposed
future capabilities, not writes available in the current adapter.

## Deployment and data questions

| ID | Question | Current direction / open boundary |
| --- | --- | --- |
| DF-ALIGN-Q01 | Which hosted account/backend and public-form publishing contract should the first connector support? | Hosted-first chosen; exact backend, session/OAuth, tenant mapping and deployment need a source-backed contract. Reuse existing app capability where verified. |
| DF-ALIGN-Q02 | What role should a GitHub repository play: versioned configuration, workspace records, backup/sync, or a primary data backend? | Still open. Prior local/GitHub/hosted options were discussion, not implemented storage or an automatic selection of all modes. Credentials stay outside repository contents. |
| DF-ALIGN-Q03 | What is the minimal Linux deployment/support boundary? | Linux self-hosting is in scope; supported distributions, service lifecycle, reverse proxy/TLS, backup/restore, upgrades and rollback remain to be specified and tested. |

## Authentication proposals through Agent Reporting

When a requested operation reveals a missing auth capability, the facilitator
should recover the existing proposal/decision and produce a concrete draft:
source evidence; exact affected files and interfaces; full proposed code or patch
for the bounded slice; tenant/role and public-form access rules; negative and
revocation tests; migration/compatibility requirements; rollout/rollback; and
remaining owner choices. Mark that code as proposed and unrun where appropriate.

Agent Reporting organizes the proposal and review evidence. An authorized agent
executes work; a report or proposed patch does not grant permissions, create
credentials, deploy code or approve a release. Existing approval and write-safety
contracts remain in force. Never ask an agent to collect passwords in a tool
argument or commit secrets as workspace data.

## Hosting and security MCP — exploration

A public open-source Hosting/Management MCP could support authorized administration
of applications and Linux hosts, with a separate Security/Network/Cyber capability
area. Public source availability would not make its management endpoint anonymous.

Placement remains an open strategic choice:

| ID | Choice | Agent recommendation, not an owner decision |
| --- | --- | --- |
| HOSTSEC-Q01 | Put runtime hosting/security operations into Agent Reporting, or create a separate MCP connected to it? | Keep Agent Reporting as the planning/evidence/decision layer; put privileged runtime operations in a separately permissioned MCP. Share reviewed security components where practical. |

A possible packaged security baseline includes secure defaults, scoped/revocable
access, audit records, dependency/update checks, secret handling and backup/restore
verification. These are proposed requirements, not a certification or implemented
feature list. Inventory existing authorized management tools before choosing a
new server or repository.

Any later runtime proposal must name owned/authorized targets, capability and
credential boundaries, bounded operations, approval/preview rules, failure and
recovery behavior, audit and rollback. Avoid an unrestricted root-shell interface.
No server provisioning, OS changes, network scanning, deployment, credential
creation or live testing is authorized by this exploration document. Existing
audience/app-review plans remain at their separately recorded execution status.
