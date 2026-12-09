# Security

Report vulnerabilities through this repository's private Security reporting tab.
Never put real credentials, user data, private app source or internal reports in
public issues/PRs. Data Form is experimental; source publication is not production
security certification.

## Enforced runtime boundaries

Management authenticates live per-account credentials scoped to one workspace and
a pinned AR-NETSEC-01 policy. No mode disables required security controls. Local
OS-managed launch uses an expiring single-use proof and the same account/session
checks. Browser sessions are HttpOnly/SameSite; cookie mutations require CSRF.
Non-loopback service deployment requires actual TLS. Host/Origin are checked;
forwarded headers and arbitrary TLS-terminating proxies are not trusted.

Public forms accept only the published schema's bounded literal field data, with
rate limits and idempotency. They cannot edit schema, auth, roles, security policy
or executable code, and cannot list private submissions. HTML is escaped and the
dashboard uses DOM text operations. The process liveness route is not a substitute
for application/backup/recovery acceptance.

All form/record management writes require an identity/policy/revision-bound preview,
confirmation, idempotency and audit. Revocation and roles are rechecked. Local
writes use private atomic documents and locks; GitHub writes revalidate individual
user/repository access and use exact SHA CAS. GitHub data repositories default to
private; public use requires explicit trusted-operator opt-in. API permission and
repository-visibility changes have race/history limits; revocation does not erase
Git history or an already authorized in-flight operation.

## Hosting separation

The public service rejects privileged host-agent configuration. The separate local
stdio host agent needs approved targets, immutable images, reviewed Compose bytes,
private durable state, backup/application health services and a short-lived HMAC
proof issued by the operator CLI. The proof binds the full plan, principal,
operation and allowed action. Host approval keys, journal/config and backups must
stay outside app-mounted bind roots. No daemon socket belongs in the public app.
No generic shell, SSH, installer, daemon API or Docker exec tool is exposed.

Compose management rejects dangerous mounts, namespaces, privilege gains,
executable overrides and config drift. It is not a sandbox against an operator
already controlling the trusted OS identity/configuration. Keep dedicated host
credentials and OS privileges minimal. Incompatible data migrations block automatic
image rollback; restoring an old snapshot could discard newer submissions and is
not done automatically. A held or uncertain host action is not blindly replayed.

## Secrets and drafts

Keep state, keys and operator configuration outside source/images with private OS
ownership/modes. Dependencies retain their licenses. Do not activate a production
backend, provider, host or model merely because an example exists. Remote OAuth
and automatic client registration remain unimplemented; use explicit service
credentials where supported.

Proposed code and imported app text are untrusted data. Auth-proposal outbox/import
writes bounded inert draft JSON only, never runtime source/auth policy or approved
work. Bounded credential-pattern scanning is not proof of secret absence. Inspect
before sharing; preserve private/public repository boundaries and review holds.
