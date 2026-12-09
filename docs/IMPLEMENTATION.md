# Runtime implementation contract — DF-RUNTIME-01

Owner explicitly requested “Build it” after the implementation-status summary.
This work builds the discussed capabilities; it does not restore the withdrawn
hosted-first alignment edit. Existing product alignment remains unchanged. The
backup Linux/Docker route and main hosted service consume AR-NETSEC-01.

## Source baseline and scope

Baseline: Data Form main 94f5004, a three-read-tool SDK factory. This increment
keeps that interface and adds a runnable single-workspace engine, persistent local
and GitHub backends, role-based service credentials/browser sessions, HTTP/stdio
MCP, form/schema/record changes, public portals, an inert auth-proposal outbox,
container packaging, and a bounded host-local Docker update controller.
The private apps and their histories/data stay private. Central policy authoring
and inert draft import live in Agent Reporting; a versioned non-secret contract
artifact is distributed with the public consumer. No generic remote shell or
public administrative access is introduced.

## Injection and outcomes

| Path / anchor | Responsibility | Required outcomes |
| --- | --- | --- |
| `src/security/` | Pinned module contract, mandatory controls, account authority/revocation | Tamper/missing controls, foreign workspace and revoked credentials fail closed; no auth-disable flag |
| `src/storage/` | Atomic local state or per-user scoped GitHub document CAS | Stale/concurrent writes conflict; no blind overwrite, private data-repo default, no installation-token user bypass |
| `src/model.ts`, `src/service.ts` | Bounded form and record schema, previews, confirmed/idempotent changes, literal public intake, audit | Actor/policy/revision/confirmation bound; public values never become auth/code/schema changes |
| `src/mcp-server.ts`, `src/http-server.ts`, `src/web.ts` | Actual SDK transports, fixed routes, escaped dashboard/form UI, session CSRF and TLS/host/origin checks | Authorized useful task succeeds; role denial, XSS payload, malformed input, cross-origin and CSRF cases fail safely |
| `src/cli.ts`, `src/runtime.ts` | Explicit operator configuration, credentials and backend setup | Fresh initialization/stdio works without private app dependencies; no token in setup output |
| `src/reporting-outbox.ts` | Bounded full-code draft artifacts | Private inert JSON only, no code execution or approval |
| `src/hosting/`, `src/host-runtime.ts` | Digest/config/target-bound plan, manual proof, durable updates, backups/health, compatible recovery | Per-host lock/idempotency, stale config/revocation/timeouts block unsafe apply; incompatible migration held |
| `Dockerfile`, `compose.yaml` | Optional backup-host package | Pinned base, non-root/read-only/container isolation, external state/keys, no daemon socket in app |

No schema/production migration, provider account, server provisioning, external
publish/send, real GitHub mutation, OS/Docker deployment or audience review is
performed by this source build. The runtime's own JSON format is new schemaVersion 1;
future schema migrations require a reviewed migration and rollback contract.

## Security and pressure contracts

Credentials are per-account/workspace and independently rechecked; policy is
mandatory. Anonymous intake is limited to a published form's defined fields.
Management writes use an exact reviewed preview and explicit matching confirmation;
operation receipts and audit share the atomic data commit. Replay after response
loss/restart returns the prior result; a conflicting identity/key/body fails.
Concurrent local or GitHub writes use CAS, never overwrite newer data. Body,
field, record, preview, session and document capacities are bounded; overload
returns an error. Expired sessions/plans do not execute, and no stale operation
is silently replayed after an interrupted host update.

Roles are explicit technical least-privilege defaults: admin, editor and viewer.
They are not deployment profiles with security turned off. A private local owner
can use an OS-issued one-time launch instead of a signup/password workflow; all
runtime controls remain. Host execution additionally needs a separately generated,
expiring HMAC proof from the trusted operator CLI, bound to the exact plan,
principal, operation and permitted action. The public app refuses host-agent config.

## Checks, rollout and rollback

1. Run strict build/test typechecking, existing and new protocol/storage/HTTP/
   negative/concurrency tests, dependency audit, source allowlist and secret scan.
2. Independent code/security review of the exact candidate, with repairs retested.
3. Topic PR and hosted CI. Container CI builds and runs a disposable, network-isolated
   end-to-end SDK/form smoke test. Do not merge on red or unrun required checks.
4. Source availability is not deployment acceptance. Keep the installed applications,
   host credentials and held review cohorts unchanged. An actual hosted provider,
   OAuth, real GitHub, TLS/domain, Linux/Docker update and native acceptance remain
   separately recorded where not executed.

Rollback source by ordinary commit/release; retain private state and artifacts.
Do not downgrade a changed data schema without compatibility proof. Restore of
real data is operator-controlled and separately verified. Host-update failure
holds unsafe state and requires appropriate recovery proof; it does not restore
an old database over newer submissions. No zero-downtime guarantee is claimed.

Automatic NO-GO: auth/tenant leak, public intake modifying schema or privileges,
confirmation/idempotency bypass, data overwrite, secret/private-source residue,
unrestricted host command/socket exposure, or unsafe migration rollback.
