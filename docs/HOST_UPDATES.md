# Backup Linux/Docker host-update executor

This subsystem implements host-local update planning, approval-gated execution,
private durable operation records, controlled Compose commands, health checks
and compatible image rollback. It is a reusable service for an authenticated MCP
host, not a remote shell, SSH service, scheduler, automatic failover system or
new deployment policy. The existing alignment remains unchanged.

## Integrate

Import `HostUpdateController`, `DockerComposeDriver` and types from
`src/hosting/index.ts` (or the corresponding compiled module). The package's
root export is owned by the integrating runtime.

1. Supply `authorize()` resolving a fresh authenticated caller and the verified
   central `AR-NETSEC-01` revision. Its `allowedActions` and target/image allowlist
   must come from trusted policy, never MCP arguments. Main/backup paths consume
   the same central reference. A string module ID alone is not policy verification.
2. Supply `approve()` verifying an explicit expiring approval proof bound to the
   entire stored plan, operation ID, principal, action, target, exact image and
   configuration. The callback receives all fields and must not accept a generic
   boolean, stale confirmation, model-supplied authorization or another user's
   proof. Rollback requires separate `host:rollback` authority and approval.
3. Supply a trusted driver. The concrete Compose driver needs fixed canonical
   absolute configuration paths, SHA-256 of the reviewed Compose file, service
   and project names, approved immutable image references, an absolute Docker
   executable and a local Unix endpoint. The caller cannot choose commands,
   files, environment variables, registry credentials or socket endpoints.
4. Supply an actual consistent backup service (`create`, `verify`, and a
   release-pair `rollbackCompatible` check) and actual app-specific health probe.
   There is no fake-success default. The backup service must verify sufficient
   storage and obtain a consistent database/data snapshot under its own reviewed
   contract. The app probe must cover intended form/auth behavior where relevant;
   Docker's healthy badge alone is not application acceptance.
5. Give the controller a host-agent-owned private journal directory. The parent
   server must not expose journal filesystem methods directly as MCP tools.

`plan(hostId, image)` returns a saved expiring plan. `execute(planId,
operationId, proof)` returns the durable state; exact retries read the old result
and never repeat an interrupted apply. `status(operationId)` is authorized to the
original caller. `recover(operationId, proof)` explicitly attempts compatible
rollback for an inactive/dead prior owner; it never reruns the update automatically.

## Safety and failure behavior

- Strict target/image allowlists; images use `repository@sha256:<64 hex>`.
- Fixed Compose `pull` then `up --no-build --no-deps --pull never --wait`.
- No shell, Docker exec, SSH, installer, arbitrary process or inherited Docker
  endpoint/proxy/context environment. Only the selected service is replaced.
- Compose file content drift, symlinks, group/world-writable files and external
  `include`/`extends`/`env_file` references fail closed. Config changes require a
  new reviewed host configuration and plan. Operator-controlled mounts/secrets
  still need their own reviewed boundary; this is not a malicious same-user
  filesystem sandbox.
- Live authorization is checked before planning/execution and again after backup.
  User/org/host policy and revision changes cannot silently reuse an approval.
- Atomic private journal records, exclusive operation identities and filesystem
  host locks prevent concurrent operations across controller processes. The
  journal and parent directories must be owned by the host agent. Same-user
  malicious filesystem/process writers are outside this boundary.
- Crash/abort/uncertain apply retains the host lock. Exact replay returns pending
  state; recovery checks approval and lock owner liveness. PID reuse conservatively
  blocks recovery rather than stealing a lock. Interrupted recovery, orphaned
  partial locks or unavailable records require operator reconciliation; no age
  timeout force-unlocks a possibly active operation.
- Compatible rollback switches the prior image without restoring an old database
  snapshot and discarding new submissions. Incompatible migrations are held for
  operator recovery; image rollback cannot undo a data migration. No database
  restore or migration executor is exposed here.
- Persisted states contain bounded identities and sanitized reason codes; upstream
  command output and exception details are not recorded as operation results.
  The integrating transport must also redact thrown infrastructure errors.
- Cancellation/deadlines use `AbortSignal`; injected drivers must honor it. The
  concrete command runner terminates the command on cancellation. Interrupted
  Docker operations are treated as uncertain and require recovery.

## Verification boundary

Tests use private temporary directories, synthetic host/backup implementations,
and an injected command runner. They cover SDK-independent controller behavior,
replays/conflicts, permissions/revocation, stale config, overlap, cancellation,
failed health/rollback gates and recovery after an exited process. They never
invoke Docker, deploy an app, restore real data, contact real hosts, run audience
reviews or record media. Actual Docker/Linux permission/backup/native acceptance
and zero-downtime behavior remain unverified. No Docker executable is required for
these package tests. Docker replacement can briefly interrupt service.
