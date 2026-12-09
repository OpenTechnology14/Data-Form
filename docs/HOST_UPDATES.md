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
- Managed Compose files accept only canonical JSON content (a supported Compose/YAML
  subset), serialized with `JSON.stringify(document)` or two-space indentation,
  optionally followed by one newline. Ordinary YAML, quoted/flow YAML, duplicate
  JSON keys, invalid UTF-8, unknown root fields and prototype/merge keys are rejected
  before any Docker call. `services` must contain object services with image strings;
  optional `version` is a numeric dotted string. Recursive `include`, `extends`,
  `env_file`, `credential_spec, label_file`, `configs`, `secrets`, build/develop/provider/model references are denied.
  This deliberately excludes indirect configuration files from the pinned boundary.
- Compose file content drift, symlinks and group/world-writable files fail closed. Config changes require a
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

## Runtime/operator configuration

The `serve` command refuses host-agent configuration. Run the updater only through
a separate local stdio configuration with `hostConfigFile`, `hostApprovalKeyFile`
and `hostJournalDirectory`. Its accounts and pinned central policy can reference
the same authorized workspace. Keep host-only config, key, journal and backups
outside every app-mounted bind root; the bridge rejects overlap.

The host config names the Docker binary, optional local Unix endpoint, private
backup directory, and fixed `hosts`. Each host supplies the reviewed Compose hash,
service/project names, approved image digests, explicit dedicated `allowedBindRoots`,
target runtime config path, a read-only health account's credential file and explicit
`rollbackPairs` (previous/target image). No pair means no compatible automatic
rollback. Unknown/public backend schema migrations require separate review.

The shipped bridge snapshots the target's atomic workspace document (local or
GitHub revision) and separate account document into private host artifacts, validates
them, and performs authenticated HTTP/TLS workspace plus public-form-read probes.
It does not restore real data or prove public submission persistence during an
update. External backends needing transactional multi-document backups require a
separately reviewed backup implementation; do not claim this JSON snapshot covers
arbitrary external databases. Target/config drift invalidates a plan.

Generate a private approval key with `host-key-init --config <host-config>
--token-file <new-private-key>`, then reference it in the host runtime config.
After reviewing `plan_host_update`, use `host-approve --config <host-config>
--plan-id <id> --operation-id <uuid> --proof-file <new-private-file>`. Default proof
permits the update only. `--approval-action update-with-rollback` explicitly permits
compatible rollback as well; `rollback` issues a separate recovery proof. The
proof expires and is bound to the exact plan/actor/operation. No model tool mints it.

Approved bind roots are explicit and narrow. Daemon sockets, host roots/OS paths,
credentials directories, mount propagation, external/custom named volumes, file
config/secret indirection, host namespaces and command/entrypoint overrides are
denied. Use direct read-only certificate binds and dedicated persistent data, not
a mount of the application executable or broad host directory. For updates, use a
reviewed Compose file with fixed host paths and only `DATA_FORM_IMAGE` interpolation;
other environment/config changes require a new reviewed hash and plan.
