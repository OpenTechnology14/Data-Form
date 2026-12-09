# Data Form runtime

Version 0.2 implements a single-workspace local/hosted service, strict form schemas,
private local storage or GitHub storage, per-account credentials, browser sessions,
MCP HTTP/stdio, inert proposal drafts and a separately configured host updater.
It does not replace every OpenTechApp feature. Existing alignment stays unchanged.

## Private local dashboard

```sh
npm ci
npm run verify
node scripts/quickstart.mjs ./data-form-state
```

The operator-owned state directory is private. First setup instantiates the released
AR-NETSEC-01 contract, creates the workspace and an OS-managed owner credential.
The one-use local launch link opens the dashboard without a separate account signup
or copying a permanent credential into the browser. The link expires after one
minute; it creates the same HttpOnly session used by authenticated accounts. Local
access still has an identity, origin/host checks, permissions and audited writes.
Plain HTTP is restricted to loopback. No `auth=false` mode exists.

Existing state is preserved. An interrupted initialization is not silently reset;
reconcile the operator-owned directory before retrying. Credentials, launch files,
state and policy instances never belong in the public source repository.

## Explicit initialization / central security

```sh
node dist/cli.js policy-create --policy-output ./policy.json --public-origin http://127.0.0.1:8787
node dist/cli.js init --directory ./state --policy ./policy.json --policy-sha256 <digest-from-policy-create>
node dist/cli.js serve --config ./state/config.json
```

`security/AR-NETSEC-01.json` is the released contract artifact exported from the
central network/security module in Agent Reporting. `policy-create` instantiates
its required controls with operator-selected workspace/origin settings. A policy
can also be authored by Agent Reporting's policy compiler. Every runtime operation
verifies the pinned file SHA-256, module ID/version and mandatory controls. Changing
policy contents requires a deliberate digest/config update and process restart;
simply naming a module is not enforcement. See [security](../SECURITY.md).

`init` writes only private, new files and prints paths/IDs, never the credential.
It copies the exact policy artifact into the state directory for portable mounts.
Use the owner credential file for manual dashboard sign-in when not using local
launch. Browser storage holds no readable account token. Server-side sessions
expire after eight hours and revalidate credential revocation on every request.

## MCP clients

```json
{"mcpServers":{"data-form":{"command":"node","args":["<checkout>/dist/cli.js","stdio","--config","<state>/config.json"]}}}
```

Paths are installation-specific. To connect as another account, add
`--token-file <its-private-credential-file>`. Stdio stdout is JSON-RPC only.

Remote machine clients use stateless Streamable HTTP at `/mcp`, with a per-account
`Authorization: Bearer` credential. Browser MCP requests using the session cookie
also require the session CSRF header. Remote OAuth/third-party sign-in is **not**
implemented; this release does not claim automatic ChatGPT connector registration.
Use your MCP client's explicit service-credential support. No upstream tokens are
passed through as app authorization.

## Accounts and roles

```sh
node dist/cli.js account-create --config ./state/config.json --name "Collaborator" --role editor --token-file ./collaborator.credential
node dist/cli.js account-revoke --config ./state/config.json --id <account-id>
```

These are trusted local-operator commands under OS directory ownership. Account
state is separate from workspace/GitHub records. Admin may manage publication and
security proposals; editor may draft/edit forms and create records; viewer reads
the workspace. Account changes and data writes are audited. The final admin cannot
be revoked. Each deployment binds one workspace; foreign workspace identities are
denied. This is not a multi-tenant SaaS signup/organization service.

GitHub-backed collaborators additionally need their own GitHub user credential
mapping; repository access is rechecked for every operation. Installation-wide
credentials do not stand in for a user's rights. See [GitHub](GITHUB.md).

## Forms, records and public portals

Use `connection_status`, `list_forms`, the three read tools, `preview_change` and
`apply_change`. A change preview binds its complete proposed operation, user,
workspace revision and central policy. Review it, then apply with its exact
confirmation hash and a stable UUID operation ID. Another user, stale state,
changed role, revoked credential or mismatched replay is refused. Exact applied
replays survive process restart. Concurrent writes use document compare-and-swap;
refresh and make a new preview after a conflict. Previews expire after five minutes
and do not survive restart. Operator-approved persistence capacity is finite;
there is no silent eviction of audit/idempotency history.

Supported changes: create/edit form; publish/unpublish form (admin); create record.
Fields: text, number, checkbox, select and date. Limits: 30 fields/form, 100 forms,
10,000 records/operation receipts and bounded document storage. Historical record
values remain literal data when form schemas change. Advanced views, relations,
files, automations and complete OpenTechApp feature parity remain outside this
release.

Enable `--public-forms` when authoring the policy if public intake is intended.
Publish a form only with a confirmed admin change. Its URL is `/f/<form-id>`;
`GET /api/public/forms/<id>` returns only that published schema. Public POSTs
accept bounded validated field values and an idempotency UUID, rate-limited by
connection address. They cannot edit forms, accounts, roles, policies or code, and
cannot list submissions. They do not execute submitted HTML, SQL or instructions.
MCP/dashboard reads of records require account access.

## Public hosting / Linux

Use an HTTPS `publicOrigin`, configure `server.port`, `server.bind`,
`server.tlsCertificateFile` and `server.tlsKeyFile` in the private config. Private
keys must be operator-owned and mode 0600. HTTPS is enforced by the server; HTTP
may only bind to loopback, and non-loopback cleartext requests are denied. The
Host and Origin must match the policy. TLS certificates must be trusted by the
clients; this release does not provision domains/certificates or an identity
provider. TLS termination proxies need a separately reviewed integration; there
is no blanket trust of forwarded headers.

Keep public forms and owner/MCP administration permissions distinct. The process
liveness route `/healthz` does not assert that the full application/backend is
operational. Host-update acceptance additionally probes authenticated workspace
access, anonymous denial and selected published-form reads. Public intake rate
limits are process-local; multi-replica infrastructure needs its own shared rate,
session, queue and storage design before deployment. Do not interpret a one-host
package as an implemented distributed SaaS or automatic failover.

## Docker backup hosting option

Build using `docker build -t data-form:local .`. The base image is pinned to an
immutable digest. Publish/build a reviewed application image and use its exact
`repository@sha256:<digest>` as `DATA_FORM_IMAGE` in [Compose](../compose.yaml).
No registry image or public server is deployed by building this repository.

Initialize a persistent state directory, configure HTTPS port 8443/bind address
and container-relative certificate paths, supply TLS files, and grant UID 1000
access to the private data and keys. The container is non-root/read-only with
capabilities dropped; only state and temporary storage are writable. No Docker
socket is mounted into the public app. Host paths, data and certs remain outside
the image. Native Node deployment is also supported. Do not commit operator `.env`
files, real config, credentials or volumes. The provided Compose file uses strict JSON, a supported Compose/YAML subset.
Agent-managed updates accept this restricted syntax so indirect files and YAML
key/alias tricks cannot bypass the reviewed hash. Initialize `./state`, supply
`./tls`, and render/review fixed host paths before authorizing bind roots. It is a starting
point, not automatic provisioning or zero-downtime/failover acceptance.

For controlled host updates, use a **separate local stdio host-agent configuration**
with the same central module reference. The host-side target runtime config must
resolve the same workspace/accounts/policy using host-accessible paths; container
paths may require a separate operator-reviewed host view. The public `serve` command rejects host
executor configuration. See [host updates](HOST_UPDATES.md).

## Agent Reporting auth proposals

`draft_auth_proposal` is admin-only when a private outbox is configured. It accepts
summary, source proposal, requirements, full proposed files/code, tests, rollout
and rollback, and writes one bounded immutable draft JSON artifact. No supplied
code is executed and no privilege or approval is created. Detected credential
patterns are rejected; this is bounded hygiene, not proof that code contains no
secrets. The operator/facilitator must inspect drafts before sharing or publishing.

From the central Agent Reporting checkout, import a selected exact artifact:

```sh
python3 -m runtime.network_security import-proposal --outbox <private-outbox> --id <draft-id> --sha256 <returned-digest> --reporting-root <reporting-root>
```

Import writes inert intake JSON, retains asserted provenance, and marks it unapproved
and not run. It never writes proposed source paths, edits runtime auth or commits
code. Agent Reporting facilitation then links the canonical proposal and supplies
review/approval/implementation gates. A producer's actor ID is an assertion, not
server attestation of a human decision. Existing audience-review holds remain.

## Recovery and verification

Local workspace writes are atomic/fsynced with cross-process locks. After an
interrupted file lock, stop/reconcile actual processes and retained state before
operator recovery; no timer steals possibly live locks. Keep private backups and
an operator-tested restore procedure. Host updates preserve old image/config and
require backup evidence and compatible rollback; image rollback cannot undo an
incompatible database migration. Tests use synthetic state and mock GitHub/Docker
interfaces; production, real GitHub data, Linux host deployments, TLS/domain setup,
OAuth and audience reviews are separately evidenced, not implied by package CI.
