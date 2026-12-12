# Data Form

Data Form is an experimental open-source form/dashboard service and MCP runtime.
Apache-2.0. It uses the shared Agent Reporting network/security module contract.
The original OpenTechApp remains a separate reference application; full feature
parity is not claimed. Existing product alignment stays unchanged.

## Start a private local workspace

```sh
npm ci
npm run verify
node scripts/quickstart.mjs ./data-form-state
```

The operator gets a one-use local dashboard link. State stays private; accounts,
permissions and security remain enforced behind the OS-managed local identity.
No public listener, hosted account or real service is provisioned by this command.

See [runtime setup](docs/RUNTIME.md) for explicit initialization, MCP client
configuration, multi-user access, GitHub collaboration, HTTPS/public forms,
container packaging, backups and auth-proposal intake.

## Implemented interfaces

| Capability | Entry point |
| --- | --- |
| Bound item queries, project summary, activity | Original three read tools |
| Connection/security status, form discovery | `connection_status`, `list_forms`, workspace/security resources |
| Form/schema/publication and record changes | `preview_change` → exact confirmed `apply_change` |
| Public form portal and validated submissions | `/f/<id>` and bounded public API, only when enabled and published |
| Local or per-user GitHub workspace data | Atomic document CAS; [GitHub setup](docs/GITHUB.md) |
| Account credentials, sessions and revocation | Operator CLI; secure browser cookie/CSRF; HTTP bearer credentials |
| Full-code auth proposal drafts | Admin `draft_auth_proposal` → private inert outbox → Agent Reporting intake |
| Backup Linux/Docker host updates | Separate stdio host agent; [scope and gates](docs/HOST_UPDATES.md) |

MCP runs over actual stdio or authenticated stateless Streamable HTTP. Remote
OAuth/automatic ChatGPT registration, full OpenTechApp parity, public hosting
provisioning and automatic failover are not implemented. The public service
cannot be configured with the privileged host updater. No unrestricted shell,
installer or Docker daemon socket is exposed as a model tool.

The Dockerfile and Compose example are an optional deployment package. They do
not deploy a host or remove data/auth/backup/TLS requirements. The code and
synthetic package checks do not certify actual external services, production
security, native host updates or user/marketing reviews.

[Coverage](docs/COVERAGE.md) · [Implementation contract](docs/IMPLEMENTATION.md) ·
[Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Agent workflows

Ideas, bugs, decisions and proposals for this repository can follow the open-source [Agent Workflows](https://github.com/OpenTechnology14/AgentWorkflows) library: instruction packages for an agent skill, a Codex plugin and plain chat tools. The library has no server today; an MCP server for it is planned but not built, and nothing here calls it. The existing hand-off into Agent Reporting is the inert `draft_auth_proposal` outbox described in [runtime setup](docs/RUNTIME.md).
