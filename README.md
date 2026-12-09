# Data Form

Data Form is an experimental, read-only TypeScript MCP adapter library for OpenTechApp. Apache-2.0.

This repository contains a usable MCP server factory and strict tool schemas.
It is **not** a complete OpenTechApp feature interface, hosted service, or a
ready-to-install ChatGPT connector. There is no CLI, listener, OAuth service or
production backend in this release. The private app remains separate.

## Current tools

| Tool | Purpose |
| --- | --- |
| `query_items` | Read filtered items in one authorized project; limit 1–100 |
| `get_project_summary` | Read summary for the bound project |
| `summarize_activity` | Read created/resolved activity for a valid date range |

Navigation, mutations, comments/files, dashboards, automation execution,
connections, administration and other app features are not implemented here.
The public adapter does not imply that its backend is deployed.

## Develop

Use Node.js 22 or later, npm, and Python 3 for public-content checks.

```sh
npm ci
npm run verify
npm audit --omit=dev
```

Tests use the actual MCP SDK with in-memory transports and synthetic data.
They do not establish production authentication, live app coverage or human reviews.

## Integrate in a trusted server

```ts
import { createProjectReadMcpServer } from './dist/index.js';

const server = createProjectReadMcpServer(
  async () => auth.resolveCurrentProjectSession(),
  {
    canReadProject: scope => access.checkCurrentProjectRead(scope),
    executeRead: (name, args, scope) => readers.executeScoped(name, args, scope),
  },
);
// Connect a transport only AFTER implementing and reviewing server-owned auth.
```

`auth`, `access` and `readers` above are interfaces your host must implement;
this is an integration sketch, not a supplied backend. Resolve identity from a
trusted authenticated session, never model arguments. Recheck current role,
organization and project access on every call. The data reader must independently
scope every query. An owning viewer must not inherit administrator access.
No credentials, privileged database clients or raw store APIs belong in clients.

Each server instance binds to its first accepted user/organization/project.
Use a new instance for another session; missing/revoked access fails closed.
Platform-wide widening is disabled. Backend failures return a redacted error.
MCP read-only annotations describe intent; the host is responsible for ensuring
that injected readers actually remain read-only and enforce authorization.

See [security](SECURITY.md), [coverage](docs/COVERAGE.md),
[deployment alignment and open questions](docs/ALIGNMENT.md), and
[contributing](CONTRIBUTING.md).
