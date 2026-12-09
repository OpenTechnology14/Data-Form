# Capability and evidence boundary

| Area | Source implementation | Verification boundary |
| --- | --- | --- |
| Three read tools | Preserved library + runtime backend | SDK synthetic tests |
| Local storage, account credentials, form/record service | Implemented | Temporary filesystem, concurrency, denial/revocation/replay tests |
| HTTP/stdio MCP, browser sessions, public portal | Implemented | Real SDK and loopback HTTP/process fixtures; production OAuth/TLS not inferred |
| Per-user GitHub document store | Implemented | Mock API identity/permissions/private visibility/CAS/error tests; no real user repository changed |
| Shared AR-NETSEC-01 reference | Enforced digest/version/mandatory control validation | Tamper/required-control tests; central authoring/intake source in Agent Reporting |
| Full-code proposal outbox | Implemented inert draft artifacts | Private temporary intake tests; no code execution/approval |
| Docker packaging | Implemented source | Hosted container build/smoke job required; local Docker not available on build workstation |
| Per-host Docker update/recovery | Implemented bounded controller/driver + local stdio bridge | Injected Docker/backup/health fixtures; actual native daemon/update acceptance remains unrun |
| Full OpenTechApp feature catalogue, OAuth, SaaS signup, distributed scaling | Not implemented | Future reviewed increments |
| Audience/marketing cohorts and recording | Not run | Existing execution holds remain |

See [runtime](RUNTIME.md) and [implementation contract](IMPLEMENTATION.md). No
source/test claim here establishes an actual deployed account, public form URL,
managed Linux host, security certification or zero-downtime update.
