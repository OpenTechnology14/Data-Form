# GitHub-backed workspace storage

`GitHubDocumentStore<T>` stores one validated JSON workspace document in one
configured repository, path and branch. GitHub remains the storage and
collaboration service. This adapter does not publish a portal, run GitHub Pages,
create accounts, perform OAuth login or implement Data Form's domain permissions.

A trusted host constructs the adapter from server-owned configuration and a
credential resolver. The selected GitHub login is mandatory. Each read/write
resolves the current credential, checks `/user` against that login, and checks
repository permissions. Reads require `permissions.pull`; writes additionally
require `permissions.push`. Use a user token or GitHub App **user access token**
with the necessary repository permissions. An installation token cannot substitute
for a user's identity: it fails the `/user` check. The host still must validate its
own current session, workspace membership, roles and permitted operation before
calling the store; repository access does not implement row-level permissions.

Workspace repositories must be **private by default**. Every repository
authorization check requires GitHub to report `private: true`. The public Data Form
source repository is separate from private workspace data. An operator intentionally
using public workspace data can set `allowPublicRepository: true` in trusted host
configuration; an MCP argument cannot select this exception. Unknown visibility
fails closed even with that opt-in. A later visibility change is checked on the
next operation. This is not an atomic guarantee against repository administrators
changing visibility during a request or publishing Git history: repository privacy
controls and responsible administration remain necessary.

```ts
import { GitHubDocumentStore } from '../src/storage/github.js';

const store = new GitHubDocumentStore({
  owner: config.owner,
  repo: config.repository,
  path: 'workspace/data.json',
  branch: 'main',
  expectedLogin: principal.githubLogin,
  token: () => credentialVault.resolveUserToken(principal.id),
  validate: input => workspaceSchema.parse(input),
});
```

This sketch requires host configuration, principal, vault and validation schema;
they are not supplied by the GitHub adapter. Create an adapter for the appropriate
principal/credential. Never accept tokens, repository selectors or file paths as
model-supplied authority. Keep credentials in the host credential store, never in
the workspace JSON or published browser bundle. Neither the code nor docs include
a usable token. The host must make its credential resolver bounded and protect its
credential storage.

## Revisions and concurrent changes

`read()` returns `{data, revision}` where `revision` is the file's Git blob SHA.
Missing files return `null` only after identity/repository access is verified and
rechecked following the missing-file response. Repository or identity denial
fails closed; it does not appear as an empty workspace.

`compareAndSwap(revision, data)` validates and serializes the document, then sends
the exact expected SHA to GitHub. An initial creation uses `null` and omits the SHA;
GitHub rejects an existing file rather than overwriting it. Conflict statuses
409/422 produce `StoreConflict`; there is no blind overwrite or automatic retry.
After a conflict, the domain service must reread and reconcile before attempting a
new approved change. It must retain its own operation/idempotency identity.

A lost response after a successful remote write can leave the outcome uncertain.
Inspect current revision and the domain operation record before retrying; this
adapter does not provide a distributed transaction with other services or erase
Git history. GitHub collaboration is versioned-file storage rather than a
high-throughput database. Revoked tokens and changed permissions are checked on
every operation and enforced again by GitHub's API.

## Bounds and errors

The production API origin is fixed to `https://api.github.com`. Alternate origins
are allowed only for an explicitly injected test transport on loopback. Redirects
are rejected, avoiding credential forwarding. Paths and branches are validated and
encoded; the adapter accesses only its configured file. Each request has a bounded
timeout (default 10 seconds), and response/document sizes are capped (default
workspace size 1 MiB). Metadata and error bodies cannot grow into unbounded logs.

`GitHubStoreError` intentionally omits upstream bodies, credentials, URLs and causes.
The host can provide safe status categories to users without exposing private data.
Permission checks add API requests; the host should bound its traffic and handle
GitHub rate limits without weakening authorization or caching away revocations.

The `fetch` injection is a trusted test seam, not an MCP tool or a production
network proxy. Unit tests intercept every request, including permission revocation,
SHA conflicts, failures, malformed content, timeout and redirect cases. These tests
do not establish live GitHub integration or hosted/public-form acceptance.

References: [GitHub contents API](https://docs.github.com/en/rest/repos/contents),
[GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app).

## Runnable setup

Initialize the local runtime first as described in [RUNTIME.md](RUNTIME.md). Then
connect the existing workspace using the trusted operator CLI:

```sh
node dist/cli.js github-connect --config ./state/config.json \
  --owner YOUR_ORG --repo YOUR_PRIVATE_WORKSPACE --branch main \
  --path workspace/data.json --github-login YOUR_LOGIN --github-token-file /secure/github-user-token
```

The token file must be private and owner-controlled. The command checks the actual
GitHub identity and repository access. An absent remote document requires explicit
`--initialize-remote`; copying existing local records also requires
`--copy-workspace`. It does not create a GitHub repository. Keep workspace data
private; `--allow-public-data-repository` is an explicit trusted operator exception.
Additional local accounts can be mapped with `account-create --github-login` and
`--github-token-file`; credentials remain separate from the workspace JSON.
Anonymous public intake into a GitHub workspace additionally needs an explicitly
configured dedicated `--public-writer-login` and `--public-writer-token-file` pair.
That writer must be authorized for the repository; it never grants anonymous read
access to private records. GitHub collaborator authorization is checked on every
operation alongside Data Form roles. Interactive GitHub OAuth is not implemented.
