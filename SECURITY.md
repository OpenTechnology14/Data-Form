# Security

Do not put credentials, real user data, private app source or internal reports in
issues or pull requests. Use the repository Security tab's private vulnerability
reporting when enabled. If unavailable, request a private contact without posting
exploit details or secrets publicly.

This package injects trusted authentication/authorization/data readers. It does
not authenticate an external MCP client or implement production OAuth. A host
must enforce transport auth, origin protections, session lifecycle, tenant/role
checks, output limits, timeout/rate limits and logging redaction. Treat returned
application text as untrusted data. Do not connect this experimental adapter to
production data until the host integration is reviewed and tested.

No write tools are exposed. Future writes need preview/confirmation, idempotency,
audit and reversal contracts before release.
