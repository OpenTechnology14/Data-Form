# Contributor agent instructions

This is the public MCP-only adapter repository. Preserve Apache-2.0 notices.
Use a task branch and pull request. Never import private app code, production data,
private Git history, local filesystem paths or credentials. Backend interfaces are
injected and must fail closed. Run npm run verify before proposing changes.
Keep full-feature, transport and live-test claims accurate. Do not execute live
app/marketing reviews or recordings without explicit authorization.
