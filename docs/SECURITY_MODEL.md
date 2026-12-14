# Security model

Client messages are inputs, not direct OS authorization. The supervisor, explicit local approval decisions, per-job capability policy, execution journal, and local file-access boundary control actions.

## Trust boundaries

- The remote MCP caller is **untrusted for authorization**. It may request work and observe state, but it cannot approve edits/shell commands, change the model allowlist, or widen a job's scope.
- Transport (including a private network such as Tailscale) carries messages; it does not grant permissions. Bearer tokens authenticate a client; they do not authorize mutations by themselves.
- The gateway binds only to loopback or Tailscale addresses and refuses other hosts. Tokens live in `0600` files; only paths are configured.
- The worker acts only within recorded model, workspace, and capability limits, in an isolated worktree/pool directory. Results remain proposals until the operator accepts them.
- Approvals are recorded with scope summaries and hashes, expire, and are decided locally via `tools/hina-approve`.
- Results remain available after reconnection without creating duplicate dispatch.
- Local credentials and original backend sessions are never test fixtures for public release.

## Release limitation

This is an experimental, macOS-centric implementation exercised on the operator's own setup. General unattended execution, public-endpoint deployment, a consumer installer, and non-macOS platforms are not claimed.
