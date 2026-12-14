# Architecture

Hina OpenCode Worker splits requests, durable state, execution, policy, approval, and result delivery.

1. **MCP HTTP gateway** (`mcp_http_gateway.py`): Streamable HTTP MCP relay with Bearer authentication (token from a `0600` file), bind restricted to loopback or Tailscale addresses, per-client tokens, and a tool allowlist. It forwards to the supervisor's stdio MCP proxy.
2. **Supervisor and SQLite journal** (`supervisor.py`, `store.py`): accepted jobs have stable identities and a persistent lifecycle independent of a single client connection. Idempotent `request_id`s prevent duplicate dispatch.
3. **Dedicated OpenCode instance** (`opencode_v2.py`): the worker starts and owns its own OpenCode server process and drives it through the Session API in "ask" permission mode. It never adopts an interactive OpenCode app/server.
4. **Out-of-band approval** (`local_approve.py`, `tools/hina-approve`): edit/shell permission requests pause the job as `waiting_approval` with a scope summary and hash. Only a local human decision resumes it. The remote MCP surface has no approve tool.
5. **Policy** (`automatic_policy.py`, `models.py`, `capabilities.py`): model allowlist with no silent fallback, `develop` profile only, bounded proposals in isolated worktrees/pool directories, acceptance kept separate from execution.
6. **Local bridge CLI** (`dots_bridge.py`, `tools/dots-worker`): a local client speaking the same MCP contract, for operators and local integrations.
7. **Experiments** (`experiments/m4`): manually supervised transport/guard harnesses from earlier milestones, kept as reference, not a one-command installer.

## Invariants

- A lost acknowledgement is ambiguous; reconcile, do not blindly repeat work.
- Neither an idle backend nor a final text fragment alone proves completion.
- An unknown model/capability never silently becomes an approved replacement.
- Network access never implies consent to command execution or filesystem mutation.
- Approval is local and explicit; it cannot be granted, widened, or replayed by the remote caller.
- Results are proposals until the operator accepts them; execution never auto-applies to the working tree.
- Local-only binding and secret isolation are required for live operation.

[Security model](SECURITY_MODEL.md) | [MCP contract](contracts/MCP.md) | [Roadmap](ROADMAP.md)
