# Roadmap

## Verified components (scoped)

- Execution journal, supervisor, OpenCode V2 adapter, worktree/artifact primitives, and MCP contract tests (offline).
- Model/capability policy, follow-up, crash-recovery, and duplicate-suppression behavior (offline regression tests).
- Streamable HTTP MCP gateway with Bearer auth and bind restrictions (offline tests; live on the operator's tailnet-only setup).
- Dedicated OpenCode instance with Session API "ask" permission mode and local out-of-band approval round trip (operator's Mac).
- Job start/wait/result/follow-up/cancel and restart recovery exercised end to end on the operator's setup.

These are scoped results on one setup, not a universal deployment guarantee.

## Contribution opportunities

- Portable installation and configuration without implicit credentials.
- More independent security and interoperability tests across OpenCode versions.
- Portable CI, well-scoped observability, documentation, and usability improvements.
- Queueing/multi-job scheduling design that preserves the approval and idempotency invariants.
- Opt-in restart/autostart design with process ownership and recovery validation.

All live mutation/develop capabilities and automatic services require separate validation.
