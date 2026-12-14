# Public-export provenance

This repository uses a **new Git history**, not a clone of the private development history. It preserves source, tests, contracts, deployment examples, and selected design records (ADRs), but omits original review and execution logs, archived investigations, evidence records, and private runtime profiles.

Updates are exported selectively from the private repository: `src/`, `tests/`, `tools/`, `experiments/`, `docs/contracts/`, `docs/deploy/` examples, and individual ADRs. Private `docs/` evidence/coordinator/task records are never copied wholesale. Tests that depend on private evidence scripts are excluded rather than published with their fixtures.

The `tests/golden` regression corpus was sanitized: personal home paths and real session/turn/part/call identifiers were pseudonymized consistently, and fixture hashes were updated. Operator-specific hostnames, tailnet names, and addresses in code, tests, and examples are replaced with generic placeholders. The original logs remain private. Sanitized fixtures demonstrate only the asserted offline behavior.

No existing private Git repository or running Mac service was altered to create or update this public source snapshot.
