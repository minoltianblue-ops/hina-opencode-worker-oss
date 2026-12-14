# Hina OpenCode Worker

**A persistent, approval-aware MCP bridge between a remote AI client and a local OpenCode instance, designed for macOS.**

Hina OpenCode Worker separates a client connection's lifetime from an authorized local task's lifetime. A local supervisor, SQLite journal, MCP gateway, and OpenCode adapter retain progress and results when a client disconnects, and consequential actions (file edits, shell commands) require approval on the local machine — never from the remote caller.

**Status: experimental.** The current design has been exercised end to end on the operator's own Mac setup (job start, out-of-band approval round trip, follow-up, cancel, restart recovery). It is **not** a general-purpose remote shell, a consumer installer, or a production-ready service. There is no one-command setup; live operation requires your own OpenCode instance, model configuration, and network boundary.

## Why this exists

Most MCP bridges to coding agents assume a trusted local client and expose the agent's full tool surface. This worker assumes the opposite: the caller may be a remote, cloud-hosted assistant, so the local side keeps policy control.

- **No approve tool for the remote caller.** Edit/shell permission requests pause the job in `waiting_approval`; a human approves or rejects locally with `tools/hina-approve`. Approval cannot be granted over MCP.
- **Model allowlist, no silent fallback.** Jobs name an explicit model from an operator-approved list. Unknown or unavailable models fail; they are never silently replaced.
- **Gate before launch.** `worker_catalog` reports a contract gate (`PASS`/`BLOCKED`), engine version/fingerprint, profiles, and capabilities. When the gate is blocked, job tools refuse.
- **Durable jobs.** Idempotent `request_id`s, persistent job/attempt state in SQLite, result snapshots with hashes, and reconciliation instead of blind retries after disconnects.
- **Bounded proposals.** Work happens in an isolated worktree/pool directory; results land as proposals with `acceptance: pending` until the operator accepts them. Nothing is auto-applied to your working tree.

## Architecture

```text
Remote MCP client (e.g. a cloud assistant)
        |
        |  Streamable HTTP MCP + Bearer token
        |  (operator network boundary, e.g. Tailscale-only)
        v
MCP HTTP gateway  (loopback or Tailscale bind only, tool allowlist)
        |
        v
Supervisor + SQLite journal/artifacts
        |
        v
Dedicated OpenCode instance (own server process, Session API,
"ask" permission mode)  ->  operator-configured provider/model

Local human  -- tools/hina-approve -->  approval decisions (out of band)
Local CLI    -- tools/dots-worker  -->  same MCP gateway (local bridge)
```

Components:

| Component | Role |
|---|---|
| `mcp_http_gateway.py` | Streamable HTTP MCP relay; Bearer auth from a 0600 token file, bind restricted to loopback/Tailscale, per-client tokens, tool allowlist |
| `mcp_proxy.py` | stdio MCP proxy in front of the supervisor |
| `supervisor.py` / `store.py` | Job lifecycle, SQLite journal, idempotency, recovery |
| `opencode_v2.py` | Adapter to a dedicated OpenCode V2 server (Session API) |
| `local_approve.py` (`tools/hina-approve`) | Local out-of-band approval CLI |
| `dots_bridge.py` (`tools/dots-worker`) | Local bridge CLI speaking the same MCP contract |
| `automatic_policy.py`, `models.py`, `capabilities.py` | Model/capability policy, bounded-proposal enforcement |

Design records: [ADR-001 MCP HTTP gateway](docs/adr/ADR-001-muse-mcp-http-gateway.md), [ADR-004 dedicated OpenCode instance](docs/adr/ADR-004-dedicated-opencode-instance.md), [ADR-005 local out-of-band approval](docs/adr/ADR-005-mac-oob-local-approval-and-session-api.md). See also [Architecture](docs/ARCHITECTURE.md), [Security model](docs/SECURITY_MODEL.md), [MCP contract](docs/contracts/MCP.md).

## MCP tools

| Tool | Purpose |
|---|---|
| `worker_catalog` | Gate state, approved models, profiles, capabilities; no inference |
| `worker_start` | Start a job (`develop` profile; explicit model; idempotent `request_id`) |
| `worker_wait` | Wait for state change; surfaces `waiting_approval` with approval metadata |
| `worker_status` | List/inspect jobs |
| `worker_result` | Read confirmed result sections (summary, changes, hashes) |
| `worker_followup` | Continue a job with a new attempt |
| `worker_cancel` | Cancel a job |

There is deliberately **no `worker_approve` tool** on the remote surface. When a job reaches `waiting_approval`, the caller reports `job_id`, `approval_id`, `action`, `scope_summary`, and `expires_at` to the human, who decides locally. Approvals expire; an expired approval is not a failure of the job contract, it just needs a fresh attempt.

## Approval model

OpenCode runs with its Session API in "ask" permission mode. When the agent wants to edit a file or run a shell command, the worker records a pending approval with a scope summary and hash, and pauses. `tools/hina-approve` on the Mac lists and decides these locally. The remote caller can observe that approval is pending, but cannot grant it, widen its scope, or replay it.

## Offline quickstart (no credentials required)

Python **3.12+**; no mandatory third-party runtime packages.

```sh
git clone https://github.com/minoltianblue-ops/hina-opencode-worker-oss.git
cd hina-opencode-worker-oss
python3 -m venv .venv
source .venv/bin/activate
PYTHONPATH=src python -m unittest discover -s tests -q
python -m compileall -q src tests experiments tools
```

Optional contract checks:

```sh
python -m pip install -r requirements-dev.txt
python docs/contracts/validate_spec.py
```

The offline tests use fake backends and sanitized fixtures: no OpenCode account, tunnel, API key, or real permission changes are required. Passing them proves the offline contract behavior, not that a live deployment on your machine is secure.

## Live operation boundaries

- Keep the gateway bound to loopback or a Tailscale address; never publish it to the public internet. The gateway refuses other bind hosts.
- Bearer tokens live in operator-owned `0600` files; only paths are configured. Never commit tokens, runtime databases, or raw logs.
- Run a **dedicated** OpenCode instance for the worker; do not share or reconfigure an interactive OpenCode app/server you also use by hand.
- One job runs at a time; there is no queue. A second start gets a busy response — check status instead of retrying blindly.
- The OpenCode binary is version- and fingerprint-pinned (v2.5.1) as a contract gate; a different build will report gate BLOCKED until re-verified and re-pinned. This is deliberate, and currently the main portability limit.
- macOS is the tested platform (LaunchAgent-based supervision in the operator setup). Other platforms are untested.

## Privacy and safety

This public repository has a clean Git history separate from the private development history. Fixtures are redacted/pseudonymized (personal paths and session identifiers replaced, hashes updated); operational logs and evidence records are not distributed. See [SECURITY.md](SECURITY.md) and [Export notes](docs/PUBLIC_EXPORT.md).

## Contributing

Pull requests, issues, reproducible regressions, documentation, and security review are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Roadmap](docs/ROADMAP.md). Please keep the core invariants: no remote approval, no silent model fallback, no duplicate dispatch on retry.

**License:** [MIT](LICENSE), © 2026 minoltianblue-ops.

Independent community project; not affiliated with or endorsed by Anthropic, OpenAI, or the OpenCode maintainers. Product names are used only to describe interoperability.

---

**한국어:** Hina OpenCode Worker는 원격 AI 클라이언트와 로컬 OpenCode 사이의 승인 기반 MCP 브리지입니다. 작업 상태와 결과를 SQLite 저널에 영속시켜 연결이 끊겨도 이어받을 수 있고, 파일 편집·셸 실행 같은 consequential한 행동은 원격 호출자가 아니라 로컬 사용자가 `hina-approve`로 직접 승인합니다. 모델 허용 목록과 무음 폴백 금지, 격리된 작업 공간과 제안-수락 분리가 핵심이며, 아직 실험 단계로 소비자용 설치 프로그램은 아닙니다.
