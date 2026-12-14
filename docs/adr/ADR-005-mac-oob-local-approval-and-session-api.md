# ADR-005: Mac 대역 외(Out-of-Band) 로컬 승인 채널 및 전용 OpenCode v2.5.1 Session API 권한 폴링

- 상태: 제안 및 구현 착수 (2026-12-13, 사용자 방향 확정: 풀 승인 워크플로 + Mac 대역 외 로컬 승인)
- 관련 문서: `docs/contracts/MCP.md` (§7·§8), `docs/adr/ADR-004-dedicated-opencode-instance.md`, `docs/evidence/m0/v2.5.1-permission-20261213/README.md`, `docs/tasks/APPROVAL-CHANNEL-HANDOFF.md`

## 배경

1. MVP-6C까지 운영 중인 `bounded-proposal-v1` 모드는 세션 권한을 `[{"action":"*","resource":"*","effect":"deny"}]`로 잠가 무인 제한 편집에는 안전하지만, OpenCode가 파일 읽기·검색·테스트 실행 등 도구를 호출하고 사람의 승인을 기다리는(`waiting_approval`) 풀 워크플로에는 도달할 수 없다.
2. 기존 `MCP.md §7`의 MCP 경로 `worker_approve`는 `approval_channel_verified=True`일 때 `worker_status` 응답에 HMAC `challenge`를 실어 클라이언트로 보낸다. 그러나 원격 AI 에이전트(Muse)가 `worker_status`와 `worker_approve`를 같은 채널에서 호출하면, 프롬프트 인젝션이나 에이전트 오작동 시 **자가 승인(self-approval)** 을 암호학적으로 막을 수 없다(`APPROVAL-CHANNEL-HANDOFF.md`).
3. 기존 비-proposal `LiveBackend` 경로(`_LiveStream`)는 전용 서버(`127.0.0.1:48374`) 세션에 붙지 않고 별도 `opencode run` 서브프로세스를 띄우며 `LiveBackend.wait()`가 `on_permission` 콜백을 호출하지 않았다.

## 결정

1. **승인 채널의 암호학적 분리 — Mac 대역 외(Out-of-Band) 로컬 승인 (`client="local_admin"`)**
   - MCP 경로(`client="mcp_proxy"`, `mcp_http_gateway`)에서는 `approval_channel_verified=False`와 게이트웨이 `worker_approve` 차단(`-32001`)을 **영구 유지**한다.
   - 따라서 Muse는 `worker_status`/`worker_wait`로 `state="waiting_approval"` 및 `pending_approvals`의 `approval_id`·`attempt_id`·`action`·`scope_summary`·`scope_sha256`·`expires_at`만 읽을 수 있고, `challenge`는 항상 `null`(`channel_status="unavailable"`)이다.
   - Mac 로컬 사용자만 접근 가능한 `supervisor.sock`(0600, 커널 peer-UID 검증)에 `client="local_admin"` 네임스페이스(`local_admin.pending`, `local_admin.decide`, `local_admin.renew`)를 추가하고, 로컬 CLI(`src/hina_opencode_worker/local_approve.py`, `tools/hina-approve`)로 사람이 직접 승인/거절한다.
   - `local_admin.pending`은 raw HMAC `challenge`를 전송하지 않으며, `local_admin.decide`는 사람이 확인한 `expected_scope_sha256`이 DB 및 실시간 OpenCode pending permission과 정확히 일치할 때만 supervisor 내부 메모리에서 `keys/approval.key`로 HMAC을 계산해 기존 `validate_and_reply`·`_approval_lock`·`pending -> sent`·`once`/`reject` 전용(`always` 금지)·`decision_origin='local_admin'`·deny 시 안전 중지(`_deny_safe_stop`) 경로를 그대로 수행한다.
   - `local_approval_enabled`는 `SupervisorConfig`에서 기본 `False`이며 명시적 옵트인(`--local-approval`)으로만 켠다.
   - `mcp_proxy.py`와 `mcp_http_gateway.py`는 `client="mcp_proxy"`를 고정하므로 원격 요청은 어떤 경로로도 `local_admin`에 도달할 수 없다.

2. **전용 OpenCode v2.5.1 Session API 기반 도구 실행 + 실시간 권한 폴링 (`session_api_permissions`)**
   - `session_api_permissions`의 기본 `ask` 모드에서는 카탈로그에 `profile="develop"`만 표시하고(`inspect=false`), 최초 실행과 후속 실행 모두 격리된 작업 트리에서만 허용한다.
   - `LiveBackend`에 옵트인 `session_api_permissions=True` 모드를 추가한다(기본 `False` 유지로 기존 `_LiveStream` 단위 테스트 100% 보존).
   - 세션 생성 시 전용 서버(`127.0.0.1:48374`)에 `location={"directory": cwd}`, 명시 모델, `permissions=[{"action":"*","resource":"*","effect":"ask"}]`를 전달하고 `GET /api/session/{sid}` readback으로 정확 일치를 검증한 뒤에만 1회 `POST /prompt`를 보낸다.
   - `LiveBackend.wait()`는 매 슬라이스마다 `GET /api/session/{sid}/permission`을 폴링해 새 `Permission.Request`가 나타나면 `on_permission(pr)`를 호출해 즉시 `waiting_approval`에 주차하고, `time.idle`과 빈 `/permission` 목록이 모두 확인될 때만 완료로 판정한다.
   - `bounded-proposal-v1`과 달리 도구 호출 파트가 포함된 assistant 메시지를 허용하되, 모든 assistant 메시지의 모델 일치(`selected`)와 정상 완료(`outcome == "succeeded"`)는 계속 검증한다.

3. **고정 계약·기본값 보존**
   - `docs/contracts/mcp-tools.json`, `schema.sql`, `states.json`은 변경하지 않는다.
   - `mvp4_materialize.py` 기본값은 여전히 `bounded-proposal-v1` · `BLOCKED` · 읽기 전용 3종 · `local_approval=false`로 유지한다. `--automatic-policy none`은 `--gate PASS`와 함께만 허용하고, `--local-approval true`일 때는 게이트웨이 `allowed_tools`에 `worker_approve`를 넣는 구성을 거절한다.

## 결과 및 위험 경계

- **장점**: Muse가 탈취되거나 프롬프트 인젝션을 당해도 자가 승인이 암호학적으로 불가능하다. 동시에 OpenCode v2.5.1의 전체 도구·테스트 기능을 격리 워크트리에서 모든 액션 기본-`ask`로 안전하게 실행할 수 있다.
- **남은 한계**:
  - Mac 로컬의 동일 UID 프로세스는 같은 OS 신뢰 경계 안에 있다(`APPROVAL-CHANNEL-HANDOFF.md` 동일).
  - `local_admin.renew`는 실행 중인 `waiting_approval` 러너가 살아 있는 동안의 명시 갱신으로 제한한다(만료 후 `needs_attention`으로 러너가 종료된 세션의 재부착은 별도 범위).
  - OpenCode v2.5.1의 실제 모델 도구 호출 + `ask` 정지 동작은 코드 검토(R17) 이후 별도 승인 게이트(G7)에서 격리 합성 trial로 실증한 뒤 운영 적용(G8) 여부를 결정한다.
