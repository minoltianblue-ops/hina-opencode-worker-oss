# ADR-001: Muse용 MCP HTTP 게이트웨이 (Tailscale 변형)

- 상태: 승인됨 (설계 단계; 라이브 검증 전)
- 날짜: 2026-12-11 (KST)
- 결정자: 사용자 (Muse MCP-client 연결 설계 선택, 2026-12-11)
- 관련 문서: `~/workspace/your_files/Hina_OpenCode_Worker_Muse_MCP_Client_Design.md` (§5, §13),
  `docs/contracts/MCP.md` v0.3 (§1 전송과 인증),
  `docs/M4_OPERATIONS.md`, `docs/AUTO_POLICY_OPERATIONS.md`
- 구현: `src/hina_opencode_worker/mcp_http_gateway.py`,
  테스트 `tests/test_mcp_http_gateway.py`,
  설정 템플릿 `docs/deploy/mcp-http-gateway.example.json`

## 배경

Hina OpenCode Worker의 MCP 진입점은 stdio다. ChatGPT 커넥터는 Secure MCP
Tunnel(cokacremote)을 통해 `mcp_proxy.py`의 stdin/stdout에 붙는다
(`docs/contracts/MCP.md` §1).

Muse(히나)는 클라우드 VM에서 동작하며, 커스텀 MCP 클라이언트는
Streamable HTTP MCP over HTTPS(443)를 전제로 한다
(`custom-connector-setup`의 `mcp_client.py` 템플릿; Exa 전례). stdio 자식
프로세스를 VM에 상주시키는 방식은 Muse 실행 모델과 맞지 않는다.

사용자는 Tailscale 사용 중이며, Muse VM은 2026-12-11에 tailnet에 `muse`
기기(100.99.187.64)로 join했고 Mac mini(`mac-mini`, 100.100.100.100)에
TCP로 닿는 것이 확인됐다. 따라서 Muse 경로는 cokacremote 터널 대신
Tailscale을 쓴다.

## 결정 1: 바인딩 — loopback 대신 Tailscale 인터페이스

- 게이트웨이는 **Mac의 Tailscale IPv4 주소(100.64.0.0/10) 또는 127.0.0.1**
  에만 바인딩한다. `0.0.0.0`, `::`, LAN 주소, 공인 IP는 바인드 전에
  거부한다 (종료 코드 2). 바인드 뒤 `getsockname()`을 다시 확인하고,
  허용 범위를 벗어나면 즉시 종료한다 (종료 코드 3). 이 검사는
  `experiments/m4/a1/tunnel_endpoint.py`의 loopback 전용 검사와 같은
  패턴이다.
- 게이트웨이는 **443 포트에 직접 바인딩하지 않는 것을 기본값**으로 한다.
  1024 미만 포트 바인딩은 macOS에서 일반 사용자 권한으로 되지 않기
  때문이다. 기본 배치는 다음 둘 중 하나다.
  - (권장) 게이트웨이는 127.0.0.1 고포트(예: 8443)에 평문 HTTP로
    뜨고, Mac의 `tailscale serve --https=443`이 tailnet 443에서 TLS를
    종단해 게이트웨이로 전달한다. 이 경우 TLS 인증서는 Tailscale이
    관리하고, 게이트웨이에 인증서 파일을 둘 필요가 없다.
  - (대안) 게이트웨이가 직접 TLS를 종단한다. 인증서·키 파일 경로를
    설정에 넣고(`tailscale cert`로 발급한 MagicDNS 이름 인증서),
    443 바인딩에 필요한 권한은 운영자가 별도로 확보한다.
- 어느 쪽이든 게이트웨이가 직접 노출하는 것은 tailnet 내부뿐이다.
  공개 인터페이스 바인딩과 공개 포트 개방은 이 ADR의 범위가 아니다.

## 결정 2: Origin 검증

- 설정에 허용 Origin 목록을 둔다 (기본값: 빈 목록 = 허용 Origin 없음).
- `Origin` 헤더가 **있는** 요청은 목록에 정확히 일치할 때만 받는다.
  불일치하면 403으로 거부한다.
- `Origin` 헤더가 **없는** 요청은 받는다. 브라우저가 아닌 MCP
  클라이언트(Muse 커스텀 클라이언트 포함)는 Origin을 보내지 않기
  때문이다. 이 검사는 브라우저 경유 CSWSH 류의 오용을 막는 것이지,
  인증을 대신하는 것이 아니다. 인증은 결정 3이 담당한다.
- Origin 목록 변경은 설정 파일 변경이며, 게이트웨이 재시작이 필요하다.

## 결정 3: 인증 — Bearer 토큰 (별도 자격증명)

- 게이트웨이는 `Authorization: Bearer <token>` 하나만 인증 수단으로
  쓴다. 토큰이 없거나 틀리면 401로 거부하고, 자동 재시도는 하지 않는다.
- 토큰 값은 **어느 파일·로그·명령행·Git에도 넣지 않는다.** 토큰은
  0600 권한의 별도 파일에 두고, 그 파일 경로만 설정에 적는다.
  게이트웨이는 시작할 때 토큰 파일의 소유자(UID 일치)와 권한(0600),
  최소 길이(32자)를 검사하고, 어기면 시작을 거부한다.
- Muse 측은 토큰을 Muse Secure Vault/커넥터 자격증명
  (`custom.hina-opencode-worker`)에 등록하고, 클라이언트는 대체
  자격증명(surrogate)으로만 헤더에 넣는다.
- 터널 런타임 키(Keychain 관리), 이 HTTP Bearer 토큰, 워커 승인 키,
  OpenCode 인증은 서로 별개로 관리한다. 하나가 다른 하나의 대용이
  되지 않는다.
- 게이트웨이 로그에는 토큰·challenge·승인 키·원문 명령을 남기지
  않는다. 로그는 `artifacts.redact_text`로 가린 뒤 stderr(또는 0600
  로그 파일)에만 쓴다.

## 결정 4: 토큰 수명

- 토큰은 수동 발급·수동 교체다. 자동 발급·자동 갱신·자동 폐기는 없다.
- 교체 절차: 새 토큰 파일을 0600으로 만들고 → Muse 자격증명을 새
  토큰으로 갱신하고 → 게이트웨이를 재시작하고 → 구 토큰 파일을
  삭제한다. 교체 중 진행 중인 job의 멱등성 키(`request_id`)는 토큰과
  무관하게 유지되며, 교체가 job을 재실행하지 않는다.
- 토큰이 유출됐거나 의심스러우면 즉시 폐기한다: 토큰 파일을 삭제하고
  게이트웨이를 중지한 뒤, 새 토큰으로 다시 시작한다. 유출 토큰으로
  이미 들어온 요청이 있었는지는 supervisor 원장(requests/jobs)의
  `request_id`·시각으로 확인하고, 모르는 요청은 사용자에게 보고한다.
- 토큰 만료 개념은 두지 않는다. 만료가 필요해지면 이 ADR을 개정하고,
  만료·갱신 절차와 시험을 먼저 만든다.

## 결정 5: 게이트웨이는 중계만 한다 (상태 없음)

- 게이트웨이는 HTTP ↔ stdio JSON-RPC 변환만 한다. 도구 스키마,
  job 상태, 승인, 모델 선택, 원장은 전부 기존 워커가 가진다.
  게이트웨이는 도구 인자를 해석하지 않고, 결과를 다시 쓰지 않는다.
- HTTP POST 1건마다 `mcp_proxy.py` 자식 1개를 띄우고, 요청 1건을
  보내고 응답 1건을 받아 자식 stdin을 닫는다. 자식 종료가 job 취소가
  아니라는 계약(MCP.md §1, T15)은 그대로 유지된다.
- MCP 세션(`Mcp-Session-Id`)은 발급하지 않는다. 게이트웨이는
  무상태(stateless)이며, 상태는 supervisor/SQLite 원장에 있다.
  클라이언트가 세션 헤더를 보내도 무시한다.
- 요청 본문은 최대 256 KiB, 응답도 최대 256 KiB(워커 계약 §5와 동일).
  초과는 413 또는 명확한 오류로 거부하고, JSON을 중간에서 자르지
  않는다. 클라이언트 타임아웃은 45초이므로 게이트웨이의 요청
  타임아웃은 기본 40초로 둔다. 장기 job은 1회 호출에 묶지 않고
  `worker_wait` + `worker_status` 폴링으로 확인한다.

## 결정 6: 워커 본체는 건드리지 않는다

- `supervisor.py`, `mcp_proxy.py`, 계약(`mcp-tools.json`), 원장 스키마,
  정책(bounded-proposal-v1)은 변경하지 않는다. 게이트웨이는 새 파일
  1개(`mcp_http_gateway.py`) + 테스트 + 설정 템플릿 + 이 ADR로만
  이뤄진다.
- 도구 스키마는 `docs/contracts/mcp-tools.json`에서 그대로 가져온다.
  게이트웨이에 스키마를 새로 적지 않는다.
- 이 ADR이 다루지 않는 것: Codex 어댑터 추가, LaunchAgent 영구 등록,
  승인 채널 live 검증, 공개 노출. 각각 별도 승인 사항이다.

## 대안 검토 (채택하지 않음)

- VM 측 터널 클라이언트 + stdio 프록시 상주: Muse `exec`는 데몬이
  아니어서 터널·자식 프로세스 수명을 보장할 수 없다.
- 파일/큐 인계: 실시간 상태 조회와 승인·멱등성을 파일로 흉내 내야
  해서 폴백으로만 둔다.
- cokacremote 터널 유지: 동작은 하지만 사용자가 Tailscale 사용 중
  이고, Muse 경로는 tailnet 직접 도달이 더 단순하다. ChatGPT용
  cokacremote 경로는 그대로 둔다.

## 검증 (라이브 전)

- `python3 -m py_compile` (게이트웨이, 테스트, Muse 클라이언트)
- `tests/test_mcp_http_gateway.py` 오프라인 단위 테스트 (바인드 검증,
  Bearer/Origin 검사, 설정 검증, loopback HTTP 왕복 — 가짜 프록시
  세션 사용, supervisor·네트워크 불필요)
- 계약 정적검사: `mcp-tools.json` 파싱 + 8개 도구 이름이
  `mcp_proxy.TOOL_NAMES`와 일치하는지 확인
- 라이브 검증은 Mac 운영자가 runbook대로 수행한다
  (`Hina_OpenCode_Worker_Gateway_Runbook.md` 참조).

## 결과

- Muse는 `https://<Mac의 tailnet 주소 또는 MagicDNS 이름>/mcp` 로
  Streamable HTTP MCP를 부를 수 있게 된다 (최종 호스트명은 runbook
  에서 확정).
- 워커의 승인·원장·worktree 격리·멱등성 설계는 그대로 재사용된다.
- 게이트웨이는 tailnet 내부 + Bearer 토큰 + Origin 목록으로만
  보호되며, 공개 노출은 없다.

## 개정 2026-12-11: R1 검수 반영

독립 검수 R1(FAIL)을 반영해 게이트웨이의 외부 동작이 다음과 같이
바뀌었다. 기존 결정(1~6)의 문면은 바꾸지 않는다.

- 모든 HTTP 응답에 `Connection: close`를 붙이고 커넥션을 닫는다.
  keep-alive를 쓰지 않으므로 읽지 않은 본문이 다음 요청으로 파싱되지
  않는다.
- 핸들러 소켓 타임아웃은 15초로 고정한다. 느리거나 유휴한 클라이언트가
  스레드를 계속 붙잡지 못한다.
- `max_concurrent_requests`(정수 1~16, 기본 4)를 추가한다. 인증된
  POST가 이 수를 넘으면 자식 프로세스를 띄우지 않고 503,
  `Retry-After: 1`, `{"error": "busy"}`로 답한다.
- 프록시 실패 응답을 구분한다: 타임아웃은 504
  `{"error": "upstream timeout"}`, 응답 초과는 502
  `{"error": "upstream response too large"}`, 자식 종료·비정상 JSON은
  502 `{"error": "upstream failed"}`.
- `/mcp`는 POST만 받는다. GET·HEAD·PUT·DELETE·PATCH·OPTIONS는
  `Allow: POST`와 함께 405이고, 알 수 없는 경로·`/mcp/`·쿼리 문자열이
  붙은 `/mcp`는 404다. `Content-Length`가 없으면 411, 숫자가 아니거나
  중복이면 400, 256 KiB 초과면 413, `Transfer-Encoding`은 400이다.
- Bearer 토큰은 ASCII여야 하고 공백 문자를 포함할 수 없다. 길이 32자
  이상, 현재 UID 소유·단일 링크·0600 파일이어야 한다(로그 파일은
  0600·현재 UID 소유 정규 파일).
- 요청 하나에 데드라인 하나(기본 40초)를 적용하고, 초과·초과 크기·
  비정상 종료 시 자식을 즉시 kill/reap한다. 응답 본문 상한은
  262144바이트이며 자르지 않는다.
- 바인드 후 `getsockname()` 재확인이 실패하면 리스닝 소켓을 닫고 종료
  코드 3(`E_NOT_LOOPBACK`)으로 끝난다.

## 개정 2026-12-11 (2): 서버 측 도구 허용 목록

결정 5("게이트웨이는 도구 인자를 해석하지 않는다")에 대해 다음의 좁은
예외를 둔다. 기존 결정의 문면은 바꾸지 않는다.

- 게이트웨이는 인증 뒤 JSON-RPC `method`를 읽고, `method`가 정확히
  `tools/call`일 때만 문자열 `params.name`을 읽는다. 그 밖의 요청 부분은
  읽거나 바꾸지 않고, 응답도 다시 쓰지 않는다. `tools/call`이 아닌
  메서드는 오늘과 똑같이 중계한다.
- `allowed_tools`는 필수 설정 키다. 문자열의 JSON 목록이어야 하며,
  중복·비문자열·`tools` 파일에 없는 이름은 설정 오류로 거부한다. 이름은
  게이트웨이에 하드코딩하지 않고 `tools` 파일에서 읽는다. 빈 목록은
  유효하며 모든 도구 호출을 거부한다.
- 허용되지 않은 도구 호출은 자식을 띄우지 않고 HTTP 200에 JSON-RPC
  오류 `{"code": -32001, "message": "tool not allowed by gateway policy"}`로
  답한다. `params`/`name` 모양이 틀리면 같은 코드에 메시지
  `invalid tools/call`로 답한다. 응답에 도구 이름을 되돌려 주지 않는다.
- `tools/list` 응답은 거르거나 고치지 않는다. 클라이언트는 여전히 여덟
  도구를 모두 본다. JSON 배열(배치) 본문은 400
  `{"error": "batch requests are not supported"}`로 거부한다.
- 초기 운영 값은 읽기 전용 세 도구(`worker_catalog`, `worker_status`,
  `worker_result`)다. OpenCode v2.5.1 어댑터의 job 계약을 다시 검증할
  때까지 이 값을 유지한다.
