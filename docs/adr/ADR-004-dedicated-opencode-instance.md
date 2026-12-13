# ADR-004: 워커 전용 OpenCode 인스턴스 — "이 머신에 OpenCode 런타임 하나" 전제 폐기

- 상태: 승인됨 (사용자 결정 2026-12-11 KST "완전 폐기"); 구현·검수 전
- 날짜: 2026-12-11 (KST)
- 대체: ADR-003(가드 포트 스코프 축소)을 대체한다. ADR-002의 핀 값과 `autoupdate: false`는 유지한다.
- 근거: `docs/evidence/muse-link/mvp0-dedicated-instance.md` (2026-12-11 실측)
- 범위: Muse–OpenCode 연결만. ChatGPT 경로는 복원하지 않는다.

## 배경

기존 설계는 OpenCode를 "운영자 소유의 이미 떠 있는 프로세스"로 보고, 49374에 떠 있는
`opencode serve --service`를 찾아 정체(경로·argv·해시)를 검증한 뒤 붙었다. 직접 띄우지 않았다.
이 방식은 머신에 OpenCode 서버가 하나일 때만 성립한다. 2026-12-11 현재 이 Mac에는
Desktop 번들 서비스(49374)와 에이전트별 `--stdio` 서버 여러 개가 상주한다. 그 결과
의존성 검증이 Desktop 번들을 거절하고(0-1 FAIL), 런처 가드는 `--stdio` 서버 때문에 상시 거절했다(exit 78).

## 결정

1. **워커가 전용 OpenCode 서버를 직접 띄우고 소유한다.**
   명령: `<핀된 바이너리> serve --hostname 127.0.0.1 --port 48374`.
   49374와 그 소유자(Desktop, 공유 서비스)는 보지도 건드리지도 않는다. `pgrep`은 쓰지 않는다.
2. **포트는 48374로 고정한다.** macOS 임시 포트 범위(49152–65535) 밖이라 `--port 0` 서버와 겹치지 않는다.
3. **비밀번호는 워커 소유 파일에서 온다.** `ROOT/keys/opencode-server-password`
   (0600, 소유자 일치, 단일 링크, 32자 이상). 공유 `service.json`의 비밀번호를 쓰지 않는다.
   서버에는 `OPENCODE_SERVER_PASSWORD`로, 워커 자식에는 `OPENCODE_PASSWORD`로 환경변수로만 전달한다.
   argv·로그·Git에 넣지 않는다. **`OPENCODE_SERVER_PASSWORD` 없이 서버를 띄우지 않는다**
   (서버가 비밀번호를 만들어 로그에 평문으로 찍는 것이 실측됐다).
4. **체인은 LaunchAgent 하나다.** shim(`stack-order.sh`)이 순서대로 세 자식을 띄우고 감시한다.
   ① 전용 OpenCode 서버 → ② supervisor wrapper → ③ MCP HTTP 게이트웨이(127.0.0.1:8898).
   별도 의존성 LaunchAgent(`com.hina.opencode.dependency`, `opencode-service.py`)는 폐지한다.
5. **ChatGPT 경로 구성요소를 체인에서 뺀다.** 8899 endpoint(`tunnel_endpoint.py`)와
   터널 가드(`tunnel_guard.py`, `guard-spec.json`)는 띄우지 않는다. 파일은 저장소에 남긴다.
6. **소유 범위 규칙.** shim은 자기가 `$!`로 얻은 직계 자식에게만 SIGTERM을 보낸다.
   pidfile에서 읽은 PID나 다른 OpenCode 프로세스에는 신호를 보내지 않는다.
   "OpenCode를 절대 시작하지 않는다"는 옛 규칙은 "내 것이 아닌 OpenCode를 건드리지 않는다"로 바뀐다.
7. **유지되는 것.** 바이너리 SHA-256 핀(실행 직전 디스크 해시 확인), loopback 전용 리스너 확인,
   0700 런타임 디렉터리·0600 상태 파일 검사, 살아 있는 기록 PID 중복 거절, 자식 하나라도 죽으면
   체인 전체 중지(exit 70), 운영자 중지는 exit 0, 거절은 exit 78.
8. **워커 본체는 바꾸지 않는다.** supervisor, 어댑터(`--server-url` 인자), 계약, 원장, 정책은 그대로다.

## 결과

- Desktop을 켜든 끄든, 다른 에이전트가 `--stdio` 서버를 몇 개 띄우든 워커 기동과 무관해진다.
- B-2 절차(Desktop을 끄고 49374 되찾기), pgrep 가드, "Desktop이 설치형 서비스에 붙는가" 가설이 필요 없어진다.
- 워커가 OpenCode 서버의 기동·종료·크래시 처리를 책임진다. 서버가 죽으면 체인이 내려가고 launchd가 다시 띄운다.
  실행 중이던 job은 기존 규칙대로 `needs_attention`으로 관측되며 자동 재디스패치하지 않는다.
- 세션 저장소는 다른 OpenCode 서버와 공유된다(실측). 워커 세션이 Desktop에 보일 수 있다.
- 상주 프로세스가 하나 늘어난다.

## 남은 검증

- launchd(Aqua) 컨텍스트에서의 기동·종료 — 배포 전 일회용 라벨로 확인한다.
- 전용 인스턴스에서의 세션 생성·프롬프트·idle 계약과 모델 호출 — runbook 0-4 체크리스트.

## 대안 검토 (채택하지 않음)

- 좁은 폐기(ADR-003: `--stdio`만 가드에서 제외, 49374 유지) — Desktop이 먼저 뜨거나 업데이트되면 다시 막힌다.
- Desktop 번들 서비스에 핀 맞추기 — 번들 버전 디렉터리가 바뀔 때마다 핀이 깨진다.
- 의존성 LaunchAgent를 따로 유지 — 남의 프로세스를 식별하는 검증이 다시 필요해진다. 직계 자식으로 두면 소유 확인이 PID 비교로 끝난다.
