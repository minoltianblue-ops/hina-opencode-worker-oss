# 워커 전용 OpenCode 체인 (ADR-004)

이 문서는 배포 초안이다. 설치 전에 materialize한 shim·plist와 핀 값을 독립
검수한다. 실측 근거는 `docs/evidence/muse-link/mvp0-dedicated-instance.md`,
결정은 `docs/adr/ADR-004-dedicated-opencode-instance.md`에 있다.

## 무엇을 띄우는가

LaunchAgent `com.hina.opencode.worker.supervisor` 하나가 `/bin/sh` shim
(`stack-order.sh`)을 실행하고, shim이 자식 셋을 순서대로 띄워 감시한다.
내려갈 때는 역순이다.

1. **전용 OpenCode 서버** — `opencode-dedicated.py`가 핀된 바이너리를
   `serve --hostname 127.0.0.1 --port 48374`로 exec한다. 런처가 비밀번호 파일·
   바이너리 해시·포트 비어 있음·전용 lock을 검사하고, shim은 리스너 PID가
   자기 자식인지, argv·UID·mapped 실행 파일·디스크 해시가 맞는지 확인한다.
2. **supervisor wrapper** — `supervise_run.py`가 `live_entry.py` 자식을 관리한다.
   wrapper와 그 자식은 비밀번호를 환경변수 `OPENCODE_PASSWORD`로만 받는다.
3. **MCP HTTP 게이트웨이** — `hina_opencode_worker.mcp_http_gateway`가
   `127.0.0.1:8898`에서 뜨고 `/healthz`가 200 `{"status": "ok"}`일 때 준비 완료다.

자식 하나라도 죽으면 체인 전체를 내린다. 셋 다 지금 invocation이 `$!`로 얻은
직계 자식이며, shim은 그 자식에게만 SIGTERM을 보낸다.

## 파일 위치

- 런타임 루트(0700): `~/Library/Application Support/HinaOpenCodeWorker`
- 런처(설치본): `$ROOT/launchd/opencode-dedicated.py`
- lock: `$ROOT/launchd/opencode-dedicated.lock`
- pid: `$ROOT/run/opencode.pid`, `wrapper.pid`, `gateway.pid`
- 로그(0600): `$ROOT/logs/opencode-dedicated.{out,err}.log`,
  `wrapper.{out,err}.log`, `mcp-http-gateway.{out,err}.log`
- shim: `$ROOT/launchd/stack-order.sh`, plist: `~/Library/LaunchAgents/`
- 릴리스 기록: `$ROOT/run/active-release.json` (`release_dir` 하나만 필요)
- 게이트웨이 config: `--config`로 넘기는 0600 JSON (경로만, 비밀 없음)

## pidfile 의미

`run/opencode.pid`·`wrapper.pid`·`gateway.pid`는 각 자식의 PID만 담는다.

- 자식 종료가 확인되면 그 pidfile을 지운다. 단, 파일 내용이 아직 그 PID와
  같을 때만 지운다. 내용이 바뀌었거나 읽을 수 없으면 증거로 남긴다.
- TERM 유예 안에 죽지 않았거나 소유를 확인하지 못한 자식은 pidfile을 남긴다.
- 시작할 때 기록된 PID가 살아 있어도, 같은 UID에 그 체인 프로세스의 정확한
  명령(전용 서버·wrapper run·게이트웨이)일 때만 중복으로 보고 exit 78로
  거절한다. 그 프로세스에는 신호를 보내지 않는다.
- 살아 있지만 체인 프로세스가 아니면(재부팅·PID 재사용) 한 줄
  `stale pidfile <name> (pid <n> is not a chain process); ignoring`을 남기고
  무시한다. 그 프로세스는 건드리지 않으며, 해당 자식이 뜰 때 pidfile이 새
  PID로 덮인다.

## 비밀번호 파일 (운영자가 직접 만든다)

`~/Library/Application Support/HinaOpenCodeWorker/keys/opencode-server-password`
는 0600, 소유자 일치, 단일 링크, 32자 이상·공백 없음이어야 한다. 없거나
조건이 틀리면 런처가 시작을 거부한다. 서버는 이 값이 없으면 비밀번호를 스스로
만들어 로그에 평문으로 남기므로, 이 파일 없이는 절대 띄우지 않는다.

```sh
umask 077
python3 -c "import secrets; print(secrets.token_urlsafe(32))" \
  > "$ROOT/keys/opencode-server-password"
```

비밀번호는 argv·로그·pidfile·Git에 넣지 않는다. shim은 값을 export하지 않고
wrapper 기동 줄에 명령 접두 할당으로만 넘기며, 곧바로 shell 변수를 unset한다.
`set -x`는 쓰지 않는다.

## 시작 거절 사유 코드

런처가 거절하거나 실패하면 stderr 한 줄이 다음으로 끝난다. 경로·파일 내용·
예외 메시지·비밀번호는 들어가지 않는다. 종료 코드는 78이다.

`OpenCode dedicated start refused or failed; operator review required [reason=<code>]`

| code | 뜻 | 운영자가 볼 것 |
|---|---|---|
| `arguments` | 런처에 예상 밖 인자 | plist의 `ProgramArguments` |
| `runtime-dir` | 루트·`launchd`·`keys` 디렉터리의 모드·소유자 불일치 | 0700·소유자 |
| `binary` | 핀된 바이너리의 경로·모드·해시 불일치 | 바이너리 또는 핀 |
| `password-file` | 비밀번호 파일 없음·모드·링크·길이·문자 조건 불일치 | `keys/opencode-server-password` |
| `port-busy` | 48374에 리스너가 이미 있음 | 점유 프로세스 정체(죽이지 않는다) |
| `port-check` | lsof 오류·예상 밖 stderr·시간 초과 | lsof·포트 상태 수동 확인 |
| `lock-held` | `launchd/opencode-dedicated.lock` 점유 | 이전 서버가 살아 있는지 |
| `exec` | `execve` 실패 | 바이너리 실행 권한·경로 |
| `unexpected` | 위에 속하지 않는 실패 | `opencode-dedicated.err.log`와 함께 조사 |

## 로그와 재시도

- `logs/launchd.out.log`·`logs/launchd.err.log`를 지우거나 이름을 바꾸지
  않는다. launchd가 다시 만들면 모드가 0644가 된다. 비워야 하면 제자리에서
  자른다: `: > logs/launchd.err.log`.
- 이 로그들은 회전하지 않는다. 거절 루프는 30초마다 줄을 쌓으므로 크기를
  주기적으로 확인한다.
- 영구 거절이면 launchd는 30초마다 계속 재시도한다. 원인을 고친 뒤 다시
  붙이거나, 멈추려면 해당 에이전트를 내린다:
  `launchctl bootout gui/$(id -u)/com.hina.opencode.worker.supervisor`.

## 폐기된 경로 (다시 만들지 않는다)

ADR-004 이전의 `opencode-service.py`, 의존성 LaunchAgent
`com.hina.opencode.dependency`, 49374의 공유 서버를 검증·재기동하는 절차,
B-2 "Desktop 종료" 절차는 모두 폐기됐습니다. 이 체인은 자기 서버만 띄우고
소유합니다. 오래된 runbook이나 메모에 남은 해당 명령을 따르지 않습니다.

## 종료 코드

- `0` — 운영자 중지, 소유 자식 전부 종료 확인
- `70` — 소유 자식 하나가 죽어 체인을 내림
- `78` — 거절 또는 정리 미완(살아남은 자식은 죽였다고 보고하지 않는다)

launchd는 nonzero 종료를 throttle 간격으로 무한 재시도한다.

## 건드리지 않는 것

Desktop 번들, 49374의 공유 서비스, 다른 에이전트의 `--stdio` 서버, V1 앱,
cokacremote, 터널, 이미 떠 있는 다른 OpenCode 프로세스는 검사·채택·신호하지
않는다. pidfile에 기록된 PID가 살아 있어도 그 프로세스에 신호하지 않는다.
그 PID가 이 체인의 프로세스일 때만 중복으로 거절하고, 아니면 stale로 기록하고
무시한다(위 "pidfile 의미"). launchd 컨텍스트에서의 기동·종료 검증(MVP-4)은
배포 전 일회용 라벨로 따로 확인하며, 이 초안은 그 검증을 대신하지 않는다.
