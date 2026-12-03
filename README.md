# my-ticket

이슈와 봇 실행을 관리하는 도구. 제품과 기술 기준은 [SPEC](docs/SPEC.md)에 있다.

## 로컬 개발

Go 1.26, Node 24, pnpm이 필요하다. Docker는 이미지 빌드에만 필요하다.

```sh
(cd web && pnpm install --frozen-lockfile)
make dev
```

비밀번호 해시는 `stty -echo; ./bin/mt password-hash; stty echo`로 만들고 `MT_PASSWORD_HASH`에 설정한다. `MT_SESSION_KEY`에는 별도로 생성한 32바이트 이상의 비밀값을 설정한다.

웹 푸시 키는 `./bin/mt vapid-keys`로 만들어 나온 두 줄(`MT_VAPID_PUBLIC`, `MT_VAPID_PRIVATE`)을 `.env`에 넣는다. 두 값이 없으면 푸시만 꺼지고 서버는 그대로 동작한다. 푸시 서비스에 알리는 연락처는 `MT_VAPID_SUBJECT`(`mailto:` 주소 또는 https 주소)로 바꿀 수 있다.

웹은 <http://localhost:5173>, API는 <http://localhost:8080/api/health>에서 확인한다. Vite가 `/api` 요청을 Go로 보낸다. 병렬로 개발할 때는 `PORT=18023 WEB_PORT=15023 make dev`처럼 포트를 지정한다. Go를 수정했으면 `make dev`를 다시 실행한다.

```sh
make check  # lint + test + build
make gen    # sqlc Go 쿼리와 OpenAPI 웹 타입 생성
./bin/my-ticket
```

빌드 결과는 `bin/my-ticket`(API + 내장 웹), `bin/mt`(CLI 뼈대)다. 서버의 기본 포트는 8080이며 `MT_ADDR`로 수신 주소를, `PORT`로 기본 주소의 포트만 바꿀 수 있다. `make dev`는 두 서버를 로컬에서만 열며 `MT_ADDR` 대신 `PORT`를 쓴다. 서버는 시작할 때 `MT_DATA_DIR`(기본 `./data`)에 `my-ticket.db`를 만들고 마이그레이션을 적용한다. 환경 변수 목록은 [`.env.example`](.env.example)에 있다. `.env`는 자동으로 읽지 않는다.

## MCP

다른 AI 도구에서 my-ticket을 MCP 서버로 연결한다(SPEC §18). 엔드포인트는 `/mcp`(읽기와 쓰기)와 `/mcp/readonly`(읽기만)다. OAuth를 지원하는 클라이언트는 주소만 넣으면 동의 화면에서 비밀번호로 로그인한다. 아니면 설정에서 만든 API 토큰을 `Authorization: Bearer` 헤더로 넘긴다.

```sh
claude mcp add --transport http my-ticket https://<tailnet 이름>/mcp   # Claude Code. 뒤이어 /mcp에서 로그인
```

claude.ai 커넥터처럼 클라우드에서 호출하는 서비스는 tailnet 안 주소에 닿지 못한다. 밖에 여는 일은 SPEC §18.4를 먼저 읽고 정한다.

## Mac 앱

메뉴 막대에 상주하는 GPUI 앱이다(`mac/`, SPEC §12). 확인함, 이슈 목록과 상세, 빠른 등록을 보여 주고, 확인할 것 수를 메뉴 막대에 띄우며, `mt runner start`를 자식 프로세스로 띄운다. Rust와 Xcode Command Line Tools가 필요하다.

```sh
make mac-app          # bin/my-ticket.app (안에 mt가 함께 들어 있다)
open bin/my-ticket.app
```

- 첫 실행: 서버 주소(`https://…`)와 API 토큰을 넣는다. 토큰은 웹의 설정 > API 토큰에서 사람 계정으로 만든다. 토큰은 macOS 키체인(서비스 `my-ticket`)에, 서버 주소와 동기화한 데이터는 `~/Library/Application Support/my-ticket-mac/`에 둔다.
- 전역 단축키 ⌃⌥⌘J로 어디서든 빠른 등록 창이 열린다. 제목을 쓰고 Enter로 등록, Esc로 닫는다. 앱 안에서는 ⌘N.
- 러너: 앱은 `mt runner register`로 등록된 러너 설정(`~/.config/my-ticket/runner.toml`)으로 러너를 띄우고, 죽으면 다시 띄우고, 앱을 끄면 끝낸다. 터미널은 실행 도구(Herdr)에 남는다. `mt runner install`로 만든 launchd 항목(`my-ticket.runner`)이 켜져 있으면 앱은 러너를 띄우지 않는다. 앱으로 옮기려면 `launchctl bootout gui/$(id -u)/my-ticket.runner`로 끄고, 되돌리려면 `mt runner install`을 다시 실행한다. 러너 출력은 앱 데이터 폴더의 `runner.log`에 쌓인다.
- 시스템 알림은 `.app`(번들 ID `local.my-ticket.mac`)으로 띄웠을 때만 보낸다. 처음 한 번 macOS가 알림 허용을 묻는다.
- 검사: `make mac-check`(포맷, clippy, 단위 테스트). 서버와 함께 돌리는 시험은 `make build` 뒤 `python3 mac/scripts/server_test.py`(동기화)와 `(cd mac && cargo build) && python3 mac/scripts/app_e2e.py`(앱, 러너, 빠른 등록). 둘 다 `127.0.0.1:18048`에 임시 서버를 띄우고, 러너는 임시 폴더와 `tool = "fake"`로 돌리며, 키체인과 알림은 쓰지 않는다.
- 시험용 환경 변수: `MT_MAC_DIR`(데이터 폴더), `MT_SERVER`와 `MT_TOKEN`(키체인 대신), `MT_SECRETS=memory`, `MT_BIN`(mt 경로), `MT_NO_RUNNER`, `MT_LAUNCHD_LABEL`, `MT_NO_NOTIFY`, 그리고 화면 없이 확인하는 `MT_DEBUG_DRAW`, `MT_DEBUG_QUICK`, `MT_DEBUG_SIGN_IN`, `MT_DEBUG_QUIT_FILE`, `MT_DEBUG_EXIT_SECS`(설명은 `mac/src/main.rs`).

## Docker

```sh
make docker
docker run --rm -p 8080:8080 my-ticket:local
```

기본은 빌드 머신의 아키텍처다. `make docker PLATFORM=linux/amd64` 또는 `PLATFORM=linux/arm64`로 지정할 수 있다. 영속 데이터 경로는 `/data`다.

## 홈 서버 배포

rootless podman과 `podman compose`, systemd 사용자 유닛으로 돌린다. 구성은 `Tailscale(:443, tailnet 안에서만) → Caddy(:8080) → app(:8080)`이다. Funnel은 쓰지 않고, Caddy는 서버의 `127.0.0.1`에만 포트를 연다. 데이터는 저장소 아래 `data/`(git 제외)에 둔다. `data/app`은 컨테이너의 `/data`(DB, 백업)이고 `data/tailscale`은 Tailscale 로그인 상태다.

```sh
git clone <저장소> && cd my-ticket
scripts/manage.sh build      # 서버에서 이미지를 빌드한다 (localhost/my-ticket:latest)
scripts/manage.sh password   # 비밀번호를 표준 입력으로 받아 해시만 .env(0600)에 쓴다. 처음이면 MT_SESSION_KEY도 만든다
scripts/manage.sh install    # systemd 사용자 유닛 my-ticket.service를 만들고 켠다
systemctl --user start my-ticket
```

`.env`의 `TS_AUTHKEY`가 비어 있고 저장된 Tailscale 로그인이 없으면 `up`은 app과 Caddy만 띄운다. 이때는 서버 안에서 `http://127.0.0.1:18035`(`MT_LOCAL_PORT`)으로만 열린다. Tailscale에 붙일 때는 Tailscale 관리 화면에서 임시(ephemeral)가 아닌 인증 키를 만들어 `.env`의 `TS_AUTHKEY=`에 넣고 `systemctl --user restart my-ticket`을 실행한다. 기기 이름은 `TS_HOSTNAME`(기본 `my-ticket`)이고, 태그가 필요하면 `TS_EXTRA_ARGS=--advertise-tags=tag:<이름>`을 넣는다. 그다음 `https://<기기 이름>.<tailnet>.ts.net`으로 연다. tailnet에서 HTTPS 인증서가 켜져 있어야 한다. 로그인 상태는 `data/tailscale`에 남으므로 키는 처음 한 번만 쓰인다.

| 명령 | 하는 일 |
|---|---|
| `scripts/manage.sh up` / `down` | 올리기, 내리기 (유닛이 부팅 때 `up`을 부른다) |
| `scripts/manage.sh deploy` | `git pull --ff-only`, 이미지 빌드, 다시 띄우기 |
| `scripts/manage.sh ps` / `logs [서비스]` | 상태와 로그 |
| `scripts/manage.sh backup` | 지금 백업을 하나 만든다 |
| `scripts/manage.sh restore <파일>` | app을 멈추고 백업 파일로 DB를 바꾼 뒤 다시 띄운다. 이전 DB는 `data/app/before-restore-<시각>/`에 남는다 |

서버는 하루에 한 번 `VACUUM INTO`로 `data/app/backups/my-ticket-<UTC 시각>.db`를 만들고 최근 7개만 남긴다. 시작할 때 가장 최근 백업이 하루보다 오래됐으면 바로 하나 만든다. 백업 파일은 그대로 SQLite DB라서 새 데이터 폴더에 `my-ticket.db`라는 이름으로 두고 띄우면 그 시점의 데이터로 시작한다.

Solid Glass는 [DeepLethe의 MIT 테마](web/public/licenses/solid-glass.txt)다.
