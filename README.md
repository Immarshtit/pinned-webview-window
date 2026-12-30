# pinned-webview-window

A tiny Windows window (Rust + Microsoft Edge WebView2) that opens **exactly one** self-hosted HTTPS web app and trusts
**only the root certificate you pin** — no address bar, no tabs, no extensions.

Typical use: a dedicated desktop window for a self-hosted dashboard or chat UI that sits behind a reverse proxy with a
private CA (e.g. Caddy `tls internal`, an internal corporate CA) and HTTP basic-auth.

- Single exe (~350 KB release build), WebView2Loader statically linked, uses the WebView2 runtime that ships with Windows.
- Windows 10/11 only.

> 한국어 요약은 맨 아래에 있습니다.

## Architecture

```
            ┌──────────────── settings.json / env / CLI ────────────────┐
            │ url · root_ca_path · root_sha256 · credential_target · …  │
            └───────────────────────────┬───────────────────────────────┘
                                        │
  1. WinHTTP pre-check ──► exclusive-root chain engine (hExclusiveRoot) ──► OK? ──► navigate
  2. basic-auth request ─► WinHTTP re-check ──► Credential Manager / prompt ──► answer
  3. page loaded ───────► DevTools Security.securityStateChanged ──► re-verify live chain
  4. cert error event ──► same exclusive-root verification ──► ALWAYS_ALLOW only if pinned
```

### 1. Exclusive root pinning (`src/pin.rs`)

If your private root is already in `CurrentUser\Root`, WebView2 reports no certificate error, so "compare the
fingerprint only when an error happens" never fires. Instead this app builds a **Windows chain engine whose only trust
anchor is the configured root** (`CERT_CHAIN_ENGINE_CONFIG.hExclusiveRoot`) and verifies the server chain directly:

- chain terminates at the pinned root (signature), validity period, server-auth EKU, host name (SSL policy),
- SHA-256 of the chain's root DER equals `root_sha256`.

The root file is only read; nothing is installed into any certificate store (an in-memory store is used).

### 2. WinHTTP pre-verification

Before the first navigation the app connects with WinHTTP (`HEAD /`, redirects, cookies and automatic auth disabled)
and verifies the chain. A failure to set a required security option or a 3xx response is treated as an explicit
**block** (`Mismatch`), not as "server unreachable". If the server is simply down, the window opens, but no password is
ever sent until check #2 passes.

Right before answering a basic-auth challenge the same check runs again. Requests that arrive while the check or the
login dialog is open are queued and answered together (one dialog).

### 3. DevTools `Security` monitoring

The first navigation is held until the DevTools `Security` domain is subscribed and `Security.enable` has completed
(5 s monotonic deadline; late success callbacks after the deadline are ignored). For the current top-level document a
non-secure `securityState`, malformed JSON or a missing/empty/unparsable DER chain blocks the window immediately and
cancels pending authentication. Verified chains are cached by the SHA-256 list of **all** chain elements and the cache
is reset on each new top-level navigation and on block.

### 4. Windows Credential Manager isolation (`src/cred.rs`)

Basic-auth credentials are read from / written to one **generic credential** whose target name is
`credential_target`. Omit it to isolate credentials by HTTPS host and port. If an older configuration
sets the shared name `pinned-webview-window`, remove that setting and sign in again. Explicit names
are reused across URL changes. A password is saved only after the login actually succeeded (HTTP 2xx/3xx) and the user ticked
"remember". `CredentialBlob` is zeroed before `CredFree`; if `CredUnprotectW` fails the ciphertext is never sent.
Passwords and user names are never written to files or logs.

### Other behaviour

| Area | Behaviour |
|---|---|
| Top-level navigation | Only the configured origin. User-clicked http(s) links to other sites open in the default browser; `data:`, `blob:` etc. are blocked. Same-origin new-window requests open in this window. |
| Embedded frames | With `allow_web_frames` (default on) cross-origin iframes may navigate to **public `https://` only**. Plain `http://`, `blob:`, `localhost`/`*.localhost`, trailing-dot hosts, loopback/private/link-local/CGNAT IPv4 (`127/8`, `0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10`), IPv6 (`::1`, `::`, `fc00::/7`, `fe80::/10`, IPv4-mapped), ambiguous numeric IP forms (`2130706433`, `0x7f000001`, `127.1`) and malformed authorities are blocked; nested frames and redirect targets are re-checked. |
| Permissions | `PermissionRequested` is granted default handling only for the configured origin; everything else is `DENY`. |
| Downloads | Allowed only when the download URI's origin equals the configured origin (`blob:` judged by inner origin). |
| Memory | Dedicated profile folder, lean Chromium flags, WebView hidden + `MemoryUsageTargetLevel = Low` when minimized. Optional `TrySuspend`. Renderer crash auto-reload: max 3 in 60 s. |
| Misc | Remembers size/position/zoom (`window.json`), single instance (second launch focuses the first), DevTools (F12) off by default. |

## Configuration

Precedence (highest wins): **CLI arguments > environment variables > `settings.json` > defaults.**
`url`, `root_ca_path` and `root_sha256` have **no defaults** — the window refuses to start until they are set.

| Setting (`settings.json`) | Env var | CLI | Default |
|---|---|---|---|
| `url` | `PWW_URL` | `--url` | — (required, `https://` only) |
| `root_ca_path` (PEM or DER) | `PWW_ROOT_CA` | `--root-ca` | — (required) |
| `root_sha256` (DER SHA-256, hex) | `PWW_ROOT_SHA256` | `--root-sha256` | — (required) |
| `credential_target` | `PWW_CREDENTIAL_TARGET` | `--credential-target` | `pinned-webview-window:https://<host>:<port>` |
| `title` | `PWW_TITLE` | `--title` | `Pinned WebView` |
| settings file path | `PWW_CONFIG` | `--config` | `<data dir>\settings.json` |
| data dir | `PWW_DATA_DIR` | — | `%LOCALAPPDATA%\pinned-webview-window` |
| `disable_gpu`, `browser_args`, `extra_browser_args`, `hide_when_minimized`, `suspend_when_minimized`, `devtools`, `allow_web_frames` | — | — | see `settings.example.json` |

Copy [`settings.example.json`](settings.example.json) to `%LOCALAPPDATA%\pinned-webview-window\settings.json` and edit
it. Only a missing file falls back to defaults; malformed JSON, a non-object top level, wrong types, duplicate keys or
read errors stop the app with an error that names the file, line and column (but never echoes the bad value).

Get the root fingerprint (PowerShell):

```powershell
$c = [Security.Cryptography.X509Certificates.X509Certificate2]::new('C:\path\to\root-ca.crt')
[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)).Replace('-','')
```

If you regenerate the server's root CA, update `root_sha256`.

### Data folder

| File | Content |
|---|---|
| `EBWebView\` | WebView2 profile (cookies, cache) |
| `settings.json` | your settings (optional if everything comes from env/CLI) |
| `window.json` | window position/size/zoom |
| `pinned-webview-window.log` | activity log (rotated to `.old` above 512 KB); no passwords or user names |

### Processes

`pinned-webview-window.exe` plus several `msedgewebview2.exe` (command line contains
`--webview-exe-name=pinned-webview-window.exe`). Other apps use WebView2 too — **never kill `msedgewebview2` by name.**

## Build & test

```powershell
cargo build --release      # target\release\pinned-webview-window.exe
cargo test                 # offline unit tests (WinHTTP 302 mock on loopback, chain null guards,
                           # frame/permission/download policy, live-watch state machine, settings, credentials)
```

Live tests are `#[ignore]` and need a real server:

```powershell
$env:PWW_URL = 'https://app.example.test:8443/'
$env:PWW_ROOT_CA = 'C:\path\to\root-ca.crt'
$env:PWW_ROOT_SHA256 = '<64 hex>'
cargo test live_root_file_and_wrong_pin -- --ignored --nocapture
$env:PWW_TEST_OTHER_ROOT = '<DER of a different root with the same CN>'
cargo test live_probe_ -- --ignored --nocapture
# live_cred_read reads your real Credential Manager entry — run it only on purpose.
```

## License

MIT — see [LICENSE](LICENSE). Dependencies (`windows`, `webview2-com`, `serde`, `serde_json`, …) are MIT and/or
Apache-2.0 (some also Unlicense / Unicode-3.0). Microsoft Edge WebView2 is a trademark of Microsoft; this project is not
affiliated with Microsoft or Caddy.

---

## 한국어 요약

**pinned-webview-window** 는 자체 호스팅 HTTPS 웹 앱 **하나만** 여는 작은 WebView2 창입니다. 주소창·탭·확장이 없고,
**설정한 루트 인증서 하나만** 신뢰합니다.

- **독립 루트 고정 (`hExclusiveRoot`)**: Windows 신뢰 저장소와 상관없이 설정한 루트만 신뢰하는 체인 엔진으로 직접
  검증합니다 (서명·기간·서버 인증 용도·호스트 이름·루트 DER SHA-256). 인증서 저장소에는 아무것도 설치하지 않습니다.
- **WinHTTP 선검증**: 첫 탐색 전과 비밀번호를 보내기 직전에 WinHTTP 로 직접 붙어 같은 검증을 합니다. 리다이렉트(3xx)나
  필수 보안 옵션 실패는 "차단" 으로 처리합니다.
- **DevTools Security 감시**: `Security.enable` 이 5초 안에 끝나야 첫 탐색을 시작하고, 실제 연결이 비보안이거나 체인이
  비어 있거나 깨지면 즉시 차단하고 보류 중인 인증을 취소합니다.
- **Windows 자격 증명 관리자 격리**: basic-auth 계정은 `credential_target` 이름의 일반 자격 증명에만 저장합니다.
  로그인이 성공했을 때만 저장하고, 비밀번호는 파일·로그에 쓰지 않으며 쓴 버퍼는 0 으로 지웁니다.
- **설정**: `settings.json` (예시 `settings.example.json`) · 환경 변수 `PWW_*` · 명령줄 인자. 우선순위는
  CLI > 환경 변수 > 파일 > 기본값. `url`·`root_ca_path`·`root_sha256` 은 기본값이 없어 반드시 지정해야 합니다.
- **시험**: `cargo test` (오프라인). 실서버 시험은 `#[ignore]` 이고 `PWW_URL` 등 환경 변수가 필요합니다.
