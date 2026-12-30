//! Settings, window state and log.
//! 설정·창 상태·로그. 기본 위치는 `%LOCALAPPDATA%\pinned-webview-window\`
//! (환경 변수 `PWW_DATA_DIR` 로 바꿀 수 있다).
//! 비밀번호는 여기 어디에도 쓰지 않는다 (자격 증명 관리자에만 있다).
//!
//! 설정 우선순위 (높은 것이 이김): CLI 인자 > 환경 변수 > `settings.json` > 기본값.
//! 대상 URL·루트 인증서 경로·루트 SHA-256 에는 기본값이 없다 — 반드시 설정해야 창이 열린다.

use std::{
    fs,
    io::{ErrorKind, Write},
    net::{Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

use serde::{Deserialize, Serialize};

/// 앱 이름. 데이터 폴더·로그 파일·기본 자격 증명 대상 이름에 쓴다.
pub const APP_NAME: &str = "pinned-webview-window";
/// 기본 창 제목.
pub const DEFAULT_TITLE: &str = "Pinned WebView";


/// 환경 변수 이름.
pub const ENV_CONFIG: &str = "PWW_CONFIG";
pub const ENV_DATA_DIR: &str = "PWW_DATA_DIR";
pub const ENV_URL: &str = "PWW_URL";
pub const ENV_ROOT_CA: &str = "PWW_ROOT_CA";
pub const ENV_ROOT_SHA256: &str = "PWW_ROOT_SHA256";
pub const ENV_CREDENTIAL_TARGET: &str = "PWW_CREDENTIAL_TARGET";
pub const ENV_TITLE: &str = "PWW_TITLE";

static TITLE: OnceLock<String> = OnceLock::new();

/// 창 제목·대화상자 제목. 설정을 읽기 전에는 기본 제목.
pub fn app_title() -> &'static str {
    TITLE.get().map(String::as_str).unwrap_or(DEFAULT_TITLE)
}

/// 설정을 읽은 뒤 한 번만 부른다.
pub fn set_app_title(title: &str) {
    let t = title.trim();
    let _ = TITLE.set(if t.is_empty() { DEFAULT_TITLE.to_string() } else { t.to_string() });
}

/// 기본 Chromium 인자 (램 절약). GPU 관련은 `disable_gpu` 설정으로 따로 붙인다.
pub const DEFAULT_BROWSER_ARGS: &str = "--disable-extensions --disable-background-networking \
--disable-sync --disable-component-update --no-first-run --renderer-process-limit=1 \
--disable-features=msSmartScreenProtection,msWebOOUI,msPdfOOUI";

/// `disable_gpu = true` 일 때 붙이는 인자.
/// RDP 세션에서는 GPU 를 켜도 끄기만 해도 WebView2 가 소프트웨어 D3D(WARP)로 그려
/// GPU 프로세스가 360MB 쯤 잡는다. `--disable-software-rasterizer` 로 그 경로를 막으면
/// 소프트웨어 합성으로 그리고 GPU 프로세스는 15MB 수준 (Windows 11 RDP 세션 실측 예).
pub const NO_GPU_ARGS: [&str; 2] = ["--disable-gpu", "--disable-software-rasterizer"];

fn has_flag(args: &str, flag: &str) -> bool {
    args.split_whitespace()
        .any(|a| a == flag || a.starts_with(&format!("{flag}=")))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct Settings {
    /// 여는 주소. 이 주소의 출처(scheme+host+port)만 창 안에서 연다.
    pub url: String,
    /// 고정할 루트 인증서 파일 (PEM 또는 DER). 읽기만 한다.
    pub root_ca_path: String,
    /// 위 파일의 DER SHA-256 (16진수). 파일이 이 값과 다르면 접속하지 않는다.
    pub root_sha256: String,
    /// `--disable-gpu --disable-software-rasterizer` 추가 여부 (기본 켬).
    pub disable_gpu: bool,
    /// 기본 인자 대신 쓸 전체 인자 (비우면 DEFAULT_BROWSER_ARGS).
    pub browser_args: Option<String>,
    /// 기본 인자 뒤에 덧붙일 인자.
    pub extra_browser_args: String,
    /// 최소화하면 WebView 를 숨긴다 (렌더링 멈춤 → CPU·램 절약). 응답 수신은 계속된다.
    pub hide_when_minimized: bool,
    /// 최소화하면 TrySuspend (스크립트까지 멈춤 — 응답 스트리밍이 끊길 수 있어 기본 꺼짐).
    pub suspend_when_minimized: bool,
    /// F12 개발자 도구.
    pub devtools: bool,
    /// iframe 안에서는 공개 https 사이트도 연다 (웹 앱 안의 내장 브라우저 패널 등).
    /// 로컬·사설망·평문 http 는 차단한다. 창(최상위)은 이 값과 상관없이 대상 출처만 연다.
    pub allow_web_frames: bool,
    /// Windows 자격 증명 관리자의 일반 자격 증명 대상 이름 (basic-auth 저장용).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_target: Option<String>,
    /// 창 제목.
    pub title: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            url: String::new(),
            root_ca_path: String::new(),
            root_sha256: String::new(),
            disable_gpu: true,
            browser_args: None,
            extra_browser_args: String::new(),
            hide_when_minimized: true,
            suspend_when_minimized: false,
            devtools: false,
            allow_web_frames: true,
            credential_target: None,
            title: DEFAULT_TITLE.into(),
        }
    }
}

/// CLI 인자·환경 변수로 받은 덮어쓰기 값.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    pub config: Option<PathBuf>,
    pub url: Option<String>,
    pub root_ca_path: Option<String>,
    pub root_sha256: Option<String>,
    pub credential_target: Option<String>,
    pub title: Option<String>,
}

pub const USAGE: &str = "pinned-webview-window [--config <settings.json>] [--url <https://host:port/>] \
[--root-ca <root.crt|root.pem>] [--root-sha256 <hex>] [--credential-target <name>] [--title <text>]";

impl Overrides {
    /// `--key value` 또는 `--key=value` 형식의 인자를 읽는다. 모르는 인자는 오류.
    pub fn from_args<I, S>(args: I) -> Result<Overrides, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut o = Overrides::default();
        let mut it = args.into_iter().map(Into::into);
        while let Some(arg) = it.next() {
            let (key, inline) = match arg.split_once('=') {
                Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
                _ => (arg.clone(), None),
            };
            let slot: &mut Option<String> = match key.as_str() {
                "--url" => &mut o.url,
                "--root-ca" => &mut o.root_ca_path,
                "--root-sha256" => &mut o.root_sha256,
                "--credential-target" => &mut o.credential_target,
                "--title" => &mut o.title,
                "--config" => {
                    let v = match inline {
                        Some(v) => v,
                        None => it.next().ok_or_else(|| format!("{key} 뒤에 값이 없습니다\n\n{USAGE}"))?,
                    };
                    o.config = Some(PathBuf::from(v));
                    continue;
                }
                _ => return Err("unknown CLI argument".into()),
            };
            let v = match inline {
                Some(v) => v,
                None => it.next().ok_or_else(|| format!("{key} 뒤에 값이 없습니다\n\n{USAGE}"))?,
            };
            *slot = Some(v);
        }
        Ok(o)
    }

    /// 환경 변수에서 읽는다 (`get` 은 시험에서 바꿔 끼울 수 있게 주입).
    pub fn from_env<F: Fn(&str) -> Option<String>>(get: F) -> Overrides {
        let non_empty = |k: &str| get(k).filter(|v| !v.trim().is_empty());
        Overrides {
            config: non_empty(ENV_CONFIG).map(PathBuf::from),
            url: non_empty(ENV_URL),
            root_ca_path: non_empty(ENV_ROOT_CA),
            root_sha256: non_empty(ENV_ROOT_SHA256),
            credential_target: non_empty(ENV_CREDENTIAL_TARGET),
            title: non_empty(ENV_TITLE),
        }
    }
}

impl Settings {
    pub fn apply(&mut self, o: &Overrides) {
        if let Some(v) = &o.url {
            self.url = v.clone();
        }
        if let Some(v) = &o.root_ca_path {
            self.root_ca_path = v.clone();
        }
        if let Some(v) = &o.root_sha256 {
            self.root_sha256 = v.clone();
        }
        if let Some(v) = &o.credential_target {
            self.credential_target = Some(v.clone());
        }
        if let Some(v) = &o.title {
            self.title = v.clone();
        }
    }

    /// 필수 항목 확인. 대상 URL·루트 인증서 경로·SHA-256(64자리 16진수)·자격 증명 대상 이름.
    pub fn validate(&self) -> Result<(), String> {
        let mut missing = Vec::new();
        match Origin::parse(&self.url) {
            Some(o) if o.scheme == "https" => {}
            _ if self.url.trim().is_empty() => missing.push(format!("url ({ENV_URL} / --url)")),
            _ => return Err("url 이 올바른 https 주소가 아닙니다 (예: https://app.example.test:8443/)".into()),
        }
        if self.root_ca_path.trim().is_empty() {
            missing.push(format!("root_ca_path ({ENV_ROOT_CA} / --root-ca)"));
        }
        let hex: String = self.root_sha256.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if self.root_sha256.trim().is_empty() {
            missing.push(format!("root_sha256 ({ENV_ROOT_SHA256} / --root-sha256)"));
        } else if hex.len() != 64 {
            return Err("root_sha256 은 루트 인증서 DER 의 SHA-256 (16진수 64자리) 이어야 합니다".into());
        }
        if let Some(target) = &self.credential_target {
            if target.trim().is_empty() || target.trim().len() > 256 || target.chars().any(char::is_control) {
                return Err("credential_target 은 비어 있지 않은 256자 이하 이름이어야 합니다".into());
            }
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "필수 설정이 없습니다: {}\n\nsettings.json 또는 환경 변수·명령줄 인자로 지정하세요.\n{USAGE}",
                missing.join(", ")
            ))
        }
    }

    /// Resolve only after all URL overrides have been applied.
    pub fn credential_target_for(&self, origin: &Origin) -> String {
        match &self.credential_target {
            Some(name) => name.trim().to_owned(),
            None => format!("{APP_NAME}:{}://{}:{}", origin.scheme, origin.host, origin.port),
        }
    }

    pub fn browser_arguments(&self) -> String {
        let mut args = match &self.browser_args {
            Some(a) if !a.trim().is_empty() => a.trim().to_string(),
            _ => DEFAULT_BROWSER_ARGS.to_string(),
        };
        if self.disable_gpu {
            for flag in NO_GPU_ARGS {
                if !has_flag(&args, flag) {
                    args.push(' ');
                    args.push_str(flag);
                }
            }
        }
        if !self.extra_browser_args.trim().is_empty() {
            args.push(' ');
            args.push_str(self.extra_browser_args.trim());
        }
        args
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct WindowState {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub maximized: bool,
    pub zoom: f64,
}

impl WindowState {
    pub fn is_valid(&self) -> bool {
        self.right - self.left >= 200 && self.bottom - self.top >= 150
    }
}

/// 데이터 폴더: `PWW_DATA_DIR` 가 있으면 그 폴더, 없으면 `%LOCALAPPDATA%\pinned-webview-window`.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(ENV_DATA_DIR).filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join(APP_NAME)
}

pub fn log_file_name() -> String {
    format!("{APP_NAME}.log")
}

fn classify_json_error(cat: serde_json::error::Category) -> &'static str {
    use serde_json::error::Category;
    match cat {
        Category::Io => "입출력 오류",
        Category::Syntax => "JSON 문법 오류",
        Category::Data => "값 타입·중복 오류",
        Category::Eof => "파일 끝이 예상보다 빨리 도달함",
    }
}

fn json_value_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// 지정 경로에서 `settings.json` 을 읽는다.
/// 파일이 없을 때(`ErrorKind::NotFound`)만 기본값을 돌려주고, 손상된 JSON·UTF-8·최상위 비객체·
/// 타입 불일치·읽기 오류는 기본값으로 묵인하지 않고 파일 경로·위치·오류 유형·복구 안내만 담긴 오류를 반환한다
/// (`serde_json` 원문 문자열을 노출하지 않아 잘못된 설정 값이 로그·대화상자에 새지 않도록 한다).
pub fn load_settings_from(path: &Path) -> Result<Settings, String> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Settings::default()),
        Err(e) => {
            return Err(format!(
                "설정 파일을 읽지 못했습니다: {} ({:?})\n\n파일 권한·경로를 확인하거나 파일 이름을 바꾼 뒤 창을 다시 여세요.",
                path.display(),
                e.kind()
            ));
        }
    };
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        format!(
            "설정 파일이 올바른 UTF-8 이 아닙니다: {} ({}바이트 부근)\n\nUTF-8 JSON 으로 고치거나 파일 이름을 바꿔 기본 설정으로 다시 시작하세요.",
            path.display(),
            e.valid_up_to()
        )
    })?;
    let stripped = text.trim_start_matches('\u{feff}');
    let value: serde_json::Value = serde_json::from_str(stripped).map_err(|e| {
        format!(
            "설정 파일 형식이 잘못되었습니다: {} ({}행 {}열, {})\n\nsettings.json 문법을 고치거나 파일 이름을 바꿔 기본 설정으로 다시 시작하세요.",
            path.display(),
            e.line(),
            e.column(),
            classify_json_error(e.classify())
        )
    })?;
    if !value.is_object() {
        return Err(format!(
            "설정 파일 최상위는 JSON 객체({{...}})여야 합니다: {} (현재 타입: {})\n\nsettings.json 을 객체 형식으로 고치거나 파일 이름을 바꿔 기본 설정으로 다시 시작하세요.",
            path.display(),
            json_value_kind(&value)
        ));
    }
    serde_json::from_str::<Settings>(stripped).map_err(|e| {
        format!(
            "설정 파일 항목이 잘못되었습니다: {} ({}행 {}열, {})\n\nsettings.json 항목 이름·중복·타입을 확인하거나 파일 이름을 바꿔 기본 설정으로 다시 시작하세요.",
            path.display(),
            e.line(),
            e.column(),
            classify_json_error(e.classify())
        )
    })
}

/// 설정 파일 + 환경 변수 + CLI 인자를 합치고 필수 항목을 확인한다.
pub fn resolve_settings(cli: &Overrides, env: &Overrides) -> Result<Settings, String> {
    let path = cli
        .config
        .clone()
        .or_else(|| env.config.clone())
        .unwrap_or_else(|| data_dir().join("settings.json"));
    let explicit = cli.config.is_some() || env.config.is_some();
    if explicit && !path.exists() {
        return Err(format!("지정한 설정 파일이 없습니다: {}", path.display()));
    }
    let existed = path.exists();
    let mut settings = load_settings_from(&path)?;
    if existed {
        log(&format!("설정 파일 읽음: {}", path.display()));
    }
    settings.apply(env);
    settings.apply(cli);
    settings.validate()?;
    Ok(settings)
}

pub fn load_settings() -> Result<Settings, String> {
    let cli = Overrides::from_args(std::env::args().skip(1))?;
    let env = Overrides::from_env(|k| std::env::var(k).ok());
    resolve_settings(&cli, &env)
}

pub fn load_window_state() -> Option<WindowState> {
    let text = fs::read_to_string(data_dir().join("window.json")).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save_window_state(state: &WindowState) {
    if let Ok(text) = serde_json::to_string_pretty(state) {
        let _ = fs::write(data_dir().join("window.json"), text);
    }
}

// Also cover paths embedded in errors passed to log().
fn mask_profile_paths(line: &str, profile: Option<&str>) -> String {
    let mut masked = String::new();
    let mut rest = line;
    let normalized = profile.unwrap_or_default().replace('/', "\\");
    let profile = normalized.trim_end_matches('\\');
    while let Some(i) = rest.find(['\\', '/']) {
        let (before, tail) = rest.split_at(i);
        if matches!(before.as_bytes(), [.., b'a'..=b'z' | b'A'..=b'Z', b':']) {
            let start = before.len() - 2;
            let path = &rest[start..];
            if let Some(end) = profile_prefix_len(path, profile) {
                masked.push_str(&before[..start]);
                masked.push_str("%USERPROFILE%");
                rest = &path[end..];
                continue;
            }
        }
        masked.push_str(&rest[..=i]);
        rest = &tail[1..];
    }
    masked.push_str(rest);
    masked
}

fn profile_prefix_len(path: &str, profile: &str) -> Option<usize> {
    const BOUNDARIES: [char; 6] = ['\\', '/', '"', ')', '\r', '\n'];
    if profile.len() > 2 {
        if let Some(prefix) = path.get(..profile.len()) {
            let suffix = &path[profile.len()..];
            if (suffix.is_empty() || suffix.starts_with(BOUNDARIES))
                && prefix.replace('/', "\\").eq_ignore_ascii_case(profile)
            {
                return Some(profile.len());
            }
        }
    }
    // Skip the drive root and match the entire Users directory component.
    let (dir, rest) = path[3..].split_once(['\\', '/'])?;
    if !dir.eq_ignore_ascii_case("Users") {
        return None;
    }
    let user_len = rest.find(BOUNDARIES).unwrap_or(rest.len());
    Some(path.len() - rest.len() + user_len)
}

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// 한 줄 로그. 비밀번호·사용자 이름은 절대 넘기지 말 것.
pub fn log(line: &str) {
    // 단위 시험은 사용자 데이터 폴더에 쓰지 않는다.
    if cfg!(test) {
        return;
    }
    let profile = std::env::var("USERPROFILE").ok();
    let line = mask_profile_paths(line, profile.as_deref());
    let _guard = LOG_LOCK.lock();
    let dir = data_dir();
    let path = dir.join(log_file_name());
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > 512 * 1024 {
            let _ = fs::rename(&path, dir.join(format!("{}.old", log_file_name())));
        }
    }
    match fs::OpenOptions::new().create(true).append(true).open(&path) {
        Ok(mut f) => {
            let _ = writeln!(f, "{} [{}] {}", now_string(), std::process::id(), line);
        }
        Err(e) => eprintln!("log 기록 실패: {e} | {line}"),
    }
}

fn now_string() -> String {
    use windows::Win32::System::SystemInformation::GetLocalTime;
    let t = unsafe { GetLocalTime() };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    )
}

/// UTF-8 문자 경계에 안전하게 대소문자 무시 `blob:` 접두사를 벗긴다.
pub fn strip_blob_prefix(url: &str) -> Option<&str> {
    let prefix = url.as_bytes().get(..5)?;
    if prefix.eq_ignore_ascii_case(b"blob:") {
        url.get(5..)
    } else {
        None
    }
}

/// `scheme://host:port` 비교용. 공백·제어문자·userinfo(`user@`)·잘못된 authority 는 None.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl Origin {
    fn parse_http_origin(url: &str) -> Option<Origin> {
        if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return None;
        }
        let (scheme, rest) = url.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty()
            || authority.contains('@')
            || authority.contains('\\')
            || authority.contains('%')
        {
            return None;
        }
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            // [IPv6]:port
            let (h, after) = stripped.split_once(']')?;
            let ipv6: Ipv6Addr = h.parse().ok()?;
            let port = match after.strip_prefix(':') {
                Some(p) => parse_valid_port(p)?,
                None if after.is_empty() => default_port,
                None => return None,
            };
            (format!("[{ipv6}]"), port)
        } else {
            let (h, port) = match authority.rsplit_once(':') {
                Some((h, p)) => (h, parse_valid_port(p)?),
                None => (authority, default_port),
            };
            if h.is_empty() || h.contains('[') || h.contains(']') || h.contains(':') {
                return None;
            }
            (h.to_ascii_lowercase(), port)
        };
        if host.is_empty() || host == "[]" {
            return None;
        }
        Some(Origin { scheme, host, port })
    }

    pub fn parse(url: &str) -> Option<Origin> {
        if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return None;
        }
        // blob:https://host/... 는 안쪽 출처로 판단 (중첩 blob:blob: 거부)
        if let Some(rest) = strip_blob_prefix(url) {
            return Self::parse_http_origin(rest);
        }
        Self::parse_http_origin(url)
    }

    /// WinHTTP·TLS SAN 검증에 넘길 호스트 이름. IPv6 리터럴의 대괄호(`[...]`)를 벗긴다.
    pub fn host_for_tls(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }
}

fn parse_valid_port(p: &str) -> Option<u16> {
    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = p.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    a == 127 // 127.0.0.0/8 loopback
        || a == 0 // 0.0.0.0/8 unspecified
        || a == 10 // 10.0.0.0/8 RFC1918
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 RFC1918
        || (a == 192 && b == 168) // 192.168.0.0/16 RFC1918
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT / Tailscale
        || a >= 224 // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    let seg0 = v6.segments()[0];
    if (seg0 & 0xfe00) == 0xfc00 {
        // fc00::/7 ULA
        return true;
    }
    if (seg0 & 0xffc0) == 0xfe80 {
        // fe80::/10 link-local
        return true;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        // ::ffff:0:0/96 → IPv4 규칙 적용
        return is_blocked_ipv4(v4);
    }
    // 폐기된 IPv4-호환 주소(::a.b.c.d)도 IPv4 규칙 적용
    let segs = v6.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(v4);
    }
    false
}

/// 10진 정수(`2130706433`), 16진(`0x7f000001`), 8진(`0177`) 등 IPv4 로 해석될 수 있는 숫자 라벨 여부.
fn is_numeric_ip_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// 대상과 다른 출처인 iframe 의 탐색 URL 허용 여부.
/// 공개 `https://` 만 허용하고, 평문 `http://` · `blob:` · `localhost`/`*.localhost` ·
/// 로컬/사설/링크로컬/CGNAT(Tailscale) IPv4·IPv6 · 모호한 IP 표기(10/16/8진·축약형) ·
/// 끝 점(`localhost.`)·공백·제어문자·잘못된 authority 는 모두 차단한다.
pub fn is_allowed_external_frame_url(url: &str) -> bool {
    if strip_blob_prefix(url).is_some() {
        return false;
    }
    let Some(origin) = Origin::parse(url) else {
        return false;
    };
    if origin.scheme != "https" {
        return false;
    }
    let host = origin.host_for_tls();
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return false;
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return !is_blocked_ipv6(v6);
    }
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return !is_blocked_ipv4(v4);
    }
    let labels: Vec<&str> = host.split('.').collect();
    // 단일 라벨 호스트(내부망 이름·NetBIOS·점 없는 호스트) 및 잘못된 라벨 차단
    if labels.len() < 2 || !labels.iter().all(|l| is_valid_dns_label(l)) {
        return false;
    }
    // 표준 4옥텟 IPv4 는 위에서 이미 처리됐다. 남은 모든 숫자 라벨 조합(10진/16진/8진/축약 `127.1`)과
    // 숫자 TLD 는 모호한 IP 표기 또는 비공개 이름으로 간주해 차단한다.
    if labels.iter().all(|l| is_numeric_ip_label(l))
        || labels.last().is_some_and(|l| is_numeric_ip_label(l))
    {
        return false;
    }
    true
}

/// 다운로드 대상 URI 가 대상 출처와 같은지 판정한다 (`blob:` 은 안쪽 출처 판정, `data:`·외부·해석 불가는 거부).
pub fn is_allowed_download_uri(uri: &str, allowed_origin: &Origin) -> bool {
    Origin::parse(uri).as_ref() == Some(allowed_origin)
}

/// 권한 요청 URI 가 대상 출처와 같은지 판정한다 (`blob:` 및 외부·불명은 거부).
pub fn is_allowed_permission_uri(uri: &str, allowed_origin: &Origin) -> bool {
    if strip_blob_prefix(uri).is_some() {
        return false;
    }
    Origin::parse(uri).as_ref() == Some(allowed_origin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("pww-test-{tag}-{}-{nanos}", std::process::id());
        // 저장소 밖에 쓰지 않도록 target/test-tmp 아래에 만든다 (.gitignore 대상).
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("test-tmp")
            .join(&name);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn origin_parse() {
        let o = Origin::parse("https://app.example.test:8443/").unwrap();
        assert_eq!(o.host, "app.example.test");
        assert_eq!(o.host_for_tls(), "app.example.test");
        assert_eq!(o.port, 8443);
        assert_eq!(Origin::parse("https://App.Example.Test:8443/a?b#c").unwrap(), o);
        assert_eq!(Origin::parse("blob:https://app.example.test:8443/uuid").unwrap(), o);
        assert!(Origin::parse("blob:blob:https://app.example.test:8443/uuid").is_none());
        assert_ne!(Origin::parse("https://app.example.test/").unwrap(), o);
        assert_ne!(Origin::parse("http://app.example.test:8443/").unwrap(), o);
        assert!(Origin::parse("https://user@app.example.test:8443/").is_none());
        assert!(Origin::parse("https://evil.com\\@app.example.test:8443/").is_none());
        assert!(Origin::parse("javascript:alert(1)").is_none());
        assert!(Origin::parse("file:///C:/x").is_none());
        assert!(Origin::parse("https://:8443/").is_none());
        assert!(Origin::parse("https://[]:8443/").is_none());
        assert!(Origin::parse("https://example.com:0/").is_none());
        // 공백·제어문자 거부
        assert!(Origin::parse(" https://app.example.test:8443/").is_none());
        assert!(Origin::parse("https://app.example.test:8443/ ").is_none());
        assert!(Origin::parse("https://example.com/a b").is_none());
        assert!(Origin::parse("https://example.com/\r\n").is_none());
        assert!(Origin::parse("https://exa\tmple.com/").is_none());
        // IPv6 대괄호 정규화 및 TLS 용 호스트 추출
        let v6 = Origin::parse("https://[2001:0db8::1]:8443/chat").unwrap();
        assert_eq!(v6.host, "[2001:db8::1]");
        assert_eq!(v6.host_for_tls(), "2001:db8::1");
        assert_eq!(v6.port, 8443);
        assert!(Origin::parse("https://[not-ipv6]:8443/").is_none());
        assert!(Origin::parse("https://::1:8443/").is_none());
        // 비ASCII UTF-8 경계 입력(패닉 없이 None)
        for non_ascii in ["가나다", "a가나", "blob가", "블롭:https://example.com/"] {
            assert!(Origin::parse(non_ascii).is_none(), "비ASCII 거부: {non_ascii}");
        }
        assert_ne!(
            Origin::parse("https://app.example.test.evil.com:8443/").unwrap(),
            o
        );
    }

    #[test]
    fn external_frame_url_policy_boundaries() {
        let allowed = [
            "https://example.com/",
            "https://sub.example.co.kr:8443/path?q=1",
            "https://1.1.1.1/",
            "https://8.8.8.8/dns",
            "https://172.15.255.255/",
            "https://172.32.0.0/",
            "https://100.63.255.255/",
            "https://100.128.0.0/",
            "https://[2606:4700:4700::1111]/",
            "https://[::ffff:8.8.8.8]/",
        ];
        for url in allowed {
            assert!(is_allowed_external_frame_url(url), "허용되어야 함: {url}");
        }

        let blocked = [
            // 평문 http·특수 스킴
            "http://example.com/",
            "http://1.1.1.1/",
            "blob:https://example.com/uuid",
            "data:text/html,<h1>x</h1>",
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            // localhost·끝 점
            "https://localhost/",
            "https://localhost:8790/",
            "https://api.localhost/",
            "https://localhost./",
            "https://example.com./",
            // IPv4 차단 대역 및 경계
            "https://127.0.0.1/",
            "https://127.255.255.254:8188/",
            "https://0.0.0.0/",
            "https://0.1.2.3/",
            "https://10.0.0.1/",
            "https://10.255.255.255/",
            "https://172.16.0.0/",
            "https://172.31.255.255/",
            "https://192.168.0.1/",
            "https://192.168.255.254/",
            "https://169.254.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.0/",
            "https://100.100.100.100/",
            "https://100.127.255.255/",
            "https://224.0.0.1/",
            "https://255.255.255.255/",
            // IPv6 차단 대역 및 IPv4-매핑
            "https://[::1]/",
            "https://[::1]:8790/",
            "https://[::]/",
            "https://[fc00::1]/",
            "https://[fd12:3456:789a::1]/",
            "https://[fe80::1]/",
            "https://[febf::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:10.0.0.1]/",
            "https://[::ffff:172.16.0.1]/",
            "https://[::ffff:192.168.1.1]/",
            "https://[::ffff:169.254.169.254]/",
            "https://[::ffff:100.64.0.1]/",
            "https://[::127.0.0.1]/",
            // 모호한 IP 표기 (10진/16진/8진/축약)
            "https://2130706433/",
            "https://0x7f000001/",
            "https://0x7f.0.0.1/",
            "https://0177.0.0.1/",
            "https://017700000001/",
            "https://127.1/",
            "https://127.0.1/",
            "https://127.0.0.01/",
            "https://10.1/",
            "https://0.1/",
            // 공백·제어문자·잘못된 authority
            " https://example.com/",
            "https://example.com/\n",
            "https://user@example.com/",
            "https://example.com\\@evil.com/",
            "https://127.0.0.1%2e/",
            "https://a..b.com/",
            "https://-bad.example.com/",
        ];
        for url in blocked {
            assert!(!is_allowed_external_frame_url(url), "차단되어야 함: {url}");
        }
    }

    #[test]
    fn download_and_permission_uri_policy() {
        let app = Origin::parse("https://app.example.test:8443/").unwrap();
        assert!(is_allowed_download_uri("https://app.example.test:8443/export.json", &app));
        assert!(is_allowed_download_uri("blob:https://app.example.test:8443/1234-5678", &app));
        assert!(!is_allowed_download_uri("https://example.com/payload.exe", &app));
        assert!(!is_allowed_download_uri("blob:https://example.com/1234-5678", &app));
        assert!(!is_allowed_download_uri("blob:null/1234-5678", &app));
        assert!(!is_allowed_download_uri("data:text/plain,hello", &app));
        assert!(!is_allowed_download_uri("", &app));
        assert!(!is_allowed_download_uri("file:///C:/temp/a.txt", &app));

        assert!(is_allowed_permission_uri("https://app.example.test:8443/app", &app));
        assert!(!is_allowed_permission_uri("blob:https://app.example.test:8443/uuid", &app));
        assert!(!is_allowed_permission_uri("https://example.com/", &app));
        assert!(!is_allowed_permission_uri("http://app.example.test:8443/", &app));
        assert!(!is_allowed_permission_uri("", &app));
        // 비ASCII UTF-8 경계 입력 — 패닉 없이 전부 거부
        for non_ascii in ["가나다", "a가나", "blob가", "블롭:https://example.com/"] {
            assert!(!is_allowed_external_frame_url(non_ascii), "프레임 비ASCII 거부: {non_ascii}");
            assert!(!is_allowed_download_uri(non_ascii, &app), "다운로드 비ASCII 거부: {non_ascii}");
            assert!(!is_allowed_permission_uri(non_ascii, &app), "권한 비ASCII 거부: {non_ascii}");
        }
    }

    #[test]
    fn load_settings_from_fail_closed() {
        let dir = unique_temp_dir("settings");

        // 1. 파일 부재 → 기본값
        let missing = dir.join("missing.json");
        let s = load_settings_from(&missing).expect("부재 시 기본값 허용");
        assert_eq!(s.url, Settings::default().url);
        assert!(s.allow_web_frames);

        // 2. 빈 객체 {} 및 부분 JSON 허용
        let empty_obj = dir.join("empty_obj.json");
        fs::write(&empty_obj, "{}").unwrap();
        let s = load_settings_from(&empty_obj).expect("빈 객체 허용");
        assert_eq!(s.url, Settings::default().url);

        let partial = dir.join("partial.json");
        fs::write(&partial, r#"{"allow_web_frames": false, "devtools": true}"#).unwrap();
        let s = load_settings_from(&partial).expect("부분 설정 허용");
        assert!(!s.allow_web_frames);
        assert!(s.devtools);
        assert!(s.root_sha256.is_empty(), "루트 지문 기본값은 비어 있어야 함");

        // 3. UTF-8 BOM 포함 JSON 객체 허용
        let bom = dir.join("bom.json");
        let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
        bom_bytes.extend_from_slice(br#"{"disable_gpu": false}"#);
        fs::write(&bom, bom_bytes).unwrap();
        let s = load_settings_from(&bom).expect("BOM JSON 허용");
        assert!(!s.disable_gpu);

        // 4. 최상위가 JSON 객체가 아닌 값([]·[1]·"x"·null) → Err
        for (name, body) in [
            ("empty_arr.json", "[]"),
            ("arr_item.json", "[1]"),
            ("str_top.json", "\"x\""),
            ("null_top.json", "null"),
        ] {
            let p = dir.join(name);
            fs::write(&p, body).unwrap();
            let err = load_settings_from(&p).unwrap_err();
            assert!(err.contains(name), "최상위 비객체 오류에 경로 포함 ({name}): {err}");
        }

        // 5. 깨진 JSON → Err (경로·행/열 포함)
        let broken = dir.join("broken.json");
        fs::write(&broken, "{ not valid json").unwrap();
        let err = load_settings_from(&broken).unwrap_err();
        assert!(err.contains("broken.json") && err.contains("1행"), "오류에 경로·행 포함: {err}");

        // 6. 잘못된 UTF-8 → Err (경로 포함)
        let bad_utf8 = dir.join("bad_utf8.json");
        fs::write(&bad_utf8, [0xFF, 0xFE, 0x00]).unwrap();
        let err = load_settings_from(&bad_utf8).unwrap_err();
        assert!(err.contains("bad_utf8.json"), "오류에 경로 포함: {err}");

        // 7. 여러 줄 설정의 3행 타입 불일치 → Err (경로·3행 위치 포함, 원문 설정 값은 오류 문구에 노출 금지)
        let bad_type = dir.join("bad_type.json");
        fs::write(
            &bad_type,
            "{\n  \"devtools\": false,\n  \"allow_web_frames\": \"SENTINEL_BAD_VALUE_XYZ\"\n}\n",
        )
        .unwrap();
        let err = load_settings_from(&bad_type).unwrap_err();
        assert!(
            err.contains("bad_type.json") && err.contains("3행") && err.contains("열"),
            "오류에 경로·3행·열 포함: {err}"
        );
        assert!(
            !err.contains("SENTINEL_BAD_VALUE_XYZ"),
            "오류 문구에 잘못된 설정 원문 값이 새면 안 됨: {err}"
        );

        // 8. 중복 필드(allow_web_frames: false → true) → Err (경로·행/열 포함)
        let dup_key = dir.join("dup_key.json");
        fs::write(
            &dup_key,
            r#"{"allow_web_frames": false, "allow_web_frames": true}"#,
        )
        .unwrap();
        let err = load_settings_from(&dup_key).unwrap_err();
        assert!(
            err.contains("dup_key.json") && err.contains("1행") && err.contains("열"),
            "중복 필드 오류에 경로·행·열 포함: {err}"
        );

        // 9. 읽기 오류 (디렉터리를 파일 경로로 지정) → Err
        let err = load_settings_from(&dir).unwrap_err();
        assert!(err.contains(&dir.display().to_string()), "읽기 오류에 경로 포함: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    const SHA_A: &str = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF";

    #[test]
    fn credential_defaults_follow_the_final_origin() {
        let mut settings: Settings = serde_json::from_str(r#"{"url":"https://Example.test/a"}"#).unwrap();
        let target = |s: &Settings| s.credential_target_for(&Origin::parse(&s.url).unwrap());
        let first = target(&settings);
        assert_eq!(first, "pinned-webview-window:https://example.test:443");
        settings.url = "https://example.test:443/b?c#d".into();
        assert_eq!(target(&settings), first);
        for url in ["https://other.test", "https://example.test:8443"] {
            settings.apply(&Overrides { url: Some(url.into()), ..Default::default() });
            assert_ne!(target(&settings), first);
        }
        settings.credential_target = Some(" custom ".into());
        assert_eq!(target(&settings), "custom");
    }

    #[test]
    fn log_paths_mask_profiles_including_errors() {
        assert_eq!(
            mask_profile_paths(r"failed (C:\Users\First Last\root.crt) D:/USERS/한글/settings.json", None),
            r"failed (%USERPROFILE%\root.crt) %USERPROFILE%/settings.json"
        );
        let profile = Some(r"D:\Home\Example");
        assert_eq!(mask_profile_paths(r"d:/home/example/log", profile), "%USERPROFILE%/log");
        assert_eq!(mask_profile_paths(r"D:\Home\Examples\file", profile), r"D:\Home\Examples\file");
        assert_eq!(mask_profile_paths(r"C:\Users\Example", None), "%USERPROFILE%");
        assert_eq!(mask_profile_paths("https://example.test/a", None), "https://example.test/a");
    }

    #[test]
    fn defaults_have_no_target_and_fail_validation() {
        let s = Settings::default();
        assert!(s.url.is_empty() && s.root_ca_path.is_empty() && s.root_sha256.is_empty());
        assert_eq!(s.credential_target, None);
        let err = s.validate().unwrap_err();
        assert!(err.contains("url") && err.contains("root_ca_path") && err.contains("root_sha256"), "{err}");
    }

    #[test]
    fn overrides_from_args_and_env() {
        let cli = Overrides::from_args([
            "--url",
            "https://app.example.test:8443/",
            "--root-ca=C:/certs/root.crt",
            "--root-sha256",
            SHA_A,
            "--credential-target",
            "my-app",
            "--title=My App",
            "--config",
            "custom.json",
        ])
        .unwrap();
        assert_eq!(cli.url.as_deref(), Some("https://app.example.test:8443/"));
        assert_eq!(cli.root_ca_path.as_deref(), Some("C:/certs/root.crt"));
        assert_eq!(cli.credential_target.as_deref(), Some("my-app"));
        assert_eq!(cli.title.as_deref(), Some("My App"));
        assert_eq!(cli.config, Some(PathBuf::from("custom.json")));

        assert_eq!(Overrides::from_args(["--bogus=value"]).unwrap_err(), "unknown CLI argument");
        assert!(Overrides::from_args(["--url"]).is_err());
        assert_eq!(Overrides::from_args(Vec::<String>::new()).unwrap(), Overrides::default());

        let env = Overrides::from_env(|k| match k {
            ENV_URL => Some("https://localhost:8443/".into()),
            ENV_ROOT_CA => Some("env.crt".into()),
            ENV_ROOT_SHA256 => Some(SHA_A.into()),
            ENV_CREDENTIAL_TARGET => Some("   ".into()), // 공백만 → 무시
            _ => None,
        });
        assert_eq!(env.credential_target, None);

        // 우선순위: 파일 < 환경 변수 < CLI
        let mut s = Settings::default();
        s.apply(&env);
        assert_eq!(s.url, "https://localhost:8443/");
        s.apply(&cli);
        assert_eq!(s.url, "https://app.example.test:8443/");
        assert_eq!(s.root_ca_path, "C:/certs/root.crt");
        assert_eq!(s.credential_target.as_deref(), Some("my-app"));
        assert!(s.validate().is_ok());
    }

    #[test]
    fn validate_rejects_bad_values() {
        let good = Settings {
            url: "https://app.example.test:8443/".into(),
            root_ca_path: "root.crt".into(),
            root_sha256: SHA_A.into(),
            ..Settings::default()
        };
        assert!(good.validate().is_ok());
        let mut s = good.clone();
        s.url = "http://app.example.test:8443/".into();
        assert!(s.validate().is_err());
        let mut s = good.clone();
        s.root_sha256 = "ABCD".into();
        assert!(s.validate().is_err());
        let mut s = good.clone();
        s.credential_target = Some(String::new());
        assert!(s.validate().is_err());
        let mut s = good;
        s.credential_target = Some("a\nb".into());
        assert!(s.validate().is_err());
    }

    #[test]
    fn resolve_settings_with_explicit_config_file() {
        let dir = unique_temp_dir("resolve");
        let file = dir.join("settings.json");
        fs::write(
            &file,
            format!(r#"{{"url":"https://app.example.test:8443/","root_ca_path":"root.crt","root_sha256":"{SHA_A}","title":"Example"}}"#),
        )
        .unwrap();
        let cli = Overrides { config: Some(file.clone()), ..Overrides::default() };
        let env = Overrides { credential_target: Some("from-env".into()), ..Overrides::default() };
        let s = resolve_settings(&cli, &env).unwrap();
        assert_eq!(s.title, "Example");
        assert_eq!(s.credential_target.as_deref(), Some("from-env"));

        let missing = Overrides { config: Some(dir.join("nope.json")), ..Overrides::default() };
        assert!(resolve_settings(&missing, &Overrides::default()).unwrap_err().contains("nope.json"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn example_settings_file_parses() {
        let text = include_str!("../settings.example.json");
        let s: Settings = serde_json::from_str(text).expect("settings.example.json 해석");
        assert!(s.validate().is_ok(), "{:?}", s.validate());
        assert!(s.url.starts_with("https://app.example.test"));
    }

    #[test]
    fn browser_args() {
        let mut s = Settings::default();
        let a = s.browser_arguments();
        assert!(has_flag(&a, "--disable-gpu") && has_flag(&a, "--disable-software-rasterizer"));
        s.disable_gpu = false;
        let a = s.browser_arguments();
        assert!(!has_flag(&a, "--disable-gpu") && !has_flag(&a, "--disable-software-rasterizer"));
        // --disable-gpu-compositing 이 있어도 --disable-gpu 는 따로 붙어야 한다
        s.disable_gpu = true;
        s.extra_browser_args = "--in-process-gpu".into();
        s.browser_args = Some("--disable-gpu-compositing".into());
        let a = s.browser_arguments();
        assert!(has_flag(&a, "--disable-gpu") && a.ends_with("--in-process-gpu"));
        assert_eq!(a.matches("--disable-software-rasterizer").count(), 1);
    }
}
