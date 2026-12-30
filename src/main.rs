//! pinned-webview-window — 설정한 웹 앱 하나만 여는 가벼운 WebView2 창.
//! A lightweight WebView2 window that opens exactly one configured HTTPS origin.
//!
//! - 주소창·탭·확장 없음. 설정한 주소의 출처(scheme+host+port)만 창 안에서 연다.
//! - 램 절약: 전용 사용자 데이터 폴더, Chromium 인자, 최소화 시 메모리 목표 Low.
//! - 로그인: HTTP basic-auth → Windows 자격 증명 관리자 (대상 이름은 `credential_target` 설정).
//! - 인증서: 설정한 루트 하나로만 검증 (pin.rs). 저장소에 설치하지 않는다.

#![windows_subsystem = "windows"]

mod config;
mod cred;
mod pin;

use std::{cell::RefCell, ffi::c_void, mem::size_of, result::Result, time::Instant};

use config::{log, Origin, Settings, WindowState};
use pin::Probe;
use webview2_com::{Microsoft::Web::WebView2::Win32::*, *};
use windows::{
    core::{w, Interface, BOOL, HSTRING, PCWSTR, PWSTR},
    Win32::{
        Foundation::*,
        Graphics::Gdi::{
            GetMonitorInfoW, MonitorFromWindow, COLOR_WINDOW, HBRUSH, MONITORINFO,
            MONITOR_DEFAULTTONEAREST,
        },
        System::{
            Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
            LibraryLoader::GetModuleHandleW,
            Threading::CreateMutexW,
        },
        UI::{
            HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2},
            Shell::ShellExecuteW,
            WindowsAndMessaging::*,
        },
    },
};

const CLASS_NAME: PCWSTR = w!("PinnedWebViewWindow");
const MUTEX_NAME: PCWSTR = w!("Local\\pinned-webview-window");
const WM_APP_PROBE: u32 = WM_APP + 1;
const WM_APP_BLOCK: u32 = WM_APP + 2;
const TIMER_LIVE_WATCH: usize = 1;
const LIVE_WATCH_TIMEOUT_MS: u32 = 5_000;
const RELOAD_WINDOW_MS: u64 = 60_000;
const RELOAD_MAX_IN_WINDOW: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeKind {
    Startup,
    Auth,
}

struct ProbeMsg {
    kind: ProbeKind,
    result: Probe,
}

struct PendingAuth {
    args: ICoreWebView2BasicAuthenticationRequestedEventArgs,
    deferral: ICoreWebView2Deferral,
}

/// 라이브 인증서 감시(`Security.enable`) 준비 상태.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LiveWatchState {
    Pending,
    Ready,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LiveWatchEvent {
    EnableSucceeded,
    EnableFailed(String),
    TimerFired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InitHookAction {
    Continue,
    FailInit(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RuntimeFrameHookAction {
    Continue,
    BlockWindow(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LivePayloadCheck {
    CacheHit,
    NeedsVerify {
        ders: Vec<Vec<u8>>,
        chain_hashes: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NavigateAction {
    Wait,
    Navigate,
    Block(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavDecision {
    Allow,
    Cancel,
    CancelAndOpenExternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PermissionHandleOutcome {
    FrameCastFailed,
    Allowed,
    DenySucceeded,
    DenyFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PermissionHandleAction {
    Noop,
    SetHandled,
    BlockWindow(&'static str),
}

const PERM_BLOCK_FRAME_CAST: &str = "하위 프레임 권한 인터페이스 변환 실패로 보안 차단";
const PERM_BLOCK_FRAME_DENY: &str = "하위 프레임 권한 거부 설정 실패로 보안 차단";
const PERM_BLOCK_TOP_DENY: &str = "권한 거부 설정 실패로 보안 차단";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReloadDecision {
    Allow { attempt: usize },
    LimitExceeded,
    SkippedBlocked,
}

/// 60초 창 안 3회 허용 · 4회째 차단 (`blocked` 상태면 0회).
#[derive(Debug, Default)]
struct ReloadLimiter {
    timestamps_ms: Vec<u64>,
}

impl ReloadLimiter {
    fn record_and_decide(&mut self, now_ms: u64, blocked: bool) -> ReloadDecision {
        if blocked {
            return ReloadDecision::SkippedBlocked;
        }
        self.timestamps_ms
            .retain(|&ts| now_ms.saturating_sub(ts) < RELOAD_WINDOW_MS);
        if self.timestamps_ms.len() >= RELOAD_MAX_IN_WINDOW {
            return ReloadDecision::LimitExceeded;
        }
        self.timestamps_ms.push(now_ms);
        ReloadDecision::Allow {
            attempt: self.timestamps_ms.len(),
        }
    }
}

struct ComGuard(bool);

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct State {
    hwnd: HWND,
    started_at: Instant,
    settings: Settings,
    origin: Origin,
    root_der: Result<Vec<u8>, String>,
    controller: Option<ICoreWebView2Controller>,
    webview: Option<ICoreWebView2>,
    startup_probe: Option<Probe>,
    live_watch: LiveWatchState,
    live_watch_started_ms: Option<u64>,
    navigated: bool,
    blocked: Option<String>,
    minimized: bool,
    zoom: f64,
    reload_limiter: ReloadLimiter,
    auth_tries: u32,
    auth_pending: Vec<PendingAuth>,
    /// 로그인 전 인증서 확인 ~ 응답(대화상자 포함)이 끝날 때까지 true. 그동안 온 요청은 auth_pending 에 쌓기만 한다.
    auth_busy: bool,
    save_on_success: Option<(String, cred::Secret)>,
    last_user: String,
    /// 현재 탐색에서 이미 확인한 전체 인증서 체인(각 요소의 SHA-256). 최상위 대상 탐색 시작·차단 시 초기화한다.
    live_cert: Option<Vec<String>>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// 상태에 잠깐 접근. 안에서 WebView·대화상자 API 를 부르지 말 것 (재진입 방지).
fn with<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    STATE.with(|cell| match cell.try_borrow_mut() {
        Ok(mut guard) => guard.as_mut().map(f),
        Err(_) => None,
    })
}

fn webview() -> Option<ICoreWebView2> {
    with(|s| s.webview.clone()).flatten()
}

fn controller() -> Option<ICoreWebView2Controller> {
    with(|s| s.controller.clone()).flatten()
}

fn take_string(f: impl FnOnce(*mut PWSTR) -> windows::core::Result<()>) -> String {
    take_string_result(f).unwrap_or_default()
}

fn take_string_result(f: impl FnOnce(*mut PWSTR) -> windows::core::Result<()>) -> Result<String, ()> {
    let mut p = PWSTR::null();
    match f(&mut p) {
        Ok(()) if !p.is_null() => Ok(take_pwstr(p)),
        Ok(()) => Ok(String::new()),
        Err(_) => Err(()),
    }
}

fn error_box(hwnd: Option<HWND>, text: &str) {
    let text = HSTRING::from(text);
    let caption = HSTRING::from(config::app_title());
    unsafe {
        MessageBoxW(hwnd, &text, &caption, MB_OK | MB_ICONWARNING);
    }
}

/// 단조 시각(`started_ms`, `now_ms`) 기준으로 라이브 감시 상태를 전이한다.
/// `Security.enable` 완료 콜백과 `WM_TIMER` 가 동일한 마감(`LIVE_WATCH_TIMEOUT_MS`)을 공유하며,
/// 마감(`elapsed >= 5000ms`) 이후 도착한 성공 콜백도 `Failed` 로 처리한다.
fn transition_live_watch(
    current: &LiveWatchState,
    started_ms: u64,
    now_ms: u64,
    event: LiveWatchEvent,
) -> LiveWatchState {
    if *current != LiveWatchState::Pending {
        return current.clone();
    }
    let elapsed = now_ms.saturating_sub(started_ms);
    match event {
        LiveWatchEvent::EnableFailed(e) => {
            LiveWatchState::Failed(format!("Security.enable 실패 — 실제 연결 인증서 감시 불가: {e}"))
        }
        LiveWatchEvent::TimerFired => {
            if elapsed >= LIVE_WATCH_TIMEOUT_MS as u64 {
                LiveWatchState::Failed(format!(
                    "실제 연결 인증서 감시(Security.enable) 시간 초과 ({}초)",
                    LIVE_WATCH_TIMEOUT_MS / 1000
                ))
            } else {
                LiveWatchState::Pending
            }
        }
        LiveWatchEvent::EnableSucceeded => {
            if elapsed >= LIVE_WATCH_TIMEOUT_MS as u64 {
                LiveWatchState::Failed(format!(
                    "실제 연결 인증서 감시(Security.enable) 마감 초과 ({elapsed}ms >= {LIVE_WATCH_TIMEOUT_MS}ms)"
                ))
            } else {
                LiveWatchState::Ready
            }
        }
    }
}

fn decide_required_init_hook(name: &str, ok: bool) -> InitHookAction {
    if ok {
        InitHookAction::Continue
    } else {
        InitHookAction::FailInit(format!("필수 WebView2 보안 훅 등록 실패: {name}"))
    }
}

fn decide_subframe_hook_install(
    frame2_nav_ok: bool,
    frame3_perm_ok: bool,
    frame7_child_ok: bool,
) -> RuntimeFrameHookAction {
    if !frame2_nav_ok {
        return RuntimeFrameHookAction::BlockWindow(
            "하위 프레임 탐색 보안 훅(ICoreWebView2Frame2) 등록 실패".into(),
        );
    }
    if !frame3_perm_ok {
        return RuntimeFrameHookAction::BlockWindow(
            "하위 프레임 권한 보안 훅(ICoreWebView2Frame3) 등록 실패".into(),
        );
    }
    if !frame7_child_ok {
        return RuntimeFrameHookAction::BlockWindow(
            "중첩 프레임 감시 훅(ICoreWebView2Frame7) 등록 실패".into(),
        );
    }
    RuntimeFrameHookAction::Continue
}

/// 첫 대상 탐색 진행 여부를 판정한다.
/// 라이브 인증서 감시(`Security.enable`)가 `Ready` 가 되기 전에는 시작 프로브가 먼저 끝나도 탐색을 보류한다.
fn decide_startup_navigation(
    navigated: bool,
    has_webview: bool,
    blocked: Option<&str>,
    root_err: Option<&str>,
    startup_probe: Option<&Probe>,
    live_watch: &LiveWatchState,
) -> NavigateAction {
    if navigated || !has_webview {
        return NavigateAction::Wait;
    }
    if let Some(r) = blocked {
        return NavigateAction::Block(r.to_string());
    }
    if let Some(e) = root_err {
        return NavigateAction::Block(e.to_string());
    }
    match live_watch {
        LiveWatchState::Failed(r) => return NavigateAction::Block(r.clone()),
        LiveWatchState::Pending => return NavigateAction::Wait,
        LiveWatchState::Ready => {}
    }
    match startup_probe {
        None => NavigateAction::Wait,
        Some(Probe::Mismatch(r)) => NavigateAction::Block(r.clone()),
        Some(Probe::Ok(_)) | Some(Probe::Unreachable(_)) => NavigateAction::Navigate,
    }
}

/// `GetMessageW` 루프: `> 0` 만 디스패치하고, `0` 은 정상 종료, 음수(`-1`)는 즉시 오류 종료한다.
fn run_message_loop<T, F, D>(mut next_msg: F, mut dispatch: D) -> Result<usize, i32>
where
    F: FnMut() -> (i32, T),
    D: FnMut(T),
{
    let mut dispatched = 0usize;
    loop {
        let (r, item) = next_msg();
        if r > 0 {
            dispatch(item);
            dispatched += 1;
        } else if r == 0 {
            return Ok(dispatched);
        } else {
            return Err(r);
        }
    }
}

/// `TrySuspend` 완료 시 이미 창이 복원(`!still_minimized`)됐고 컨트롤러/WebView 가 살아 있으면 `Resume()` 1회.
fn should_resume_after_try_suspend(
    hr_ok: bool,
    suspended_ok: bool,
    still_minimized: bool,
    has_active_webview: bool,
) -> bool {
    hr_ok && suspended_ok && !still_minimized && has_active_webview
}

fn handle_setup_controller_result<E, C, M, D>(
    res: Result<(), E>,
    close_ctl: C,
    show_error: M,
    destroy_window: D,
) where
    E: std::fmt::Display,
    C: FnOnce(),
    M: FnOnce(&str),
    D: FnOnce(),
{
    if let Err(e) = res {
        let msg = format!("WebView 설정에 실패했습니다.\n{e}");
        close_ctl();
        show_error(&msg);
        destroy_window();
    }
}

fn main() {
    // 한 번만 실행: 이미 떠 있으면 그 창을 앞으로.
    let _mutex = unsafe { CreateMutexW(None, false, MUTEX_NAME) };
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        if let Ok(existing) = unsafe { FindWindowW(CLASS_NAME, PCWSTR::null()) } {
            unsafe {
                if IsIconic(existing).as_bool() {
                    let _ = ShowWindow(existing, SW_RESTORE);
                }
                let _ = SetForegroundWindow(existing);
            }
        }
        return;
    }

    let _com = ComGuard(unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.is_ok());
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    // 데이터 폴더(WebView2 프로필)에 쓸 수 있어야 한다. 샌드박스(예: 다른 앱 안에서 실행)에 묶이면
    // 여기서 막히고 WebView2 는 "컨트롤러 생성 실패"만 내므로, 미리 확인해서 알아듣게 알린다.
    let dir = config::data_dir();
    let writable = std::fs::create_dir_all(&dir).and_then(|_| {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(config::log_file_name()))
            .map(|_| ())
    });
    if let Err(e) = writable {
        error_box(
            None,
            &format!(
                "데이터 폴더에 쓸 수 없습니다.\n{}\n{e}\n\n\
                 다른 프로그램(샌드박스) 안에서 실행된 것 같습니다.\n\
                 탐색기에서 exe 를 직접 더블클릭해 실행하거나 PWW_DATA_DIR 로 쓸 수 있는 폴더를 지정하세요.",
                dir.display()
            ),
        );
        return;
    }
    log(&format!("시작 v{} ({})", env!("CARGO_PKG_VERSION"), dir.display()));

    let settings = match config::load_settings() {
        Ok(s) => s,
        Err(e) => {
            log("설정 로드 실패");
            error_box(None, &e);
            return;
        }
    };
    config::set_app_title(&settings.title);
    let origin = match Origin::parse(&settings.url) {
        Some(o) if o.scheme == "https" => o,
        _ => {
            error_box(None, "url 이 올바른 https 주소가 아닙니다.");
            return;
        }
    };
    cred::set_target(settings.credential_target_for(&origin));
    let root_der = pin::load_root(&settings.root_ca_path, &settings.root_sha256);
    match &root_der {
        Ok(_) => log(&format!(
            "고정 루트 읽음 ({})",
            pin::short(&pin::normalize_hex(&settings.root_sha256))
        )),
        Err(e) => log(&format!("고정 루트 문제: {e}")),
    }

    let hwnd = match create_window() {
        Some(h) => h,
        None => {
            error_box(None, "창을 만들지 못했습니다.");
            return;
        }
    };
    let zoom = config::load_window_state().map(|w| w.zoom).unwrap_or(0.0);

    let root_for_probe = root_der.clone().ok();
    STATE.with(|cell| {
        *cell.borrow_mut() = Some(State {
            hwnd,
            started_at: Instant::now(),
            settings: settings.clone(),
            origin: origin.clone(),
            root_der,
            controller: None,
            webview: None,
            startup_probe: None,
            live_watch: LiveWatchState::Pending,
            live_watch_started_ms: None,
            navigated: false,
            blocked: None,
            minimized: false,
            zoom,
            reload_limiter: ReloadLimiter::default(),
            auth_tries: 0,
            auth_pending: Vec::new(),
            auth_busy: false,
            save_on_success: None,
            last_user: String::new(),
            live_cert: None,
        })
    });

    if let Some(root) = root_for_probe {
        // 확인이 끝나야 연다 (WinHTTP 시간 제한 5초씩이라 서버가 꺼져 있어도 끝난다).
        spawn_probe(hwnd, ProbeKind::Startup, origin.clone(), root);
    }

    if let Err(e) = create_webview(hwnd, &settings) {
        log(&format!("WebView2 시작 실패: {e}"));
        error_box(Some(hwnd), &format!("WebView2 를 시작하지 못했습니다.\n{e}"));
        unsafe {
            let _ = DestroyWindow(hwnd);
        }
    }

    if let Err(code) = run_message_loop(
        || {
            let mut msg = MSG::default();
            let r = unsafe { GetMessageW(&mut msg, None, 0, 0).0 };
            (r, msg)
        },
        |msg| unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        },
    ) {
        log(&format!("GetMessageW 오류 ({code}) — 메시지 루프 즉시 종료"));
    }
    log("종료");
}

fn create_window() -> Option<HWND> {
    unsafe {
        let instance = GetModuleHandleW(None).ok()?;
        let class = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(window_proc),
            hInstance: instance.into(),
            hIcon: LoadIconW(Some(instance.into()), PCWSTR(1 as _))
                .or_else(|_| LoadIconW(None, IDI_APPLICATION))
                .unwrap_or_default(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            hbrBackground: HBRUSH((COLOR_WINDOW.0 + 1) as usize as *mut c_void),
            lpszClassName: CLASS_NAME,
            ..Default::default()
        };
        if RegisterClassW(&class) == 0 {
            return None;
        }
        let title = HSTRING::from(config::app_title());
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            CLASS_NAME,
            &title,
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            None,
            None,
            Some(instance.into()),
            None,
        )
        .ok()?;

        let saved = config::load_window_state().filter(WindowState::is_valid);
        let mut placement = WINDOWPLACEMENT {
            length: size_of::<WINDOWPLACEMENT>() as u32,
            ..Default::default()
        };
        let _ = GetWindowPlacement(hwnd, &mut placement);
        match saved {
            Some(s) => {
                placement.rcNormalPosition = RECT {
                    left: s.left,
                    top: s.top,
                    right: s.right,
                    bottom: s.bottom,
                };
                placement.showCmd = if s.maximized {
                    SW_SHOWMAXIMIZED.0 as u32
                } else {
                    SW_SHOWNORMAL.0 as u32
                };
            }
            None => {
                // 처음: 화면 작업 영역의 약 80% 크기로 가운데.
                let mut mi = MONITORINFO {
                    cbSize: size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                let monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                if GetMonitorInfoW(monitor, &mut mi).as_bool() {
                    let wa = mi.rcWork;
                    let (ww, wh) = (wa.right - wa.left, wa.bottom - wa.top);
                    let (w, h) = (ww * 4 / 5, wh * 17 / 20);
                    placement.rcNormalPosition = RECT {
                        left: wa.left + (ww - w) / 2,
                        top: wa.top + (wh - h) / 2,
                        right: wa.left + (ww - w) / 2 + w,
                        bottom: wa.top + (wh - h) / 2 + h,
                    };
                }
                placement.showCmd = SW_SHOWNORMAL.0 as u32;
            }
        }
        placement.flags = WINDOWPLACEMENT_FLAGS(0);
        let _ = SetWindowPlacement(hwnd, &placement);
        Some(hwnd)
    }
}

fn save_window_state(hwnd: HWND) {
    let mut placement = WINDOWPLACEMENT {
        length: size_of::<WINDOWPLACEMENT>() as u32,
        ..Default::default()
    };
    if unsafe { GetWindowPlacement(hwnd, &mut placement) }.is_err() {
        return;
    }
    let r = placement.rcNormalPosition;
    let maximized = placement.showCmd == SW_SHOWMAXIMIZED.0 as u32
        || (placement.showCmd == SW_SHOWMINIMIZED.0 as u32
            && (placement.flags.0 & WPF_RESTORETOMAXIMIZED.0) != 0);
    let zoom = controller()
        .and_then(|c| {
            let mut z = 0.0;
            unsafe { c.ZoomFactor(&mut z) }.ok().map(|_| z)
        })
        .unwrap_or(1.0);
    config::save_window_state(&WindowState {
        left: r.left,
        top: r.top,
        right: r.right,
        bottom: r.bottom,
        maximized,
        zoom,
    });
}

fn spawn_probe(hwnd: HWND, kind: ProbeKind, origin: Origin, root: Vec<u8>) {
    let hwnd_raw = hwnd.0 as isize;
    std::thread::spawn(move || {
        let started = Instant::now();
        let result = pin::probe(origin.host_for_tls(), origin.port, &root);
        log(&format!(
            "인증서 확인({kind:?}) {}ms: {}",
            started.elapsed().as_millis(),
            describe_probe(&result)
        ));
        let msg = Box::into_raw(Box::new(ProbeMsg { kind, result }));
        let posted = unsafe {
            PostMessageW(
                Some(HWND(hwnd_raw as *mut c_void)),
                WM_APP_PROBE,
                WPARAM(0),
                LPARAM(msg as isize),
            )
        };
        if posted.is_err() {
            drop(unsafe { Box::from_raw(msg) });
        }
    });
}

fn describe_probe(p: &Probe) -> String {
    match p {
        Probe::Ok(d) => format!("OK — {d}"),
        Probe::Mismatch(d) => format!("불일치 — {d}"),
        Probe::Unreachable(d) => format!("연결 안 됨 — {d}"),
    }
}

/// 차단 상태를 즉시 확정하고 보류 인증을 취소한 뒤 UI 차단 화면을 비동기 게시한다.
fn trigger_block_async(reason: String) {
    let post_target = with(|s| {
        let newly_blocked = s.blocked.is_none();
        if newly_blocked {
            s.blocked = Some(reason.clone());
        }
        s.live_cert = None;
        if newly_blocked { Some(s.hwnd) } else { None }
    })
    .flatten();
    cancel_pending_auth();
    if let Some(hwnd) = post_target {
        let p = Box::into_raw(Box::new(reason));
        if unsafe { PostMessageW(Some(hwnd), WM_APP_BLOCK, WPARAM(0), LPARAM(p as isize)) }.is_err()
        {
            drop(unsafe { Box::from_raw(p) });
        }
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn format_non_secure_reason(state: &str) -> String {
    let shown = if state.is_empty() { "(없음)" } else { state };
    format!("비보안 연결 상태(securityState={shown}) — 서버가 꺼져 있었다면 서버를 켠 뒤 창을 다시 여세요")
}

fn format_block_html(reason: &str) -> String {
    format!(
        r#"<!doctype html><html lang="ko"><meta charset="utf-8"><title>{title} — 차단됨</title>
<style>:root{{color-scheme:light dark}}body{{font-family:"Segoe UI","Malgun Gothic",sans-serif;margin:40px;line-height:1.7;max-width:760px}}code{{word-break:break-all}}</style>
<h2>{title}: 연결을 막았습니다 (connection blocked)</h2>
<p><b>이유:</b> {}</p>
<p>서버 인증서가 고정해 둔 루트 인증서와 맞지 않거나 보안 연결을 확인할 수 없습니다.
안전을 위해 <b>비밀번호를 보내지 않았습니다.</b></p>
<p>서버가 꺼져 있었다면 <b>서버를 켠 뒤 창을 다시 여세요.</b></p>
<p>서버의 루트 인증서를 새로 만든 것이 확실하다면 <code>settings.json</code>(기본 <code>%LOCALAPPDATA%\pinned-webview-window\</code>) 의
<code>root_sha256</code> 을 새 지문으로 바꾼 뒤 창을 닫고 다시 여세요. 기록: <code>pinned-webview-window.log</code></p>
</html>"#,
        html_escape(reason),
        title = html_escape(config::app_title())
    )
}

/// 차단 화면. 이후 대상 출처로의 이동은 창을 다시 열 때까지 모두 막는다.
fn block(reason: String) {
    log(&format!("차단: {reason}"));
    // 차단 확정 + 보류 인증 즉시 취소 (비동기 대기 중 자격 증명 전송 방지)
    let wv = with(|s| {
        s.blocked = Some(reason.clone());
        s.live_cert = None;
        s.navigated = s.webview.is_some();
        s.webview.clone()
    })
    .flatten();
    cancel_pending_auth();
    let Some(wv) = wv else {
        return;
    };
    log("차단 화면 표시");
    let html = HSTRING::from(format_block_html(&reason));
    unsafe {
        let _ = wv.NavigateToString(&html);
    }
}

fn maybe_navigate() {
    enum Next {
        Go(String),
        Block(String),
    }
    let next = with(|s| {
        let action = decide_startup_navigation(
            s.navigated,
            s.webview.is_some(),
            s.blocked.as_deref(),
            s.root_der.as_ref().err().map(|e| e.as_str()),
            s.startup_probe.as_ref(),
            &s.live_watch,
        );
        match action {
            NavigateAction::Wait => None,
            NavigateAction::Block(reason) => Some(Next::Block(reason)),
            NavigateAction::Navigate => {
                s.navigated = true;
                Some(Next::Go(s.settings.url.clone()))
            }
        }
    })
    .flatten();
    match next {
        Some(Next::Go(url)) => {
            if let Some(wv) = webview() {
                log("열기");
                let url = HSTRING::from(url);
                unsafe {
                    let _ = wv.Navigate(&url);
                }
            }
        }
        Some(Next::Block(reason)) => block(reason),
        None => {}
    }
}

fn create_webview(hwnd: HWND, settings: &Settings) -> Result<(), String> {
    let options = CoreWebView2EnvironmentOptions::default();
    unsafe {
        options.set_additional_browser_arguments(settings.browser_arguments());
        options.set_exclusive_user_data_folder_access(true);
        options.set_enable_tracking_prevention(false);
    }
    let options: ICoreWebView2EnvironmentOptions = options.into();
    let user_data = HSTRING::from(config::data_dir().as_os_str());

    let handler = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |result, env| {
        let env = match (result, env) {
            (Ok(()), Some(env)) => env,
            (r, _) => {
                let msg = format!("WebView2 환경 생성 실패: {r:?}");
                log(&msg);
                error_box(
                    Some(hwnd),
                    &format!("{msg}\n\n같은 앱의 다른 창이 이미 이 데이터 폴더를 쓰고 있을 수 있습니다."),
                );
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                return Ok(());
            }
        };
        let ctl_handler =
            CreateCoreWebView2ControllerCompletedHandler::create(Box::new(move |result, ctl| {
                match (result, ctl) {
                    (Ok(()), Some(ctl)) => {
                        let res = setup_controller(hwnd, ctl.clone());
                        handle_setup_controller_result(
                            res,
                            || unsafe {
                                let _ = ctl.Close();
                            },
                            |msg| {
                                log(msg);
                                error_box(Some(hwnd), msg);
                            },
                            || unsafe {
                                let _ = DestroyWindow(hwnd);
                            },
                        );
                    }
                    (r, _) => {
                        log(&format!("WebView2 컨트롤러 생성 실패: {r:?}"));
                        error_box(Some(hwnd), "WebView2 컨트롤러를 만들지 못했습니다.");
                        unsafe {
                            let _ = DestroyWindow(hwnd);
                        }
                    }
                }
                Ok(())
            }));
        unsafe { env.CreateCoreWebView2Controller(hwnd, &ctl_handler) }
    }));

    unsafe { CreateCoreWebView2EnvironmentWithOptions(PCWSTR::null(), &user_data, &options, &handler) }
        .map_err(|e| e.to_string())
}

fn attach_frame_handlers(frame: &ICoreWebView2Frame) {
    let mut token = 0i64;
    let frame2_nav_ok = unsafe {
        frame.cast::<ICoreWebView2Frame2>().and_then(|frame2| {
            frame2.add_NavigationStarting(
                &FrameNavigationStartingEventHandler::create(Box::new(|_, args| {
                    if let Some(args) = args {
                        on_navigation_starting(&args, false);
                    }
                    Ok(())
                })),
                &mut token,
            )
        })
    }
    .is_ok();
    let frame3_perm_ok = unsafe {
        frame.cast::<ICoreWebView2Frame3>().and_then(|frame3| {
            frame3.add_PermissionRequested(
                &FramePermissionRequestedEventHandler::create(Box::new(|_, args| {
                    if let Some(args) = args {
                        on_frame_permission_requested(&args);
                    }
                    Ok(())
                })),
                &mut token,
            )
        })
    }
    .is_ok();
    let frame7_child_ok = unsafe {
        frame.cast::<ICoreWebView2Frame7>().and_then(|frame7| {
            frame7.add_FrameCreated(
                &FrameChildFrameCreatedEventHandler::create(Box::new(|_, args| {
                    if let Some(args) = args {
                        match args.Frame() {
                            Ok(child) => attach_frame_handlers(&child),
                            Err(e) => {
                                trigger_block_async(format!("중첩 프레임 객체 조회 실패: {e}"));
                            }
                        }
                    }
                    Ok(())
                })),
                &mut token,
            )
        })
    }
    .is_ok();

    if let RuntimeFrameHookAction::BlockWindow(reason) =
        decide_subframe_hook_install(frame2_nav_ok, frame3_perm_ok, frame7_child_ok)
    {
        trigger_block_async(reason);
    }
}

fn setup_controller(hwnd: HWND, controller: ICoreWebView2Controller) -> Result<(), String> {
    let wv = unsafe { controller.CoreWebView2() }.map_err(|e| format!("CoreWebView2 조회 실패: {e}"))?;
    let (devtools, zoom) = with(|s| (s.settings.devtools, s.zoom)).unwrap_or((false, 0.0));

    unsafe {
        let settings = wv.Settings().map_err(|e| format!("Settings 조회 실패: {e}"))?;
        settings.SetIsStatusBarEnabled(false).map_err(|e| e.to_string())?;
        settings.SetAreDevToolsEnabled(devtools).map_err(|e| e.to_string())?;
        settings.SetIsZoomControlEnabled(true).map_err(|e| e.to_string())?;
        settings.SetAreHostObjectsAllowed(false).map_err(|e| e.to_string())?;
        settings.SetIsWebMessageEnabled(false).map_err(|e| e.to_string())?;
        if let Ok(s4) = settings.cast::<ICoreWebView2Settings4>() {
            let _ = s4.SetIsPasswordAutosaveEnabled(false);
            let _ = s4.SetIsGeneralAutofillEnabled(false);
        }
        if let Ok(s6) = settings.cast::<ICoreWebView2Settings6>() {
            let _ = s6.SetIsSwipeNavigationEnabled(false);
        }
    }

    let mut token = 0i64;
    unsafe {
        wv.add_NavigationStarting(
            &NavigationStartingEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    on_navigation_starting(&args, true);
                }
                Ok(())
            })),
            &mut token,
        )
        .map_err(|e| e.to_string())?;
        wv.add_FrameNavigationStarting(
            &NavigationStartingEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    on_navigation_starting(&args, false);
                }
                Ok(())
            })),
            &mut token,
        )
        .map_err(|e| e.to_string())?;
        wv.add_NavigationCompleted(
            &NavigationCompletedEventHandler::create(Box::new(|sender, args| {
                if let (Some(sender), Some(args)) = (sender, args) {
                    on_navigation_completed(&sender, &args);
                }
                Ok(())
            })),
            &mut token,
        )
        .map_err(|e| e.to_string())?;
        wv.add_NewWindowRequested(
            &NewWindowRequestedEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    on_new_window(&args);
                }
                Ok(())
            })),
            &mut token,
        )
        .map_err(|e| e.to_string())?;
        wv.add_PermissionRequested(
            &PermissionRequestedEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    on_permission_requested(&args);
                }
                Ok(())
            })),
            &mut token,
        )
        .map_err(|e| e.to_string())?;
        wv.add_ProcessFailed(
            &ProcessFailedEventHandler::create(Box::new(|sender, args| {
                if let (Some(sender), Some(args)) = (sender, args) {
                    on_process_failed(&sender, &args);
                }
                Ok(())
            })),
            &mut token,
        )
        .map_err(|e| e.to_string())?;

        // ICoreWebView2_4(FrameCreated · DownloadStarting)는 필수 보안 훅: 조회·등록 실패 시 초기화 실패.
        let wv4_res = wv.cast::<ICoreWebView2_4>();
        if let InitHookAction::FailInit(msg) = decide_required_init_hook("ICoreWebView2_4", wv4_res.is_ok()) {
            return Err(msg);
        }
        let wv4 = wv4_res.map_err(|e| e.to_string())?;
        let fc_res = wv4.add_FrameCreated(
            &FrameCreatedEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    match args.Frame() {
                        Ok(frame) => attach_frame_handlers(&frame),
                        Err(e) => trigger_block_async(format!("프레임 객체 조회 실패: {e}")),
                    }
                }
                Ok(())
            })),
            &mut token,
        );
        if let InitHookAction::FailInit(msg) = decide_required_init_hook("FrameCreated", fc_res.is_ok()) {
            return Err(msg);
        }
        let dl_res = wv4.add_DownloadStarting(
            &DownloadStartingEventHandler::create(Box::new(|_, args| {
                if let Some(args) = args {
                    on_download_starting(&args);
                }
                Ok(())
            })),
            &mut token,
        );
        if let InitHookAction::FailInit(msg) = decide_required_init_hook("DownloadStarting", dl_res.is_ok()) {
            return Err(msg);
        }

        if let Ok(wv10) = wv.cast::<ICoreWebView2_10>() {
            wv10.add_BasicAuthenticationRequested(
                &BasicAuthenticationRequestedEventHandler::create(Box::new(|_, args| {
                    if let Some(args) = args {
                        on_basic_auth(args);
                    }
                    Ok(())
                })),
                &mut token,
            )
            .map_err(|e| e.to_string())?;
        } else {
            log("경고: ICoreWebView2_10 없음 — 자동 로그인 불가");
        }

        if let Ok(wv14) = wv.cast::<ICoreWebView2_14>() {
            wv14.add_ServerCertificateErrorDetected(
                &ServerCertificateErrorDetectedEventHandler::create(Box::new(|_, args| {
                    if let Some(args) = args {
                        on_certificate_error(&args);
                    }
                    Ok(())
                })),
                &mut token,
            )
            .map_err(|e| e.to_string())?;
        }

        controller
            .add_ZoomFactorChanged(
                &ZoomFactorChangedEventHandler::create(Box::new(|sender, _| {
                    if let Some(c) = sender {
                        let mut z = 0.0;
                        if c.ZoomFactor(&mut z).is_ok() {
                            with(|s| s.zoom = z);
                        }
                    }
                    Ok(())
                })),
                &mut token,
            )
            .map_err(|e| e.to_string())?;

        if zoom > 0.2 && zoom < 5.0 {
            let _ = controller.SetZoomFactor(zoom);
        }
    }

    let minimized = unsafe { IsIconic(hwnd).as_bool() };
    with(|s| {
        s.controller = Some(controller.clone());
        s.webview = Some(wv.clone());
        s.minimized = false;
    });
    resize(hwnd);
    unsafe {
        let _ = controller.SetIsVisible(true);
        let _ = controller.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
    }
    if minimized {
        set_minimized(true);
    }
    log("WebView 준비됨");

    // 라이브 인증서 감시(Security.enable)가 단조 마감(5초) 안에 완료돼야 첫 대상 탐색을 허용한다.
    with(|s| s.live_watch_started_ms = Some(s.started_at.elapsed().as_millis() as u64));
    let timer_ok = unsafe { SetTimer(Some(hwnd), TIMER_LIVE_WATCH, LIVE_WATCH_TIMEOUT_MS, None) } != 0;
    if !timer_ok {
        let reason = "실제 연결 인증서 감시 타이머 생성 실패".to_string();
        with(|s| s.live_watch = LiveWatchState::Failed(reason.clone()));
        block(reason);
        return Ok(());
    }
    if let Err(e) = watch_live_certificate(hwnd, &wv) {
        unsafe {
            let _ = KillTimer(Some(hwnd), TIMER_LIVE_WATCH);
        }
        let reason = format!("실제 연결 인증서 감시 설정 실패: {e}");
        with(|s| s.live_watch = LiveWatchState::Failed(reason.clone()));
        block(reason);
        return Ok(());
    }

    maybe_navigate();
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UrlKind {
    /// about:blank, about:srcdoc (빈 문서·iframe 초기 문서)
    Internal,
    /// data: — 이 앱의 차단 화면(NavigateToString)만 허용, 나머지는 막는다.
    Data,
    Same,
    /// 다른 출처. true 면 기본 브라우저로 넘길 수 있는 http(s) 주소 (blob: 제외).
    Other(bool),
}

fn classify_with_origin(url: &str, allowed: Option<&Origin>) -> UrlKind {
    let lower = url.trim().to_ascii_lowercase();
    if lower == "about:blank" || lower.starts_with("about:blank#") || lower == "about:srcdoc" {
        return UrlKind::Internal;
    }
    if lower.starts_with("data:") {
        return UrlKind::Data;
    }
    let is_blob = config::strip_blob_prefix(url).is_some();
    match (Origin::parse(url), allowed) {
        (Some(o), Some(mine)) if &o == mine => UrlKind::Same,
        (Some(o), _) => UrlKind::Other(!is_blob && (o.scheme == "https" || o.scheme == "http")),
        (None, _) => UrlKind::Other(false),
    }
}

fn classify(url: &str) -> UrlKind {
    let origin = with(|s| s.origin.clone());
    classify_with_origin(url, origin.as_ref())
}

fn decide_navigation(
    uri: &str,
    top_level: bool,
    user_initiated: bool,
    blocked: bool,
    allow_web_frames: bool,
    allowed_origin: &Origin,
) -> NavDecision {
    match classify_with_origin(uri, Some(allowed_origin)) {
        UrlKind::Internal => NavDecision::Allow,
        UrlKind::Data => {
            if top_level && blocked {
                NavDecision::Allow
            } else {
                NavDecision::Cancel
            }
        }
        UrlKind::Same => {
            if blocked {
                NavDecision::Cancel
            } else {
                NavDecision::Allow
            }
        }
        UrlKind::Other(_) if !top_level => {
            if !blocked && allow_web_frames && config::is_allowed_external_frame_url(uri) {
                NavDecision::Allow
            } else {
                NavDecision::Cancel
            }
        }
        UrlKind::Other(is_http) => {
            if top_level && is_http && user_initiated {
                NavDecision::CancelAndOpenExternal
            } else {
                NavDecision::Cancel
            }
        }
    }
}

fn decide_permission(uri: Option<&str>, blocked: bool, allowed_origin: &Origin) -> bool {
    if blocked {
        return false;
    }
    match uri {
        Some(u) => config::is_allowed_permission_uri(u, allowed_origin),
        None => false,
    }
}

/// 권한 요청 처리 결과에 따른 후속 행동을 판정한다.
/// 차단 사유는 요청 URI 원문을 포함하지 않는 고정 문구만 사용한다.
fn decide_permission_handling(
    is_frame: bool,
    outcome: PermissionHandleOutcome,
) -> PermissionHandleAction {
    match (is_frame, outcome) {
        (_, PermissionHandleOutcome::Allowed) => PermissionHandleAction::Noop,
        (true, PermissionHandleOutcome::DenySucceeded) => PermissionHandleAction::SetHandled,
        (false, PermissionHandleOutcome::DenySucceeded) => PermissionHandleAction::Noop,
        (true, PermissionHandleOutcome::FrameCastFailed) => {
            PermissionHandleAction::BlockWindow(PERM_BLOCK_FRAME_CAST)
        }
        (true, PermissionHandleOutcome::DenyFailed) => {
            PermissionHandleAction::BlockWindow(PERM_BLOCK_FRAME_DENY)
        }
        (false, PermissionHandleOutcome::FrameCastFailed)
        | (false, PermissionHandleOutcome::DenyFailed) => {
            PermissionHandleAction::BlockWindow(PERM_BLOCK_TOP_DENY)
        }
    }
}

fn decide_download(uri: Option<&str>, blocked: bool, allowed_origin: &Origin) -> bool {
    if blocked {
        return false;
    }
    match uri {
        Some(u) => config::is_allowed_download_uri(u, allowed_origin),
        None => false,
    }
}

fn should_accept_auth_request(uri: &str, blocked: bool, allowed_origin: &Origin) -> bool {
    !blocked && matches!(classify_with_origin(uri, Some(allowed_origin)), UrlKind::Same)
}

fn open_external(url: &str) {
    // http(s) 만, 제어 문자·공백 없는 것만 기본 브라우저로.
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return;
    }
    let target = HSTRING::from(url);
    unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &target,
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
}

fn on_navigation_starting(args: &ICoreWebView2NavigationStartingEventArgs, top_level: bool) {
    let uri = take_string(|p| unsafe { args.Uri(p) });
    let mut user = BOOL(0);
    unsafe {
        let _ = args.IsUserInitiated(&mut user);
    }
    // 로그인 시도 횟수는 여기서 초기화하지 않는다: Chromium 은 401 화면을 먼저 띄우고
    // 자격 증명을 받은 뒤 다시 이동할 수 있어서, 여기서 0 으로 돌리면 틀린 저장값을 무한 반복한다.
    // 초기화는 로그인 성공(HTTP 2xx/3xx) 또는 사용자가 취소했을 때만.
    let Some((blocked, web_frames, origin)) =
        with(|s| (s.blocked.is_some(), s.settings.allow_web_frames, s.origin.clone()))
    else {
        unsafe {
            let _ = args.SetCancel(true);
        }
        return;
    };
    let decision = decide_navigation(
        &uri,
        top_level,
        user.as_bool(),
        blocked,
        web_frames,
        &origin,
    );
    match decision {
        NavDecision::Allow => {
            if top_level && matches!(classify_with_origin(&uri, Some(&origin)), UrlKind::Same) {
                // 새 최상위 대상 탐색이 시작되면 라이브 인증서 캐시를 비워 재검증한다.
                with(|s| s.live_cert = None);
            }
        }
        NavDecision::Cancel => {
            unsafe {
                let _ = args.SetCancel(true);
            }
            log(&format!(
                "{} 이동 막음: {}",
                if top_level { "창" } else { "프레임" },
                redact_url_for_log(&uri, 200)
            ));
        }
        NavDecision::CancelAndOpenExternal => {
            unsafe {
                let _ = args.SetCancel(true);
            }
            log(&format!(
                "창 이동 막음 → 기본 브라우저로: {}",
                redact_url_for_log(&uri, 200)
            ));
            open_external(&uri);
        }
    }
}

fn on_permission_requested(args: &ICoreWebView2PermissionRequestedEventArgs) {
    let uri_res = take_string_result(|p| unsafe { args.Uri(p) });
    let allowed = with(|s| (s.blocked.is_some(), s.origin.clone()))
        .map(|(blocked, origin)| decide_permission(uri_res.as_deref().ok(), blocked, &origin))
        .unwrap_or(false);
    let outcome = if allowed {
        PermissionHandleOutcome::Allowed
    } else {
        let deny_ok = unsafe { args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY) }.is_ok();
        log(&format!(
            "권한 요청 거부(set_state_ok={deny_ok}): {}",
            uri_res
                .as_deref()
                .map(|u| redact_url_for_log(u, 160))
                .unwrap_or_else(|_| "(URI 조회 실패)".into())
        ));
        if deny_ok {
            PermissionHandleOutcome::DenySucceeded
        } else {
            PermissionHandleOutcome::DenyFailed
        }
    };
    if let PermissionHandleAction::BlockWindow(reason) = decide_permission_handling(false, outcome)
    {
        log(reason);
        trigger_block_async(reason.to_string());
    }
}

fn on_frame_permission_requested(args: &ICoreWebView2PermissionRequestedEventArgs2) {
    let outcome = if let Ok(base) = args.cast::<ICoreWebView2PermissionRequestedEventArgs>() {
        let uri_res = take_string_result(|p| unsafe { base.Uri(p) });
        let allowed = with(|s| (s.blocked.is_some(), s.origin.clone()))
            .map(|(blocked, origin)| decide_permission(uri_res.as_deref().ok(), blocked, &origin))
            .unwrap_or(false);
        if allowed {
            PermissionHandleOutcome::Allowed
        } else {
            let deny_ok = unsafe { base.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY) }.is_ok();
            log(&format!(
                "프레임 권한 요청 거부(set_state_ok={deny_ok}): {}",
                uri_res
                    .as_deref()
                    .map(|u| redact_url_for_log(u, 160))
                    .unwrap_or_else(|_| "(URI 조회 실패)".into())
            ));
            if deny_ok {
                PermissionHandleOutcome::DenySucceeded
            } else {
                PermissionHandleOutcome::DenyFailed
            }
        }
    } else {
        log("프레임 권한 기본 인터페이스 변환 실패 — 창 차단 확정 후 최상위 PermissionRequested 로 위임");
        PermissionHandleOutcome::FrameCastFailed
    };
    match decide_permission_handling(true, outcome) {
        PermissionHandleAction::Noop => {}
        PermissionHandleAction::SetHandled => unsafe {
            let _ = args.SetHandled(true);
        },
        PermissionHandleAction::BlockWindow(reason) => {
            // SetHandled(true) 를 호출하지 않아 최상위 PermissionRequested 도 차단 상태로 거부하도록 넘긴다.
            log(reason);
            trigger_block_async(reason.to_string());
        }
    }
}

fn on_download_starting(args: &ICoreWebView2DownloadStartingEventArgs) {
    let uri_res: Result<String, ()> = unsafe { args.DownloadOperation() }
        .map_err(|_| ())
        .and_then(|op| take_string_result(|p| unsafe { op.Uri(p) }));
    let allowed = with(|s| (s.blocked.is_some(), s.origin.clone()))
        .map(|(blocked, origin)| decide_download(uri_res.as_deref().ok(), blocked, &origin))
        .unwrap_or(false);
    if !allowed {
        unsafe {
            let _ = args.SetCancel(true);
            let _ = args.SetHandled(true);
        }
        log(&format!(
            "다운로드 취소(대상 출처 제한): {}",
            uri_res
                .as_deref()
                .map(|u| redact_url_for_log(u, 160))
                .unwrap_or_else(|_| "(URI 조회 실패)".into())
        ));
    }
}

fn on_process_failed(sender: &ICoreWebView2, args: &ICoreWebView2ProcessFailedEventArgs) {
    let mut kind = COREWEBVIEW2_PROCESS_FAILED_KIND::default();
    unsafe {
        let _ = args.ProcessFailedKind(&mut kind);
    }
    log(&format!("WebView 프로세스 실패 kind={}", kind.0));
    if kind == COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED {
        if let Some(hwnd) = with(|s| s.hwnd) {
            error_box(
                Some(hwnd),
                "WebView2 브라우저 프로세스가 종료되었습니다. 창을 다시 여세요.",
            );
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
        }
    } else if kind == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED {
        let decision = with(|s| {
            let now_ms = s.started_at.elapsed().as_millis() as u64;
            let blocked = s.blocked.is_some();
            let d = s.reload_limiter.record_and_decide(now_ms, blocked);
            if matches!(d, ReloadDecision::LimitExceeded) && s.blocked.is_none() {
                s.blocked = Some("렌더러 반복 종료로 자동 재로드 중단".into());
            }
            (d, s.hwnd)
        });
        match decision {
            Some((ReloadDecision::Allow { attempt }, _)) => {
                log(&format!("렌더러 종료 → 자동 재로드 ({attempt}/{RELOAD_MAX_IN_WINDOW}, 60초 내)"));
                unsafe {
                    let _ = sender.Reload();
                }
            }
            Some((ReloadDecision::LimitExceeded, hwnd)) => {
                log("렌더러 60초 내 4회 이상 종료 → 자동 재로드 중단 및 창 종료");
                cancel_pending_auth();
                error_box(
                    Some(hwnd),
                    "WebView2 렌더러 프로세스가 반복 종료되어 자동 재로드를 중단했습니다.\n창을 다시 여세요.",
                );
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            Some((ReloadDecision::SkippedBlocked, _)) => {
                log("차단 상태이므로 렌더러 자동 재로드 생략");
            }
            None => {}
        }
    }
}

fn on_new_window(args: &ICoreWebView2NewWindowRequestedEventArgs) {
    let uri = take_string(|p| unsafe { args.Uri(p) });
    let mut user = BOOL(0);
    unsafe {
        let _ = args.SetHandled(true); // 새 창은 만들지 않는다
        let _ = args.IsUserInitiated(&mut user);
    }
    match classify(&uri) {
        UrlKind::Same => {
            let blocked = with(|s| s.blocked.is_some()).unwrap_or(true);
            if blocked {
                log(&format!("새 창 요청 막음(차단 상태): {}", redact_url_for_log(&uri, 200)));
                return;
            }
            log(&format!("새 창 요청 → 이 창에서 열기: {}", redact_url_for_log(&uri, 200)));
            if let Some(wv) = webview() {
                let target = HSTRING::from(uri);
                unsafe {
                    let _ = wv.Navigate(&target);
                }
            }
        }
        UrlKind::Other(true) if user.as_bool() => {
            log(&format!("새 창 요청 → 기본 브라우저로: {}", redact_url_for_log(&uri, 200)));
            open_external(&uri);
        }
        _ => log(&format!("새 창 요청 막음: {}", redact_url_for_log(&uri, 200))),
    }
}

fn redact_url_for_log(url: &str, n: usize) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "[redacted]".into();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    let s = format!("{scheme}://{host}");
    if Origin::parse(&s).is_none() {
        return "[redacted]".into();
    }
    if s.chars().count() > n {
        format!("{}…", s.chars().take(n).collect::<String>())
    } else {
        s
    }
}

fn on_navigation_completed(sender: &ICoreWebView2, args: &ICoreWebView2NavigationCompletedEventArgs) {
    let source = take_string(|p| unsafe { sender.Source(p) });
    if !matches!(classify(&source), UrlKind::Same) {
        return;
    }
    let mut ok = BOOL(0);
    unsafe {
        let _ = args.IsSuccess(&mut ok);
    }
    let status = args
        .cast::<ICoreWebView2NavigationCompletedEventArgs2>()
        .ok()
        .and_then(|a| {
            let mut code = 0i32;
            unsafe { a.HttpStatusCode(&mut code) }.ok().map(|_| code)
        })
        .unwrap_or(0);
    log(&format!("열림 성공={} HTTP {status}", ok.as_bool()));

    if ok.as_bool() && (200..400).contains(&status) {
        let to_save = with(|s| {
            s.auth_tries = 0;
            s.save_on_success.take()
        })
        .flatten();
        if let Some((user, secret)) = to_save {
            match cred::write(&user, &secret) {
                Ok(()) => log("자격 증명 저장함"),
                Err(e) => log(&e),
            }
        }
    } else if status == 401 {
        with(|s| s.save_on_success = None);
    }
}

/// WebView 가 실제로 쓴 연결의 인증서 체인을 DevTools `Security` 도메인으로 받아
/// 고정 루트로 다시 확인한다 (페이지 보안 상태가 바뀔 때마다 이벤트가 온다).
/// 등록과 `Security.enable` 이 완료되기 전에는 첫 대상 탐색을 시작하지 않는다.
fn watch_live_certificate(hwnd: HWND, wv: &ICoreWebView2) -> windows::core::Result<()> {
    let mut token = 0i64;
    unsafe {
        let receiver = wv.GetDevToolsProtocolEventReceiver(w!("Security.visibleSecurityStateChanged"))?;
        receiver.add_DevToolsProtocolEventReceived(
            &DevToolsProtocolEventReceivedEventHandler::create(Box::new(|sender, args| {
                if let (Some(sender), Some(args)) = (sender, args) {
                    let json = take_string(|p| args.ParameterObjectAsJson(p));
                    on_security_state(&sender, &json);
                }
                Ok(())
            })),
            &mut token,
        )?;
        wv.CallDevToolsProtocolMethod(
            w!("Security.enable"),
            w!("{}"),
            &CallDevToolsProtocolMethodCompletedHandler::create(Box::new(move |result, _| {
                let _ = KillTimer(Some(hwnd), TIMER_LIVE_WATCH);
                let event = match result {
                    Ok(()) => LiveWatchEvent::EnableSucceeded,
                    Err(e) => LiveWatchEvent::EnableFailed(e.to_string()),
                };
                let outcome = with(|s| {
                    if s.live_watch != LiveWatchState::Pending {
                        return None;
                    }
                    let started_ms = s.live_watch_started_ms.unwrap_or(0);
                    let now_ms = s.started_at.elapsed().as_millis() as u64;
                    let next = transition_live_watch(&s.live_watch, started_ms, now_ms, event);
                    s.live_watch = next.clone();
                    Some(next)
                })
                .flatten();
                match outcome {
                    Some(LiveWatchState::Ready) => {
                        log("실제 연결 인증서 감시(Security.enable) 활성화됨");
                        maybe_navigate();
                    }
                    Some(LiveWatchState::Failed(reason)) => {
                        block(reason);
                    }
                    _ => {}
                }
                Ok(())
            })),
        )?;
    }
    Ok(())
}

/// `Security.visibleSecurityStateChanged` JSON 에서 인증서 체인(DER)을 엄격히 추출·검증한다.
/// 깨진 JSON, `securityState != "secure"`, 누락/빈 체인, base64/DER 해석 실패는 모두 `Err` 로 차단한다.
fn parse_security_state_certs(json: &str) -> Result<Vec<Vec<u8>>, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("보안 상태 JSON 해석 실패: {e}"))?;
    let state = value
        .pointer("/visibleSecurityState/securityState")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if state != "secure" {
        return Err(format_non_secure_reason(state));
    }
    let arr = value
        .pointer("/visibleSecurityState/certificateSecurityState/certificate")
        .and_then(|c| c.as_array())
        .ok_or_else(|| "보안 상태에 인증서 체인 없음".to_string())?;
    if arr.is_empty() {
        return Err("보안 상태의 인증서 체인이 비어 있음".to_string());
    }
    let mut ders = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let b64 = item
            .as_str()
            .ok_or_else(|| format!("인증서 체인[{idx}] 문자열 아님"))?;
        let der = pin::base64_to_der(b64)
            .ok_or_else(|| format!("인증서 체인[{idx}] base64 해석 실패"))?;
        pin::validate_der_cert(&der)
            .map_err(|e| format!("인증서 체인[{idx}] {e}"))?;
        ders.push(der);
    }
    Ok(ders)
}

/// 라이브 보안 이벤트 페이로드를 파싱·모든 체인 요소 DER 검증 후 전체 체인 해시로 캐시 적중 여부를 판정한다.
fn evaluate_live_security_payload(
    json: &str,
    cached_chain: Option<&[String]>,
) -> Result<LivePayloadCheck, String> {
    let ders = parse_security_state_certs(json)?;
    let mut chain_hashes = Vec::with_capacity(ders.len());
    for (idx, der) in ders.iter().enumerate() {
        let h = pin::sha256_hex(der);
        if h.is_empty() {
            return Err(format!("인증서 체인[{idx}] SHA-256 계산 실패"));
        }
        chain_hashes.push(h);
    }
    if cached_chain == Some(chain_hashes.as_slice()) {
        return Ok(LivePayloadCheck::CacheHit);
    }
    Ok(LivePayloadCheck::NeedsVerify { ders, chain_hashes })
}

fn on_security_state(sender: &ICoreWebView2, json: &str) {
    if with(|s| s.blocked.is_some()).unwrap_or(true) {
        return;
    }
    let source = take_string(|p| unsafe { sender.Source(p) });
    if !matches!(classify(&source), UrlKind::Same) {
        return;
    }
    let Some((root, host, cached_chain)) = with(|s| {
        (
            s.root_der.clone(),
            s.origin.host_for_tls().to_string(),
            s.live_cert.clone(),
        )
    }) else {
        return;
    };
    let (ders, chain_hashes) = match evaluate_live_security_payload(json, cached_chain.as_deref()) {
        Ok(LivePayloadCheck::CacheHit) => return,
        Ok(LivePayloadCheck::NeedsVerify { ders, chain_hashes }) => (ders, chain_hashes),
        Err(e) => {
            trigger_block_async(format!("페이지 보안 상태 오류: {e}"));
            return;
        }
    };
    let result = root.and_then(|root| pin::verify_chain(&root, &ders[0], &ders[1..], &host));
    match result {
        Ok(d) => {
            with(|s| s.live_cert = Some(chain_hashes));
            log(&format!("실제 연결 인증서 OK — {d}"));
        }
        Err(e) => trigger_block_async(format!("페이지 연결 인증서: {e}")),
    }
}

fn on_certificate_error(args: &ICoreWebView2ServerCertificateErrorDetectedEventArgs) {
    let uri = take_string(|p| unsafe { args.RequestUri(p) });
    let mut status = COREWEBVIEW2_WEB_ERROR_STATUS::default();
    unsafe {
        let _ = args.ErrorStatus(&mut status);
    }
    let decision = (|| -> Result<String, String> {
        if !matches!(classify(&uri), UrlKind::Same) {
            return Err(format!("대상이 아닌 주소의 인증서 오류: {}", redact_url_for_log(&uri, 120)));
        }
        let (root, host) = with(|s| (s.root_der.clone(), s.origin.host_for_tls().to_string()))
            .ok_or("상태 없음")?;
        let root = root?;
        let cert = unsafe { args.ServerCertificate() }.map_err(|e| e.to_string())?;
        let leaf_pem = take_string(|p| unsafe { cert.ToPemEncoding(p) });
        let leaf = pin::pem_to_der(&leaf_pem).ok_or("서버 인증서 해석 실패")?;
        let mut others = Vec::new();
        if let Ok(chain) = unsafe { cert.PemEncodedIssuerCertificateChain() } {
            let mut count = 0u32;
            unsafe {
                let _ = chain.Count(&mut count);
            }
            for i in 0..count {
                let pem = take_string(|p| unsafe { chain.GetValueAtIndex(i, p) });
                if let Some(der) = pin::pem_to_der(&pem) {
                    others.push(der);
                }
            }
        }
        pin::verify_chain(&root, &leaf, &others, &host)
    })();
    match decision {
        Ok(d) => {
            log(&format!(
                "인증서 오류(status {}) → 고정 루트 확인 OK, 허용: {d}",
                status.0
            ));
            unsafe {
                let _ = args.SetAction(COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_ALWAYS_ALLOW);
            }
        }
        Err(e) => {
            unsafe {
                let _ = args.SetAction(COREWEBVIEW2_SERVER_CERTIFICATE_ERROR_ACTION_CANCEL);
            }
            if matches!(classify(&uri), UrlKind::Same) {
                trigger_block_async(format!("인증서 오류(status {}): {e}", status.0));
            } else {
                log(&format!("인증서 오류 취소: {e}"));
            }
        }
    }
}

fn on_basic_auth(args: ICoreWebView2BasicAuthenticationRequestedEventArgs) {
    let uri = take_string(|p| unsafe { args.Uri(p) });
    let (blocked, accepted) = with(|s| {
        let blocked = s.blocked.is_some();
        let accepted = should_accept_auth_request(&uri, blocked, &s.origin);
        (blocked, accepted)
    })
    .unwrap_or((true, false));
    if !accepted {
        if !blocked {
            log(&format!("대상이 아닌 주소의 로그인 요청 취소: {}", redact_url_for_log(&uri, 120)));
        }
        unsafe {
            let _ = args.SetCancel(true);
        }
        return;
    }
    let deferral = match unsafe { args.GetDeferral() } {
        Ok(d) => d,
        Err(e) => {
            log(&format!("로그인 지연 처리 실패: {e}"));
            unsafe {
                let _ = args.SetCancel(true);
            }
            return;
        }
    };
    with(|s| s.auth_pending.push(PendingAuth { args, deferral }));
    start_auth_probe();
}

/// 비밀번호를 보내기 전에 서버 인증서를 직접 확인한다.
/// 확인·대화상자가 진행 중이면(auth_busy) 아무것도 하지 않는다 — 쌓인 요청은 끝난 뒤 함께 처리된다.
fn start_auth_probe() {
    let start = with(|s| {
        if s.auth_busy || s.auth_pending.is_empty() {
            return None;
        }
        if s.blocked.is_some() {
            return Some(Err(None));
        }
        match &s.root_der {
            Ok(root) => {
                s.auth_busy = true;
                Some(Ok((s.hwnd, s.origin.clone(), root.clone())))
            }
            Err(e) => Some(Err(Some(e.clone()))),
        }
    })
    .flatten();
    match start {
        Some(Ok((hwnd, origin, root))) => spawn_probe(hwnd, ProbeKind::Auth, origin, root),
        Some(Err(reason)) => {
            cancel_pending_auth();
            if let Some(e) = reason {
                trigger_block_async(e);
            }
        }
        None => {}
    }
}

fn cancel_pending_auth() {
    let pending = with(|s| std::mem::take(&mut s.auth_pending)).unwrap_or_default();
    for p in pending {
        unsafe {
            let _ = p.args.SetCancel(true);
            let _ = p.deferral.Complete();
        }
    }
}

fn answer_pending_auth(hwnd: HWND) {
    let (tries, last_user) = match with(|s| {
        let t = s.auth_tries;
        s.auth_tries += 1;
        (t, s.last_user.clone())
    }) {
        Some(v) => v,
        None => return cancel_pending_auth(),
    };

    let stored = cred::read();
    let creds = match (tries, stored) {
        (0, Some((user, secret))) => {
            log("저장된 자격 증명으로 로그인");
            Some((user, secret, false))
        }
        (_, stored) => {
            let hint = stored.map(|(u, _)| u).unwrap_or(last_user);
            log(if tries > 0 {
                "로그인 실패 → 다시 입력 요청"
            } else {
                "로그인 입력 요청"
            });
            match cred::prompt(hwnd, &hint, tries > 0) {
                cred::Prompt::Entered { user, secret, save } => Some((user, secret, save)),
                cred::Prompt::Cancelled => None,
            }
        }
    };

    // 대화상자가 떠 있는 동안 온 요청도 함께 가져온다. 그사이 차단됐으면 보내지 않는다.
    let (pending, blocked) = with(|s| (std::mem::take(&mut s.auth_pending), s.blocked.is_some()))
        .unwrap_or((Vec::new(), true));
    if blocked {
        for p in pending {
            unsafe {
                let _ = p.args.SetCancel(true);
                let _ = p.deferral.Complete();
            }
        }
        return;
    }
    match creds {
        None => {
            log("로그인 취소");
            // 취소 뒤 F5 를 누르면 저장된 값부터 다시 시도한다.
            with(|s| s.auth_tries = 0);
            for p in pending {
                unsafe {
                    let _ = p.args.SetCancel(true);
                    let _ = p.deferral.Complete();
                }
            }
        }
        Some((user, secret, save)) => {
            for p in &pending {
                unsafe {
                    if let Ok(resp) = p.args.Response() {
                        let u = HSTRING::from(user.as_str());
                        let _ = resp.SetUserName(&u);
                        let _ = resp.SetPassword(secret.as_pcwstr());
                    }
                    let _ = p.deferral.Complete();
                }
            }
            with(|s| {
                s.last_user = user.clone();
                s.save_on_success = if save { Some((user, secret)) } else { None };
            });
        }
    }
}

fn on_probe(hwnd: HWND, msg: ProbeMsg) {
    match msg.kind {
        ProbeKind::Startup => {
            with(|s| s.startup_probe = Some(msg.result.clone()));
            if let Probe::Mismatch(r) = &msg.result {
                block(format!("시작 확인: {r}"));
            } else {
                maybe_navigate();
            }
        }
        ProbeKind::Auth => {
            let blocked = with(|s| s.blocked.is_some()).unwrap_or(true);
            match msg.result {
                Probe::Ok(_) if !blocked => answer_pending_auth(hwnd),
                Probe::Ok(_) => cancel_pending_auth(),
                Probe::Mismatch(r) => {
                    block(format!("로그인 전 확인: {r}"));
                }
                Probe::Unreachable(r) => {
                    cancel_pending_auth();
                    error_box(
                        Some(hwnd),
                        &format!(
                            "인증서를 확인하지 못해 비밀번호를 보내지 않았습니다.\nF5 로 다시 시도하세요.\n\n{r}"
                        ),
                    );
                    // 안내 상자가 떠 있는 동안 온 요청도 보내지 않는다.
                    cancel_pending_auth();
                }
            }
            // 확인·대화상자가 끝났다. 그사이 새로 쌓인 요청이 있으면 다시 확인부터.
            with(|s| s.auth_busy = false);
            start_auth_probe();
        }
    }
}

fn resize(hwnd: HWND) {
    if let Some(c) = controller() {
        let mut rect = RECT::default();
        unsafe {
            let _ = GetClientRect(hwnd, &mut rect);
            let _ = c.SetBounds(rect);
        }
    }
}

fn set_minimized(minimized: bool) {
    let Some((changed, hide, suspend, ctl, wv)) = with(|s| {
        let changed = s.minimized != minimized;
        s.minimized = minimized;
        (
            changed,
            s.settings.hide_when_minimized,
            s.settings.suspend_when_minimized,
            s.controller.clone(),
            s.webview.clone(),
        )
    }) else {
        return;
    };
    let (Some(ctl), Some(wv)) = (ctl, wv) else { return };
    if !changed {
        return;
    }
    unsafe {
        if minimized {
            if hide {
                let _ = ctl.SetIsVisible(false);
            }
            if let Ok(wv19) = wv.cast::<ICoreWebView2_19>() {
                let _ = wv19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
            }
            if suspend && hide {
                if let Ok(wv3) = wv.cast::<ICoreWebView2_3>() {
                    let _ = wv3.TrySuspend(&TrySuspendCompletedHandler::create(Box::new(|hr, ok| {
                        let hr_ok = hr.is_ok();
                        let suspended_ok = ok;
                        log(&format!("TrySuspend → hr_ok={hr_ok} ok={suspended_ok}"));
                        let resume_wv = with(|s| {
                            if should_resume_after_try_suspend(
                                hr_ok,
                                suspended_ok,
                                s.minimized,
                                s.controller.is_some() && s.webview.is_some(),
                            ) {
                                s.webview.clone()
                            } else {
                                None
                            }
                        })
                        .flatten();
                        if let Some(wv) = resume_wv {
                            if let Ok(wv3) = wv.cast::<ICoreWebView2_3>() {
                                log("TrySuspend 완료 시 이미 복원됨 → Resume 실행");
                                let _ = wv3.Resume();
                            }
                        }
                        Ok(())
                    })));
                }
            }
            log("최소화: 메모리 목표 Low");
        } else {
            if let Ok(wv3) = wv.cast::<ICoreWebView2_3>() {
                let mut suspended = BOOL(0);
                if wv3.IsSuspended(&mut suspended).is_ok() && suspended.as_bool() {
                    let _ = wv3.Resume();
                }
            }
            if let Ok(wv19) = wv.cast::<ICoreWebView2_19>() {
                let _ = wv19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL);
            }
            let _ = ctl.SetIsVisible(true);
            log("복원: 메모리 목표 Normal");
        }
    }
}

extern "system" fn window_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_SIZE => {
                if wparam.0 as u32 == SIZE_MINIMIZED {
                    set_minimized(true);
                } else {
                    set_minimized(false);
                    resize(hwnd);
                }
                LRESULT(0)
            }
            WM_MOVE | WM_MOVING => {
                if let Some(c) = controller() {
                    let _ = c.NotifyParentWindowPositionChanged();
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_SETFOCUS => {
                if let Some(c) = controller() {
                    let _ = c.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
                }
                LRESULT(0)
            }
            WM_DPICHANGED => {
                let r = &*(lparam.0 as *const RECT);
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    r.left,
                    r.top,
                    r.right - r.left,
                    r.bottom - r.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                LRESULT(0)
            }
            WM_GETMINMAXINFO => {
                let mmi = &mut *(lparam.0 as *mut MINMAXINFO);
                mmi.ptMinTrackSize = POINT { x: 320, y: 240 };
                LRESULT(0)
            }
            WM_TIMER => {
                if wparam.0 == TIMER_LIVE_WATCH {
                    let _ = KillTimer(Some(hwnd), TIMER_LIVE_WATCH);
                    let action = with(|s| {
                        if s.live_watch != LiveWatchState::Pending {
                            return None;
                        }
                        let started_ms = s.live_watch_started_ms.unwrap_or(0);
                        let now_ms = s.started_at.elapsed().as_millis() as u64;
                        let next = transition_live_watch(
                            &s.live_watch,
                            started_ms,
                            now_ms,
                            LiveWatchEvent::TimerFired,
                        );
                        match next {
                            LiveWatchState::Failed(reason) => {
                                s.live_watch = LiveWatchState::Failed(reason.clone());
                                Some(Err(reason))
                            }
                            LiveWatchState::Pending => {
                                let elapsed = now_ms.saturating_sub(started_ms);
                                let remain = (LIVE_WATCH_TIMEOUT_MS as u64)
                                    .saturating_sub(elapsed)
                                    .max(10) as u32;
                                Some(Ok(remain))
                            }
                            LiveWatchState::Ready => None,
                        }
                    })
                    .flatten();
                    match action {
                        Some(Err(reason)) => block(reason),
                        Some(Ok(remain_ms)) => {
                            if SetTimer(Some(hwnd), TIMER_LIVE_WATCH, remain_ms, None) == 0 {
                                let reason = "실제 연결 인증서 감시 타이머 재설정 실패".to_string();
                                with(|s| s.live_watch = LiveWatchState::Failed(reason.clone()));
                                block(reason);
                            }
                        }
                        None => {}
                    }
                    return LRESULT(0);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_APP_PROBE => {
                let msg = Box::from_raw(lparam.0 as *mut ProbeMsg);
                on_probe(hwnd, *msg);
                LRESULT(0)
            }
            WM_APP_BLOCK => {
                let reason = Box::from_raw(lparam.0 as *mut String);
                block(*reason);
                LRESULT(0)
            }
            WM_CLOSE => {
                save_window_state(hwnd);
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                let _ = KillTimer(Some(hwnd), TIMER_LIVE_WATCH);
                cancel_pending_auth();
                if let Some(c) = with(|s| {
                    s.webview = None;
                    s.controller.take()
                })
                .flatten()
                {
                    let _ = c.Close();
                }
                STATE.with(|cell| {
                    *cell.borrow_mut() = None;
                });
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 단위 시험 전용 공개 더미 X.509 인증서 (CN=unit-leaf.invalid / CN=unit-inter.invalid, 개인키 미보관).
    const TEST_LEAF_B64: &str = "MIIBMjCB2qADAgECAghzOs3fxbs6ATAKBggqhkjOPQQDAjAgMR4wHAYDVQQDExVkc2gtdW5pdC1sZWFmLmludmFsaWQwHhcNMjYxMTI3MDc1NzAyWhcNNDYxMTI4MDc1NzAyWjAgMR4wHAYDVQQDExVkc2gtdW5pdC1sZWFmLmludmFsaWQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATPRJJocd0hq/roD7q3lOnBWSdID6/9Uo+Dfk5oZjLzP68Ci3F7d3JmDmIb9iUTCpKTgAoyLYtC5+XVFhZPGb9eMAoGCCqGSM49BAMCA0cAMEQCICQ3SvYWz0038K2ZMAG0NkXgbtqNNR8K2DkEZOrKf96UAiAjPyIK1aSM/lAAU9SslgJDC89+yo52RFkP4s+ehfOokA==";
    const TEST_INTER_B64: &str = "MIIBNTCB3aADAgECAgkAithefaH/4HwwCgYIKoZIzj0EAwIwITEfMB0GA1UEAxMWZHNoLXVuaXQtaW50ZXIuaW52YWxpZDAeFw0yNjExMjcwNzU3MDJaFw00NjExMjgwNzU3MDJaMCExHzAdBgNVBAMTFmRzaC11bml0LWludGVyLmludmFsaWQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQYiCmr7Q61JvAsdbH/Jr+Ezi7/bhypsNFnX1Y8kJcXpukZKhcq+cCOect9+oCE7ETzSspBzAeyF2vocimxcVdjMAoGCCqGSM49BAMCA0cAMEQCIAwNLFHuA642Xa4An3yyUVC77PWoMQ9559lv47qg33cAAiA/qJdJU4uCXfIQNOI4ABWkLV7lrZp2bqQ7CcsZEc6d0g==";

    #[test]
    fn url_logs_keep_only_origin_before_truncation() {
        for suffix in ["", "?q=1", "#section", "?q=1#section", "#section?q=1"] {
            let url = format!("https://user:pass@example.test:8443/한글{suffix}");
            assert_eq!(super::redact_url_for_log(&url, 100), "https://example.test:8443");
            assert_eq!(super::redact_url_for_log(&url, 10), "https://ex…");
        }
        assert_eq!(super::redact_url_for_log("https://example.test/path", 100), "https://example.test");
        assert_eq!(super::redact_url_for_log("data:text/plain,private", 100), "[redacted]");
    }

    fn app_origin() -> Origin {
        Origin::parse("https://app.example.test:8443/").unwrap()
    }

    #[test]
    fn startup_gate_waits_for_live_watch_and_fails_closed() {
        let ok_probe = Probe::Ok("ok".into());
        let bad_probe = Probe::Mismatch("wrong root".into());

        // 1) 시작 프로브가 먼저 끝나도 live_watch 가 Pending 이면 탐색 보류
        assert_eq!(
            decide_startup_navigation(false, true, None, None, Some(&ok_probe), &LiveWatchState::Pending),
            NavigateAction::Wait
        );

        // 2) 단조 마감 4,999ms 성공 → Ready → 정상 탐색
        let ready = transition_live_watch(
            &LiveWatchState::Pending,
            1_000,
            5_999,
            LiveWatchEvent::EnableSucceeded,
        );
        assert_eq!(ready, LiveWatchState::Ready);
        assert_eq!(
            decide_startup_navigation(false, true, None, None, Some(&ok_probe), &ready),
            NavigateAction::Navigate
        );

        // 3) 단조 마감 5,000ms 이후 성공 콜백이 WM_TIMER 보다 먼저 와도 Failed → 즉시 Block (탐색 0회)
        let late_ok = transition_live_watch(
            &LiveWatchState::Pending,
            1_000,
            6_000,
            LiveWatchEvent::EnableSucceeded,
        );
        assert!(matches!(late_ok, LiveWatchState::Failed(_)));
        assert!(matches!(
            decide_startup_navigation(false, true, None, None, Some(&ok_probe), &late_ok),
            NavigateAction::Block(_)
        ));

        // 4) WM_TIMER 4,999ms 조기 발화 → Pending 유지, 5,000ms 발화 → Failed (이후 늦은 성공도 Failed 유지)
        assert_eq!(
            transition_live_watch(&LiveWatchState::Pending, 1_000, 5_999, LiveWatchEvent::TimerFired),
            LiveWatchState::Pending
        );
        let timed_out =
            transition_live_watch(&LiveWatchState::Pending, 1_000, 6_000, LiveWatchEvent::TimerFired);
        assert!(matches!(timed_out, LiveWatchState::Failed(_)));
        assert_eq!(
            transition_live_watch(&timed_out, 1_000, 6_001, LiveWatchEvent::EnableSucceeded),
            timed_out
        );

        // 5) EnableFailed → Failed → Block
        let err_state = transition_live_watch(
            &LiveWatchState::Pending,
            1_000,
            1_100,
            LiveWatchEvent::EnableFailed("rpc error".into()),
        );
        assert!(matches!(err_state, LiveWatchState::Failed(_)));
        assert!(matches!(
            decide_startup_navigation(false, true, None, None, Some(&ok_probe), &err_state),
            NavigateAction::Block(_)
        ));

        // 6) 시작 프로브 Mismatch → Block
        assert_eq!(
            decide_startup_navigation(false, true, None, None, Some(&bad_probe), &LiveWatchState::Ready),
            NavigateAction::Block("wrong root".into())
        );

        // 7) 이미 차단됨 → Block 유지, 인증 응답 0회
        assert_eq!(
            decide_startup_navigation(
                false,
                true,
                Some("blocked"),
                None,
                Some(&ok_probe),
                &LiveWatchState::Ready
            ),
            NavigateAction::Block("blocked".into())
        );
        let app = app_origin();
        assert!(should_accept_auth_request("https://app.example.test:8443/", false, &app));
        assert!(!should_accept_auth_request("https://app.example.test:8443/", true, &app));
        assert!(!should_accept_auth_request("https://example.com/", false, &app));
    }

    #[test]
    fn required_hooks_fail_closed_decisions() {
        assert_eq!(decide_required_init_hook("ICoreWebView2_4", true), InitHookAction::Continue);
        assert!(matches!(
            decide_required_init_hook("ICoreWebView2_4", false),
            InitHookAction::FailInit(_)
        ));
        assert!(matches!(
            decide_required_init_hook("DownloadStarting", false),
            InitHookAction::FailInit(_)
        ));
        assert_eq!(
            decide_subframe_hook_install(true, true, true),
            RuntimeFrameHookAction::Continue
        );
        assert!(matches!(
            decide_subframe_hook_install(false, true, true),
            RuntimeFrameHookAction::BlockWindow(_)
        ));
        assert!(matches!(
            decide_subframe_hook_install(true, false, true),
            RuntimeFrameHookAction::BlockWindow(_)
        ));
        assert!(matches!(
            decide_subframe_hook_install(true, true, false),
            RuntimeFrameHookAction::BlockWindow(_)
        ));
    }

    #[test]
    fn permission_handling_fail_closed_decisions() {
        let app = app_origin();
        // 프레임 변환 실패 → 고정 문구 차단 + SetHandled 미호출
        assert_eq!(
            decide_permission_handling(true, PermissionHandleOutcome::FrameCastFailed),
            PermissionHandleAction::BlockWindow(PERM_BLOCK_FRAME_CAST)
        );
        // 프레임 SetState(DENY) 실패 → 고정 문구 차단 + SetHandled 미호출
        assert_eq!(
            decide_permission_handling(true, PermissionHandleOutcome::DenyFailed),
            PermissionHandleAction::BlockWindow(PERM_BLOCK_FRAME_DENY)
        );
        // 프레임 SetState(DENY) 성공 → SetHandled (차단 없음)
        assert_eq!(
            decide_permission_handling(true, PermissionHandleOutcome::DenySucceeded),
            PermissionHandleAction::SetHandled
        );
        // 프레임 허용 → 아무것도 안 함
        assert_eq!(
            decide_permission_handling(true, PermissionHandleOutcome::Allowed),
            PermissionHandleAction::Noop
        );
        // 최상위 SetState(DENY) 실패 → 고정 문구 차단
        assert_eq!(
            decide_permission_handling(false, PermissionHandleOutcome::DenyFailed),
            PermissionHandleAction::BlockWindow(PERM_BLOCK_TOP_DENY)
        );
        // 최상위 SetState(DENY) 성공·허용 → 아무것도 안 함
        assert_eq!(
            decide_permission_handling(false, PermissionHandleOutcome::DenySucceeded),
            PermissionHandleAction::Noop
        );
        assert_eq!(
            decide_permission_handling(false, PermissionHandleOutcome::Allowed),
            PermissionHandleAction::Noop
        );
        // 프레임 실패로 창이 차단 확정된 직후에는 최상위 콜백이 대상 출처여도 거부 판정
        assert!(!decide_permission(Some("https://app.example.test:8443/"), true, &app));
    }

    #[test]
    fn parse_security_state_certs_strict_fail_closed_and_full_chain_cache() {
        // 1) 깨진 JSON → Err
        assert!(parse_security_state_certs("{broken").is_err());

        // 2) 비보안 상태 (M1 선택 나) → securityState 값 + 서버 재실행 안내 포함, 차단 HTML 생성 검증
        for state in ["unknown", "neutral", "insecure", ""] {
            let payload = format!(
                r#"{{"visibleSecurityState":{{"securityState":"{state}","certificateSecurityState":{{"certificate":["{TEST_LEAF_B64}"]}}}}}}"#
            );
            let err = parse_security_state_certs(&payload).unwrap_err();
            let expected_tag = if state.is_empty() {
                "securityState=(없음)".to_string()
            } else {
                format!("securityState={state}")
            };
            assert!(err.contains(&expected_tag), "securityState 값 누락: {err}");
            assert!(
                err.contains("서버가 꺼져 있었다면 서버를 켠 뒤 창을 다시 여세요"),
                "서버 꺼짐 안내 누락: {err}"
            );
            let html = format_block_html(&err);
            assert!(html.contains(&expected_tag));
            assert!(html.contains("서버를 켠 뒤 창을 다시 여세요"));
            assert!(html.contains("비밀번호를 보내지 않았습니다"));
        }

        // 3) certificate 배열 누락 또는 빈 배열 → Err
        assert!(parse_security_state_certs(r#"{"visibleSecurityState":{"securityState":"secure"}}"#).is_err());
        assert!(parse_security_state_certs(
            r#"{"visibleSecurityState":{"securityState":"secure","certificateSecurityState":{"certificate":[]}}}"#
        )
        .is_err());

        // 4) 해석 불가 base64 또는 base64 는 풀리지만 X.509 DER 이 아닌 요소 → 첫 검증 차단
        assert!(parse_security_state_certs(
            r#"{"visibleSecurityState":{"securityState":"secure","certificateSecurityState":{"certificate":["!!!not-base64!!!"]}}}"#
        )
        .is_err());
        let garbage_second = format!(
            r#"{{"visibleSecurityState":{{"securityState":"secure","certificateSecurityState":{{"certificate":["{TEST_LEAF_B64}","AQID"]}}}}}}"#
        );
        assert!(
            evaluate_live_security_payload(&garbage_second, None).is_err(),
            "둘째 요소가 유효 DER 이 아니면 차단해야 함"
        );

        // 5) 정상 전체 체인 → NeedsVerify → 캐시 저장 후 동일 체인 CacheHit
        let full_chain_json = format!(
            r#"{{"visibleSecurityState":{{"securityState":"secure","certificateSecurityState":{{"certificate":["{TEST_LEAF_B64}","{TEST_INTER_B64}"]}}}}}}"#
        );
        let cached = match evaluate_live_security_payload(&full_chain_json, None).unwrap() {
            LivePayloadCheck::NeedsVerify { ders, chain_hashes } => {
                assert_eq!(ders.len(), 2);
                assert_eq!(chain_hashes.len(), 2);
                chain_hashes
            }
            LivePayloadCheck::CacheHit => panic!("초기 검증은 CacheHit 이면 안 됨"),
        };
        assert_eq!(
            evaluate_live_security_payload(&full_chain_json, Some(&cached)).unwrap(),
            LivePayloadCheck::CacheHit
        );

        // 6) 같은 leaf 가 캐시돼 있어도 둘째 요소가 쓰레기면 차단, 체인 구성이 달라지면 재검증(NeedsVerify)
        assert!(
            evaluate_live_security_payload(&garbage_second, Some(&cached)).is_err(),
            "캐시가 있어도 둘째 요소가 쓰레기 DER 이면 차단해야 함"
        );
        let leaf_only_json = format!(
            r#"{{"visibleSecurityState":{{"securityState":"secure","certificateSecurityState":{{"certificate":["{TEST_LEAF_B64}"]}}}}}}"#
        );
        assert!(matches!(
            evaluate_live_security_payload(&leaf_only_json, Some(&cached)).unwrap(),
            LivePayloadCheck::NeedsVerify { .. }
        ));
    }

    #[test]
    fn navigation_permission_and_download_decisions() {
        let app = app_origin();

        // 같은 출처: 허용 (차단 시 취소)
        assert_eq!(
            decide_navigation("https://app.example.test:8443/chat", true, false, false, true, &app),
            NavDecision::Allow
        );
        assert_eq!(
            decide_navigation("https://app.example.test:8443/chat", true, false, true, true, &app),
            NavDecision::Cancel
        );

        // 외부 iframe: 공개 https 허용, 리다이렉트·중첩 프레임의 로컬/사설/평문 목적지 재판정 차단, allow_web_frames=false 전부 차단
        assert_eq!(
            decide_navigation("https://example.com/embed", false, false, false, true, &app),
            NavDecision::Allow
        );
        // 공개 https 프레임이 302 등으로 내부 주소로 리다이렉트될 때 재판정에서 차단
        assert_eq!(
            decide_navigation("https://localhost:8790/redirected", false, false, false, true, &app),
            NavDecision::Cancel
        );
        assert_eq!(
            decide_navigation("https://example.com/embed", false, false, false, false, &app),
            NavDecision::Cancel
        );
        assert_eq!(
            decide_navigation("http://example.com/", false, false, false, true, &app),
            NavDecision::Cancel
        );
        assert_eq!(
            decide_navigation("https://127.0.0.1:8790/", false, false, false, true, &app),
            NavDecision::Cancel
        );
        assert_eq!(
            decide_navigation("https://100.64.0.1/", false, false, false, true, &app),
            NavDecision::Cancel
        );
        assert_eq!(
            decide_navigation("https://[::ffff:127.0.0.1]/", false, false, false, true, &app),
            NavDecision::Cancel
        );
        assert_eq!(
            decide_navigation("https://0x7f000001/", false, false, false, true, &app),
            NavDecision::Cancel
        );
        // 최상위 사용자 클릭 외부 링크는 기본 브라우저로
        assert_eq!(
            decide_navigation("https://example.com/", true, true, false, true, &app),
            NavDecision::CancelAndOpenExternal
        );
        assert_eq!(
            decide_navigation("https://example.com/", true, false, false, true, &app),
            NavDecision::Cancel
        );
        // data: 는 최상위 차단 화면일 때만 허용
        assert_eq!(
            decide_navigation("data:text/html,ok", true, false, true, true, &app),
            NavDecision::Allow
        );
        assert_eq!(
            decide_navigation("data:text/html,xss", false, false, true, true, &app),
            NavDecision::Cancel
        );

        // 권한 판정: 대상 출처만 허용, 외부·불명·차단 시 거부
        assert!(decide_permission(Some("https://app.example.test:8443/"), false, &app));
        assert!(!decide_permission(Some("https://app.example.test:8443/"), true, &app));
        assert!(!decide_permission(Some("https://example.com/"), false, &app));
        assert!(!decide_permission(None, false, &app));

        // 다운로드 판정: 대상 출처가 대상 출처일 때만 허용 (blob: 내부 출처 허용, data:/외부/오류 차단)
        assert!(decide_download(Some("https://app.example.test:8443/a.txt"), false, &app));
        assert!(decide_download(Some("blob:https://app.example.test:8443/uuid"), false, &app));
        assert!(!decide_download(Some("https://app.example.test:8443/a.txt"), true, &app));
        assert!(!decide_download(Some("https://example.com/a.exe"), false, &app));
        assert!(!decide_download(Some("blob:https://example.com/uuid"), false, &app));
        assert!(!decide_download(Some("data:text/plain,hi"), false, &app));
        assert!(!decide_download(None, false, &app));

        // 비ASCII UTF-8 경계 입력: 탐색·권한·다운로드 모두 패닉 없이 취소/거부
        for non_ascii in ["가나다", "a가나", "blob가"] {
            assert_eq!(
                decide_navigation(non_ascii, false, false, false, true, &app),
                NavDecision::Cancel
            );
            assert_eq!(
                decide_navigation(non_ascii, true, true, false, true, &app),
                NavDecision::Cancel
            );
            assert!(!decide_permission(Some(non_ascii), false, &app));
            assert!(!decide_download(Some(non_ascii), false, &app));
        }
    }

    #[test]
    fn reload_limiter_60s_window_and_blocked() {
        let mut lim = ReloadLimiter::default();
        // blocked 상태 → 0회
        assert_eq!(lim.record_and_decide(0, true), ReloadDecision::SkippedBlocked);
        // 60초 안 3회 허용, 4회째 차단
        assert_eq!(lim.record_and_decide(1_000, false), ReloadDecision::Allow { attempt: 1 });
        assert_eq!(lim.record_and_decide(10_000, false), ReloadDecision::Allow { attempt: 2 });
        assert_eq!(lim.record_and_decide(20_000, false), ReloadDecision::Allow { attempt: 3 });
        assert_eq!(lim.record_and_decide(60_999, false), ReloadDecision::LimitExceeded);
        // 60초 경과(61_000 - 1_000 == 60_000) 후 첫 기록 만료 → 다시 1회 허용
        assert_eq!(lim.record_and_decide(61_000, false), ReloadDecision::Allow { attempt: 3 });
        assert_eq!(lim.record_and_decide(61_001, false), ReloadDecision::LimitExceeded);
    }

    #[test]
    fn try_suspend_resume_decision_branches() {
        // 성공 + 복원됨(!minimized) + 컨트롤러 유효 → Resume 1회
        assert!(should_resume_after_try_suspend(true, true, false, true));
        // 여전히 최소화됨 → 0회
        assert!(!should_resume_after_try_suspend(true, true, true, true));
        // 창 종료/컨트롤러 없음 → 0회
        assert!(!should_resume_after_try_suspend(true, true, false, false));
        // TrySuspend 실패(hr 또는 ok=false) → 0회
        assert!(!should_resume_after_try_suspend(false, true, false, true));
        assert!(!should_resume_after_try_suspend(true, false, false, true));
    }

    #[test]
    fn message_loop_exits_immediately_on_error() {
        let mut seq = [1, 1, 0].into_iter();
        let mut dispatched = 0usize;
        let res = run_message_loop(|| (seq.next().unwrap_or(0), ()), |_| dispatched += 1);
        assert_eq!(res, Ok(2));
        assert_eq!(dispatched, 2);

        // GetMessageW 가 -1 을 반환하면 디스패치 없이 즉시 종료
        let mut err_seq = [1, -1, 1].into_iter();
        let mut dispatched = 0usize;
        let res = run_message_loop(|| (err_seq.next().unwrap_or(0), ()), |_| dispatched += 1);
        assert_eq!(res, Err(-1));
        assert_eq!(dispatched, 1);
    }

    #[test]
    fn setup_controller_error_runs_all_cleanup_steps() {
        let log_steps = RefCell::new(Vec::new());
        handle_setup_controller_result(
            Ok::<(), &str>(()),
            || log_steps.borrow_mut().push("close"),
            |_| log_steps.borrow_mut().push("error_box"),
            || log_steps.borrow_mut().push("destroy"),
        );
        assert!(log_steps.borrow().is_empty());

        handle_setup_controller_result(
            Err("mock failure"),
            || log_steps.borrow_mut().push("close"),
            |msg| {
                assert!(msg.contains("mock failure"));
                log_steps.borrow_mut().push("error_box");
            },
            || log_steps.borrow_mut().push("destroy"),
        );
        assert_eq!(*log_steps.borrow(), vec!["close", "error_box", "destroy"]);
    }
}
