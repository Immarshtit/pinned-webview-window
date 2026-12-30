//! 인증서 고정.
//!
//! 자체 호스팅 서버는 흔히 사설 루트(예: Caddy `tls internal`, 사내 CA) 인증서를 쓴다. 그 루트가 이미
//! `CurrentUser\Root` 에 들어 있으면 WebView2 가 인증서 오류를 내지 않는다. 그래서 "오류가 날 때만
//! 지문 비교"로는 고정이 걸리지 않는다. 여기서는 Windows 신뢰 저장소와 상관없이
//! **설정한 루트 하나만 신뢰하는 체인 엔진**(hExclusiveRoot)으로 서버 체인을 직접 검증한다.
//!
//! 쓰는 곳: 시작 전 확인, 비밀번호 보내기 직전 확인(WinHTTP 로 직접 접속),
//! 페이지가 열린 뒤 WebView 실제 연결 인증서 확인(DevTools), WebView2 인증서 오류 이벤트.
//! 인증서 저장소는 읽지도 쓰지도 않는다 (메모리 저장소만 쓴다).

use std::{ffi::c_void, fs, mem::size_of, ptr};

use windows::{
    core::{w, HSTRING, PCWSTR, PWSTR},
    Win32::{
        Networking::WinHttp::*,
        Security::Cryptography::*,
    },
};

/// 확인 결과.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// 고정 루트까지 체인이 맞음 (설명).
    Ok(String),
    /// 연결은 됐는데 인증서가 고정 루트와 맞지 않거나(또는 3xx 리다이렉트·필수 보안 옵션 실패) → 차단.
    Mismatch(String),
    /// 연결 자체가 안 됨 (서버 꺼짐·네트워크).
    Unreachable(String),
}

/// WinHTTP 체인 조회 실패 구분.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// 필수 보안 옵션 설정 실패, 3xx 리다이렉트 응답 등 — `Unreachable` 이 아닌 명시적 차단(`Probe::Mismatch`).
    Blocked(String),
    /// 네트워크 오류·타임아웃·서버 꺼짐.
    Unreachable(String),
}

pub(crate) const PROBE_DISABLE_FEATURES: u32 =
    WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;

pub(crate) fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

pub fn normalize_hex(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut out = [0u8; 32];
    let mut len = out.len() as u32;
    let ok = unsafe {
        CryptHashCertificate2(w!("SHA256"), 0, None, Some(data), Some(out.as_mut_ptr()), &mut len)
    };
    if ok.is_err() || len != 32 {
        return String::new();
    }
    out.iter().map(|b| format!("{b:02X}")).collect()
}

fn decode_string(text: &str, flags: CRYPT_STRING) -> Option<Vec<u8>> {
    let wide: Vec<u16> = text.encode_utf16().collect();
    let mut len = 0u32;
    unsafe { CryptStringToBinaryW(&wide, flags, None, &mut len, None, None) }.ok()?;
    let mut out = vec![0u8; len as usize];
    unsafe { CryptStringToBinaryW(&wide, flags, Some(out.as_mut_ptr()), &mut len, None, None) }
        .ok()?;
    out.truncate(len as usize);
    Some(out)
}

/// `-----BEGIN CERTIFICATE-----` 형식 → DER.
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    decode_string(pem, CRYPT_STRING_BASE64HEADER)
}

/// 순수 base64 → DER (DevTools 가 주는 형식).
pub fn base64_to_der(b64: &str) -> Option<Vec<u8>> {
    decode_string(b64, CRYPT_STRING_BASE64)
}

/// 고정 루트 파일을 읽고, 지문이 설정값과 같은지 확인한다.
pub fn load_root(path: &str, expected_sha256: &str) -> Result<Vec<u8>, String> {
    let bytes = fs::read(path).map_err(|e| format!("루트 인증서 파일을 읽지 못함 ({path}): {e}"))?;
    let der = if bytes.starts_with(b"-----BEGIN") || bytes.starts_with(b"\xEF\xBB\xBF-----BEGIN") {
        let text = String::from_utf8_lossy(&bytes);
        pem_to_der(&text).ok_or_else(|| format!("루트 인증서 PEM 해석 실패 ({path})"))?
    } else {
        bytes
    };
    let actual = sha256_hex(&der);
    let expected = normalize_hex(expected_sha256);
    if expected.len() != 64 {
        return Err("root_sha256 설정이 비어 있거나 64자리 16진수가 아님".into());
    }
    if actual.is_empty() || actual != expected {
        return Err(format!(
            "루트 인증서 지문이 설정값과 다름 — 파일 {} / 설정 {}",
            short(&actual),
            short(&expected)
        ));
    }
    Ok(der)
}

pub fn short(hex: &str) -> String {
    if hex.chars().count() > 16 {
        format!("{}…", hex.chars().take(16).collect::<String>())
    } else if hex.is_empty() {
        "(없음)".into()
    } else {
        hex.to_string()
    }
}

/// 단일 DER 바이트열이 유효한 X.509 인증서로 해석되는지 확인한다.
pub fn validate_der_cert(der: &[u8]) -> Result<(), String> {
    if der.is_empty() {
        return Err("인증서 DER 비어 있음".into());
    }
    let cert = Cert(unsafe { CertCreateCertificateContext(ENCODING, der) });
    if cert.0.is_null() {
        return Err("인증서 DER 해석 실패".into());
    }
    Ok(())
}

const ENCODING: CERT_QUERY_ENCODING_TYPE =
    CERT_QUERY_ENCODING_TYPE(X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0);

struct Store(HCERTSTORE);

impl Store {
    fn memory() -> Result<Store, String> {
        let h = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_MEMORY,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(0),
                None,
            )
        }
        .map_err(|e| format!("메모리 저장소 생성 실패: {e}"))?;
        Ok(Store(h))
    }

    fn add(&self, der: &[u8]) -> Result<(), String> {
        unsafe {
            CertAddEncodedCertificateToStore(
                Some(self.0),
                ENCODING,
                der,
                CERT_STORE_ADD_ALWAYS,
                None,
            )
        }
        .map_err(|e| format!("인증서 해석 실패: {e}"))
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        unsafe {
            let _ = CertCloseStore(Some(self.0), 0);
        }
    }
}

struct Cert(*mut CERT_CONTEXT);

impl Cert {
    fn der(&self) -> Option<Vec<u8>> {
        if self.0.is_null() {
            return None;
        }
        unsafe {
            let c = &*self.0;
            if c.pbCertEncoded.is_null() || c.cbCertEncoded == 0 {
                return None;
            }
            Some(std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec())
        }
    }
}

impl Drop for Cert {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CertFreeCertificateContext(Some(self.0));
            }
        }
    }
}

struct Engine(HCERTCHAINENGINE);

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { CertFreeCertificateChainEngine(Some(self.0)) }
    }
}

struct Chain(*mut CERT_CHAIN_CONTEXT);

impl Drop for Chain {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CertFreeCertificateChain(self.0) }
        }
    }
}

/// `CERT_CHAIN_CONTEXT` 의 모든 포인터와 길이를 검증한 뒤 마지막(루트) 인증서의 SHA-256 과
/// 체인 단계 수를 반환한다. null 역참조나 빈 슬라이스 UB 를 사전에 차단한다.
pub(crate) unsafe fn extract_chain_root_hash(
    ctx: *const CERT_CHAIN_CONTEXT,
) -> Result<(usize, String), String> {
    if ctx.is_null() {
        return Err("체인 컨텍스트 없음".into());
    }
    let ctx_ref = &*ctx;
    if ctx_ref.cChain < 1 || ctx_ref.rgpChain.is_null() {
        return Err("빈 체인".into());
    }
    let simple_ptr = *ctx_ref.rgpChain;
    if simple_ptr.is_null() {
        return Err("단순 체인 포인터 없음".into());
    }
    let simple = &*simple_ptr;
    if simple.cElement < 1 || simple.rgpElement.is_null() {
        return Err("체인 요소 없음".into());
    }
    let elems = std::slice::from_raw_parts(simple.rgpElement, simple.cElement as usize);
    let last_ptr = *elems.last().ok_or("빈 체인")?;
    if last_ptr.is_null() {
        return Err("루트 체인 요소 포인터 없음".into());
    }
    let last = &*last_ptr;
    if last.pCertContext.is_null() {
        return Err("루트 인증서 컨텍스트 없음".into());
    }
    let rc = &*last.pCertContext;
    if rc.pbCertEncoded.is_null() || rc.cbCertEncoded == 0 {
        return Err("루트 인증서 인코딩 데이터 없음".into());
    }
    let der = std::slice::from_raw_parts(rc.pbCertEncoded, rc.cbCertEncoded as usize);
    let root_hash = sha256_hex(der);
    if root_hash.is_empty() {
        return Err("루트 인증서 SHA-256 계산 실패".into());
    }
    Ok((elems.len(), root_hash))
}

/// `leaf_der` 가 `others`(중간 인증서들)를 거쳐 `root_der` 하나에만 이어지는지,
/// 기간·용도(서버 인증)·호스트 이름까지 맞는지 확인한다. 성공하면 설명 문자열.
pub fn verify_chain(
    root_der: &[u8],
    leaf_der: &[u8],
    others: &[Vec<u8>],
    host: &str,
) -> Result<String, String> {
    let clean_host = strip_ipv6_brackets(host);
    let root_store = Store::memory()?;
    root_store.add(root_der)?;
    let extra = Store::memory()?;
    for (idx, der) in others.iter().enumerate() {
        extra
            .add(der)
            .map_err(|e| format!("보조 인증서[{idx}] 해석 실패: {e}"))?;
    }

    let config = CERT_CHAIN_ENGINE_CONFIG {
        cbSize: size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32,
        hExclusiveRoot: root_store.0,
        dwFlags: CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut engine = HCERTCHAINENGINE::default();
    unsafe { CertCreateCertificateChainEngine(&config, &mut engine) }
        .map_err(|e| format!("체인 엔진 생성 실패: {e}"))?;
    let engine = Engine(engine);

    let leaf = Cert(unsafe { CertCreateCertificateContext(ENCODING, leaf_der) });
    if leaf.0.is_null() {
        return Err("서버 인증서 해석 실패".into());
    }

    let para = CERT_CHAIN_PARA {
        cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
        ..Default::default()
    };
    let mut chain_ptr: *mut CERT_CHAIN_CONTEXT = ptr::null_mut();
    unsafe {
        CertGetCertificateChain(
            Some(engine.0),
            leaf.0,
            None,
            Some(extra.0),
            &para,
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
            None,
            &mut chain_ptr,
        )
    }
    .map_err(|e| format!("체인 구성 실패: {e}"))?;
    let chain = Chain(chain_ptr);
    if chain.0.is_null() {
        return Err("체인 컨텍스트 없음".into());
    }
    let ctx = unsafe { &*chain.0 };

    // 폐기 확인은 요청하지 않았다 (사설 내부 CA 는 보통 CRL/OCSP 가 없다).
    let ignorable = CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
    let status = ctx.TrustStatus.dwErrorStatus & !ignorable;
    if status != 0 {
        return Err(format!("체인이 고정 루트로 이어지지 않음 ({})", describe_trust(status)));
    }

    let mut host_w: Vec<u16> = clean_host.encode_utf16().chain(std::iter::once(0)).collect();
    let mut ssl = HTTPSPolicyCallbackData {
        Anonymous: HTTPSPolicyCallbackData_0 {
            cbStruct: size_of::<HTTPSPolicyCallbackData>() as u32,
        },
        dwAuthType: AUTHTYPE_SERVER,
        fdwChecks: 0,
        pwszServerName: PWSTR(host_w.as_mut_ptr()),
    };
    let policy = CERT_CHAIN_POLICY_PARA {
        cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
        dwFlags: CERT_CHAIN_POLICY_FLAGS(0),
        pvExtraPolicyPara: &mut ssl as *mut _ as *mut c_void,
    };
    let mut policy_status = CERT_CHAIN_POLICY_STATUS {
        cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain.0, &policy, &mut policy_status)
    };
    if !ok.as_bool() || policy_status.dwError != 0 {
        return Err(format!(
            "SSL 정책 검사 실패 (0x{:08X}{})",
            policy_status.dwError,
            match policy_status.dwError {
                0x800B0109 => ", 신뢰하지 않는 루트",
                0x800B010F => ", 호스트 이름 불일치",
                0x800B0101 => ", 기간 만료",
                _ => "",
            }
        ));
    }

    // 엔진이 실제로 고정 루트에서 끝났는지 한 번 더.
    let (count, root_hash) = unsafe { extract_chain_root_hash(chain.0)? };
    let pinned = sha256_hex(root_der);
    if pinned.is_empty() || root_hash != pinned {
        return Err(format!("체인 끝 루트 지문 불일치 ({})", short(&root_hash)));
    }
    Ok(format!("체인 {count}단계 → 고정 루트 {}", short(&pinned)))
}

fn describe_trust(status: u32) -> String {
    let mut parts = Vec::new();
    let table = [
        (CERT_TRUST_IS_NOT_TIME_VALID, "기간 아님"),
        (CERT_TRUST_IS_REVOKED, "폐기됨"),
        (CERT_TRUST_IS_NOT_SIGNATURE_VALID, "서명 불량"),
        (CERT_TRUST_IS_NOT_VALID_FOR_USAGE, "용도 불일치"),
        (CERT_TRUST_IS_UNTRUSTED_ROOT, "고정 루트 아님"),
        (CERT_TRUST_IS_PARTIAL_CHAIN, "체인 끊김"),
        (CERT_TRUST_IS_CYCLIC, "순환"),
    ];
    for (bit, name) in table {
        if status & bit != 0 {
            parts.push(name);
        }
    }
    format!("0x{status:08X} {}", parts.join(","))
}

struct Inet(*mut c_void);

impl Drop for Inet {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

fn last_error(what: &str) -> String {
    format!("{what}: {}", windows::core::Error::from_thread())
}

/// WinHTTP 요청 핸들에 리다이렉트·쿠키·자동 인증 비활성화 옵션을 반드시 적용한다.
/// 옵션 설정에 실패하면 fail-closed (`FetchError::Blocked`) 로 차단한다.
unsafe fn configure_probe_request(req: *mut c_void, secure: bool) -> Result<(), FetchError> {
    let disable = PROBE_DISABLE_FEATURES;
    WinHttpSetOption(
        Some(req),
        WINHTTP_OPTION_DISABLE_FEATURE,
        Some(&disable.to_ne_bytes()),
    )
    .map_err(|e| FetchError::Blocked(format!("WinHTTP 보안 옵션 설정 실패: {e}")))?;

    if secure {
        let flags: u32 = SECURITY_FLAG_IGNORE_UNKNOWN_CA
            | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID
            | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
            | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        WinHttpSetOption(
            Some(req),
            WINHTTP_OPTION_SECURITY_FLAGS,
            Some(&flags.to_ne_bytes()),
        )
        .map_err(|e| FetchError::Blocked(format!("WinHTTP TLS 검증 옵션 설정 실패: {e}")))?;
    }
    Ok(())
}

unsafe fn query_http_status(req: *mut c_void) -> Result<u32, FetchError> {
    let mut status = 0u32;
    let mut len = size_of::<u32>() as u32;
    WinHttpQueryHeaders(
        req,
        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        PCWSTR::null(),
        Some(&mut status as *mut _ as *mut c_void),
        &mut len,
        ptr::null_mut(),
    )
    .map_err(|e| FetchError::Blocked(format!("HTTP 상태 코드 조회 실패: {e}")))?;
    Ok(status)
}

pub(crate) fn check_probe_http_status(status: u32) -> Result<(), FetchError> {
    if (300..400).contains(&status) {
        return Err(FetchError::Blocked(format!(
            "서버가 HTTP 리다이렉트({status})를 반환해 인증서 고정 확인을 차단했습니다"
        )));
    }
    Ok(())
}

pub(crate) fn map_fetch_error(err: FetchError) -> Probe {
    match err {
        FetchError::Blocked(e) => Probe::Mismatch(e),
        FetchError::Unreachable(e) => Probe::Unreachable(e),
    }
}

/// 서버에 직접 TLS 로 붙어서 (인증·쿠키·리다이렉트 비활성화, HEAD /) 서버가 보낸 인증서 체인을 받아 온다.
/// WinHTTP 자체 검증은 끄고 (`IGNORE_*`), 검증은 `verify_chain` 이 한다.
/// 3xx 리다이렉트 응답이나 필수 보안 옵션 설정 실패는 `FetchError::Blocked` 로 반환해 차단한다.
pub(crate) fn fetch_server_chain(host: &str, port: u16) -> Result<(Vec<u8>, Vec<Vec<u8>>), FetchError> {
    let clean_host = strip_ipv6_brackets(host);
    unsafe {
        let session = Inet(WinHttpOpen(
            w!("pinned-webview-window-pin-check"),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        ));
        if session.0.is_null() {
            return Err(FetchError::Unreachable(last_error("WinHttpOpen")));
        }
        let _ = WinHttpSetTimeouts(session.0, 5000, 5000, 5000, 5000);
        let host_h = HSTRING::from(clean_host);
        let conn = Inet(WinHttpConnect(session.0, &host_h, port, 0));
        if conn.0.is_null() {
            return Err(FetchError::Unreachable(last_error("WinHttpConnect")));
        }
        let req = Inet(WinHttpOpenRequest(
            conn.0,
            w!("HEAD"),
            w!("/"),
            PCWSTR::null(),
            PCWSTR::null(),
            ptr::null(),
            WINHTTP_FLAG_SECURE,
        ));
        if req.0.is_null() {
            return Err(FetchError::Unreachable(last_error("WinHttpOpenRequest")));
        }
        configure_probe_request(req.0, true)?;

        WinHttpSendRequest(req.0, None, None, 0, 0, 0)
            .map_err(|e| FetchError::Unreachable(format!("서버 연결 실패 ({clean_host}:{port}): {e}")))?;
        WinHttpReceiveResponse(req.0, ptr::null_mut())
            .map_err(|e| FetchError::Unreachable(format!("서버 응답 수신 실패 ({clean_host}:{port}): {e}")))?;

        let status = query_http_status(req.0)?;
        check_probe_http_status(status)?;

        let mut ctx: *mut CERT_CONTEXT = ptr::null_mut();
        let mut len = size_of::<*mut CERT_CONTEXT>() as u32;
        WinHttpQueryOption(
            req.0,
            WINHTTP_OPTION_SERVER_CERT_CONTEXT,
            Some(&mut ctx as *mut _ as *mut c_void),
            &mut len,
        )
        .map_err(|e| FetchError::Unreachable(format!("서버 인증서를 읽지 못함: {e}")))?;
        let leaf = Cert(ctx);
        let Some(leaf_der) = leaf.der() else {
            return Err(FetchError::Unreachable("서버 인증서 없음".into()));
        };
        let mut others = Vec::new();
        let store = (*leaf.0).hCertStore;
        if !store.is_invalid() {
            let mut cur: *mut CERT_CONTEXT = ptr::null_mut();
            loop {
                cur = CertEnumCertificatesInStore(store, if cur.is_null() { None } else { Some(cur) });
                if cur.is_null() {
                    break;
                }
                let c = &*cur;
                if !c.pbCertEncoded.is_null() && c.cbCertEncoded > 0 {
                    others.push(
                        std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec(),
                    );
                }
            }
        }
        Ok((leaf_der, others))
    }
}

/// 직접 접속해서 고정 루트로 검증. 다른 스레드에서 불러도 된다.
pub fn probe(host: &str, port: u16, root_der: &[u8]) -> Probe {
    let clean_host = strip_ipv6_brackets(host);
    match fetch_server_chain(clean_host, port) {
        Err(e) => map_fetch_error(e),
        Ok((leaf, others)) => match verify_chain(root_der, &leaf, &others, clean_host) {
            Ok(desc) => Probe::Ok(desc),
            Err(e) => Probe::Mismatch(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Origin, Settings};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            Arc,
        },
        thread,
        time::Duration,
    };

    /// 오프라인 루프백 모의 시험용 헬퍼 (`WINHTTP_ACCESS_TYPE_NO_PROXY`).
    /// 실제 `fetch_server_chain` 과 동일한 `configure_probe_request` · `WinHttpReceiveResponse` ·
    /// `query_http_status` · `check_probe_http_status` 경로를 통과한다 (평문 HTTP 모의 — TLS 핸드셰이크 제외).
    fn probe_http_loopback(port: u16) -> Result<u32, FetchError> {
        unsafe {
            let session = Inet(WinHttpOpen(
                w!("pinned-webview-window-pin-test"),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            ));
            if session.0.is_null() {
                return Err(FetchError::Unreachable(last_error("WinHttpOpen")));
            }
            let _ = WinHttpSetTimeouts(session.0, 2000, 2000, 2000, 2000);
            let host_h = HSTRING::from("127.0.0.1");
            let conn = Inet(WinHttpConnect(session.0, &host_h, port, 0));
            if conn.0.is_null() {
                return Err(FetchError::Unreachable(last_error("WinHttpConnect")));
            }
            let req = Inet(WinHttpOpenRequest(
                conn.0,
                w!("HEAD"),
                w!("/"),
                PCWSTR::null(),
                PCWSTR::null(),
                ptr::null(),
                WINHTTP_OPEN_REQUEST_FLAGS(0),
            ));
            if req.0.is_null() {
                return Err(FetchError::Unreachable(last_error("WinHttpOpenRequest")));
            }
            configure_probe_request(req.0, false)?;
            WinHttpSendRequest(req.0, None, None, 0, 0, 0)
                .map_err(|e| FetchError::Unreachable(format!("send: {e}")))?;
            WinHttpReceiveResponse(req.0, ptr::null_mut())
                .map_err(|e| FetchError::Unreachable(format!("recv: {e}")))?;
            let status = query_http_status(req.0)?;
            check_probe_http_status(status)?;
            Ok(status)
        }
    }

    fn spawn_one_shot_http(
        response: String,
        hits: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
    ) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !stop.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                        return;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn hex_normalize() {
        assert_eq!(normalize_hex("4f:e1 4F-e1"), "4FE14FE1");
        assert_eq!(short("가나다라마바사아자차카타파하거너더"), "가나다라마바사아자차카타파하거너…");
        assert!(validate_der_cert(&[]).is_err());
        assert!(validate_der_cert(&[1, 2, 3]).is_err());
    }

    #[test]
    fn ipv6_bracket_stripping() {
        assert_eq!(strip_ipv6_brackets("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(strip_ipv6_brackets("[::1]"), "::1");
        assert_eq!(strip_ipv6_brackets("app.example.test"), "app.example.test");
    }

    #[test]
    fn winhttp_loopback_blocks_302_without_following_and_allows_200_401() {
        // 1) 302 리다이렉트: 첫 서버만 1회 호출, 대상 서버 스레드 종료(join) 뒤 최종 요청 수 0 확인, 결과 Blocked → Probe::Mismatch
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_stop = Arc::new(AtomicBool::new(false));
        let (target_port, target_thread) = spawn_one_shot_http(
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            target_hits.clone(),
            target_stop.clone(),
        );
        let first_hits = Arc::new(AtomicUsize::new(0));
        let first_stop = Arc::new(AtomicBool::new(false));
        let (first_port, first_thread) = spawn_one_shot_http(
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            first_hits.clone(),
            first_stop.clone(),
        );

        let res = probe_http_loopback(first_port);
        first_stop.store(true, Ordering::SeqCst);
        first_thread.join().unwrap();
        target_stop.store(true, Ordering::SeqCst);
        target_thread.join().unwrap();
        // 두 서버 스레드를 모두 join 한 시점에 최종 요청 수를 검증한다.
        assert_eq!(first_hits.load(Ordering::SeqCst), 1);
        assert_eq!(target_hits.load(Ordering::SeqCst), 0);
        match res {
            Err(e @ FetchError::Blocked(_)) => {
                assert!(matches!(map_fetch_error(e), Probe::Mismatch(_)));
            }
            other => panic!("302 는 FetchError::Blocked 여야 함, 실제: {other:?}"),
        }

        // 2) 대조군: 200 OK 는 인증서 검증 단계로 통과
        let ok_hits = Arc::new(AtomicUsize::new(0));
        let ok_stop = Arc::new(AtomicBool::new(false));
        let (ok_port, ok_thread) = spawn_one_shot_http(
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            ok_hits.clone(),
            ok_stop.clone(),
        );
        assert_eq!(probe_http_loopback(ok_port), Ok(200));
        ok_stop.store(true, Ordering::SeqCst);
        ok_thread.join().unwrap();
        assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

        // 3) 대조군: 401 Unauthorized (basic-auth 정상 응답)도 차단하지 않고 인증서 검증 단계로 통과
        let auth_hits = Arc::new(AtomicUsize::new(0));
        let auth_stop = Arc::new(AtomicBool::new(false));
        let (auth_port, auth_thread) = spawn_one_shot_http(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"app\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            auth_hits.clone(),
            auth_stop.clone(),
        );
        assert_eq!(probe_http_loopback(auth_port), Ok(401));
        auth_stop.store(true, Ordering::SeqCst);
        auth_thread.join().unwrap();
        assert_eq!(auth_hits.load(Ordering::SeqCst), 1);

        // 4) 필수 옵션 설정 실패(예: 무효 핸들) → FetchError::Blocked → Probe::Mismatch
        let opt_err = unsafe { configure_probe_request(ptr::null_mut(), false) }.unwrap_err();
        assert!(matches!(opt_err, FetchError::Blocked(_)));
        assert!(matches!(map_fetch_error(opt_err), Probe::Mismatch(_)));

        // 5) Unreachable 매핑 대조
        assert!(matches!(
            map_fetch_error(FetchError::Unreachable("down".into())),
            Probe::Unreachable(_)
        ));
    }

    #[test]
    fn extract_chain_root_hash_null_guards() {
        // 모든 포인터는 테스트 소유 스택 구조체만 사용한다 (Windows 해제 함수 미호출).
        unsafe {
            // 1) 최상위 ctx == null
            assert!(extract_chain_root_hash(ptr::null()).is_err());

            // 2) cChain == 0 / rgpChain == null
            let ctx_empty = CERT_CHAIN_CONTEXT::default();
            assert!(extract_chain_root_hash(&ctx_empty).is_err());

            let ctx_null_rgp = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: ptr::null_mut(),
                ..Default::default()
            };
            assert!(extract_chain_root_hash(&ctx_null_rgp).is_err());

            // 3) *rgpChain == null
            let mut null_simple_ptr: *mut CERT_SIMPLE_CHAIN = ptr::null_mut();
            let ctx_null_simple = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: &mut null_simple_ptr,
                ..Default::default()
            };
            assert!(extract_chain_root_hash(&ctx_null_simple).is_err());

            // 4) cElement == 0 / rgpElement == null
            let mut simple_zero = CERT_SIMPLE_CHAIN::default();
            let mut simple_zero_ptr: *mut CERT_SIMPLE_CHAIN = &mut simple_zero;
            let ctx_zero_elem = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: &mut simple_zero_ptr,
                ..Default::default()
            };
            assert!(extract_chain_root_hash(&ctx_zero_elem).is_err());

            let mut simple_null_elems = CERT_SIMPLE_CHAIN {
                cElement: 1,
                rgpElement: ptr::null_mut(),
                ..Default::default()
            };
            let mut simple_null_elems_ptr: *mut CERT_SIMPLE_CHAIN = &mut simple_null_elems;
            let ctx_null_elems = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: &mut simple_null_elems_ptr,
                ..Default::default()
            };
            assert!(extract_chain_root_hash(&ctx_null_elems).is_err());

            // 5) 마지막 요소 포인터 == null
            let mut null_elem_ptr: *mut CERT_CHAIN_ELEMENT = ptr::null_mut();
            let mut simple_null_last = CERT_SIMPLE_CHAIN {
                cElement: 1,
                rgpElement: &mut null_elem_ptr,
                ..Default::default()
            };
            let mut simple_null_last_ptr: *mut CERT_SIMPLE_CHAIN = &mut simple_null_last;
            let ctx_null_last = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: &mut simple_null_last_ptr,
                ..Default::default()
            };
            assert!(extract_chain_root_hash(&ctx_null_last).is_err());

            // 6) pCertContext == null
            let mut elem_null_cert = CERT_CHAIN_ELEMENT::default();
            let mut elem_null_cert_ptr: *mut CERT_CHAIN_ELEMENT = &mut elem_null_cert;
            let mut simple_null_cert = CERT_SIMPLE_CHAIN {
                cElement: 1,
                rgpElement: &mut elem_null_cert_ptr,
                ..Default::default()
            };
            let mut simple_null_cert_ptr: *mut CERT_SIMPLE_CHAIN = &mut simple_null_cert;
            let ctx_null_cert = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: &mut simple_null_cert_ptr,
                ..Default::default()
            };
            assert!(extract_chain_root_hash(&ctx_null_cert).is_err());

            // 7) pbCertEncoded == null / cbCertEncoded == 0
            let cert_null_buf = CERT_CONTEXT::default();
            let mut elem_null_buf = CERT_CHAIN_ELEMENT {
                pCertContext: &cert_null_buf,
                ..Default::default()
            };
            let mut elem_null_buf_ptr: *mut CERT_CHAIN_ELEMENT = &mut elem_null_buf;
            let mut simple_null_buf = CERT_SIMPLE_CHAIN {
                cElement: 1,
                rgpElement: &mut elem_null_buf_ptr,
                ..Default::default()
            };
            let mut simple_null_buf_ptr: *mut CERT_SIMPLE_CHAIN = &mut simple_null_buf;
            let ctx_null_buf = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: &mut simple_null_buf_ptr,
                ..Default::default()
            };
            assert!(extract_chain_root_hash(&ctx_null_buf).is_err());

            let mut der = b"test-root-der-bytes".to_vec();
            let cert_zero_len = CERT_CONTEXT {
                pbCertEncoded: der.as_mut_ptr(),
                cbCertEncoded: 0,
                ..Default::default()
            };
            let mut elem_zero_len = CERT_CHAIN_ELEMENT {
                pCertContext: &cert_zero_len,
                ..Default::default()
            };
            let mut elem_zero_len_ptr: *mut CERT_CHAIN_ELEMENT = &mut elem_zero_len;
            let mut simple_zero_len = CERT_SIMPLE_CHAIN {
                cElement: 1,
                rgpElement: &mut elem_zero_len_ptr,
                ..Default::default()
            };
            let mut simple_zero_len_ptr: *mut CERT_SIMPLE_CHAIN = &mut simple_zero_len;
            let ctx_zero_len = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: &mut simple_zero_len_ptr,
                ..Default::default()
            };
            assert!(extract_chain_root_hash(&ctx_zero_len).is_err());

            // 8) 정상 경로: 체인 길이 1 + 정확한 SHA-256 반환
            let cert_ok = CERT_CONTEXT {
                pbCertEncoded: der.as_mut_ptr(),
                cbCertEncoded: der.len() as u32,
                ..Default::default()
            };
            let mut elem_ok = CERT_CHAIN_ELEMENT {
                pCertContext: &cert_ok,
                ..Default::default()
            };
            let mut elem_ok_ptr: *mut CERT_CHAIN_ELEMENT = &mut elem_ok;
            let mut simple_ok = CERT_SIMPLE_CHAIN {
                cElement: 1,
                rgpElement: &mut elem_ok_ptr,
                ..Default::default()
            };
            let mut simple_ok_ptr: *mut CERT_SIMPLE_CHAIN = &mut simple_ok;
            let ctx_ok = CERT_CHAIN_CONTEXT {
                cChain: 1,
                rgpChain: &mut simple_ok_ptr,
                ..Default::default()
            };
            let (count, hash) = extract_chain_root_hash(&ctx_ok).expect("정상 체인은 성공해야 함");
            assert_eq!(count, 1);
            assert_eq!(hash, sha256_hex(&der));
        }
    }

    // 아래는 실제 파일·서버를 쓴다 (이름 지정 실행 권장 — live_cred_read 제외).
    // 필요한 환경 변수: PWW_URL (https://host:port/), PWW_ROOT_CA, PWW_ROOT_SHA256
    //   cargo test live_root_file_and_wrong_pin -- --ignored --nocapture
    //   cargo test live_probe_ -- --ignored --nocapture   (+ PWW_TEST_OTHER_ROOT)
    fn live_settings() -> (Origin, String, String) {
        let env = crate::config::Overrides::from_env(|k| std::env::var(k).ok());
        let mut s = Settings::default();
        s.apply(&env);
        s.validate()
            .unwrap_or_else(|e| panic!("live 시험에는 PWW_URL·PWW_ROOT_CA·PWW_ROOT_SHA256 이 필요합니다: {e}"));
        let origin = Origin::parse(&s.url).expect("PWW_URL 해석");
        (origin, s.root_ca_path, s.root_sha256)
    }

    #[test]
    #[ignore]
    fn live_root_file_and_wrong_pin() {
        let (_, path, sha) = live_settings();
        assert!(load_root(&path, &sha).is_ok());
        let wrong = "00".repeat(32);
        let err = load_root(&path, &wrong).unwrap_err();
        println!("wrong pin → {err}");
    }

    #[test]
    #[ignore]
    fn live_probe_good_root() {
        let (origin, path, sha) = live_settings();
        let root = load_root(&path, &sha).unwrap();
        match probe(origin.host_for_tls(), origin.port, &root) {
            Probe::Ok(d) => println!("OK {d}"),
            other => panic!("expected Ok, got {other:?}"),
        }
    }

    #[test]
    #[ignore]
    fn live_probe_other_root_blocked() {
        // 진짜 루트와 같은 이름(CN)의 가짜 루트를 따로 만들어 파일로 둔 것(PWW_TEST_OTHER_ROOT)을
        // "고정 루트"로 줘 본다 → 막혀야 한다.
        // 환경 변수가 없으면 조용히 통과시키지 않고 실패로 처리한다.
        let (origin, _, _) = live_settings();
        let path = std::env::var("PWW_TEST_OTHER_ROOT")
            .expect("PWW_TEST_OTHER_ROOT 환경 변수에 가짜 루트 DER 경로를 지정해야 합니다");
        let other = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("PWW_TEST_OTHER_ROOT 읽기 실패 ({path}): {e}"));
        match probe(origin.host_for_tls(), origin.port, &other) {
            Probe::Mismatch(e) => println!("blocked: {e}"),
            other => panic!("expected Mismatch, got {other:?}"),
        }
    }
}