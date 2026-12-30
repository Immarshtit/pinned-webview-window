//! Windows 자격 증명 관리자 (일반 자격 증명, 대상 이름은 설정 `credential_target`) 하나만 읽고 쓴다.
//! 비밀번호는 메모리에만 잠깐 있고, 다 쓰면 0 으로 지운다. 파일·로그에 쓰지 않는다.

use std::{
    ffi::c_void,
    mem::size_of,
    ptr,
    sync::atomic::{compiler_fence, Ordering},
};

use windows::{
    core::{w, BOOL, HSTRING, PCWSTR, PWSTR},
    Win32::{
        Foundation::{ERROR_CANCELLED, ERROR_LOGON_FAILURE, HWND},
        Security::Credentials::*,
        System::Com::CoTaskMemFree,
    },
};

static TARGET: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn target() -> &'static str {
    TARGET.get().expect("credential target must be initialized before login")
}

pub fn set_target(name: String) {
    TARGET.set(name).expect("credential target already initialized");
}

/// NUL 로 끝나는 UTF-16 비밀값. 버릴 때 0 으로 덮는다.
pub struct Secret(Vec<u16>);

impl Secret {
    pub fn from_wide(chars: &[u16]) -> Secret {
        let mut v = Vec::with_capacity(chars.len() + 1);
        v.extend_from_slice(chars);
        v.push(0);
        Secret(v)
    }

    pub fn as_pcwstr(&self) -> PCWSTR {
        PCWSTR(self.0.as_ptr())
    }

    fn chars(&self) -> &[u16] {
        &self.0[..self.0.len() - 1]
    }

    pub fn is_empty(&self) -> bool {
        self.0.len() <= 1
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

pub fn wipe<T: Copy + Default>(buf: &mut [T]) {
    for x in buf.iter_mut() {
        unsafe { ptr::write_volatile(x, T::default()) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn until_nul(buf: &[u16]) -> &[u16] {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    &buf[..end]
}

/// `CREDENTIALW.CredentialBlob` 에서 UTF-16LE 비밀번호를 복사한 뒤,
/// `CredFree` 전에 원본 버퍼를 즉시 0 으로 덮는다.
pub(crate) unsafe fn read_and_wipe_blob(blob_ptr: *mut u8, blob_size: usize) -> Secret {
    if blob_ptr.is_null() || blob_size == 0 {
        return Secret::from_wide(&[]);
    }
    let blob = std::slice::from_raw_parts_mut(blob_ptr, blob_size);
    let mut chars: Vec<u16> = blob
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();
    wipe(blob);
    let secret = Secret::from_wide(until_nul(&chars));
    wipe(&mut chars);
    secret
}

/// 보호(암호화)된 자격 증명이면 복호화한다. 복호화에 실패하면 암호문을 그대로 쓰지 않고 `None` 을 반환한다.
pub(crate) fn maybe_unprotect_with<F>(
    secret: Secret,
    is_protected: bool,
    unprotect: F,
) -> Option<Secret>
where
    F: FnOnce(&[u16]) -> Result<Vec<u16>, String>,
{
    if !is_protected {
        return Some(secret);
    }
    match unprotect(&secret.0) {
        Ok(mut plain) => {
            let out = Secret::from_wide(until_nul(&plain));
            wipe(&mut plain);
            Some(out)
        }
        Err(e) => {
            crate::config::log(&format!("보호된 자격 증명 복호화 실패 — 로그인 취소: {e}"));
            None
        }
    }
}

/// 저장된 (사용자 이름, 비밀번호). 없으면 None.
pub fn read() -> Option<(String, Secret)> {
    let mut p: *mut CREDENTIALW = ptr::null_mut();
    let target = HSTRING::from(target());
    unsafe { CredReadW(&target, CRED_TYPE_GENERIC, None, &mut p) }.ok()?;
    if p.is_null() {
        return None;
    }
    let result = unsafe {
        let c = &*p;
        let user = if c.UserName.is_null() {
            String::new()
        } else {
            c.UserName.to_string().unwrap_or_default()
        };
        let secret = read_and_wipe_blob(c.CredentialBlob, c.CredentialBlobSize as usize);
        (user, secret)
    };
    unsafe { CredFree(p as *const c_void) };
    if result.0.is_empty() || result.1.is_empty() {
        return None;
    }
    Some(result)
}

/// 저장 (덮어쓰기). 대상 이름 `target()`, 이 컴퓨터에만 보관.
pub fn write(user: &str, secret: &Secret) -> Result<(), String> {
    let mut target = wide(target());
    let mut user_w = wide(user);
    let mut comment = wide(&format!("{} — HTTP basic-auth login", crate::config::app_title()));
    let mut blob: Vec<u8> = secret.chars().iter().flat_map(|c| c.to_le_bytes()).collect();
    let cred = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: PWSTR(target.as_mut_ptr()),
        Comment: PWSTR(comment.as_mut_ptr()),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: PWSTR(user_w.as_mut_ptr()),
        ..Default::default()
    };
    let r = unsafe { CredWriteW(&cred, 0) };
    wipe(&mut blob);
    r.map_err(|e| format!("자격 증명 저장 실패: {e}"))
}

pub enum Prompt {
    Entered { user: String, secret: Secret, save: bool },
    Cancelled,
}

/// Windows 보안 대화상자로 아이디·비밀번호를 받는다. `failed` 면 "틀렸다" 표시.
pub fn prompt(hwnd: HWND, user_hint: &str, failed: bool) -> Prompt {
    let message = HSTRING::from(format!(
        "{} 로그인 (HTTP basic-auth)\n\n'내 자격 증명 기억'을 체크하면 Windows 자격 증명 관리자에 \
         '{}'로 저장되어 다음부터 자동으로 로그인합니다.",
        crate::config::app_title(),
        target()
    ));
    let caption = HSTRING::from(crate::config::app_title());
    let info = CREDUI_INFOW {
        cbSize: size_of::<CREDUI_INFOW>() as u32,
        hwndParent: hwnd,
        pszMessageText: PCWSTR(message.as_ptr()),
        pszCaptionText: PCWSTR(caption.as_ptr()),
        ..Default::default()
    };

    // 사용자 이름 미리 채우기
    let mut in_buf: Vec<u8> = Vec::new();
    if !user_hint.is_empty() {
        let u = HSTRING::from(user_hint);
        let mut size = 0u32;
        unsafe {
            let _ = CredPackAuthenticationBufferW(
                CRED_PACK_GENERIC_CREDENTIALS,
                &u,
                w!(""),
                None,
                &mut size,
            );
            if size > 0 {
                in_buf = vec![0u8; size as usize];
                if CredPackAuthenticationBufferW(
                    CRED_PACK_GENERIC_CREDENTIALS,
                    &u,
                    w!(""),
                    Some(in_buf.as_mut_ptr()),
                    &mut size,
                )
                .is_err()
                {
                    in_buf.clear();
                }
            }
        }
    }

    let mut package = 0u32;
    let mut out: *mut c_void = ptr::null_mut();
    let mut out_size = 0u32;
    let mut save = BOOL(1);
    let err = unsafe {
        CredUIPromptForWindowsCredentialsW(
            Some(&info),
            if failed { ERROR_LOGON_FAILURE.0 } else { 0 },
            &mut package,
            if in_buf.is_empty() { None } else { Some(in_buf.as_ptr() as *const c_void) },
            in_buf.len() as u32,
            &mut out,
            &mut out_size,
            Some(&mut save),
            CREDUIWIN_GENERIC | CREDUIWIN_CHECKBOX,
        )
    };
    if err != 0 {
        if err != ERROR_CANCELLED.0 {
            crate::config::log(&format!("로그인 대화상자 오류 {err}"));
        }
        return Prompt::Cancelled;
    }

    let mut user = vec![0u16; 514];
    let mut user_len = user.len() as u32;
    let mut domain = vec![0u16; 338];
    let mut domain_len = domain.len() as u32;
    let mut pass = vec![0u16; 1024];
    let mut pass_len = pass.len() as u32;
    let unpacked = unsafe {
        CredUnPackAuthenticationBufferW(
            CRED_PACK_FLAGS(0),
            out,
            out_size,
            Some(PWSTR(user.as_mut_ptr())),
            &mut user_len,
            Some(PWSTR(domain.as_mut_ptr())),
            Some(&mut domain_len),
            Some(PWSTR(pass.as_mut_ptr())),
            &mut pass_len,
        )
    };
    unsafe {
        if !out.is_null() && out_size > 0 {
            let raw = std::slice::from_raw_parts_mut(out as *mut u8, out_size as usize);
            wipe(raw);
        }
        CoTaskMemFree(Some(out));
    }
    if let Err(e) = unpacked {
        wipe(&mut pass);
        wipe(&mut user);
        wipe(&mut domain);
        crate::config::log(&format!("로그인 값 해석 실패: {e}"));
        return Prompt::Cancelled;
    }

    let secret = Secret::from_wide(until_nul(&pass));
    wipe(&mut pass);

    // 혹시 보호(암호화)된 형태로 오면 풀어 준다. 실패 시 암호문을 보내지 않고 Cancelled 반환.
    let mut ptype = CRED_PROTECTION_TYPE::default();
    let is_protected = unsafe { CredIsProtectedW(secret.as_pcwstr(), &mut ptype) }.is_ok()
        && ptype != CredUnprotected;
    let Some(secret) = maybe_unprotect_with(secret, is_protected, |protected| {
        let mut plain = vec![0u16; 1024];
        let mut plain_len = plain.len() as u32;
        let first = unsafe {
            CredUnprotectW(false, protected, Some(PWSTR(plain.as_mut_ptr())), &mut plain_len)
        };
        if first.is_ok() {
            return Ok(plain);
        }
        wipe(&mut plain);
        if plain_len > 1024 && plain_len <= 16_384 {
            let mut bigger = vec![0u16; plain_len as usize];
            let mut retry_len = bigger.len() as u32;
            let retry = unsafe {
                CredUnprotectW(false, protected, Some(PWSTR(bigger.as_mut_ptr())), &mut retry_len)
            };
            if retry.is_ok() {
                return Ok(bigger);
            }
            wipe(&mut bigger);
            return Err(retry.unwrap_err().to_string());
        }
        Err(first.unwrap_err().to_string())
    }) else {
        wipe(&mut user);
        wipe(&mut domain);
        return Prompt::Cancelled;
    };

    let user_s = String::from_utf16_lossy(until_nul(&user));
    let domain_s = String::from_utf16_lossy(until_nul(&domain));
    wipe(&mut user);
    wipe(&mut domain);
    let full_user = if domain_s.is_empty() { user_s } else { format!("{domain_s}\\{user_s}") };
    Prompt::Entered { user: full_user, secret, save: save.as_bool() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_and_wipe_blob_zeroes_source_buffer() {
        let expected: Vec<u16> = "p@ssW0rd!".encode_utf16().collect();
        let mut raw: Vec<u8> = expected.iter().flat_map(|c| c.to_le_bytes()).collect();
        let secret = unsafe { read_and_wipe_blob(raw.as_mut_ptr(), raw.len()) };
        assert_eq!(secret.chars(), expected.as_slice());
        assert!(raw.iter().all(|&b| b == 0), "CredFree 전 원본 버퍼가 0 으로 덮여야 함");

        let empty = unsafe { read_and_wipe_blob(ptr::null_mut(), 0) };
        assert!(empty.is_empty());
    }

    #[test]
    fn unprotect_failure_returns_none_and_never_reuses_ciphertext() {
        // 1) 보호 안 됨 → 그대로 통과
        let plain_in = Secret::from_wide(&"abc".encode_utf16().collect::<Vec<_>>());
        let out = maybe_unprotect_with(plain_in, false, |_| panic!("호출되면 안 됨"))
            .expect("비보호 값은 통과해야 함");
        assert_eq!(out.chars(), &"abc".encode_utf16().collect::<Vec<_>>()[..]);

        // 2) 보호됨 + 복호화 성공 → 평문 반환
        let enc_in = Secret::from_wide(&"ENC_BLOB".encode_utf16().collect::<Vec<_>>());
        let out = maybe_unprotect_with(enc_in, true, |_| {
            Ok("decrypted".encode_utf16().chain(std::iter::once(0)).collect())
        })
        .expect("복호화 성공 시 평문 반환");
        assert_eq!(out.chars(), &"decrypted".encode_utf16().collect::<Vec<_>>()[..]);

        // 3) 보호됨 + 복호화 실패 → None (Prompt::Cancelled, 암호문 전송 0회)
        let enc_fail = Secret::from_wide(&"ENC_BLOB".encode_utf16().collect::<Vec<_>>());
        let out = maybe_unprotect_with(enc_fail, true, |_| Err("mock unprotect error".into()));
        assert!(out.is_none(), "CredUnprotectW 실패 시 None 이어야 함");
    }

    // 저장된 값이 읽히는지만 본다 (값은 출력하지 않는다 — 평소 실행 금지, 사용자 승인 시만):
    // cargo test live_cred_read -- --ignored --nocapture
    #[test]
    #[ignore]
    fn live_cred_read() {
        let settings = crate::config::load_settings().unwrap();
        let origin = crate::config::Origin::parse(&settings.url).unwrap();
        super::set_target(settings.credential_target_for(&origin));
        match super::read() {
            Some((user, secret)) => println!("found: user_len={} secret_empty={}", user.chars().count(), secret.is_empty()),
            None => println!("not found"),
        }
    }
}
