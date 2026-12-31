//! Windows privileged IPC & NTFS DACL isolation for Glasstap File Vault.
//!
//! - `\\.\pipe\glasstap-vault-admin`: Protected with SDDL `"D:P(A;;GA;;;SY)(A;;GA;;;BA)"`
//!   so ONLY `NT AUTHORITY\SYSTEM` and elevated Built-in `Administrators` can connect.
//! - `\\.\pipe\glasstap-vault-observe`: Strictly read-only observation channel for `:8090`.
//! - `lock_windows_dir_dacl`: Applies `"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"` (protected DACL,
//!   inheritance stripped) to `C:\ProgramData\Glasstap\vault` backing & key stores.

use crate::vault::auth::{
    AdminRequest, AdminResponse, ObserveRequest, VaultControlContext, dispatch_admin_request,
    handle_observe_request_line,
};
use anyhow::{Context, Result};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

pub const ADMIN_PIPE_NAME: &str = r"\\.\pipe\glasstap-vault-admin";
pub const OBSERVE_PIPE_NAME: &str = r"\\.\pipe\glasstap-vault-observe";

const SDDL_ADMIN_ONLY: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const SDDL_OBSERVE_RO: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)";

fn build_security_attributes(sddl: &str) -> Result<(*mut std::ffi::c_void, windows_sys::Win32::Security::SECURITY_ATTRIBUTES)> {
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        anyhow::bail!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    Ok((sd, sa))
}

fn free_security_descriptor(sd: *mut std::ffi::c_void) {
    if !sd.is_null() {
        unsafe {
            windows_sys::Win32::Foundation::LocalFree(sd);
        }
    }
}

/// Locks a directory with a protected NTFS DACL granting full control ONLY to `SYSTEM` and `Administrators`.
pub fn lock_windows_dir_dacl(path: &Path) -> Result<()> {
    let out = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
        .output()
        .with_context(|| format!("lock NTFS DACL on {}", path.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        anyhow::bail!("icacls failed for {}: {stderr}", path.display());
    }
    Ok(())
}

pub fn is_elevated_admin() -> bool {
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        windows_sys::Win32::Foundation::CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

fn create_secured_pipe(
    pipe_name: &str,
    sddl: &str,
    first: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let (sd, mut sa) = build_security_attributes(sddl)?;
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first)
        .reject_remote_clients(true);
    let server = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            &mut sa as *mut _ as *mut std::ffi::c_void,
        )
    };
    free_security_descriptor(sd);
    server.with_context(|| format!("create named pipe {pipe_name}"))
}

pub async fn serve_admin_named_pipe(ctx: Arc<VaultControlContext>) {
    let mut first = true;
    loop {
        let server = create_secured_pipe(ADMIN_PIPE_NAME, SDDL_ADMIN_ONLY, first);
        first = false;

        let Ok(pipe) = server else {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            continue;
        };
        if pipe.connect().await.is_err() {
            continue;
        }
        let ctx_c = Arc::clone(&ctx);
        tokio::spawn(async move {
            let (reader, mut writer) = tokio::io::split(pipe);
            let mut lines = BufReader::new(reader).lines();
            if let Ok(Some(line)) = lines.next_line().await {
                let resp = match serde_json::from_str::<AdminRequest>(line.trim()) {
                    Ok(req) => dispatch_admin_request(req, &ctx_c).await,
                    Err(e) => AdminResponse::Err {
                        code: "bad_request".to_string(),
                        message: format!("invalid admin request: {e}"),
                    },
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = writer.write_all(out.as_bytes()).await;
                }
            }
        });
    }
}

pub async fn serve_observe_named_pipe(ctx: Arc<VaultControlContext>) {
    let mut first = true;
    loop {
        let server = create_secured_pipe(OBSERVE_PIPE_NAME, SDDL_OBSERVE_RO, first);
        first = false;

        let Ok(pipe) = server else {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            continue;
        };
        if pipe.connect().await.is_err() {
            continue;
        }
        let ctx_c = Arc::clone(&ctx);
        tokio::spawn(async move {
            let (reader, mut writer) = tokio::io::split(pipe);
            let mut lines = BufReader::new(reader).lines();
            if let Ok(Some(line)) = lines.next_line().await {
                let _ = handle_observe_request_line(&line, &mut writer, &ctx_c).await;
            }
        });
    }
}

fn open_pipe_with_busy_retry(
    pipe_name: &str,
    ctx_msg: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(750);
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(c) => return Ok(c),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => return Err(e).with_context(|| ctx_msg.to_string()),
        }
    }
}

pub async fn send_admin_pipe_request(req: &AdminRequest) -> Result<AdminResponse> {
    let client = open_pipe_with_busy_retry(
        ADMIN_PIPE_NAME,
        &format!("connect to Windows vault admin pipe {ADMIN_PIPE_NAME} (requires Administrator)"),
    )?;
    let (reader, mut writer) = tokio::io::split(client);
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        writer.write_all(line.as_bytes()),
    )
    .await
    .context("timeout writing to Windows vault admin pipe")??;
    let mut buf = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(12),
        BufReader::new(reader).read_line(&mut buf),
    )
    .await
    .context("timeout reading response from Windows vault admin pipe")??;
    if buf.trim().is_empty() {
        anyhow::bail!("empty response from Windows vault admin pipe");
    }
    Ok(serde_json::from_str(buf.trim())?)
}

pub async fn send_observe_pipe_request(req: &ObserveRequest) -> Result<serde_json::Value> {
    let client = open_pipe_with_busy_retry(
        OBSERVE_PIPE_NAME,
        &format!("connect to Windows vault observe pipe {OBSERVE_PIPE_NAME}"),
    )?;
    let (reader, mut writer) = tokio::io::split(client);
    let mut line = serde_json::to_string(req)?;
    line.push('\n');
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        writer.write_all(line.as_bytes()),
    )
    .await
    .context("timeout writing to Windows vault observe pipe")??;
    let mut buf = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        BufReader::new(reader).read_line(&mut buf),
    )
    .await
    .context("timeout reading response from Windows vault observe pipe")??;
    let parsed: AdminResponse = serde_json::from_str(buf.trim())?;
    match parsed {
        AdminResponse::Ok { data } => Ok(data),
        AdminResponse::Err { code, message } => {
            anyhow::bail!("observe pipe error ({code}): {message}")
        }
    }
}
