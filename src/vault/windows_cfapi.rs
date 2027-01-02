//! Pure-Rust Windows 10/11 File Vault backend using Microsoft's built-in `cldapi.dll`
//! (`cldflt.sys` Cloud Files Minifilter Driver — verified `RUNNING` out-of-the-box on stock
//! Windows 11 with zero third-party kernel drivers, zero WinFsp/Dokan, and zero reboot).
//!
//! Dynamically resolves `cldapi.dll` via `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`
//! so both `x86_64-pc-windows-gnu` (MinGW) and `x86_64-pc-windows-msvc` compile and link cleanly
//! with zero external import-library dependencies.

use crate::vault::fs_core::VaultFsCore;
use crate::vault::proc_tree::{AttributionConfidence, CallerIdentity};
use crate::vault::VaultMeta;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

type HResult = i32;
type NtStatus = i32;
type CfConnectionKey = i64;
type CfTransferKey = i64;

const S_OK: HResult = 0;
const STATUS_SUCCESS: NtStatus = 0;
const STATUS_CLOUD_FILE_ACCESS_DENIED: NtStatus = 0xC000_CF18u32 as i32; // STATUS_CLOUD_FILE_ACCESS_DENIED

const CF_CALLBACK_DELETE_FLAG_IS_DIRECTORY: u32 = 0x0000_0001;
const CF_CALLBACK_DELETE_FLAG_IS_UNDELETE: u32 = 0x0000_0002;

const CF_HYDRATION_POLICY_FULL: u16 = 2;
const CF_HYDRATION_POLICY_MODIFIER_NONE: u16 = 0;
// CF_POPULATION_POLICY_ALWAYS_FULL (3): we pre-create every dehydrated placeholder locally on
// mount, so cldflt.sys serves directory listings (Get-ChildItem / Explorer) immediately without
// waiting on an unregistered CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS callback.
const CF_POPULATION_POLICY_ALWAYS_FULL: u16 = 3;
const CF_POPULATION_POLICY_MODIFIER_NONE: u16 = 0;
const CF_INSYNC_POLICY_NONE: u32 = 0;
const CF_HARDLINK_POLICY_NONE: u32 = 0;
const CF_REGISTER_FLAG_NONE: u32 = 0;

const CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO: u32 = 0x0000_0002;
const CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION: u32 = 0x0000_0008;

const CF_CALLBACK_TYPE_FETCH_DATA: u32 = 0;
const CF_CALLBACK_TYPE_NOTIFY_DELETE: u32 = 9;
const CF_CALLBACK_TYPE_NOTIFY_RENAME: u32 = 11;
const CF_CALLBACK_TYPE_NONE: u32 = 0xFFFF_FFFF;

const CF_OPERATION_TYPE_TRANSFER_DATA: u32 = 0;
const CF_OPERATION_TYPE_ACK_DELETE: u32 = 6;
const CF_OPERATION_TYPE_ACK_RENAME: u32 = 7;

const CF_CONVERT_FLAG_MARK_IN_SYNC: u32 = 0x0000_0001;
const CF_CONVERT_FLAG_DEHYDRATE: u32 = 0x0000_0002;
const CF_DEHYDRATE_FLAG_NONE: u32 = 0;

#[repr(C)]
struct CfSyncRegistration {
    struct_size: u32,
    provider_name: *const u16,
    provider_version: *const u16,
    sync_root_identity: *const c_void,
    sync_root_identity_length: u32,
    file_identity: *const c_void,
    file_identity_length: u32,
    provider_id: [u8; 16],
}

#[repr(C)]
struct CfSyncPolicies {
    struct_size: u32,
    hydration_primary: u16,
    hydration_modifier: u16,
    population_primary: u16,
    population_modifier: u16,
    insync: u32,
    hardlink: u32,
    placeholder_management: u32,
}

#[repr(C)]
struct CfProcessInfo {
    struct_size: u32,
    process_id: u32,
    image_path: *const u16,
    package_name: *const u16,
    application_id: *const u16,
    command_line: *const u16,
    session_id: u32,
}

#[repr(C)]
struct CfCallbackInfo {
    struct_size: u32,
    connection_key: CfConnectionKey,
    callback_context: *mut c_void,
    volume_guid_name: *const u16,
    volume_dos_name: *const u16,
    volume_serial_number: u32,
    sync_root_file_id: i64,
    sync_root_identity: *const c_void,
    sync_root_identity_length: u32,
    file_id: i64,
    file_size: i64,
    file_identity: *const c_void,
    file_identity_length: u32,
    normalized_path: *const u16,
    transfer_key: CfTransferKey,
    priority_hint: u8,
    correlation_vector: *mut c_void,
    process_info: *const CfProcessInfo,
    request_key: i64,
}

#[repr(C)]
struct CfFetchDataParams {
    flags: u32,
    required_file_offset: i64,
    required_length: i64,
    optional_file_offset: i64,
    optional_length: i64,
    last_dehydration_time: i64,
    last_dehydration_reason: u32,
}

#[repr(C)]
struct CfCallbackParametersFetch {
    param_size: u32,
    fetch: CfFetchDataParams,
}

#[repr(C, align(8))]
struct CfDeleteParams {
    flags: u32,
}

#[repr(C)]
struct CfCallbackParametersDelete {
    param_size: u32,
    delete: CfDeleteParams,
}

#[repr(C)]
struct CfCallbackRegistration {
    cb_type: u32,
    callback: Option<unsafe extern "system" fn(*const CfCallbackInfo, *const c_void)>,
}

#[repr(C)]
struct CfOperationInfo {
    struct_size: u32,
    op_type: u32,
    connection_key: CfConnectionKey,
    transfer_key: CfTransferKey,
    correlation_vector: *const c_void,
    sync_status: *const c_void,
    request_key: i64,
}

#[repr(C)]
struct CfOpTransferDataInner {
    flags: u32,
    completion_status: NtStatus,
    buffer: *const c_void,
    offset: i64,
    length: i64,
}

#[repr(C)]
struct CfOpTransferData {
    param_size: u32,
    transfer: CfOpTransferDataInner,
}

#[repr(C, align(8))]
struct CfOpAckInner {
    flags: u32,
    completion_status: NtStatus,
}

#[repr(C)]
struct CfOpAck {
    param_size: u32,
    ack: CfOpAckInner,
}

type FnCfRegisterSyncRoot = unsafe extern "system" fn(
    *const u16,
    *const CfSyncRegistration,
    *const CfSyncPolicies,
    u32,
) -> HResult;
type FnCfUnregisterSyncRoot = unsafe extern "system" fn(*const u16) -> HResult;
type FnCfConnectSyncRoot = unsafe extern "system" fn(
    *const u16,
    *const CfCallbackRegistration,
    *const c_void,
    u32,
    *mut CfConnectionKey,
) -> HResult;
type FnCfDisconnectSyncRoot = unsafe extern "system" fn(CfConnectionKey) -> HResult;
type FnCfConvertToPlaceholder = unsafe extern "system" fn(
    HANDLE,
    *const c_void,
    u32,
    u32,
    *mut i64,
    *mut c_void,
) -> HResult;
type FnCfDehydratePlaceholder = unsafe extern "system" fn(
    HANDLE,
    i64,
    i64,
    u32,
    *mut c_void,
) -> HResult;
type FnCfExecute = unsafe extern "system" fn(*const CfOperationInfo, *mut c_void) -> HResult;

struct CldApi {
    register_sync_root: FnCfRegisterSyncRoot,
    unregister_sync_root: FnCfUnregisterSyncRoot,
    connect_sync_root: FnCfConnectSyncRoot,
    disconnect_sync_root: FnCfDisconnectSyncRoot,
    convert_to_placeholder: FnCfConvertToPlaceholder,
    dehydrate_placeholder: FnCfDehydratePlaceholder,
    execute: FnCfExecute,
}

unsafe impl Send for CldApi {}
unsafe impl Sync for CldApi {}

static CLD_API: OnceLock<Result<CldApi, String>> = OnceLock::new();

fn load_cldapi() -> Result<&'static CldApi> {
    let res = CLD_API.get_or_init(|| {
        let dll: Vec<u16> = "cldapi.dll\0".encode_utf16().collect();
        let hmod = unsafe {
            LoadLibraryExW(
                dll.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if hmod.is_null() {
            return Err("failed to load C:\\Windows\\System32\\cldapi.dll".to_string());
        }
        unsafe {
            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    let p = GetProcAddress(hmod, concat!($name, "\0").as_ptr());
                    if p.is_none() {
                        return Err(format!("missing symbol {} in cldapi.dll", $name));
                    }
                    let raw_ptr = p.unwrap() as *const () as usize;
                    std::mem::transmute::<usize, $ty>(raw_ptr)
                }};
            }
            Ok(CldApi {
                register_sync_root: sym!("CfRegisterSyncRoot", FnCfRegisterSyncRoot),
                unregister_sync_root: sym!("CfUnregisterSyncRoot", FnCfUnregisterSyncRoot),
                connect_sync_root: sym!("CfConnectSyncRoot", FnCfConnectSyncRoot),
                disconnect_sync_root: sym!("CfDisconnectSyncRoot", FnCfDisconnectSyncRoot),
                convert_to_placeholder: sym!("CfConvertToPlaceholder", FnCfConvertToPlaceholder),
                dehydrate_placeholder: sym!("CfDehydratePlaceholder", FnCfDehydratePlaceholder),
                execute: sym!("CfExecute", FnCfExecute),
            })
        }
    });
    match res {
        Ok(api) => Ok(api),
        Err(msg) => anyhow::bail!("{msg}"),
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn dos_path_to_wide(p: &Path) -> Vec<u16> {
    let s = p.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.encode_utf16().chain(std::iter::once(0)).collect()
}

fn path_to_wide(p: &Path) -> Vec<u16> {
    dos_path_to_wide(p)
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 && len < 4096 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(std::ffi::OsString::from_wide(slice).to_string_lossy().into_owned())
}

const DELETE_DENY_COOLDOWN: Duration = Duration::from_secs(2);

struct CfCallbackContext {
    vault: VaultMeta,
    core: Arc<VaultFsCore>,
    rt: tokio::runtime::Handle,
    /// Short deny-only cache so immediate Explorer/PowerShell retries after a
    /// denied DELETE fail fast instead of stalling on a duplicate approval prompt.
    recent_delete_denies: Mutex<HashMap<(String, u32), Instant>>,
}

fn extract_win_caller(info: &CfCallbackInfo, core: &VaultFsCore) -> CallerIdentity {
    if info.process_info.is_null() {
        return CallerIdentity::unknown(0, 0, AttributionConfidence::KernelVerified);
    }
    let pinfo = unsafe { &*info.process_info };
    let exe_raw = unsafe { wide_ptr_to_string(pinfo.image_path) };
    let cmdline = unsafe { wide_ptr_to_string(pinfo.command_line) }.unwrap_or_default();
    let comm = exe_raw
        .as_deref()
        .and_then(|p| Path::new(p).file_name().map(|f| f.to_string_lossy().into_owned()))
        .unwrap_or_else(|| format!("pid:{}", pinfo.process_id));
    let (exe_sha256, exe_dev_ino) = exe_raw
        .as_deref()
        .and_then(|p| core.hash_cache().hash_path(Path::new(p)))
        .map(|(h, d)| (Some(h), Some(d)))
        .unwrap_or((None, None));
    CallerIdentity {
        pid: pinfo.process_id,
        uid: 0,
        gid: 0,
        comm,
        exe_path: exe_raw,
        exe_sha256,
        exe_dev_ino,
        cmdline,
        ancestors: Vec::new(),
        attribution: AttributionConfidence::KernelVerified,
    }
}

fn is_recently_denied(
    cache: &Mutex<HashMap<(String, u32), Instant>>,
    key: &(String, u32),
) -> bool {
    let Ok(mut map) = cache.lock() else {
        return false;
    };
    let now = Instant::now();
    map.retain(|_, exp| *exp > now);
    map.get(key).is_some_and(|exp| *exp > now)
}

fn record_delete_deny(cache: &Mutex<HashMap<(String, u32), Instant>>, key: (String, u32)) {
    if let Ok(mut map) = cache.lock() {
        let now = Instant::now();
        map.retain(|_, exp| *exp > now);
        map.insert(key, now + DELETE_DENY_COOLDOWN);
    }
}

fn extract_rel_path(info: &CfCallbackInfo) -> String {
    if !info.file_identity.is_null() && info.file_identity_length > 0 {
        let bytes = unsafe {
            std::slice::from_raw_parts(
                info.file_identity as *const u8,
                info.file_identity_length as usize,
            )
        };
        if let Ok(s) = std::str::from_utf8(bytes) {
            return s.to_string();
        }
    }
    unsafe { wide_ptr_to_string(info.normalized_path) }
        .unwrap_or_default()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_string()
}

unsafe extern "system" fn cb_fetch_data(
    info_ptr: *const CfCallbackInfo,
    params_ptr: *const c_void,
) {
    let Ok(api) = load_cldapi() else { return };
    if info_ptr.is_null() || params_ptr.is_null() {
        return;
    }
    let info = unsafe { &*info_ptr };
    if info.callback_context.is_null() {
        return;
    }
    let ctx = unsafe { &*(info.callback_context as *const CfCallbackContext) };
    let params = unsafe { &*(params_ptr as *const CfCallbackParametersFetch) };
    let rel = extract_rel_path(info);
    let caller = extract_win_caller(info, &ctx.core);
    let offset = params.fetch.required_file_offset.max(0) as u64;
    let length = params.fetch.required_length.max(0) as u32;

    let read_res = ctx.rt.block_on(ctx.core.read_path_direct(
        &ctx.vault.id,
        &rel,
        offset,
        length,
        caller,
    ));

    let op_info = CfOperationInfo {
        struct_size: std::mem::size_of::<CfOperationInfo>() as u32,
        op_type: CF_OPERATION_TYPE_TRANSFER_DATA,
        connection_key: info.connection_key,
        transfer_key: info.transfer_key,
        correlation_vector: info.correlation_vector,
        sync_status: std::ptr::null(),
        request_key: info.request_key,
    };

    match read_res {
        Ok((bytes, _eof)) => {
            let mut op_params = CfOpTransferData {
                param_size: std::mem::size_of::<CfOpTransferData>() as u32,
                transfer: CfOpTransferDataInner {
                    flags: 0,
                    completion_status: STATUS_SUCCESS,
                    buffer: bytes.as_ptr() as *const c_void,
                    offset: offset as i64,
                    length: bytes.len() as i64,
                },
            };
            let hr = unsafe {
                (api.execute)(&op_info, &mut op_params as *mut _ as *mut c_void)
            };
            if hr < 0 {
                tracing::warn!(
                    rel = %rel,
                    hr = format!("0x{:08x}", hr as u32),
                    "CfExecute(TRANSFER_DATA/OK) returned error"
                );
            }
            // Schedule automatic re-dehydration back to 0 bytes so plaintext does not linger on disk.
            if let Ok(norm_rel) = crate::vault::fs_core::normalize_vault_rel_path(&rel) {
                let target_file = ctx.vault.mount_path.join(&norm_rel);
                ctx.rt.spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    let _ = dehydrate_file_placeholder(&target_file);
                });
            }
        }
        Err(_) => {
            let mut op_params = CfOpTransferData {
                param_size: std::mem::size_of::<CfOpTransferData>() as u32,
                transfer: CfOpTransferDataInner {
                    flags: 0,
                    completion_status: STATUS_CLOUD_FILE_ACCESS_DENIED,
                    buffer: std::ptr::null(),
                    offset: offset as i64,
                    length: params.fetch.required_length.max(1),
                },
            };
            let hr = unsafe {
                (api.execute)(&op_info, &mut op_params as *mut _ as *mut c_void)
            };
            if hr < 0 {
                tracing::warn!(
                    rel = %rel,
                    hr = format!("0x{:08x}", hr as u32),
                    "CfExecute(TRANSFER_DATA/DENY) returned error"
                );
            }
        }
    }
}

unsafe extern "system" fn cb_notify_delete(
    info_ptr: *const CfCallbackInfo,
    params_ptr: *const c_void,
) {
    let Ok(api) = load_cldapi() else { return };
    if info_ptr.is_null() {
        return;
    }
    let info = unsafe { &*info_ptr };
    if info.callback_context.is_null() {
        return;
    }
    let flags = if !params_ptr.is_null() {
        let params = unsafe { &*(params_ptr as *const CfCallbackParametersDelete) };
        params.delete.flags
    } else {
        0
    };
    let is_undelete = (flags & CF_CALLBACK_DELETE_FLAG_IS_UNDELETE) != 0;
    let is_dir = (flags & CF_CALLBACK_DELETE_FLAG_IS_DIRECTORY) != 0;

    let ctx = unsafe { &*(info.callback_context as *const CfCallbackContext) };
    let rel = extract_rel_path(info);
    let caller = extract_win_caller(info, &ctx.core);
    let deny_key = (rel.clone(), caller.pid);
    let allowed = if is_undelete {
        true
    } else if is_recently_denied(&ctx.recent_delete_denies, &deny_key) {
        false
    } else {
        let ok = if is_dir {
            ctx.rt
                .block_on(ctx.core.rmdir_path(&ctx.vault.id, &rel, caller))
                .is_ok()
        } else {
            ctx.rt
                .block_on(ctx.core.unlink_file(&ctx.vault.id, &rel, caller))
                .is_ok()
        };
        if !ok {
            record_delete_deny(&ctx.recent_delete_denies, deny_key);
        }
        ok
    };

    let op_info = CfOperationInfo {
        struct_size: std::mem::size_of::<CfOperationInfo>() as u32,
        op_type: CF_OPERATION_TYPE_ACK_DELETE,
        connection_key: info.connection_key,
        transfer_key: info.transfer_key,
        correlation_vector: info.correlation_vector,
        sync_status: std::ptr::null(),
        request_key: info.request_key,
    };
    let mut ack = CfOpAck {
        param_size: std::mem::size_of::<CfOpAck>() as u32,
        ack: CfOpAckInner {
            flags: 0,
            completion_status: if allowed {
                STATUS_SUCCESS
            } else {
                STATUS_CLOUD_FILE_ACCESS_DENIED
            },
        },
    };
    let hr = unsafe { (api.execute)(&op_info, &mut ack as *mut _ as *mut c_void) };
    if hr < 0 {
        tracing::warn!(
            rel = %rel,
            hr = format!("0x{:08x}", hr as u32),
            "CfExecute(ACK_DELETE) returned error"
        );
    }
}

unsafe extern "system" fn cb_notify_rename(
    info_ptr: *const CfCallbackInfo,
    _params_ptr: *const c_void,
) {
    let Ok(api) = load_cldapi() else { return };
    if info_ptr.is_null() {
        return;
    }
    let info = unsafe { &*info_ptr };
    let op_info = CfOperationInfo {
        struct_size: std::mem::size_of::<CfOperationInfo>() as u32,
        op_type: CF_OPERATION_TYPE_ACK_RENAME,
        connection_key: info.connection_key,
        transfer_key: info.transfer_key,
        correlation_vector: info.correlation_vector,
        sync_status: std::ptr::null(),
        request_key: info.request_key,
    };
    // Fail closed on unapproved renames of protected placeholders.
    let mut ack = CfOpAck {
        param_size: std::mem::size_of::<CfOpAck>() as u32,
        ack: CfOpAckInner {
            flags: 0,
            completion_status: STATUS_CLOUD_FILE_ACCESS_DENIED,
        },
    };
    let hr = unsafe { (api.execute)(&op_info, &mut ack as *mut _ as *mut c_void) };
    if hr < 0 {
        tracing::warn!(
            hr = format!("0x{:08x}", hr as u32),
            "CfExecute(ACK_RENAME) returned error"
        );
    }
}

fn dehydrate_file_placeholder(path: &Path) -> Result<()> {
    let api = load_cldapi()?;
    let wide = path_to_wide(path);
    let h = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Ok(());
    }
    let hr = unsafe { (api.dehydrate_placeholder)(h, 0, -1, CF_DEHYDRATE_FLAG_NONE, std::ptr::null_mut()) };
    unsafe { CloseHandle(h) };
    if hr < 0 {
        anyhow::bail!("CfDehydratePlaceholder failed (HRESULT=0x{:08x})", hr as u32);
    }
    Ok(())
}

fn populate_dehydrated_placeholders(
    backing_dir: &Path,
    sync_root: &Path,
    rel_prefix: &str,
    core: &VaultFsCore,
    vault_id: &str,
) -> Result<()> {
    let api = load_cldapi()?;
    for entry in fs::read_dir(backing_dir)
        .with_context(|| format!("read backing dir {}", backing_dir.display()))?
    {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let src = entry.path();
        let dst = sync_root.join(&name);
        let meta = fs::symlink_metadata(&src)
            .with_context(|| format!("stat backing entry {}", src.display()))?;
        if meta.file_type().is_dir() {
            fs::create_dir_all(&dst)
                .with_context(|| format!("create placeholder dir {}", dst.display()))?;
            populate_dehydrated_placeholders(&src, &dst, &rel, core, vault_id)?;
        } else if meta.file_type().is_file() {
            let logical_size = core.stat_path(vault_id, &rel).map(|s| s.size).unwrap_or(0);
            let f = fs::File::create(&dst)
                .with_context(|| format!("create placeholder stub {}", dst.display()))?;
            f.set_len(logical_size)
                .with_context(|| format!("set_len({logical_size}) on {}", dst.display()))?;
            drop(f);
            let wide = path_to_wide(&dst);
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
                    std::ptr::null_mut(),
                )
            };
            if h == INVALID_HANDLE_VALUE {
                let err = std::io::Error::last_os_error();
                anyhow::bail!(
                    "CreateFileW failed for placeholder {}: {err}",
                    dst.display()
                );
            }
            let id_bytes = rel.as_bytes();
            let mut usn = 0i64;
            let hr = unsafe {
                (api.convert_to_placeholder)(
                    h,
                    id_bytes.as_ptr() as *const c_void,
                    id_bytes.len() as u32,
                    CF_CONVERT_FLAG_MARK_IN_SYNC | CF_CONVERT_FLAG_DEHYDRATE,
                    &mut usn,
                    std::ptr::null_mut(),
                )
            };
            unsafe { CloseHandle(h) };
            if hr < 0 {
                anyhow::bail!(
                    "CfConvertToPlaceholder failed for {} (HRESULT=0x{:08x})",
                    dst.display(),
                    hr as u32
                );
            }
        }
    }
    Ok(())
}

pub struct WindowsCfapiMount {
    #[allow(dead_code)]
    sync_root: PathBuf,
    conn_key: CfConnectionKey,
    _ctx_box: Box<CfCallbackContext>,
}

unsafe impl Send for WindowsCfapiMount {}

impl WindowsCfapiMount {
    pub fn disconnect(self) {
        if let Ok(api) = load_cldapi() {
            unsafe {
                let _ = (api.disconnect_sync_root)(self.conn_key);
            }
        }
        // Fail-closed: leave dehydrated placeholders intact (cldflt.sys returns
        // ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING) and backing store locked.
    }
}

pub fn mount_windows_vault(vault: &VaultMeta, core: Arc<VaultFsCore>) -> Result<WindowsCfapiMount> {
    let api = load_cldapi()?;
    if !vault.mount_path.exists() {
        fs::create_dir_all(&vault.mount_path)?;
    }

    let root_wide = path_to_wide(&vault.mount_path);
    let prov_name = to_wide("Glasstap File Vault");
    let prov_ver = to_wide(crate::brand::APP_VERSION);
    let id_bytes = vault.id.as_bytes();
    let mut provider_id = [0u8; 16];
    let hash = ring::digest::digest(&ring::digest::SHA256, id_bytes);
    provider_id.copy_from_slice(&hash.as_ref()[..16]);

    let reg = CfSyncRegistration {
        struct_size: std::mem::size_of::<CfSyncRegistration>() as u32,
        provider_name: prov_name.as_ptr(),
        provider_version: prov_ver.as_ptr(),
        sync_root_identity: id_bytes.as_ptr() as *const c_void,
        sync_root_identity_length: id_bytes.len() as u32,
        file_identity: std::ptr::null(),
        file_identity_length: 0,
        provider_id,
    };
    let policies = CfSyncPolicies {
        struct_size: std::mem::size_of::<CfSyncPolicies>() as u32,
        hydration_primary: CF_HYDRATION_POLICY_FULL,
        hydration_modifier: CF_HYDRATION_POLICY_MODIFIER_NONE,
        population_primary: CF_POPULATION_POLICY_ALWAYS_FULL,
        population_modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
        insync: CF_INSYNC_POLICY_NONE,
        hardlink: CF_HARDLINK_POLICY_NONE,
        placeholder_management: 0,
    };

    let hr = unsafe {
        (api.register_sync_root)(root_wide.as_ptr(), &reg, &policies, CF_REGISTER_FLAG_NONE)
    };
    if hr < 0 {
        anyhow::bail!(
            "CfRegisterSyncRoot failed for {} (HRESULT=0x{:08x})",
            vault.mount_path.display(),
            hr as u32
        );
    }

    let ctx_box = Box::new(CfCallbackContext {
        vault: vault.clone(),
        core: Arc::clone(&core),
        rt: tokio::runtime::Handle::current(),
        recent_delete_denies: Mutex::new(HashMap::new()),
    });
    let ctx_ptr = &*ctx_box as *const CfCallbackContext as *const c_void;

    let table = [
        CfCallbackRegistration {
            cb_type: CF_CALLBACK_TYPE_FETCH_DATA,
            callback: Some(cb_fetch_data),
        },
        CfCallbackRegistration {
            cb_type: CF_CALLBACK_TYPE_NOTIFY_DELETE,
            callback: Some(cb_notify_delete),
        },
        CfCallbackRegistration {
            cb_type: CF_CALLBACK_TYPE_NOTIFY_RENAME,
            callback: Some(cb_notify_rename),
        },
        CfCallbackRegistration {
            cb_type: CF_CALLBACK_TYPE_NONE,
            callback: None,
        },
    ];

    let mut conn_key: CfConnectionKey = 0;
    let hr_conn = unsafe {
        (api.connect_sync_root)(
            root_wide.as_ptr(),
            table.as_ptr(),
            ctx_ptr,
            CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO | CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION,
            &mut conn_key,
        )
    };
    if hr_conn < 0 {
        let _ = unregister_sync_root_best_effort(&vault.mount_path);
        anyhow::bail!(
            "CfConnectSyncRoot failed for {} (HRESULT=0x{:08x})",
            vault.mount_path.display(),
            hr_conn as u32
        );
    }

    if let Err(e) = populate_dehydrated_placeholders(
        &vault.backing_data_dir,
        &vault.mount_path,
        "",
        &core,
        &vault.id,
    ) {
        unsafe {
            let _ = (api.disconnect_sync_root)(conn_key);
        }
        return Err(e).context("populate Cloud Filter dehydrated placeholders");
    }

    Ok(WindowsCfapiMount {
        sync_root: vault.mount_path.clone(),
        conn_key,
        _ctx_box: ctx_box,
    })
}

pub fn unregister_sync_root_best_effort(mount_path: &Path) -> Result<()> {
    let api = load_cldapi()?;
    let root_wide = path_to_wide(mount_path);
    let hr = unsafe { (api.unregister_sync_root)(root_wide.as_ptr()) };
    if hr == S_OK {
        // Remove empty dehydrated placeholder stubs so unprotect sees a clean directory.
        let _ = remove_placeholder_stubs(mount_path);
    }
    Ok(())
}

/// Unregister a disconnected Cloud Filter sync root and report failures.
/// Treats `ERROR_NOT_FOUND` (0x80070490) and `ERROR_FILE_NOT_FOUND` (0x80070002/0x80070003) as already detached.
pub fn unregister_sync_root_strict(mount_path: &Path) -> Result<()> {
    let api = load_cldapi()?;
    let root_wide = path_to_wide(mount_path);
    let hr = unsafe { (api.unregister_sync_root)(root_wide.as_ptr()) };
    let code = hr as u32;
    if hr == S_OK {
        let _ = remove_placeholder_stubs(mount_path);
        return Ok(());
    }
    if matches!(code, 0x8007_0490 | 0x8007_0002 | 0x8007_0003) {
        return Ok(());
    }
    anyhow::bail!(
        "CfUnregisterSyncRoot failed for {} (HRESULT=0x{code:08x})",
        mount_path.display()
    )
}

fn remove_placeholder_stubs(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }
    Ok(())
}
