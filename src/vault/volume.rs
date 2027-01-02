//! Cross-platform pre-flight filesystem, mountpoint, capacity, and USB drive inspection.
//!
//! Prevents whole-disk corruption, OS root lockout, `/` disk exhaustion, and silent
//! permissionless-filesystem (`FAT32`/`exFAT`) leaks by auto-selecting `OnVolumeEncrypted`
//! (`ChaCha20-Poly1305`) whenever the target lives on a non-POSIX or separate volume.

use crate::vault::{VaultMeta, VaultStorageBackend, VaultTargetKind};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};

const MIN_STATE_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
const HOST_MIGRATE_SOFT_CAP_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInspection {
    pub canonical_path: PathBuf,
    pub target_kind: VaultTargetKind,
    pub fs_type: String,
    pub posix_permissions: bool,
    pub same_device_as_state: bool,
    pub is_mount_root: bool,
    pub source_bytes: u64,
    pub state_free_bytes: u64,
    pub recommended_backend: VaultStorageBackend,
    pub reason: String,
}

#[cfg(not(windows))]
const FORBIDDEN_SYSTEM_PATHS_UNIX: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
    "/System",
    "/Library",
    "/Applications",
    "/Users",
    "/Volumes",
    "/private",
    "/private/etc",
    "/private/var",
];

const UNSUPPORTED_FS_TYPES: &[&str] = &[
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "efivarfs",
    "fusectl",
    "pstore",
    "autofs",
    "mqueue",
    "hugetlbfs",
    "squashfs",
    "iso9660",
    "udf",
    "nfs",
    "nfs4",
    "cifs",
    "smb",
    "smb2",
    "smb3",
    "smbfs",
    "afpfs",
    "webdav",
    "fuse.glasstap",
];

const NON_POSIX_FS_TYPES: &[&str] = &["vfat", "msdos", "fat32", "fat", "exfat", "ntfs", "ntfs3"];

pub fn is_forbidden_system_path(canonical: &Path) -> bool {
    let s = canonical.to_string_lossy();
    #[cfg(unix)]
    {
        if FORBIDDEN_SYSTEM_PATHS_UNIX.iter().any(|p| s.as_ref() == *p) {
            return true;
        }
        if s.starts_with("/proc/")
            || s.starts_with("/sys/")
            || s.starts_with("/dev/")
            || s.starts_with("/System/")
        {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if windows_path_is_forbidden(&s, &WindowsSystemRoots::from_env()) {
            return true;
        }
    }
    false
}

/// Windows system roots the File Vault must never protect, upper-cased with `\` separators.
#[derive(Debug, Clone)]
pub struct WindowsSystemRoots {
    /// `%SystemRoot%` / `%WINDIR%`: refused itself, every descendant, and every ancestor.
    pub system_root: Vec<String>,
    /// `Program Files*`, `ProgramData`: refused itself and every descendant.
    pub subtree_roots: Vec<String>,
    /// `C:\Users`: refused itself only (user folders below it stay protectable).
    pub exact_roots: Vec<String>,
}

impl WindowsSystemRoots {
    /// Defaults for a standard `C:` install merged with whatever the environment reports.
    #[cfg_attr(not(any(windows, test)), allow(dead_code))]
    pub fn with_env(get: impl Fn(&str) -> Option<String>) -> Self {
        let norm = |v: Option<String>| v.map(|p| normalize_windows_path(&p)).filter(|p| !p.is_empty());
        let mut system_root = vec![r"C:\WINDOWS".to_string()];
        system_root.extend(norm(get("SystemRoot")));
        system_root.extend(norm(get("WINDIR")));
        let mut subtree_roots = vec![
            r"C:\PROGRAM FILES".to_string(),
            r"C:\PROGRAM FILES (X86)".to_string(),
            r"C:\PROGRAMDATA".to_string(),
        ];
        for k in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "ALLUSERSPROFILE"] {
            subtree_roots.extend(norm(get(k)));
        }
        let mut exact_roots = vec![r"C:\USERS".to_string()];
        if let Some(profile) = norm(get("USERPROFILE"))
            && let Some((parent, _)) = profile.rsplit_once('\\')
        {
            exact_roots.push(parent.to_string());
        }
        if let Some(drive) = norm(get("SystemDrive")) {
            exact_roots.push(format!(r"{drive}\USERS"));
        }
        Self { system_root, subtree_roots, exact_roots }
    }

    #[cfg(windows)]
    pub fn from_env() -> Self {
        Self::with_env(|k| std::env::var(k).ok())
    }
}

/// Upper-case, use `\`, strip `\\?\` / `\\?\UNC\` / `\\.\` verbatim prefixes and trailing separators.
pub fn normalize_windows_path(raw: &str) -> String {
    let mut p = raw.replace('/', "\\");
    for prefix in [r"\\?\UNC\", r"\\.\UNC\"] {
        if p.len() >= prefix.len() && p[..prefix.len()].eq_ignore_ascii_case(prefix) {
            p = format!(r"\\{}", &p[prefix.len()..]);
        }
    }
    for prefix in [r"\\?\", r"\\.\", r"\??\"] {
        if p.starts_with(prefix) {
            p = p[prefix.len()..].to_string();
        }
    }
    while p.contains(r"\\") && !p.starts_with(r"\\") {
        p = p.replace(r"\\", r"\");
    }
    p.trim_end_matches('\\').to_ascii_uppercase()
}

fn is_same_or_under(path: &str, root: &str) -> bool {
    path == root || (path.starts_with(root) && path.as_bytes().get(root.len()) == Some(&b'\\'))
}

/// Pure Windows denylist, compiled on every target so it is unit-tested on Linux CI too.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn windows_path_is_forbidden(raw: &str, roots: &WindowsSystemRoots) -> bool {
    let p = normalize_windows_path(raw);
    if p.is_empty() || (p.len() <= 2 && p.ends_with(':')) {
        return true; // drive root such as C:
    }
    if roots
        .system_root
        .iter()
        .any(|r| is_same_or_under(&p, r) || is_same_or_under(r, &p))
    {
        return true;
    }
    if roots.subtree_roots.iter().any(|r| is_same_or_under(&p, r)) {
        return true;
    }
    roots.exact_roots.iter().any(|r| &p == r)
}

pub fn is_unsupported_fs_type(fs_type: &str) -> bool {
    let low = fs_type.trim().to_ascii_lowercase();
    UNSUPPORTED_FS_TYPES
        .iter()
        .any(|u| low == *u || low.starts_with("fuse.glasstap"))
}

pub fn is_non_posix_fs_type(fs_type: &str) -> bool {
    let low = fs_type.trim().to_ascii_lowercase();
    NON_POSIX_FS_TYPES.iter().any(|u| low == *u)
}

fn measure_source_bytes(path: &Path, limit_entries: usize) -> Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_file() {
        return Ok(meta.len());
    }
    let mut total = 0u64;
    let mut count = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            count += 1;
            if count > limit_entries {
                // Large tree: return above cap so caller prefers on-volume encryption.
                return Ok(total.saturating_add(HOST_MIGRATE_SOFT_CAP_BYTES + 1));
            }
            let p = entry.path();
            let m = fs::symlink_metadata(&p)?;
            if m.file_type().is_dir() {
                stack.push(p);
            } else if m.file_type().is_file() {
                total = total.saturating_add(m.len());
            }
        }
    }
    Ok(total)
}

#[cfg(target_os = "linux")]
pub fn probe_fs_info(path: &Path) -> (String, bool, u64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let mut fs_type = "unknown".to_string();
    let mut is_mount_root = false;
    let mut free_bytes = 0u64;

    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            let mut sfs: libc::statfs = std::mem::zeroed();
            if libc::statfs(c_path.as_ptr(), &mut sfs) == 0 {
                free_bytes = (sfs.f_bavail as u64).saturating_mul(sfs.f_bsize as u64);
                fs_type = linux_fs_magic_name(sfs.f_type as i64).to_string();
            }
        }
    }

    // Refine fs_type and detect exact mountpoint root from /proc/self/mountinfo.
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canon_str = canon.to_string_lossy();
    if let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") {
        let mut best_len = 0usize;
        for line in mountinfo.lines() {
            let Some((pre, post)) = line.split_once(" - ") else {
                continue;
            };
            let pre_fields: Vec<&str> = pre.split_whitespace().collect();
            let post_fields: Vec<&str> = post.split_whitespace().collect();
            if pre_fields.len() < 5 || post_fields.is_empty() {
                continue;
            }
            let mnt = pre_fields[4].replace("\\040", " ");
            let fst = post_fields[0];
            if mnt == canon_str.as_ref() {
                is_mount_root = true;
                fs_type = fst.to_string();
                best_len = mnt.len();
            } else if canon_str.starts_with(&mnt)
                && (mnt == "/" || canon_str.as_bytes().get(mnt.len()) == Some(&b'/'))
                && mnt.len() > best_len
            {
                best_len = mnt.len();
                fs_type = fst.to_string();
            }
        }
    }
    (fs_type, is_mount_root, free_bytes)
}

#[cfg(target_os = "linux")]
fn linux_fs_magic_name(magic: i64) -> &'static str {
    match magic {
        0xEF53 => "ext4",
        0x58465342 => "xfs",
        0x9123683E => "btrfs",
        0x01021994 => "tmpfs",
        0x4D44 => "vfat",
        0x2011BAB0 => "exfat",
        0x5346544E | 0x7366746E => "ntfs",
        0x65735546 => "fuse",
        0x6969 => "nfs",
        0xFF534D42 | 0xFE534D42 => "cifs",
        0x9FA0 => "proc",
        0x62656572 => "sysfs",
        0x794C7630 => "overlay",
        0x2FC12FC1 => "zfs",
        _ => "unknown",
    }
}

#[cfg(target_os = "macos")]
pub fn probe_fs_info(path: &Path) -> (String, bool, u64) {
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;
    let mut fs_type = "apfs".to_string();
    let mut is_mount_root = false;
    let mut free_bytes = 0u64;
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(c_path) = CString::new(canon.as_os_str().as_bytes()) {
        unsafe {
            let mut sfs: libc::statfs = std::mem::zeroed();
            if libc::statfs(c_path.as_ptr(), &mut sfs) == 0 {
                free_bytes = (sfs.f_bavail as u64).saturating_mul(sfs.f_bsize as u64);
                fs_type = CStr::from_ptr(sfs.f_fstypename.as_ptr())
                    .to_string_lossy()
                    .to_string();
                let mnton = CStr::from_ptr(sfs.f_mntonname.as_ptr())
                    .to_string_lossy()
                    .to_string();
                if Path::new(&mnton) == canon.as_path() {
                    is_mount_root = true;
                }
            }
        }
    }
    (fs_type, is_mount_root, free_bytes)
}

#[cfg(windows)]
pub fn probe_fs_info(path: &Path) -> (String, bool, u64) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetVolumeInformationW, GetVolumePathNameW,
    };
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let wide: Vec<u16> = canon
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut vol_root = vec![0u16; 512];
    let mut fs_type = "NTFS".to_string();
    let mut is_mount_root = false;
    let mut free_bytes = 0u64;

    unsafe {
        if GetVolumePathNameW(wide.as_ptr(), vol_root.as_mut_ptr(), vol_root.len() as u32) != 0 {
            let len = vol_root.iter().position(|&c| c == 0).unwrap_or(0);
            let root_str = String::from_utf16_lossy(&vol_root[..len]);
            let norm_canon = canon
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase();
            let norm_root = root_str
                .trim_start_matches(r"\\?\")
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase();
            if !norm_root.is_empty() && norm_canon == norm_root {
                is_mount_root = true;
            }
            let mut fs_name = vec![0u16; 64];
            if GetVolumeInformationW(
                vol_root.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            ) != 0
            {
                let flen = fs_name.iter().position(|&c| c == 0).unwrap_or(0);
                if flen > 0 {
                    fs_type = String::from_utf16_lossy(&fs_name[..flen]);
                }
            }
            let mut avail = 0u64;
            if GetDiskFreeSpaceExW(
                vol_root.as_ptr(),
                &mut avail,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
            {
                free_bytes = avail;
            }
        }
    }
    (fs_type, is_mount_root, free_bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn probe_fs_info(_path: &Path) -> (String, bool, u64) {
    ("unknown".to_string(), false, u64::MAX)
}

fn same_device(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (fs::metadata(a), fs::metadata(b)) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev(),
            _ => false,
        }
    }
    #[cfg(windows)]
    {
        let sa = a.to_string_lossy().trim_start_matches(r"\\?\").to_ascii_uppercase();
        let sb = b.to_string_lossy().trim_start_matches(r"\\?\").to_ascii_uppercase();
        sa.get(0..2) == sb.get(0..2)
    }
}

pub fn inspect_target_volume(
    target: &Path,
    state_dir: &Path,
    existing: &[VaultMeta],
    force_encrypted: bool,
) -> Result<VolumeInspection> {
    let raw = target
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path"))?;
    if raw.is_empty() || raw.contains('\0') {
        anyhow::bail!("invalid target path");
    }
    let meta = fs::symlink_metadata(target)
        .with_context(|| format!("inspect target {}", target.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "refusing to protect symlink '{}'; provide the real file or folder path",
            target.display()
        );
    }
    let target_kind = if meta.file_type().is_dir() {
        VaultTargetKind::Directory
    } else if meta.file_type().is_file() {
        let fname = target
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("invalid target filename"))?
            .to_string();
        VaultTargetKind::SingleFile { file_name: fname }
    } else {
        anyhow::bail!(
            "refusing to protect special/device node '{}' (only regular files and folders are supported)",
            target.display()
        );
    };

    let canonical = fs::canonicalize(target)
        .with_context(|| format!("canonicalize {}", target.display()))?;
    for comp in canonical.components() {
        if matches!(comp, Component::ParentDir) {
            anyhow::bail!("target path contains parent traversal");
        }
    }
    if is_forbidden_system_path(&canonical) {
        anyhow::bail!(
            "refusing to protect critical OS/system path '{}'",
            canonical.display()
        );
    }

    for v in existing {
        let existing_path = v.logical_target_path();
        if canonical == existing_path
            || canonical.starts_with(&existing_path)
            || existing_path.starts_with(&canonical)
        {
            anyhow::bail!(
                "target '{}' overlaps existing vault '{}' ({})",
                canonical.display(),
                v.id,
                existing_path.display()
            );
        }
    }

    let (fs_type, is_mount_root, _target_free) = probe_fs_info(&canonical);
    if is_unsupported_fs_type(&fs_type) {
        anyhow::bail!(
            "refusing to protect '{}' on unsupported/virtual/remote filesystem '{}'",
            canonical.display(),
            fs_type
        );
    }
    if is_mount_root {
        anyhow::bail!(
            "refusing to protect whole-volume mountpoint root '{}' (fs={}); protect a folder or file inside it (e.g. '{}/vault') so OS volume unmount/eject continues to work",
            canonical.display(),
            fs_type,
            canonical.display().to_string().trim_end_matches(['/', '\\'])
        );
    }

    let state_probe = if state_dir.exists() {
        state_dir.to_path_buf()
    } else {
        state_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"))
    };
    let (_, _, state_free_bytes) = probe_fs_info(&state_probe);
    let same_dev = same_device(&canonical, &state_probe);
    let posix_perms = !is_non_posix_fs_type(&fs_type);
    let source_bytes = measure_source_bytes(&canonical, 20_000).unwrap_or(0);

    let exceeds_host_budget = state_free_bytes > 0
        && (source_bytes.saturating_add(MIN_STATE_HEADROOM_BYTES) > (state_free_bytes * 4) / 5
            || source_bytes > HOST_MIGRATE_SOFT_CAP_BYTES);

    let (recommended_backend, reason) = if force_encrypted {
        (
            VaultStorageBackend::OnVolumeEncrypted,
            "Explicitly requested on-volume ChaCha20-Poly1305 encrypted backing".to_string(),
        )
    } else if !posix_perms {
        (
            VaultStorageBackend::OnVolumeEncrypted,
            format!(
                "Filesystem '{fs_type}' ignores POSIX 0700 permissions; using on-volume ChaCha20-Poly1305 AEAD encryption with root-only key"
            ),
        )
    } else if !same_dev {
        (
            VaultStorageBackend::OnVolumeEncrypted,
            "Target resides on a separate drive/volume; using on-volume ChaCha20-Poly1305 encryption to avoid moving data onto root disk".to_string(),
        )
    } else if exceeds_host_budget {
        (
            VaultStorageBackend::OnVolumeEncrypted,
            "Target size exceeds host backing space budget; using on-volume ChaCha20-Poly1305 encryption".to_string(),
        )
    } else {
        (
            VaultStorageBackend::HostPlain0700,
            format!("Local POSIX filesystem ({fs_type}); using root/SYSTEM 0700 isolated backing"),
        )
    };

    Ok(VolumeInspection {
        canonical_path: canonical,
        target_kind,
        fs_type,
        posix_permissions: posix_perms,
        same_device_as_state: same_dev,
        is_mount_root,
        source_bytes,
        state_free_bytes,
        recommended_backend,
        reason,
    })
}

#[cfg(test)]
mod windows_denylist_tests {
    use super::*;

    fn roots() -> WindowsSystemRoots {
        WindowsSystemRoots::with_env(|k| match k {
            "SystemRoot" => Some(r"C:\Windows".into()),
            "ProgramData" => Some(r"C:\ProgramData".into()),
            _ => None,
        })
    }

    #[test]
    fn test_vault_windows_denylist_verbatim_and_case() {
        let r = roots();
        for p in [
            r"C:\Windows",
            r"c:\windows\system32",
            r"\\?\C:\Windows",
            r"\\?\C:\WINDOWS\ADFS\ar",
            r"C:/Windows/",
            r"\\?\C:\Program Files\App",
            r"C:\Program Files (x86)",
            r"\\?\c:\programdata\x",
            r"C:\Users",
            r"\\?\C:\Users\",
            r"C:\",
            r"\\?\C:\",
            r"D:",
        ] {
            assert!(windows_path_is_forbidden(p, &r), "must refuse {p}");
        }
    }

    #[test]
    fn test_vault_windows_denylist_custom_systemroot_and_ancestor() {
        let r = WindowsSystemRoots::with_env(|k| (k == "SystemRoot").then(|| r"D:\OS\Win".into()));
        assert!(windows_path_is_forbidden(r"\\?\D:\OS\Win\System32", &r));
        assert!(windows_path_is_forbidden(r"D:\OS", &r), "ancestor of SystemRoot");
        assert!(!windows_path_is_forbidden(r"D:\OS2", &r));
    }

    #[test]
    fn test_vault_windows_denylist_allows_user_data() {
        let r = roots();
        for p in [
            r"C:\Users\alice\secrets",
            r"\\?\C:\gg_audit\vault_test\secrets",
            r"C:\WindowsApps-not-really\x",
            r"D:\data\.env",
        ] {
            assert!(!windows_path_is_forbidden(p, &r), "must allow {p}");
        }
    }
}
