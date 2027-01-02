//! 64 KiB chunked ChaCha20-Poly1305 AEAD encryption for on-volume File Vault backing stores.
//!
//! Enables zero-copy-to-root protection on external USB drives, separate partitions, and
//! permissionless filesystems (`FAT32`/`exFAT`) where POSIX `chmod 0700` is ignored:
//! ciphertext blobs live on the target volume while the 256-bit master key stays locked
//! inside root/SYSTEM-only `<state_dir>/keys/<vault_id>.key`.

use crate::vault::atomic_write_root_file;
use anyhow::{Context, Result};
use rand::Rng;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const MAGIC: &[u8; 4] = b"GGV1";
pub const HEADER_LEN: usize = 32;
pub const CHUNK_PLAIN_LEN: usize = 64 * 1024;
pub const TAG_LEN: usize = 16;
// Cross-platform / test API surface for Glasstap File Vault (openspec/specs/file-vault/spec.md)
#[allow(dead_code)]
pub const CHUNK_CIPHER_LEN: usize = CHUNK_PLAIN_LEN + TAG_LEN;

#[derive(Clone)]
pub struct VaultMasterKey([u8; 32]);

impl VaultMasterKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    // Cross-platform / test API surface for Glasstap File Vault (openspec/specs/file-vault/spec.md)
    #[allow(dead_code)]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    // Cross-platform / test API surface for Glasstap File Vault (openspec/specs/file-vault/spec.md)
    #[allow(dead_code)]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let hex_str = hex::encode(self.0);
        atomic_write_root_file(path, format!("{hex_str}\n").as_bytes(), 0o600)
    }

    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("read vault master key {}", path.display()))?;
        let bytes = hex::decode(raw.trim()).context("decode hex vault master key")?;
        if bytes.len() != 32 {
            anyhow::bail!("invalid vault master key length (expected 32 bytes)");
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    fn less_safe_key(&self) -> Result<LessSafeKey> {
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &self.0)
            .map_err(|_| anyhow::anyhow!("initialize ChaCha20-Poly1305 key"))?;
        Ok(LessSafeKey::new(unbound))
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EncryptedHeader {
    pub chunk_plain_len: u32,
    pub orig_size: u64,
    pub base_nonce: [u8; 12],
}

impl EncryptedHeader {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(MAGIC);
        out[4..8].copy_from_slice(&self.chunk_plain_len.to_le_bytes());
        out[8..16].copy_from_slice(&self.orig_size.to_le_bytes());
        out[16..28].copy_from_slice(&self.base_nonce);
        out[28..32].copy_from_slice(&0u32.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < HEADER_LEN {
            anyhow::bail!("encrypted vault blob truncated (header < {HEADER_LEN} bytes)");
        }
        if &bytes[0..4] != MAGIC {
            anyhow::bail!("invalid encrypted vault blob magic");
        }
        let chunk_plain_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        if chunk_plain_len == 0 || chunk_plain_len as usize > 4 * 1024 * 1024 {
            anyhow::bail!("invalid encrypted chunk size {chunk_plain_len}");
        }
        let orig_size = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let mut base_nonce = [0u8; 12];
        base_nonce.copy_from_slice(&bytes[16..28]);
        Ok(Self {
            chunk_plain_len,
            orig_size,
            base_nonce,
        })
    }
}

fn chunk_nonce(base_nonce: &[u8; 12], chunk_idx: u64) -> Nonce {
    let mut n = *base_nonce;
    let idx_bytes = chunk_idx.to_le_bytes();
    for i in 0..8 {
        n[4 + i] ^= idx_bytes[i];
    }
    Nonce::assume_unique_for_key(n)
}

fn chunk_aad(vault_id: &str, rel_path: &str, chunk_idx: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(vault_id.len() + rel_path.len() + 10);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(rel_path.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&chunk_idx.to_le_bytes());
    aad
}

pub fn read_encrypted_header(path: &Path) -> Result<EncryptedHeader> {
    let mut f = File::open(path).with_context(|| format!("open encrypted blob {}", path.display()))?;
    let mut hdr = [0u8; HEADER_LEN];
    f.read_exact(&mut hdr)
        .with_context(|| format!("read header of {}", path.display()))?;
    EncryptedHeader::decode(&hdr)
}

/// Encrypts a full plaintext byte slice into a fresh `GGV1` chunked AEAD file atomically.
pub fn write_encrypted_blob(
    dst: &Path,
    key: &VaultMasterKey,
    vault_id: &str,
    rel_path: &str,
    plaintext: &[u8],
) -> Result<()> {
    let mut base_nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut base_nonce);
    let hdr = EncryptedHeader {
        chunk_plain_len: CHUNK_PLAIN_LEN as u32,
        orig_size: plaintext.len() as u64,
        base_nonce,
    };
    let aead_key = key.less_safe_key()?;

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dst.with_file_name(format!(
        ".{}.{}.ggvtmp",
        dst.file_name().and_then(|s| s.to_str()).unwrap_or("blob"),
        uuid::Uuid::new_v4().simple()
    ));
    let mut tmp_opts = OpenOptions::new();
    tmp_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        tmp_opts.mode(0o600);
    }
    let mut out = tmp_opts
        .open(&tmp)
        .with_context(|| format!("create temp encrypted blob {}", tmp.display()))?;
    out.write_all(&hdr.encode())?;

    let mut chunk_idx = 0u64;
    let mut pos = 0usize;
    while pos < plaintext.len() {
        let end = (pos + CHUNK_PLAIN_LEN).min(plaintext.len());
        let mut buf = plaintext[pos..end].to_vec();
        let nonce = chunk_nonce(&base_nonce, chunk_idx);
        let aad = chunk_aad(vault_id, rel_path, chunk_idx);
        aead_key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| anyhow::anyhow!("AEAD seal failed on chunk {chunk_idx}"))?;
        out.write_all(&buf)?;
        pos = end;
        chunk_idx += 1;
    }
    out.sync_all()?;
    drop(out);
    fs::rename(&tmp, dst)
        .with_context(|| format!("replace encrypted blob {}", dst.display()))?;
    Ok(())
}

/// Streaming encryption from a plaintext source file into a fresh `GGV1` blob (O(64 KiB) RAM).
pub fn encrypt_file_to_blob(
    src: &Path,
    dst: &Path,
    key: &VaultMasterKey,
    vault_id: &str,
    rel_path: &str,
) -> Result<u64> {
    let mut reader = File::open(src).with_context(|| format!("open plaintext {}", src.display()))?;
    let src_len = reader.metadata()?.len();
    let mut base_nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut base_nonce);
    let hdr = EncryptedHeader {
        chunk_plain_len: CHUNK_PLAIN_LEN as u32,
        orig_size: src_len,
        base_nonce,
    };
    let aead_key = key.less_safe_key()?;

    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .with_context(|| format!("create encrypted blob {}", dst.display()))?;
    out.write_all(&hdr.encode())?;

    let mut plain_buf = vec![0u8; CHUNK_PLAIN_LEN];
    let mut chunk_idx = 0u64;
    let mut total = 0u64;
    loop {
        let mut filled = 0usize;
        while filled < CHUNK_PLAIN_LEN {
            let n = reader.read(&mut plain_buf[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let mut chunk = plain_buf[..filled].to_vec();
        let nonce = chunk_nonce(&base_nonce, chunk_idx);
        let aad = chunk_aad(vault_id, rel_path, chunk_idx);
        aead_key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut chunk)
            .map_err(|_| anyhow::anyhow!("AEAD seal failed on chunk {chunk_idx}"))?;
        out.write_all(&chunk)?;
        total += filled as u64;
        chunk_idx += 1;
    }
    out.sync_all()?;
    if total != src_len {
        anyhow::bail!(
            "encrypted copy size mismatch for {} (expected {src_len}, read {total})",
            src.display()
        );
    }
    Ok(total)
}

/// Streaming decryption of a `GGV1` blob back to a plaintext file, verifying every chunk's AEAD tag.
pub fn decrypt_blob_to_file(
    src_blob: &Path,
    dst_plain: &Path,
    key: &VaultMasterKey,
    vault_id: &str,
    rel_path: &str,
) -> Result<u64> {
    let mut reader =
        File::open(src_blob).with_context(|| format!("open encrypted blob {}", src_blob.display()))?;
    let mut hdr_bytes = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr_bytes)?;
    let hdr = EncryptedHeader::decode(&hdr_bytes)?;
    let aead_key = key.less_safe_key()?;
    let csize = hdr.chunk_plain_len as usize;

    if let Some(parent) = dst_plain.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst_plain)
        .with_context(|| format!("create restored plaintext {}", dst_plain.display()))?;

    let mut remaining = hdr.orig_size;
    let mut chunk_idx = 0u64;
    let mut written = 0u64;
    while remaining > 0 {
        let plain_chunk_len = (remaining as usize).min(csize);
        let cipher_len = plain_chunk_len + TAG_LEN;
        let mut buf = vec![0u8; cipher_len];
        reader
            .read_exact(&mut buf)
            .with_context(|| format!("encrypted blob truncated at chunk {chunk_idx}"))?;
        let nonce = chunk_nonce(&hdr.base_nonce, chunk_idx);
        let aad = chunk_aad(vault_id, rel_path, chunk_idx);
        let plain = aead_key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| {
                anyhow::anyhow!(
                    "AEAD authentication failed on chunk {chunk_idx} of '{rel_path}' (tampered or wrong key)"
                )
            })?;
        writer.write_all(plain)?;
        written += plain.len() as u64;
        remaining -= plain.len() as u64;
        chunk_idx += 1;
    }
    writer.sync_all()?;
    Ok(written)
}

/// O(1) random-offset authenticated read from a `GGV1` chunked AEAD blob.
/// Verifies every touched chunk's ChaCha20-Poly1305 tag against `vault_id + rel_path + chunk_idx`.
pub fn read_encrypted_range(
    blob_path: &Path,
    key: &VaultMasterKey,
    vault_id: &str,
    rel_path: &str,
    offset: u64,
    max_len: usize,
) -> Result<Vec<u8>> {
    let mut f = File::open(blob_path)?;
    let mut hdr_bytes = [0u8; HEADER_LEN];
    f.read_exact(&mut hdr_bytes)?;
    let hdr = EncryptedHeader::decode(&hdr_bytes)?;
    if offset >= hdr.orig_size || max_len == 0 {
        return Ok(Vec::new());
    }
    let aead_key = key.less_safe_key()?;
    let csize = hdr.chunk_plain_len as u64;
    let cipher_stride = csize + TAG_LEN as u64;

    let want_end = offset
        .saturating_add(max_len as u64)
        .min(hdr.orig_size);
    let mut out = Vec::with_capacity((want_end - offset) as usize);

    let first_chunk = offset / csize;
    let last_chunk = (want_end - 1) / csize;

    for chunk_idx in first_chunk..=last_chunk {
        let chunk_plain_start = chunk_idx * csize;
        let chunk_plain_len = (hdr.orig_size - chunk_plain_start).min(csize) as usize;
        let cipher_offset = HEADER_LEN as u64 + chunk_idx * cipher_stride;
        f.seek(SeekFrom::Start(cipher_offset))?;

        let mut buf = vec![0u8; chunk_plain_len + TAG_LEN];
        f.read_exact(&mut buf)?;
        let nonce = chunk_nonce(&hdr.base_nonce, chunk_idx);
        let aad = chunk_aad(vault_id, rel_path, chunk_idx);
        let plain = aead_key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| {
                anyhow::anyhow!(
                    "AEAD authentication failed on chunk {chunk_idx} of '{rel_path}'"
                )
            })?;

        let slice_start = if chunk_idx == first_chunk {
            (offset - chunk_plain_start) as usize
        } else {
            0
        };
        let slice_end = if chunk_idx == last_chunk {
            (want_end - chunk_plain_start) as usize
        } else {
            plain.len()
        };
        out.extend_from_slice(&plain[slice_start..slice_end]);
    }
    Ok(out)
}

/// Reads the full decrypted plaintext into memory (for small/medium writes or atomic update).
pub fn read_encrypted_all(
    blob_path: &Path,
    key: &VaultMasterKey,
    vault_id: &str,
    rel_path: &str,
) -> Result<Vec<u8>> {
    let hdr = read_encrypted_header(blob_path)?;
    read_encrypted_range(blob_path, key, vault_id, rel_path, 0, hdr.orig_size as usize)
}

/// Applies a positioned write to an encrypted blob and re-seals atomically with a fresh base nonce.
pub fn write_encrypted_range(
    blob_path: &Path,
    key: &VaultMasterKey,
    vault_id: &str,
    rel_path: &str,
    offset: u64,
    data: &[u8],
) -> Result<usize> {
    let mut plain = if blob_path.exists() {
        read_encrypted_all(blob_path, key, vault_id, rel_path)?
    } else {
        Vec::new()
    };
    let end = (offset as usize).saturating_add(data.len());
    if end > plain.len() {
        plain.resize(end, 0);
    }
    plain[offset as usize..end].copy_from_slice(data);
    write_encrypted_blob(blob_path, key, vault_id, rel_path, &plain)?;
    Ok(data.len())
}

/// Truncates or extends an encrypted blob to `new_size` and re-seals atomically.
#[cfg_attr(windows, allow(dead_code))]
pub fn truncate_encrypted_blob(
    blob_path: &Path,
    key: &VaultMasterKey,
    vault_id: &str,
    rel_path: &str,
    new_size: u64,
) -> Result<()> {
    let mut plain = if blob_path.exists() {
        read_encrypted_all(blob_path, key, vault_id, rel_path)?
    } else {
        Vec::new()
    };
    plain.resize(new_size as usize, 0);
    write_encrypted_blob(blob_path, key, vault_id, rel_path, &plain)
}

/// Re-seals an encrypted blob under a new relative path (required on `rename` because `rel_path`
/// is bound into the AEAD Associated Data).
#[cfg_attr(windows, allow(dead_code))]
pub fn rekey_encrypted_blob_for_rename(
    from_blob: &Path,
    to_blob: &Path,
    key: &VaultMasterKey,
    vault_id: &str,
    from_rel: &str,
    to_rel: &str,
) -> Result<()> {
    let plain = read_encrypted_all(from_blob, key, vault_id, from_rel)?;
    write_encrypted_blob(to_blob, key, vault_id, to_rel, &plain)?;
    fs::remove_file(from_blob)?;
    Ok(())
}
