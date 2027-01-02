## MODIFIED Requirements

### Requirement: REQ-10 Single-File + Folder Vaulting, Volume Pre-Flight, and On-Volume AEAD Encryption
The system MUST protect both recursive folders and single regular files, reject unsafe system/whole-disk targets (including Windows verbatim `\\?\` forms, any case, of `%SystemRoot%`, `Program Files*`, `ProgramData`, the `Users` root and ancestors of `%SystemRoot%`) before touching any file, and encrypt backing stores on-volume with `ChaCha20-Poly1305` for permissionless (`FAT32`/`exFAT`) or cross-volume USB drives.

#### Scenario: Whole-volume mountpoint root refused while USB subfolder uses encrypted on-volume backing
- **WHEN** a user runs `protect` against an active volume mountpoint root (e.g. `/media/user/USB` or `D:\`)
- **THEN** `inspect_target_volume` MUST refuse the operation without modifying the drive;
- **WHEN** a user protects a folder or single file on a `vfat`/`exfat` or cross-device volume
- **THEN** the system MUST store 64 KiB chunked `ChaCha20-Poly1305` ciphertext blobs on the target volume while keeping the 256-bit key in root/SYSTEM-only `0600` `keys/<id>.key`, and any byte tamper MUST fail closed on read.

#### Scenario: Windows system directory refused in verbatim form
- **WHEN** an Administrator runs `vault protect C:\Windows`, `c:\windows\system32` or `\\?\C:\Windows`
- **THEN** the command MUST fail with a refusal naming the system path and MUST NOT create, move or unlink any file.

#### Scenario: Ordinary user folder still allowed
- **WHEN** a user protects `C:\Users\alice\secrets`
- **THEN** the denylist MUST NOT refuse it.

### Requirement: REQ-07 Cross-Platform Elevation & Root-Owned Binary Verification
`src/host/privilege.rs` MUST verify that elevated vault helpers execute only root-owned, non-user-writable binaries and MUST support Linux `pkexec`, interactive `/dev/tty` `sudo`, and macOS `osascript`. Elevation guidance MUST be correct for the host OS: on macOS the root-owned install hint MUST use group `wheel` and create `/usr/local/bin`; files created while running under `sudo` in the invoking user's config dir MUST be owned by `SUDO_UID:SUDO_GID`.

#### Scenario: User-writable binary refused for vault elevation
- **WHEN** `resolve_vault_privileged_binary` inspects an executable owned by a non-root UID or writable by group/others (`mode & 0o022 != 0`) and no valid root-owned system binary is installed
- **THEN** elevation MUST fail closed with an error instructing the operator to install a root-owned binary (`0755 root:root`).

#### Scenario: macOS refusal message
- **WHEN** a user-writable binary is refused on macOS
- **THEN** the message MUST contain `-g wheel` and `mkdir -p /usr/local/bin` and MUST NOT contain `-g root`.

## ADDED Requirements

### Requirement: REQ-12 Truthful Daemon Lifecycle and Live Policy
`start -d`, `vault start -d`, `status`, `vault unprotect` and policy mutators MUST report the real state: no "Started" when the child died, no "STOPPED" while live, no indefinite hang, and no silently inactive rule.

#### Scenario: Vault daemon cannot start
- **WHEN** a non-root user runs `vault start -d`
- **THEN** it MUST exit non-zero with the root requirement before or within 3 s, and never print "Started".

#### Scenario: Unprotect with running Windows daemon
- **WHEN** `vault unprotect <target>` runs while `_vault-daemon` holds that sync root
- **THEN** it MUST detach the sync root within a bounded timeout and restore plaintext, or fail with an error — never hang.

#### Scenario: Rule added while daemon runs
- **WHEN** `rewrites add --block <host>` or `templates apply <name>` succeeds while the daemon runs
- **THEN** matching traffic MUST be blocked without restart; if the reload fails the CLI MUST exit non-zero.
