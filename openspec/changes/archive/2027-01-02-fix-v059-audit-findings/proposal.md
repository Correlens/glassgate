# Proposal: Fix v0.5.9 cross-platform audit findings (`fix-v059-audit-findings`)

## Why
The 2026-12-30 three-platform live audit of v0.5.9 (Linux x86_64, Windows Server 2025, macOS 27 ARM64) found two P0 data-safety defects in Windows File Vault, four P1 lifecycle/policy defects and four P2/P3 polish issues. P0-1 lets `vault protect C:\Windows` start migrating and unlinking OS files because `canonicalize()` returns `\\?\C:\Windows`, which the denylist never matches.

## What Changes
- **P0-1** `is_forbidden_system_path` strips `\\?\` / `\\?\UNC\`, normalises separators and case, honours `%SystemRoot%`/`%WINDIR%`/`%ProgramFiles*%`/`%ProgramData%`, and refuses those roots, their descendants (SystemRoot, Program Files*), and any ancestor of SystemRoot — before any file is touched. Logic moves to a pure `fn` that is unit-tested on every OS.
- **P0-2** Windows `vault unprotect` asks the running `_vault-daemon` (Named Pipe) to disconnect/unregister that sync root with a bounded timeout before restoring plaintext; it fails with a clear error instead of hanging.
- **P1-1** `vault start -d` runs the root/euid and root-owned-binary preflight before spawning, then polls ≤3 s for child liveness + `observe.sock`; exits non-zero with the reason when the child dies.
- **P1-2** `rewrites add/remove` and `templates apply` reload the running daemon (authenticated `POST /api/reload` or existing sync path); verified by a regression test that the rule takes effect without restart.
- **P1-3** `install.ps1` downloads the native `glassgate-<tag>-windows-x86_64.exe` + `.sha256`, verifies it, installs `glassgate.exe`/`ggate.exe` to `%LOCALAPPDATA%\glassgate\bin`; WSL2 becomes opt-in `-Wsl`. README Windows option relabelled.
- **P1-4** Windows background daemon spawns with `DETACHED_PROCESS | CREATE_NO_WINDOW`, null stdio; `pid_is_alive` uses `OpenProcess` + `GetExitCodeProcess == STILL_ACTIVE`.
- **P2-1** AI Decision Engine provider list adds `OpenAI Compatible`.
- **P2-2** Under `sudo`, newly created user config files are chowned back to `SUDO_UID:SUDO_GID`.
- **P2-3** macOS elevation hint uses `sudo mkdir -p /usr/local/bin && sudo install -o root -g wheel ...`.
- **P3-1** Sidebar shortcut tooltips dismiss on tab click / route change.
- **Site & brand**: replace `docs/site/` with the improved site; add the logo kit under `assets/brand/` and wire favicon/app icon into the `:8090` UI and README.
- **Evidence**: add the audit report, logs and screenshots under `docs/qa/v0.5.9/`.

No BREAKING changes (install.ps1 default changes from WSL2 to native; `-Wsl` keeps the old path).

## Capabilities
- `file-vault` (MODIFIED REQ-07, REQ-10; ADDED REQ-12 daemon lifecycle truthfulness)

## Impact
`src/vault/volume.rs`, `src/vault/picker.rs`, `src/main.rs` (vault start/unprotect, rewrites/templates), `src/vault/win_ipc.rs`, `src/vault/windows_cfapi.rs`, `src/vault/daemon.rs`, `src/host/instance.rs`, `src/host/privilege.rs`, `src/config.rs`, `src/ai/decisions.rs`, `assets/static/{index.html,app.js}`, `install.ps1`, `README.md`, `docs/site/**`, `assets/brand/**`, `docs/qa/v0.5.9/**`, `src/tests.rs`, `CHANGELOG.md`.

## Surface inventory
| # | Status | Surface | What changes | Proof |
|---|---|---|---|---|
| 1 | Pending | `src/vault/volume.rs:94` `is_forbidden_system_path` | verbatim-prefix strip, env roots, ancestor/descendant | unit tests `test_vault_windows_denylist_*` |
| 2 | Pending | `src/vault/picker.rs:190,232,249` | inherits fix (same fn) | picker test with `\\?\C:\Windows` |
| 3 | Pending | `src/main.rs:3486` `VaultCmd::Unprotect` + `win_ipc.rs` | daemon-coordinated detach, bounded timeout | Windows live run (Limrun) |
| 4 | Pending | `src/main.rs:3550-3580` `vault start -d` | preflight + readiness poll | Linux live: non-root `vault start -d` exits 1 |
| 5 | Pending | `src/main.rs:4405-4530` rewrites/templates CLI | reload running daemon | live: block rule returns 403 without restart |
| 6 | Pending | `src/host/instance.rs:48,760-800` | Windows detach flags + liveness | Windows live `start -d`/`status`/`stop` |
| 7 | Pending | `src/host/privilege.rs:938` | macOS `-g wheel` + mkdir hint | unit test on message builder |
| 8 | Pending | `src/config.rs` config save | sudo chown-back | unit test with injected uid/gid |
| 9 | Pending | `src/ai/decisions.rs`, `assets/static/index.html` | OpenAI-compatible decision provider | test + browser check |
| 10 | Pending | `assets/static/app.js:1076` tooltips | hide on click/route | browser check |
| 11 | Pending | `install.ps1`, `README.md` | native exe default, `-Wsl` | PSScriptAnalyzer/parse + Windows live |
| 12 | Pending | `docs/site/**`, `assets/brand/**` | new site + logo kit | `node --check`, link check |
| 13 | Pending | `docs/qa/v0.5.9/**` | audit evidence | files present |

## Decisions
- D1: Denylist logic is a pure string function `windows_path_is_forbidden(&str, &WinRoots)` compiled on all targets so Linux CI tests it; `#[cfg(windows)]` wrapper fills `WinRoots` from env with `C:\...` fallbacks.
- D2: For P1-2, reuse the existing `sync_rewrites_to_running_daemon` path if it covers rewrites; extend it to egress/templates rather than adding a file watcher (simpler, deterministic).
- D3: P0-2 / P1-3 / P1-4 are Windows-only and get unit tests where pure, plus a live Limrun Windows run; if Limrun is unavailable the live proof is reported Pending, not Done.

## Implementation map
| Action | Path | Symbol or section | Change | Tasks |
|---|---|---|---|---|
| Edit | src/vault/volume.rs | is_forbidden_system_path, new windows_path_is_forbidden | verbatim strip + env roots + ancestor/descendant; caller inspect_target_volume, picker | 2.1, 6.1, 7.1, 10.1 |
| Reuse | src/vault/picker.rs | can_protect | consumer of 2.1, unchanged | 2.1 |
| Edit | src/host/instance.rs | pid_is_alive, spawn_background_daemon | Windows flags + liveness | 2.2 |
| Edit | src/config.rs | config save | sudo chown-back | 2.3, 10.1 |
| Edit | src/host/privilege.rs | binary refusal message | macOS hint builder | 2.4 |
| Edit | src/vault/win_ipc.rs | admin pipe commands | add DetachTarget command | 3.1 |
| Edit | src/vault/daemon.rs | admin command handler | detach sync root for target | 3.1 |
| Edit | src/main.rs | VaultCmd::Unprotect, VaultCmd::Start, handle_rewrites_cli, templates apply | 3.1-3.3 callers | 3.1, 3.2, 3.3 |
| Edit | install.ps1 | whole script | native exe + sha256 + -Wsl | 3.4 |
| Edit | README.md | Install Option 3 | relabel Windows native | 3.4 |
| Edit | src/ai/decisions.rs | provider enum | OpenAI-compatible provider | 4.1 |
| Edit | assets/static/index.html | AI Decision Engine select, favicon | new option + brand icon | 4.1, 4.3 |
| Edit | assets/static/app.js | tooltip handlers | dismiss on click/route | 4.2 |
| Edit | docs/site/index.html | site | replaced by improved site | 4.3 |
| Create | assets/brand/logo.svg | logo kit | copied from kit | 4.3 |
| Edit | src/tests.rs | regression tests | new tests | 6.1 |
| Create | docs/qa/v0.5.9/glassgate-0.5.9-fix-handoff.md | audit evidence | copied | 8.2 |
| Create | docs/qa/v0.5.9-fixes/live-linux.log | live proof | generated by live run | 8.1 |
| Edit | CHANGELOG.md | Unreleased | entries | 8.2 |
| Edit | docs/qa/CHANGELOG.md | QA log | entry | 9.1 |

## Plan examples
| Area | Evidence |
|---|---|
| Data | n/a: no persisted schema changes; config.yaml ownership only |
| Workflow | Refusing an OS directory |
| Interface | Live rule without restart |
| Catalog | n/a: no QA catalog journeys exist for these paths yet; 8.1 records live logs |

## Refusing an OS directory

**Actor** A Windows Administrator who mistypes a vault target.
**Trigger** `glassgate.exe vault protect C:\Windows` (canonicalized to `\\?\C:\Windows`).
**Steps** CLI canonicalizes, calls `windows_path_is_forbidden`, which strips `\\?\` and compares case-insensitively with SystemRoot.
**Result** Exit 1 with `refusing to protect system path`; no file listed, moved or unlinked.
**Recovery** Re-run with a folder under the user profile, e.g. `C:\Users\alice\secrets`.

## Live rule without restart

```text
$ glassgate start -d
$ glassgate rewrites add --block example.test
Added rule; reloaded running daemon (pid 4242)
$ curl -s -o /dev/null -w '%{http_code}\n' -x http://127.0.0.1:8080 https://example.test
403
$ glassgate stop   # daemon down -> reload refused
$ glassgate rewrites add --block other.test
Added rule (daemon not running; takes effect on next start)
```

## Work-package assessment
Manifest status: absent
Owner decision: pending — no register needed for a single change

| Change | Relation | Gate | Rationale |
|---|---|---|---|
| fix-v059-audit-findings | independent | none | Builds only on landed v0.5.9 code; no open predecessor change |
Single work package. Windows items (3.1, 2.2, 3.4) share no contract with UI items (4.x) and can be done in any order; no technical prerequisite edges.

## Threats
```
CLI path arg -> canonicalize -> windows_path_is_forbidden (validation) -> protect_target (storage) -> stdout (display); reached by local Administrator only
install.ps1 -> HTTPS GitHub release -> SHA-256 compare (validation) -> %LOCALAPPDATA% (storage); reached by the installing user
CLI rewrites add -> rewrites.yaml (storage) -> POST /api/reload with ui.token (validation) -> proxy policy; reached by same-UID user
```
| STRIDE | Threat | Mitigation | Proof |
|---|---|---|---|
| Tampering | Vault protect on OS dirs destroys system files (P0-1) | denylist before any I/O, verbatim-safe | `src/vault/volume.rs::test_vault_windows_denylist_verbatim_and_case` |
| Denial of service | unprotect hang leaves files inaccessible (P0-2) | bounded detach timeout, error exit | `docs/qa/v0.6.0-glasstap-qual/logs/windows_terminal.log` |
| Tampering | install.ps1 downloads binary | SHA-256 verify against release `.sha256` over HTTPS, abort on mismatch | `docs/qa/v0.6.0-glasstap-qual/logs/windows_terminal.log` |
| Elevation | sudo chown-back could chown arbitrary paths | only chown files we just created inside the invoking user's config dir; never follow symlinks | `src/tests.rs::test_config_sudo_chown` |
| Info disclosure | OpenAI-compatible decision provider stores API key (secret) | same storage/redaction as existing AI LLM Engine key | `src/tests.rs::test_decision_openai_compat` |
| Spoofing | reload endpoint misuse | uses existing `ui.token` bearer auth | `src/tests.rs::test_rewrites_hot_reload` |
