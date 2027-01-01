# AGENTS.md — VaultForge

Cross-platform, lightweight file/folder/app locker written in Rust (`github.com/NetForgeDev/VaultForge`).
All code, identifiers, comments, commits, and docs MUST be written in English.

## Commands

Run from repository root:

- `cargo check --workspace` — fast type/compile check
- `cargo test --workspace` — run all unit and integration tests
- `cargo clippy --workspace --all-targets -- -D warnings` — strict lint gate
- `cargo fmt --all -- --check` — verify formatting
- `cargo build --release` — optimized production build

Before finishing any change to Rust code, run `cargo test` and `cargo clippy` for touched crates.

## Stack & Target

- Rust `edition = "2024"`, MSRV `1.95`
- UI: `slint = "1.19"` (native, low-memory, cross-platform)
- Networking & updates: `ureq = "3"` (sync rustls HTTPS), `sha2 = "0.11"`, `semver = "1"`
- Keyring: `keyring-core = "1.0"` with `windows-native-keyring-store`, `apple-native-keyring-store`, and pure-Rust `zbus-secret-service-keyring-store` (`crypto-rust`)
- Crypto: `aes-gcm = "0.11"`, `argon2 = "0.6"`, `getrandom = "0.4"`, `zeroize = "1.8"`
- License: `GPL-3.0-or-later` (required for open-source Slint use)
- Targets: Windows, macOS, Linux

## Workspace Architecture

Keep strict one-way dependencies:

- `crates/vault-core` — pure Rust crypto, `.vfg` container format, key wrapping, Recovery Key, `progress.rs`, `stream.rs`, `quick_v2.rs`, `engine.rs`, `sealed.rs`, `shield.rs`, `resume.rs`, `unlock_resume.rs`. **Must NOT depend on UI, DB, or OS shell crates.**
- `crates/vault-db` — local index for locked items, profiles, and auto-lock rules (encrypted when Master Password is enabled).
- `crates/vault-ipc` — single-instance collector (Named Pipe / Unix Socket) for multi-selection right-click and single-instance agent locking (`AgentPing` stale-socket check on macOS; idle queue is polled from `relock-queue.json`).
- `crates/vault-platform` — `PlatformAdapter` trait + `keyring_store.rs` + `windows/{mod,acl,sys,dialog}.rs` / `macos.rs` / `linux.rs` (context menus, file associations, idle detection, OS keyring, NTFS ACLs, icons).
- `crates/vault-agent` — headless on-demand user-session background agent for Auto-Lock; exits when no unlocked item awaits relock.
- `crates/vault-app` — CLI entry, Slint unlock/lock popup, and management dashboard.
  - Includes `ui/components.slint` (custom design system), `About` tab, GitHub Releases updater (`updater.rs` with mandatory `SHA256SUMS.txt` verification), and encrypted backup/restore (`VFBAK1:` / `.vfbak`).
  - Organized into `main.rs`, `action_popup.rs`, `popup_common.rs`, `controller/{mod,jobs_prep,profiles,records}.rs`, `callbacks/{mod,popup,dashboard,updater}.rs`, `jobs/{mod,lock_exec,unlock_exec,helpers}.rs`, `job_types.rs`, `op_lock.rs`, `ui_helpers.rs`, `presets.rs`, `pending_sync.rs`, `relock.rs`, `cli.rs`, `updater.rs`, and modular `ui/*.slint` components (`types`, `icons`, `components`, `master`, `lock_popup`, `unlock_popup`, `action_window`, `items_tab`, `profiles_tab`, `settings_tab`, `about_tab`, `modals`, `item_settings_modal`).
- `.github/workflows/` — cross-platform `ci.yml` and tag-triggered `release.yml` generating `SHA256SUMS.txt`.

## Core Design Invariants

- **Self-contained `.vfg` files:** All decryption metadata (magic bytes `VAULTFG\0`, format version, mode, KDF params, salt, wrapped DEK, encrypted original filename/type, and optional unencrypted `password_hint` up to 256 bytes bound into metadata AAD when present) lives inside the `.vfg` header. Files MUST unlock and display their hint on any machine/OS without the local DB or registry.
- **Same-volume operations:** Never move user files off their original drive when locking or unlocking.
- **Independent Master Password:** Panel Master Password encrypts the local DB only; it MUST NOT be required to unlock an individual `.vfg` file.
- **Mandatory update checksums & pre-release channel (`updater.rs`, `release.yml`):** Never accept or execute a downloaded release asset without verifying its SHA-256 against `SHA256SUMS.txt` over HTTPS; query `/releases/latest` for stable builds unless `include_prereleases` is enabled or the running version itself has a SemVer pre-release tag (and mark hyphenated tags like `v1.9.7-rc.1` as GitHub pre-releases automatically).
- **Hide modes vs. encryption:** OS hiding (`Hidden`, `SuperHidden`, `Stealth`) is strictly layered on top of `.vfg` encryption; `Stealth` always stays on the source volume.
- **Legacy / Stealth sealed folder vaults (`QuickHeader` / `ShieldAcl` + `HideMode::Stealth`):** Store payloads inside `<parent>/.vaultforge-data/<id>/data` (same volume, `Hidden + System` + ACL deny without removing owner `WRITE_DAC`) and expose a single `.vfg` stub (`chunk_size = 0` sentinel).
- **Bounded Argon2id KDF parameters (`KdfParams::validate`):** Reject untrusted `.vfg`, `.vdb`, or `.vfbak` headers with `m_cost_kib` outside `1024..=1_048_576`, `t_cost` outside `1..=32`, or `p_cost` outside `1..=16` before deriving keys.
- **Mandatory HTTPS + trusted GitHub hosts (`updater.rs`):** Cap `SHA256SUMS.txt` download size, enforce `https_only(true)` in `ureq`, and reject URLs outside trusted GitHub release hosts or with embedded credentials.
- **Whole-drive locks (`is_drive_root` / `lock_drive_in_place`):** MUST check `is_os_drive` first and refuse locking the OS volume; skip system root entries, support only `QuickHeader` / `ShieldAcl` (`FullStream` requires 2× space), and record top-level `drive_files` in `SealedManifest` so `ShieldAcl` protects/unlocks root files alongside subdirectories.
- **Self-contained Shield / in-place folder & drive locks (`shield.rs`):** Avoid creating `.vaultforge-data` unless the user explicitly selects `HideMode::Stealth`; validate `supports_ntfs_acl` before applying Windows folder/drive ACLs or delete protection; avoid stacking duplicate `DE` deny ACEs on NTFS-sealed paths; keep legacy `.vaultforge-data` unlocking intact.
- **Power-loss-safe lock & unlock journals (`resume.rs`, `unlock_resume.rs`):** Lock persists active chunk shadow + tag (`.vfg-resume`) before overwriting main file data and promotes interrupted items to `ItemState::Paused` on startup. In-place `FullStream` unlock persists ONLY the active chunk's original ciphertext (`.vfg-unlock`, never plaintext or keys) before overwriting and transparently recovers on the next unlock with the valid secret (wrong passwords leave the journal untouched).
- **Encrypted local queues & profile secrets (`pending-sync.enc` / `relock-specs.enc` / `profile-secrets.enc`):** Encrypt queue payloads and profile passwords with `AES-256-GCM` using a single 32-byte key stored in the OS keyring (`queue-key`) so long paths and long passphrases never hit OS credential-store size limits and zero plaintext metadata touches disk (falling back to legacy OS-keyring profile entries from `<= 1.9.7-rc.1`).
- **Fail-closed cross-process state locking (`.vaultforge.lock`):** Guard read-modify-write updates to `pending-sync.enc`, `relock-specs.enc`, `profile-secrets.enc`, `relock-queue.json`, and background `vault-db.vdb` writes via `pending_sync::with_state_lock` (RAII unlock, stale-lock reclamation, and `Err` on timeout — never run mutating closures unlocked).
- **Portable mode boundary:** Never write shell integration or `Run\VaultForgeAgent` autostart registry entries when `is_portable_mode()` is true.
- **Redacted secrets in errors:** Wrap any recovery key carried inside `VaultError::Paused` with `RedactedSecret` so `Debug` formatting always prints `[REDACTED]`.
- **Dashboard popups, queue, smart multi-select & item/profile controls:** Dashboard uses a unified `Lock / Unlock` toolbar button opening the 2-card smart `LockPickerModal` (`Files` multi-select via `pick_files` + `Folder / Drive`, both auto-routed with `partition_targets`) (and Windows `windows/dialog.rs` uses COM `IFileOpenDialog` + `OnFolderChanging` to redirect locked folders straight to Unlock without triggering Access Denied); `set_lock_targets_smart` groups multi-selected lock targets in first-appearance order by `LockPresetSignature` (separating drives from files/folders, filtering `is_os_drive`, clamping drive defaults from `FullStream` to `QuickHeader`, and supporting `Skip`, `Next Group`, and non-drive `Combine All` while preserving pre-existing mixed `unlock_targets`); batch unlock checks `UnlockAutoLockConsensus` (`"Keep each item's setting"` when per-item timeouts differ), aggregates distinct multi-container hints (`peek_unlock_hint`), and reports `other_errors` alongside `auth_failed`; `Items` exposes inline Auto-Lock queue pills, unified status filter chips, 1-click session unqueueing (`remove_from_queue_only`), and `item_settings_modal.slint` (`update_item_settings`, preserving header integrity on locked/paused items); `Profiles` supports a starred `default_profile_id` pre-selected on fresh locks; `RelockSpec.item_auto_lock_secs` preserves explicit per-item overrides separately from resolved `timeout_secs` (item → profile → global default); `vault_platform::is_process_alive` backs `op_lock.rs` natively (`OpenProcess` + `GetExitCodeProcess` on Windows); Dashboard Lock/Unlock/Resume/Rollback actions launch a dedicated separate `ActionWindow` (`action_popup.rs`) so the Dashboard stays open; both `MainWindow` and `ActionWindow` share callback wiring via `popup_common::wire_popup_surface`; `--relock-all` sweeps queued unlocked items (also triggered on Dashboard close when `lock_on_close` is enabled); `--check-locked` exits `2` for the Inno Setup Uninstall Guard; `clear_recent_entries` surgically removes Recent items matching locked paths.
- **Coding style:** KISS, YAGNI, SRP (~150–400 lines per module), DRY (extract only truly shared logic), trait-based OS abstraction, flat early returns, explicit `thiserror` errors, and "why"-only comments.

## Boundaries

### Always
- Use `getrandom::fill` directly for cryptographic nonces, salts, and keys (never `rand::thread_rng`).
- Wrap secret key buffers and password strings with `Zeroizing` / `ZeroizeOnDrop`.
- Add unit tests for every `.vfg` header change, crypto round-trip, tamper rejection, and wrong-password case.
- Update this `AGENTS.md` when adding crates, changing commands, or modifying format/security invariants.

### Ask First
- Changing the `.vfg` binary header layout in a backwards-incompatible way.
- Adding new external crates, C/system build dependencies, or OS kernel/driver dependencies.
- Changing the repository license or switching UI frameworks.

### Never
- Store plaintext passwords anywhere (profiles use salted Argon2id + key wrapping).
- Log or print passwords, DEKs, recovery keys, or decrypted contents.
- Delete or overwrite the source file before the encrypted output is flushed and synced to disk.
- Silently swallow decryption, authentication-tag, or file-in-use errors.