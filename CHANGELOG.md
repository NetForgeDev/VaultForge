# Changelog

All notable changes to VaultForge are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.9.7] - 2027-01-01

Stable release promoting everything introduced in `1.9.7-rc.1` (Smart Grouped Lock, Smart Batch Unlock, mixed right-click selection fixes, and pre-release update channel support), plus two final hardening optimizations:

### Changed
- **Encrypted local profile secrets (`pending_sync.rs`, `controller/profiles.rs`, `controller/jobs_prep.rs`, `ui_helpers.rs`):** Stored profile secrets in `profile-secrets.enc` (encrypted with `AES-256-GCM` using the existing OS-keyring `queue-key`), eliminating OS credential-store size limits (e.g. 2,560 bytes on Windows Credential Manager) for very long passphrases while keeping seamless fallback reading from legacy `<= 1.9.7-rc.1` keyring entries and removing legacy entries on update/delete.
- **Bounded single-pass password strength meter (`popup_common.rs`):** Refactored `estimate_password_strength` into a single pass capped at 512 characters so pasting extremely long passwords never stalls the UI thread.

## [1.9.7-rc.1] - 2027-01-01

### Added
- **Smart Grouped Lock (`controller/jobs_prep.rs`, `lock_popup.slint`, `popup_common.rs`):**
  - Multi-selected lock targets are automatically grouped in first-appearance order by identical saved settings (`LockPresetSignature`), separating drives from files/folders, rejecting OS drives upfront (`is_os_drive` fixed on Windows to require drive roots), and clamping drive defaults from `Full AES` to `Quick Vault`.
  - Added `Group X of Y` progress badge, **`Skip`**, **`Combine All (N)`** (merges non-drive item groups cleanly), and **`Next Group (K left)`** when a newly generated Recovery Key must stay visible before continuing.
  - Preserves pre-existing mixed `unlock_targets` separately from newly locked items (`had_mixed_unlocks`) and transitions cleanly to Unlock when mixed batches complete.
- **Smart Batch Unlock (`controller/jobs_prep.rs`, `unlock_popup.slint`, `components.slint`, `ui_helpers.rs`):**
  - Added `UnlockAutoLockConsensus` so multi-container unlocks keep each item's own saved `auto_lock_secs` (`"Keep each item's setting"`) when items differ (including across Master-Password-encrypted sync), while pre-loading shared timers when all items agree.
  - Aggregated distinct non-empty password hints across all remaining containers in `pending_unlock_paths` (`peek_unlock_hint`) and ensured `other_errors` are displayed alongside `auth_failed`.
- **Pre-release update channel (`updater.rs`, `settings_tab.slint`, `release.yml`):** Added an optional **"Include pre-release updates (beta / RC)"** toggle (always enabled automatically while running a pre-release build), SemVer-ordered pre-release detection (`Pre v...` sidebar badge), and automatic GitHub `prerelease: true` marking when pushing `-rc` / `-beta` / `-alpha` tags.

### Fixed
- **Mixed Windows right-click selection (`windows/mod.rs`, `main.rs`):** Unified context menus onto `[Lock/Unlock] VaultForge` (`--context "%1"` + `MultiSelectModel = "Player"`, keeping double-click on `.vfg` at `--unlock "%1"`) and routed `LaunchAction::Unlock` through `collect_multi_select` + `partition_targets` so mixed locked/unlocked selections work reliably even before re-registering shell entries.
- **Path-hash normalization (`presets.rs`):** Stripped `\\?\` prefixes and trailing directory separators in `hash_path` so Windows Explorer and Dashboard paths always match.
- **Partial group failures & non-recovery `ActionWindow` transitions (`lock_popup.slint`, `popup_common.rs`, `action_popup.rs`):** Kept `Lock Now` and `Skip` accessible whenever any item in a group still remains (`lock-stage-done`), and switched `ActionWindow` cleanly to Unlock when `auto-close` is off.

## [1.9.6] - 2026-12-31

### Fixed
- **Non-clickable static badges (`components.slint`, `main.slint`):** Added `interactive: bool` (default `false`) to `VfBadge` so only clickable badges (the sidebar update pill and `Items` filter chips) display a pointer cursor and hover outline.
- **Dashboard minimum window size (`main.slint`):** Raised Dashboard `min-width` / `min-height` from `680×460` to match its opening size (`860×600`), preventing clipped buttons, inputs, switches, and theme swatches across `Items`, `Profiles`, and `Settings`.
- **Scoped `Select All` (`callbacks/dashboard.rs`, `controller/records.rs`):** `Select All` now selects only the currently visible rows (respecting both active status filter chips and the search query) instead of selecting hidden items.

### Changed
- **Consistent `Items` status filter chips (`items_tab.slint`, `ui_helpers.rs`):** Turned `locked`, `unlocked`, `paused`, and `queued` summary badges into uniform filter chips with active outlines, an explicit **`All`** reset chip whenever filtered, a helpful empty-filter message, and automatic reset back to `All` when a `paused`/`queued` filter becomes empty.

## [1.9.5] - 2026-12-31

### Added
- **Item Settings modal (`item_settings_modal.slint`, `controller/records.rs`, `callbacks/dashboard.rs`):** Added a per-item sliders button on every `Items` row to inspect and edit Auto-Lock timeout, linked Profile, Lock Mode, Visibility, Delete Protection, Recovery Key policy, Password Hint, and saved Recovery Key actions (**Copy Key** / **New Key** moved cleanly off the row). Locked items safely allow only non-destructive updates without breaking `.vfg` headers or NTFS ACLs, and `Paused` items keep header-bound fields frozen to match `.vfg-resume`.
- **Inline Auto-Lock queue controls (`items_tab.slint`, `relock.rs`, `ui_helpers.rs`):** Added clickable `N queued` summary filtering, a `Queued` sidebar counter (shown only when `> 0`), and a compact **`Auto <time> ×`** pill replacing `Unlocked` on queued rows for 1-click session unqueueing (`remove_from_queue_only`) while keeping row columns aligned.
- **Default Password Profile (`profiles_tab.slint`, `vault-db`, `popup_common.rs`):** Added a right-side star button on each profile row (`AppSettings.default_profile_id`) to pre-select a preferred profile and hint on fresh locks (automatically cleared if the profile is deleted).

### Fixed
- **Auto-Lock timeout poisoning (`relock.rs`, `controller/jobs_prep.rs`):** Added `RelockSpec.item_auto_lock_secs` (backwards-compatible) so background relocks, `Lock All Now`, and `Lock on Close` preserve `"Use default / profile"` (`None`) instead of overwriting records/presets with `Some(900)` or `Some(0)`, stopped `prepare_lock_job` from baking profile timeouts onto items, and resolved timers cleanly as **item → profile → global default**.
- **`RefCell` `BorrowError` crashes (`callbacks/dashboard.rs`):** Fixed two crashes where `match st.borrow_mut()...` held the mutable borrow across `refresh_lists`/`refresh_ui` inside the `Ok(())` arm (`on_save_item_settings` and `on_import_backup`).
- **NTFS `Shield Lock` ACL safety (`controller/records.rs`):** Checked `prev_lock_mode` from the DB instead of opening the access-denied `.vfg` file when guarding `delete_protected` toggles on locked items.
- **Session-dequeued items & silent queue errors (`relock.rs`, `controller/records.rs`):** Returned explicit `Result` errors from `save_queue`, `remove_from_queue_only`, and `update_spec_if_present`, and avoided silently re-queueing an item paused for the current session unless its Auto-Lock setting was explicitly changed.
- **Modal toast layering (`main.slint`) & `ItemSettingsModal` status badge:** Raised Dashboard floating toast `z` to `300` so notifications appear above open modals, fixed `ScrollView` preferred-height sizing, and matched `Paused`/`Missing` badge colors inside `ItemSettingsModal`.

## [1.9.4] - 2026-12-31

### Added
- **Portable self-contained Password Hints (`format.rs`, `header_ops.rs`, `engine.rs`, `sealed.rs`, `shield.rs`, `resume.rs`, `vault-db`, `vault-app`):**
  - Added optional `password_hint` (max 256 bytes, bound into metadata AAD when present, zero byte overhead when omitted) inside `.vfg` container headers and `.vfg-resume` journals so hints travel with moved/renamed files, folders, and external drives across any OS or machine.
  - Added a clean collapsible **`Add optional password hint`** field for Custom Passwords in `LockPopup`, automatic pre-fill/sync when switching Password Profiles, persistence across `VaultRecord` / `ItemLockPreset` / `RelockSpec` Auto-Lock cycles, and `peek_vault_hint` / `peek_resume_hint` header inspection (with local fallback for NTFS single-file `Shield Lock` and legacy `<= 1.9.3` containers).
  - Added a sleek **`Show password hint`** row in `UnlockPopup` (Password tab only) that automatically expands when an unlock attempt fails with a wrong password.
- **Theme-adaptive in-app vector brand logo (`VfBrandLogo` in `components.slint`):** Added a crisp vector shield+padlock brand emblem that dynamically adapts its colors across all 8 dark and light themes (`VfTitleBar`, `MainWindow`, `ActionWindow`, `MasterDialog`, `AboutTab`, and a theme-matched empty-state icon in `ItemsTab`), while keeping `vaultforge-app.svg` as the OS window/taskbar icon.

### Fixed
- **Optical vertical centering inside pills, buttons, and tabs (`VfLabel` in `components.slint`):** Replaced static vertical alignment inside `VfBadge`, `VfButton`, `VfTabButton`, `VfNavItem`, `VfThemeSwatch`, and `UnlockPopup` hint toggles with live `Text.font-metrics` (`ascent` and `x-height`) positioning so visible cap-height glyphs sit centered against borders, status dots, and icons across all fonts and DPI scales.

## [1.9.3] - 2026-12-30

### Changed
- **Redesigned toast notifications (`modals.slint`, `main.slint`, `action_window.slint`):** Replaced the flat green/red alert strip with a refined `Theme.surface` toast card featuring a tinted rounded icon chip, neutral hairline border, soft unclipped drop shadow, smooth fade-in animation, and an inset rounded 2px auto-dismiss countdown bar aligned cleanly with the card corners.
- **Floating bottom-right Dashboard toasts (`main.slint`):** Moved Dashboard status notifications to a non-shifting bottom-right overlay (`z: 150`, below modals) so lists never jump while popups keep a compact inline bottom strip.
- **4-level semantic `StatusKind` (`ui_helpers.rs`, `popup_common.rs`, `action_popup.rs`, `callbacks/*.rs`):** Upgraded binary `is_error` flags to `Info`, `Success`, `Warning`, and `Error` with a shared `show_toast` helper so progress/informational messages (e.g. update checks, skipped items, empty queues) no longer appear as bright green success alerts.

### Fixed
- **Updater toast copy (`callbacks/updater.rs`):** Corrected the update-available notification text to point to the sidebar badge instead of the removed header badge.

## [1.9.2] - 2026-12-30

### Added
- **Native Windows COM file/folder picker (`windows/dialog.rs`):** Replaced the PowerShell picker with `IFileOpenDialog` + `IFileDialogEvents::OnFolderChanging` (using `windows` / `windows-core` `0.101`). Attempting to open or double-click an NTFS-locked folder inside the picker now intercepts navigation before Windows Shell throws *Access Denied* and routes the folder straight to the Unlock popup.
- **Power-loss-safe in-place Unlock journal (`unlock_resume.rs`, `inplace_full.rs`):** Persists only the active chunk's original ciphertext (never plaintext or keys) in `.vfg-unlock` before overwriting during in-place `Full AES` unlocks and transparently recovers on the next unlock with the valid secret (wrong passwords leave the journal untouched).
- **Dashboard multi-select `Files` picker (`adapter.rs`, `dialog.rs`, `linux.rs`, `macos.rs`, `callbacks/popup.rs`):** Added `PlatformAdapter::pick_files` across Windows (`FOS_ALLOWMULTISELECT`), Linux (`zenity`/`kdialog --multiple`), and macOS (`multiple selections allowed`) with automatic mixed-selection partitioning via `AppController::partition_targets`.
- **Linux & macOS platform parity (`linux.rs`, `macos.rs`):** Implemented `pick_file`, `pick_files`, `pick_folder`, and `available_disk_space` (plus `set_hidden_flags` / `get_hidden_flags` via `chflags` on macOS).

### Security
- **Bounded Argon2id KDF parameters (`format.rs`, `crypto.rs`, `store.rs`, `backup.rs`):** Rejects untrusted `.vfg`, `.vdb`, and `.vfbak` headers with out-of-range `m_cost_kib` (`1024..=1_048_576`), `t_cost` (`1..=32`), or `p_cost` (`1..=16`) before deriving keys.
- **Hardened updater checks (`updater.rs`):** Enforces `https_only(true)` and redirect limits in `ureq`, caps `SHA256SUMS.txt` download size, and validates trusted GitHub release hosts without embedded credentials.
- **Fail-closed cross-process state locking (`pending_sync.rs`):** `with_state_lock` now uses an RAII drop guard and returns `Err` on timeout instead of executing mutating closures without holding `.vaultforge.lock`.
- **Root-file protection on `Shield Lock` drives (`sealed.rs`, `shield.rs`, `lock_exec.rs`, `unlock_exec.rs`):** Records top-level `drive_files` in `SealedManifest` so `ShieldAcl` protects and unlocks root-level files alongside subdirectories.
- **Portable mode boundary (`controller/records.rs`):** Skips writing `HKCU\...\Run\VaultForgeAgent` autostart entries when `is_portable_mode()` is true.

### Fixed
- **Preserved `profile_id` and `delete_protected`:** Kept `profile_id` across Auto-Lock (`RelockSpec`, `perform_auto_relock`) and preserved `delete_protected` on Resume/Rollback failures (`unlock_exec.rs`).
- **NTFS ACL cleanup (`lock_exec.rs`, `windows/acl.rs`, `unlock_exec.rs`):** Avoided stacking duplicate `DE` deny ACEs on NTFS-sealed paths, removed redundant flag clears for locked folders, and cleaned up explicit `*S-1-1-0:R` grants on `desktop.ini`.
- **Boundary-aware Windows Recent cleanup (`windows/sys.rs`):** Prevented substring collisions (e.g. locking `Report` no longer deletes `Report_2026.pdf.lnk`).
- **CLI drag & drop routing (`cli.rs`):** Routes existing non-vault files dropped onto the executable to `LaunchAction::Context` (Lock) instead of Unlock.
- **Backup restore safety (`controller/profiles.rs`):** Refuses to silently drop profile passwords if OS keyring storage fails while no Master Password is enabled.
- **Presets pruning & macOS file filter (`presets.rs`, `macos.rs`):** Pruned stale entries from `vault-presets.json` during sync (flushing pending events first) and removed the `of type {"vfg"}` AppleScript restriction that could grey out `.vfg` files outside a signed `.app` bundle.
- **Release workflow (`release.yml`):** Added `cargo test --workspace` to `build-macos` and fell back to `Cargo.toml` version on manual `workflow_dispatch` runs.

### Changed
- **Unified `Lock / Unlock` toolbar & 2-card smart modal (`items_tab.slint`, `modals.slint`, `main.slint`):** Replaced separate `Lock`/`Unlock` toolbar buttons and the 4-card modal with a single `Lock / Unlock` primary button (`Icons.shield`) and a compact 2-card picker (**Files** and **Folder / Drive**).
- **Shared popup callback wiring (`popup_common.rs`, `action_popup.rs`, `callbacks/popup.rs`):** Consolidated Lock/Unlock/Resume/Rollback/Pause/Cancel callback wiring into `wire_popup_surface` and removed dead callbacks (`unlock-master`, `remove-record`, `remove-profile`, `disable-master-password`) and helpers.
- **Native Win32 process check (`vault-platform`, `op_lock.rs`):** Replaced `tasklist.exe` spawning with `OpenProcess` + `GetExitCodeProcess`.
- **Single-open `is_vault_file`, debounced settings & UI DRY (`engine.rs`, `dashboard.rs`, `components.slint`):** Opened files once when probing magic bytes, debounced `on_save_settings` (250ms), centralized `Theme.is-light`, and reused `presets::hash_path` (SHA-256) in `jobs_prep.rs`.

## [1.9.1] - 2026-12-30

### Fixed
- **Non-blocking file/folder picker (`callbacks/popup.rs`, `windows/sys.rs`):** Moved `pick_file` and `pick_folder` onto a background thread guarded by `PICKER_OPEN` so the Dashboard never freezes or shows "Not Responding" while the Windows picker is open, and attached an invisible `TopMost` owner form so dialogs open reliably above the frameless window.

### Changed
- **Visual theme swatch grid (`components.slint`, `settings_tab.slint`):** Replaced the long theme dropdown with a 1-click dual-swatch grid grouped into **Dark** (2×3) and **Light** (**Arctic Light** and **Sandstone Light** side by side), preserving existing saved `theme_index` values.
- **Dead-code cleanup (`controller/records.rs`):** Removed the unused `AppController::pick_file` and `pick_folder` wrappers.

## [1.9.0] - 2026-12-30

### Added
- **Redesigned VaultForge UI with zero emojis and zero extra dependencies:**
  - **Inline vector icon library (`ui/icons.slint`):** Crisp Lucide-style 24x24 `Path` icons compiled directly into the binary — sharp on every DPI, color-matched across all 4 themes, and consistent across Windows, macOS, and Linux.
  - **Cohesive design system (`ui/components.slint`):** Added `VfSwitch` (animated pill toggle replacing native checkboxes), `VfCheck`, `VfIconButton`, `VfNavItem`, `VfTargetCard`, `VfModeCard` (with 4-dot security meter), `VfAccordionHeader`, and `VfPasswordField` (built-in Show/Hide Eye toggle, inline Paste button, and live 4-segment Password Strength meter).
  - **Compact `Lock` popup (`lock_popup.slint`):** Target summary card, visual 3-card protection selector (`Full AES`, `Quick Vault`, `Shield Lock`), collapsible **Advanced Options** drawer (with dynamic popup resizing), refined Recovery Key card, and full-width primary action button.
  - **Focused `Unlock` popup (`unlock_popup.slint`):** Target card, 2-way `Password | Recovery Key` segmented switch, unified password field with Eye/Paste, and prominent full-width unlock button.
  - **Sidebar Dashboard (`main.slint`, `*_tab.slint`, `master.slint`, `modals.slint`):** Slim 190px left icon sidebar rail with live status counts and update pill, card-based File/Folder lock picker modal, refreshed Master Password gate, and custom switches/checkboxes/icon buttons across every tab.
  - **Custom frameless title bar (`VfTitleBar`):** Theme-matched title bar using Slint's native `WindowMoveArea` with vector Minimize / Maximize / Restore / Close controls, double-click Maximize on the Dashboard, and `resize-border-width` edge resizing.
  - **8 live appearance themes:** Expanded from 4 to 8 themes with **Amber Dusk**, **Crimson Noir**, **Ocean Cyan**, and **Sandstone Light** (full light/dark palette switching across all windows).
- **Cross-process operation locking (`op_lock.rs`):** Guards target paths (including parent/child folder overlap) with PID-checked RAII lock files plus an interrupted `.vfg-resume` guard so concurrent popups, Dashboard jobs, and `vault-agent` can never corrupt the same file.

### Changed
- **Smart Recovery Key display on auto-close (`presets.rs`, `jobs.rs`, `action_popup.rs`, `callbacks/popup.rs`):** Tracks the SHA-256 hash of the last shown Recovery Key per item so auto-close stays open on first lock or whenever a key changes (including `New Key` rotations), while subsequent locks reusing the same key close smoothly.
- **Stale auto-lock & double-drive guards (`controller/jobs_prep.rs`, `relock.rs`, `shield.rs`):** Cancels pending auto-lock entries when an item is manually re-locked (even with Master Password enabled) and prevents re-locking an already locked drive stub.

## [1.8.6] - 2026-12-30

### Changed
- **Unified `PopupSurface` abstraction (`popup_common.rs`):** Extracted shared Lock/Unlock popup state syncing, defaults, auto-lock parsing, job spawning/progress polling, pause/cancel/save controls, status banners, and window sizing into a single trait implemented by both `MainWindow` and `ActionWindow`, eliminating duplication between `action_popup.rs`, `callbacks/popup.rs`, and `ui_helpers.rs`.
- **Modularized `controller` (`controller/{mod,jobs_prep,profiles,records}.rs`):** Split the ~870-line `controller.rs` into four focused single-responsibility modules without changing public behavior or `.vfg` compatibility.
- **Modularized `callbacks` (`callbacks/{mod,popup,dashboard,updater}.rs`):** Split the ~750-line `callbacks.rs` into dedicated popup, dashboard, and updater modules with shared profile-form cleanup.
- **Modularized Windows platform adapter (`windows/{mod,acl,sys}.rs`):** Split `windows.rs` into shell/registry adapter, NTFS ACL/`desktop.ini` management, and Win32/picker/Recent helpers.
- **Updated architecture docs (`AGENTS.md`):** Reflected the new submodule layout across `vault-app` and `vault-platform`.

## [1.8.5] - 2026-12-30

### Fixed
- **Full AES directory staging name (`archive.rs`, `engine.rs`):** Preserved the original directory name when archiving staged `.vfglock` directories with `remove_source = true`, with a regression test covering full lock/unlock round-trip.
- **Linux Auto-Lock idle parsing (`linux.rs`):** Parsed only the numeric value token from `gdbus` output (e.g. `(uint32 12345,)`) so the `32`/`64` type prefix is no longer concatenated into the idle duration, with unit tests.
- **Linux Recent bookmarks cleanup (`linux.rs`):** Matched exact percent-encoded `href="file://..."` attributes in `recently-used.xbel` instead of substring matching, and escaped desktop-entry `Exec` paths.
- **Windows Recent shortcut cleanup (`windows.rs`):** Moved the drive-root guard (`target.file_name().is_none()`) out of the missing-`APPDATA` branch so locking a drive never removes unrelated `.lnk` entries, and matched against the full target path inside `.lnk` data instead of bare filename stems.
- **Whole-drive `Stealth` stub resolution (`jobs.rs`, `shield.rs`, `sealed.rs`):** Kept whole-drive stubs directly at `<root>/Drive.vfg` and resolved `.vaultforge-data` parents safely via `drive_root_from_stub`, preventing failed unlocks and ACL cleanup.
- **Recovery Key preservation on `Save & Exit` (`error.rs`, `resume.rs`, `jobs.rs`, `action_popup.rs`, `callbacks.rs`):** Preserved generated recovery keys inside `VaultError::Paused` (wrapped in `RedactedSecret` so `Debug` prints `[REDACTED]`), saved them to the OS keyring, and kept the popup open so users can copy the key even when auto-close is enabled.
- **Eliminated redundant Argon2id derivation (`engine.rs`):** Delegated `FullStream && remove_source` to `inplace_full::lock_file_in_place` before `build_header` so keys are derived once instead of twice.
- **Cleared stale unlock targets & isolated popup progress (`controller.rs`, `ui_helpers.rs`, `action_popup.rs`):** Removed the redundant `pending_unlock_path` field, ensured `open_lock_view` clears unlock targets, isolated `ProgressTracker` per `ActionWindow` (with `PopupEnv`), and persisted `reuse_recovery_key` / `create_recovery` when rotating a key with **`New Key`**.
- **Unlock failure attribute restoration (`adapter.rs`, `windows.rs`, `jobs.rs`):** Added `PlatformAdapter::get_hidden_flags` to restore `Hidden` / `Hidden + System` attributes on wrong password, replaced fragile string matching in `execute_unlock_batch` with typed `UnlockErr`, and stopped stacking duplicate `*S-1-1-0` deny ACEs on NTFS `Shield Lock` failures.
- **Nested vault handling & updater fallback (`shield.rs`, `updater.rs`):** Skipped already-locked `.vfg` files when scanning subdirectories for Quick Vault drive locks, and limited the `-portable.exe` fallback asset lookup to Windows.

### Changed
- **Cross-process state locking (`pending_sync.rs`, `relock.rs`, `controller.rs`):** Guarded queue files (`pending-sync.enc`, `relock-specs.enc`, `relock-queue.json`) and `vault-db.vdb` writes with `.vaultforge.lock` (`with_state_lock`, including stale-lock reclamation).
- **Zero-shell Windows URL opening (`windows.rs`):** Replaced `cmd /C start` with Win32 `ShellExecuteW`.
- **Shared helpers & DRY cleanup (`vault-core`, `vault-db`, `vault-platform`, `vault-app`):** Reused `sanitize_file_name`, `temp_sibling_path`, `unix_now_secs`, `decode_hex_array`, `compute_target_summary`, and `format_profile_names`.
- **Release & installer hardening (`release.yml`, `VaultForge.iss`):** Added `cargo test --workspace` before `build-core` packaging and switched the Windows installer to try graceful `taskkill /T` before forced `/F /T`.
- **Docs alignment (`README.md`, `AGENTS.md`):** Corrected recovery key documentation to 120-bit Crockford Base32 (legacy 160-bit hex supported), documented `vault-presets.json` tradeoffs, and synced module/invariant descriptions.

## [1.8.2] - 2026-12-29

### Changed
- **Redesigned application icon (`assets/vaultforge-app.svg`):** Modern deep midnight-navy squircle with metallic rounded shield and luminous azure padlock that stays razor-sharp from 16px to 256px across all themes and Windows `.ico` sizes.
- **Non-intrusive inline `StatusBanner` (`modals.slint`):** Replaced the floating top-center `ToastOverlay` (which covered the header/buttons) with a sleek inline bottom status banner inside both the Dashboard and Lock/Unlock popups.

## [1.8.1] - 2026-12-29

### Added
- **Native right-click context menu on all input fields (`VfLineEdit`):** Added `ContextMenuArea` (`Cut`, `Copy`, `Paste`, `Select All`) across every text/search/password box (with `Cut` and `Copy` disabled on masked password inputs for safety).
- **Minimal `Paste` button in `Lock` & `Unlock` popups:** Quick 1-click paste directly beside the password/recovery input while keeping focus ready for `Enter`.

## [1.8.0] - 2026-12-28

### Added
- **Modern minimal UI refresh (zero extra dependencies, same low RAM):** Refined dark-slate layered palette with hairline borders, unified segmented `VfTabTrack` bar for Dashboard tabs and lock-mode selector, colored status dots inside badges, glanceable `Locked · Unlocked · Paused` summary pills, and subtle row hover highlights.
- **4 live appearance themes (`Settings → Appearance theme`):** Switch instantaneously with zero restarts between **Midnight Slate**, **Obsidian Violet**, **Emerald Forest**, and **Arctic Light**.
- **Upgraded `Profiles` tab:** Configure per-profile default Lock Method and optional Hint, view keyring/usage badges (`N items`), and **Edit** existing profiles in place (name, mode, timeout, hint, or password rotation) without breaking item links.
- **Persistent / reusable per-item Recovery Keys:** Optionally keep the same Recovery Key across lock/unlock and Auto-Lock cycles (configurable globally in Settings and per item in Lock), plus a **`New Key`** button on unlocked Dashboard rows to manually rotate a Recovery Key on demand.
- **Dashboard bulk operations (`Items` tab):** Added row selection checkboxes plus a contextual action bar (`Lock`, `Unlock`, `Remove`, `Clear`) and `Select All` button that appears only when items are selected.
- **Lock on Close & `--relock-all` sign-in sweep:** Optional setting to automatically relock all queued unlocked items when closing the Dashboard, plus a one-click **`Lock All Now`** button and headless `--relock-all` CLI trigger.
- **Surgical Recent Files privacy cleaner:** Optional setting to remove Windows Recent (`.lnk`) and Linux `recently-used.xbel` entries referencing newly locked files/folders without wiping unrelated recent items.
- **Uninstall Guard (`--check-locked` + `VaultForge.iss`):** Checks for tracked locked items (including NTFS ACL-protected folders) before uninstalling and prompts clearly before continuing.
- **Non-NTFS volume warning in Lock popup:** Warns upfront on FAT32/exFAT volumes before locking folders/drives with `Shield Lock` or enabling delete protection.

### Fixed
- **Non-resizable Lock & Unlock popups:** Locked both `ActionWindow` and standalone `MainWindow` Lock/Unlock popups to fixed dimensions while keeping the Dashboard resizable and dynamic height adaptation intact.
- **Stronger single-file `Shield Lock` on NTFS (`jobs.rs`, `windows.rs`, `engine.rs`):** Fixed `apply_access_denied` to omit `(OI)(CI)` on regular files, applied ACL deny to single-file `Shield Lock` containers on NTFS (cleared before footer inspection on unlock and restored on wrong password), and recognized `PermissionDenied` `.vfg` files cleanly in `resolve_vault_target`.

## [1.7.2] - 2026-12-28

### Added
- **Separate Lock / Unlock / Resume / Rollback popup window (`action_window.slint`, `action_popup.rs`):** Launching Lock, Unlock, Resume, or Rollback from the Dashboard now opens an independent OS window so the Dashboard stays open and refreshes live as operations complete.
- **Multi-select Unlock with per-item password handling & `Skip`:** Selecting multiple locked `.vfg` containers or locked drives tries the entered password across all of them, unlocks every match immediately, and keeps any remaining containers queued so you can enter their passwords or skip them.
- **Mixed-selection routing (`Lock` & `Unlock` together):** Right-clicking a mix of locked and unlocked items clearly summarizes both counts and offers an **`Unlock Locked (N)`** button right inside the Lock popup.
- **Locked drive detection on right-click (`resolve_vault_target`):** Right-clicking a locked drive root (e.g. `E:\` containing `Drive.vfg`) now resolves directly to Unlock instead of opening Lock.
- **Default `Generate Recovery Key` toggle in Settings:** Exposes the existing `default_create_recovery_key` preference directly under **Settings → Security & Defaults**.
- **Shorter Crockford Base32 Recovery Keys (`crypto.rs`):** New keys use compact 24-character **120-bit Crockford Base32** (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`, 41% shorter than 49-char hex, excluding confusing `I/L/O/U`), while remaining 100% backwards-compatible with legacy 40-char hex keys.
- **Custom folder icon preservation (`windows.rs`):** Backs up and restores any existing user `desktop.ini` (and keeps `READONLY` set) when locking and unlocking in-place folders.

### Changed
- **Context menu labels:** Folder and drive shell entries now display **`[Lock/Unlock] VaultForge`** (Windows Explorer & Linux KDE Dolphin).
- **Safer multi-select locking (`jobs.rs`, `controller.rs`):** Validates preflight rules across *all* selected items (not just the first), hides/rejects bundling when any selected item is a drive root, commits every successful item and its Recovery Key even if a later item fails, displays all generated keys when multiple items are locked, and loads remembered per-item presets only on single-select.

## [1.7.1] - 2026-12-28

### Fixed
- **Crash/error-safe resume journal (`resume.rs`):** Keep `.vfg-resume` intact and synced on unexpected I/O errors (instead of deleting it without rolling back partially encrypted chunks), and validate journal length before reading.
- **Working `Pause/Resume` & `Cancel` on in-place `Full AES` unlocks (`inplace_full.rs`):** Added pause/cancel checks with rollback inside `unlock_file_in_place` (both in-place and copy modes), synced rollback writes to disk, and removed the unused `completed_tags` buffer.
- **Collision-safe & tamper-clean archive extraction (`archive.rs`):** Unpacking `Full AES` folders/bundles now maps colliding roots to unique names (never overwriting existing files) and cleans up partial roots on *any* error, not only `Cancelled`.
- **Single-`Argon2id` sealed stub unlocking & accurate `LockMode` (`sealed.rs`, `shield.rs`, `jobs.rs`):** Added `UnlockedStub` / `open_sealed_stub` so unlocking a sealed folder, drive, or legacy stub derives `Argon2id` only once (instead of 3–4×) and records its true `LockMode`.
- **Encrypted local queues (`pending-sync.enc` / `relock-specs.enc`):** Replaced raw JSON storage in Windows Credential Manager (2,560-byte blob limit) with `AES-256-GCM` files keyed by a single 32-byte OS-keyring key (`queue-key`), with automatic migration/drain of legacy `<= 1.7.0` entries.
- **Auto-Lock Recovery Key & Master Password sync (`relock.rs`):** Persists freshly generated Recovery Keys on auto-relock (preventing dead keys in `Copy Key`) and enqueues `PendingSyncEvent::Locked` when Master Password is enabled.
- **Metadata & protection preservation (`jobs.rs`, `controller.rs`, `main.rs`):** Preserved `profile_id`, `auto_lock_secs`, `obfuscate_name`, and `create_recovery` across `Resume`; restored `delete_protected` and ACLs on failed unlocks; rolled back in-place folders if `icacls` fails; called `sync_presets` and `scan_interrupted_journals` inside `run_master_gate`; made `VaultStore::set_master_password` / `disable_master_password` atomic before updating in-memory auth state.
- **Toast timer race & settings churn (`ui_helpers.rs`, `callbacks.rs`, `controller.rs`):** Guarded toast dismissal with a thread-safe atomic generation counter (`STATUS_GEN`) and stopped rewriting autostart/spawning `--agent` on every keystroke in `Settings`.
- **Portable updater & macOS agent socket (`updater.rs`, `vault-agent`):** Selects `-portable.exe` automatically in Windows portable mode and cleans up stale Unix `.sock` files left by crashed macOS agents.
- **UI & cross-platform polish:** Hid `Auto-lock` during `Resume`/`Rollback` and `Recovery Key` unlock, hid `Pause` during `Rollback`, and added macOS/Linux reserved drive entries (`.Spotlight-V100`, `.Trashes`, `.fseventsd`, `.TemporaryItems`, `lost+found`).

### Changed
- **DRY & cleanup:** Extracted shared `hex_encode`, `header_ops::{has_footer_magic, read_footer_parts}`, and `sealed::unseal_manifest_entries`; removed unused `AgentReload`/`AgentShutdown` IPC variants; wrapped `RelockSpec.password` and `PendingRecordData.recovery_key` in `Zeroizing`.
- **Docs & reproducibility:** Updated `README.md`, `AGENTS.md`, and Slint default versions, and stopped ignoring `Cargo.lock` for reproducible binary builds.

## [1.7.0] - 2026-12-28

### Changed
- **Major modularization & DRY refactor (zero breaking format changes):**
  - Split the 1,654-line `app_state.rs` into focused SRP modules: `job_types.rs`, `jobs.rs` (unified `LockTarget` dispatcher & shared flag helpers), and `controller.rs`.
  - Split the 1,215-line `ui/main.slint` into focused components: `types.slint`, `lock_popup.slint`, `unlock_popup.slint`, `items_tab.slint`, `profiles_tab.slint`, `settings_tab.slint`, `about_tab.slint`, and `modals.slint`.
  - Added `LockMode::label()` and `ItemKind::label()` helpers in `vault-core` for clean, human-readable item labels (`Full AES`, `Quick Vault`, `Shield Lock`).

### Fixed
- **Preserved Lock form selections on `Switch to Unlock` screen:** `refresh_ui` no longer resets user-selected options back to global defaults while showing a generated Recovery Key.
- **Targeted folder icon refresh:** Sends `SHChangeNotify(SHCNE_ATTRIBUTES, SHCNF_PATHW)` strictly for the locked folder instead of refreshing the entire Desktop.

## [1.6.1] - 2026-12-28

### Fixed
- **In-place folder locking on Windows (`apply_folder_sealed_lock`):** Removed the `(IO)` Inherit-Only flag from `icacls /deny` so opening, listing, modifying, or dropping files directly into a locked folder is properly blocked in Explorer with Access Denied, while preserving owner `WRITE_DAC` for elevation-free unlocking and explicit read access on `desktop.ini` and `.vaultforge-meta.vfg`.

## [1.6.0] - 2026-12-28

### Added
- **Self-contained locking without `.vaultforge-data` (`shield.rs`):**
  - Single-file **Shield Lock** now appends a compact `VFGSHD1\0` trailer directly to the file with zero copying and zero hidden storage folders.
  - **Quick Vault** and **Shield Lock** folders lock in-place inside the folder itself (`.vaultforge-meta.vfg`, `desktop.ini` gold padlock icon, and NTFS `icacls` `(IO)` + `(WD,AD)` blocking browsing and adding new files while keeping the icon visible).
  - Whole-drive locking now operates in-place at the drive root (`Drive.vfg`) without moving top-level items into a subfolder.
  - Legacy `.vaultforge-data` containers remain fully unlockable; `Stealth` visibility mode remains opt-in.
- **Delete protection (`Prevent deleting while locked`):** Blocks accidental deletion or renaming on Windows NTFS (`icacls (DE)/(DE,DC)` while preserving owner `WRITE_DAC`) and macOS (`chflags uchg`). Configurable globally in `Settings` and per item in `Lock`, remembered per item, and preserved across Auto-Lock.
- **NTFS vs. FAT32/exFAT detection:** Uses `GetVolumeInformationW` on Windows to reject `Shield Lock` folder/drive ACLs and delete protection cleanly on non-NTFS drives.
- **Full `Pause / Resume` & `Cancel` with rollback across all lock modes:** Added `Pause/Resume` and `Cancel` buttons to both **Lock** and **Unlock** popups, live progress reporting for `Full AES` folders (`pack_paths_with_progress` / `unpack_archive_with_progress`), and automatic rollback on cancellation.
- **Power-loss-safe persistent `Pause & Save` (`resume.rs`, `VFGRES1\0`):** Uses a compact journal with a 1-chunk atomic shadow buffer (~1 MB + 16 B/MB overhead) for `In-Place Full AES` files. Interrupted items appear automatically in the Dashboard `Items` tab as **`Paused (X%)`** with **`Resume`** and **`Rollback`** actions.

### Fixed
- Made `vault-ipc`'s `collector_merges_and_deduplicates_multi_select` test deterministic using a bound-ready channel instead of `thread::sleep`.

## [1.5.0] - 2026-12-27

### Changed
- **Radically simplified Auto-Lock agent (`vault-agent`):** Replaced the 3-process IPC reload/shutdown architecture with a single self-contained loop (`run_agent_with`) that polls `relock-queue.json` every 2 seconds, invokes `perform_auto_relock` directly in-process, retries failed relocks (e.g. open files) every 30 seconds instead of stalling forever, logs errors to `%APPDATA%\VaultForge\agent.log`, and exits automatically once the queue is empty (0 MB RAM).

### Fixed
- **`Switch to Unlock` and Dashboard file/folder pickers:** Fixed a `RefCell` `BorrowMutError` caused by holding `st.borrow()` across `if let` chains while calling `open_unlock_view` / `open_lock_view`.
- **Top-left startup window flash:** Positioned windows synchronously at estimated screen center before `run()` so popups never flash at the top-left corner before centering.
- Cleared `pending_lock_paths` inside `open_unlock_view` so the Unlock summary always shows the target container.

## [1.4.3] - 2026-12-27

### Fixed
- **Items list syncing while Master Password is enabled:** Added an OS-keyring-backed `pending_sync` queue (`pending-sync.json` stores random hex IDs only — zero names, paths, or secrets on disk). Items locked or unlocked via right-click/double-click while the Dashboard is locked now sync automatically (along with their Recovery Keys) the moment the Dashboard opens.
- **Untracked `.vfg` unlocks:** Unlocking a `.vfg` file not yet listed in the Dashboard now automatically adds it to the `Items` tab as `Unlocked`.
- **Live Dashboard auto-refresh:** An open Dashboard polls every 2 seconds for external `vault-db.vdb` changes or queued `pending-sync` events so right-click locks, unlocks, and background Auto-Lock updates appear automatically in `Items`.

## [1.4.2] - 2026-12-27

### Fixed
- **Disappearing popup content after wrong password:** Removed the remaining `set_size(..., 1)` calls and exported `content-height: main-layout.preferred-height` from `main.slint`, so `fit_popup_and_center` always resizes popups to their exact layout height.
- **Auto-Lock background agent exiting cleanly:** Made `relock-queue.json` the single source of truth for `vault-agent` (removed the stale `vault-db` fallback), persisted `ItemState::Locked` *before* clearing the queue in `perform_auto_relock`, and added a 2-second self-check inside `run_loop` so the agent exits automatically with 0 MB RAM even if an IPC shutdown message is missed.

### Changed
- Removed the unused `vault-db` dependency from `crates/vault-agent`.

## [1.4.1] - 2026-12-27

### Changed
- **Upgraded `argon2` (`0.5` → `0.6`) and migrated to `keyring-core` `1.0`:** Uses `windows-native-keyring-store`, `apple-native-keyring-store`, and pure-Rust `zbus-secret-service-keyring-store` (`crypto-rust`), completely removing the C `libdbus-1-dev` build dependency on Linux.
- Removed unused custom DWM titlebar (`EnumWindows` / `Win32_Graphics_Dwm`) code in favor of the clean native Windows titlebar.

### Fixed
- **Unlock/Lock popup height after failed attempt:** Automatically shrinks popups back down to `main-layout.preferred-height` and re-centers once `VfProgressBar` unmounts (e.g. after a wrong password).

## [1.4.0] - 2026-12-27

### Added
- **Working end-to-end Auto-Lock (`relock.rs` + `relock-queue.json`):** Implemented `--auto-relock` using ephemeral OS-keyring entries (`relock:<id>`) that are wiped immediately after relock. Works for custom passwords, deleted profiles, per-item timeouts even when global Auto-Lock is off, untracked `.vfg` files, and Master-Password-protected dashboards (with zero filenames/paths/passwords written to disk).
- **Windows DWM dark titlebar:** Blended native Windows 10/11 titlebars directly into `#0b1120` via `DwmSetWindowAttribute` while preserving Snap, shadows, and rounded corners.
- **Custom `VfLineEdit` component:** Replaced harsh black focused `LineEdit` boxes with a cohesive dark-slate input control (`#0f172a` / `#3b82f6` focus border) with proper cursor placement and selection.
- **Smart `[Lock]` / `[Unlock]` context menu labels:** Normal files display `[Lock] VaultForge` (via `AppliesTo`) and `.vfg` files display `[Unlock] VaultForge`.
- **Auto-focus & Enter submit:** Opening `Lock`, `Unlock`, or `MasterDialog` automatically focuses the password input.
- **Backup `Copy` & `Paste` buttons** right beside the `VFBAK1:` text box.
- **Public presets cache (`vault-presets.json`):** SHA-256-keyed non-sensitive cache lets right-click Lock popups display profile names and remembered item defaults even when Master Password is enabled.
- **`Lock` button on unlocked Dashboard rows** for 1-click re-locking from the `Items` tab.

### Changed
- **Auto-saving Settings:** Removed redundant `Save Settings` and duplicate `Check for Updates` buttons from `Settings` (updates remain in `About`). Settings now save automatically on change.
- Clicking `Dashboard` from `Lock`/`Unlock` while Master Password is enabled closes the popup cleanly, opens `MasterDialog`, and launches the Dashboard upon unlock.

### Fixed
- **Popup centering:** Eliminated the `height = 1` startup centering race that anchored Lock popups near the bottom edge of the monitor.

## [1.3.1] - 2026-12-26

### Added
- **Real-time search filtering:** Filter entries character-by-character inside both the `Items` and `Profiles` tabs.

### Changed
- **Automatic content-driven popup sizing:** Removed hardcoded height constants from Rust and bound popup dimensions directly to Slint layout preferred heights (`layout.preferred-height` / `main-layout.preferred-height`) with symmetrical padding.
- **Uniform `34px` control heights & inline actions:** Matched `VfButton` and `LineEdit` heights cleanly and placed `Unlock Panel` (`MasterDialog`) and `Unlock Now` (`Unlock` popup) inline beside their password inputs.
- **Non-blocking Master Password unlock:** Moved `Argon2id` verification onto a background thread (`Unlocking...` state) so the UI never freezes.

### Fixed
- **Stopped Desktop flicker on Lock/Unlock:** Moved `SHChangeNotify(SHCNE_ASSOCCHANGED)` strictly to shell registration/unregistration instead of running after every lock or unlock.

## [1.3.0] - 2026-12-26

### Added
- **Whole-drive / external USB vault locking (`Drive\shell\VaultForge`):** Right-click any non-OS drive (e.g. `E:\`) to seal all top-level user files and folders instantaneously using **Quick Vault** or **Shield Lock** into a single `Drive.vfg` container, while automatically preserving Windows system folders (`System Volume Information`, `$RECYCLE.BIN`, `Recovery`, page/hibernation files) and strictly refusing to lock the OS drive (`C:\` / `/`).
- **Per-item Auto-Lock selector in Lock & Unlock popups:** Override the idle timeout per item (`Use default / profile`, `Never (off)`, `1m`, `5m`, `15m`, or `Custom`) right when locking or unlocking; remembered automatically on future locks.

### Changed
- Decomposed `vault-app` cleanly into `main.rs`, `ui_helpers.rs` (shared `spawn_job_with_progress`, `open_lock_view`, `open_unlock_view`), `callbacks.rs`, and `app_state.rs` (`protect_sealed_output`), and added reusable `VfAutoLockRow` in `components.slint`.

### Fixed
- **Master Password Dashboard unlock:** Removed conflicting dynamic `min`/`max` window size constraints and centered the Master Password gate inside the standard Dashboard window frame so unlocking transitions cleanly with zero window glitches.
- Tightened Unlock popup base height to eliminate bottom dead space.

## [1.2.4] - 2026-12-26

### Added
- **In-app Windows installer auto-launch:** Clicking the header update badge downloads, verifies `SHA-256`, launches `-setup.exe` directly, and closes VaultForge cleanly so updates apply automatically.
- Lightweight panic logger (`%APPDATA%\VaultForge\crash.log`) for diagnosing any unexpected GUI crashes on Windows builds.

### Fixed
- **Eliminated `cmd` console flashes during Lock & Unlock:** Added `CREATE_NO_WINDOW` (`0x0800_0000`) to `icacls` calls in `vault-platform/src/windows.rs`.
- **Dashboard Master Password unlock stability:** Deferred window resizing onto the next event-loop tick inside `on_unlock_master` to avoid re-entrant `winit` resize crashes when switching from `master` to `dashboard`.
- Auto-dismiss timers added to updater status notifications (`Timer::single_shot`).

## [1.2.3] - 2026-12-26

### Added
- **Lock target picker modal:** Clicking **Lock** in the `Items` tab now opens a clean centered modal with **Lock File**, **Lock Folder**, and **Cancel**.

### Fixed
- **Remembered per-item lock settings:** Fixed `refresh_ui` ordering so `preferred_lock_defaults()` (profile, lock method, visibility, obfuscation, and Recovery Key toggle) is applied *after* global defaults and ComboBox model updates.
- **No duplicate rows on re-lock:** Added `VaultStore::upsert_record` to update an existing record matching `original_path` in place (and replace its Recovery Key in the OS keyring) instead of inserting duplicates.
- **Auto-dismissing error toasts:** Error notifications now auto-dismiss after 9 seconds (success after 5 seconds), while still remaining dismissible immediately with `×`.

## [1.2.2] - 2026-12-26

### Fixed
- **Lock/Unlock popup sizing:** Raised base heights (`492px` Lock / `276px` Unlock) so `Lock Now` is never clipped and bottom spacing stays balanced.
- **`Items` toolbar & Shield Lock copy:** Applied the unified two-button toolbar (`Lock` with File/Folder chooser + `Unlock`), added the `Switch to Unlock` button when displaying a Recovery Key, and removed third-party product names from the Shield Lock description.
- **Linux CI Clippy gate:** Fixed `clippy::needless_bool` in `vault-platform::adapter::is_portable_mode` on non-Windows targets.

### Changed
- Extracted shared `header_ops` module in `vault-core` to unify header sealing, key-slot unwrapping, and metadata decryption across `engine`, `inplace_full`, and `sealed` (100% backwards-compatible with existing `.vfg` containers).
- Extracted reusable `VfProgressBar` Slint component and unified `popup_dimensions` helper in `vault-app`.

## [1.2.1] - 2026-12-26

### Added
- **Remembered full lock settings per item:** Re-locking now restores the previous profile, lock method, visibility mode, filename obfuscation, and Recovery Key toggle.
- **Automatic `Lock ↔ Unlock` view toggle:** When Auto-Close is disabled, unlocking switches straight to the Lock view for that item, and locking switches to Unlock (showing a `Switch to Unlock` button when displaying a Recovery Key so it is never lost).

### Fixed
- **Collision-safe unlocking across all OSes:** Restoring into a folder that already contains a file or folder with the same name now saves as `name (1).ext` instead of overwriting (Linux/macOS) or failing with `AlreadyExists` (Windows).
- Tightened Lock (`425px`) and Unlock (`255px`) popup heights to eliminate bottom dead space.
- Simplified the `Items` toolbar to two uniform buttons (`Lock` with File/Folder picker + `Unlock`).
- Removed third-party product names from the Shield Lock description text.

## [1.2.0] - 2026-12-26

### Added
- **In-place `Full AES` (`VFGFUL2\0`):** Single-file `Full AES-256-GCM` encryption now operates in-place with a compact chunk-tag footer (~1.6 MB per 100 GB instead of requiring 2× temporary disk space), live MB progress reporting, and clean **Cancel** rollback (backwards-compatible with v1 containers).
- **Auto-close popup setting:** Optional setting to close the Lock/Unlock popup immediately after completion (stays open when displaying a newly generated Recovery Key).
- **Remembered lock defaults:** Re-locking a previously locked file or folder automatically pre-selects its last used password profile and lock method.
- **Dynamic popup height:** Lock and Unlock popups automatically adjust height for multi-select options, Recovery Key display, and progress bars with zero clipping or dead space.
- **Auto-dismissing toasts everywhere:** Success notifications auto-dismiss after 5 seconds and error notifications after 9 seconds (including update checks).
- **Per-item Recovery Key storage & copy:** Each locked item's Recovery Key is saved securely inside the OS keyring (`recovery:<id>`) and can be copied with one click from the `Items` tab.
- **`Clear All` items button:** Quickly clear the entire dashboard list (with confirmation modal) while keeping all `.vfg` files safely locked on disk.
- **Direct dashboard pickers (`Lock File`, `Lock Folder`, `Unlock .vfg`):** Lock or unlock any file or folder straight from the `Items` tab without relying on context menus.
- **Portable mode auto-detection:** Automatically disables right-click shell registration in portable builds so moving or deleting the executable never leaves broken registry entries.

### Fixed
- **Linux CI & Release builds:** Installed missing `libdbus-1-dev` dependency required by `libdbus-sys` (`keyring` on Linux).
- **Windows installer updates:** Configured Inno Setup (`CloseApplications=yes` and `taskkill` in `PrepareToInstall`) so updating while `VaultForge.exe` or `--agent` is running succeeds cleanly without locked-file crashes.
- **Atomic directory staging in `Full AES`:** Single directories are renamed to a temporary sibling before packing so files cannot be added or removed mid-lock.

## [1.1.1] - 2026-12-26

### Added
- **OS Keyring integration (`keyring`):** Profile passwords are now automatically stored in Windows Credential Manager, macOS Keychain, or Linux Secret Service (`sync-secret-service` + `crypto-rust`) for effortless 1-click locking with zero plaintext on disk.
- **Portable encrypted backups:** Exporting a `VFBAK1:` backup pulls profile secrets from the OS keyring into memory only before encrypting with `AES-256-GCM`; restoring populates the new machine's keyring safely.
- **Confirmation modal** before sensitive actions (removing an item from the list, deleting a profile, disabling Master Password, or unregistering shell integration).

### Fixed
- Replaced the in-flow status banner with a floating top-center toast overlay (`z: 100`) so notifications never push controls down or clip buttons on fixed-size Lock/Unlock popups.
- Removed the confusing `Cache secret` checkbox from the Profiles creation form.
- Improved uncached-profile error wording and placeholder clarity.

## [1.1.0] - 2026-12-26

### Added
- **Three lock methods** with a crisp segmented selector and live security/speed descriptions:
  - **Full AES (`FullStream`):** Full `AES-256-GCM` encryption across every byte.
  - **Quick Vault (`QuickHeader`):** Instant in-place header encryption for files + sealed same-drive folder vault (`.vaultforge-data/<id>/` with `Hidden + System`, `icacls` ACL deny, and a single `.vfg` stub — fast even on 500 GB / thousands of files).
  - **Shield Lock (`ShieldAcl`):** Instant zero-copy access lock (single `.vfg` stub + same-drive hidden/ACL-protected storage) for everyday privacy.
- Live progress bar, file counter, and **Cancel** button with automatic header rollback on abort.
- Preflight free disk-space check (`GetDiskFreeSpaceExW` on Windows) before starting `Full AES`.
- Automatic skipping of already-locked `.vfg` files during multi-select locking.

### Changed
- Redesigned the `Settings` tab with full-width responsive rows matching modern desktop conventions.
- Split macOS builds into a non-blocking `build-macos` job (`macos-15`, `continue-on-error: true`, plus `workflow_dispatch`) so GitHub Mac runner capacity limits never block Windows and Linux releases.

## [1.0.2] - 2026-12-26

### Added
- Instant in-place `QuickHeader v2` mode (leading chunk encrypted in-place + compact footer, zero multi-GB body copy; backwards-compatible with v1 containers).
- Copy button next to the Recovery Key field.
- Dismiss (`×`) button and 5-second auto-dismiss timer for non-error status banners.

### Fixed
- Moved Lock and Unlock execution to background threads so large files never freeze the UI (`Not Responding`), with disabled `Locking...` / `Unlocking...` button states.
- Automatically removes the `.vfg` container after a successful unlock (and clears hidden/system attributes first) to avoid duplicate files.
- Fixed status banner stretching vertically on Lock/Unlock popups and removed awkward vertical gaps inside popup cards.
- Fixed long filenames clipping action buttons in the `Items` tab (`min-width: 0px`, `overflow: elide`, disabled horizontal scrollbar).
- Locked Lock/Unlock/Master popup windows to crisp fixed sizes while keeping the Dashboard resizable.
- Switched macOS GitHub Actions runner from congested `macos-latest` to `macos-15`.

## [1.0.1] - 2026-12-25

### Changed
- Merged `vault-agent` directly into a single `VaultForge` binary via the `--agent` flag across Windows, Linux, and macOS.
- Added embedded multi-size Windows executable icon, version metadata (`winresource`), and locked `.vfg` file icon (`assets/vaultforge-locked.ico`).
- Added Inno Setup Windows installer (`VaultForge-*-windows-x86_64-setup.exe`) with optional right-click context menu & `.vfg` association checkbox, alongside a single-file portable executable (`VaultForge-*-windows-x86_64-portable.exe`).
- Upgraded all GitHub Actions workflows to native Node.js 24 action versions to eliminate deprecation warnings.

## [1.0.0] - 2026-12-25

### Added
- Self-contained `.vfg` container format with streaming `AES-256-GCM` encryption, `Argon2id` key derivation, key wrapping, and tamper detection (chunk ordering, truncation, trailing bytes, header AAD binding).
- Optional 160-bit printable Recovery Keys for password-independent unlocking.
- Optional Quick Lock mode (configurable 1–64 MB header encryption) for very large files.
- Cross-platform uncompressed streaming directory/bundle archiver with strict path-traversal protection.
- Encrypted local database (`vault-db.vdb`) with optional Master Password, password profiles, item tracking, and encrypted `.vfbak` / `VFBAK1:` text backup & restore.
- Multi-selection right-click batching via cross-platform IPC (Named Pipe / Unix Domain Socket).
- Platform adapters for Windows, macOS, and Linux (shell integration, `.vfg` association, idle detection, URL opener, and Windows hide attributes).
- OS hide modes (`Visible`, `Hidden`, `Hidden + System`, and same-drive `Stealth`) plus random filename obfuscation.
- Headless on-demand `vault-agent` background process for Auto-Lock with zero idle RAM footprint.
- Modern dark-slate Slint 1.19 UI with custom components, centered startup window, responsive forms, About tab, and vector app/locked icons.
- Built-in GitHub Releases updater with quiet startup check, minimal header badge, and mandatory `SHA-256` verification against `SHA256SUMS.txt`.
- GitHub Actions CI and tag-triggered cross-platform Release workflows (Windows, Linux, macOS).

### Security
- Refuses to persist cached profile secrets on disk unless Master Password encryption is enabled.
- Uses OS CSPRNG (`getrandom`) directly for all cryptographic keys, nonces, and salts.
- Enforces `unsafe_code = "deny"` workspace-wide (isolated FFI wrappers only in `vault-platform` Windows calls) and zeroizes secret buffers in memory.