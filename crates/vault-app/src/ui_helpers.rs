use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{
    ComponentHandle, ModelRc, PhysicalPosition, PhysicalSize, SharedString, Timer, VecModel,
};
use vault_core::{LockMode, ProgressTracker};
use vault_db::{HideMode, ItemState};

use crate::controller::{AppController, UnlockAutoLockConsensus};
use crate::job_types::UnlockActionMode;
use crate::popup_common::{
    fit_and_center_popup, set_banner, sync_popup_common, sync_popup_item_overrides,
};
use crate::ui::{ActionWindow, MainWindow, ProfileRow, RecordRow};
use crate::updater;

static STATUS_GEN: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusKind {
    Info,
    Success,
    Warning,
    Error,
}

impl StatusKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub(crate) fn default_duration_ms(self) -> u64 {
        match self {
            Self::Info | Self::Success => 5000,
            Self::Warning => 7000,
            Self::Error => 9000,
        }
    }
}

pub(crate) fn bump_status_gen() -> u64 {
    STATUS_GEN.fetch_add(1, Ordering::Relaxed) + 1
}

pub(crate) fn is_status_gen(token: u64) -> bool {
    STATUS_GEN.load(Ordering::Relaxed) == token
}

#[derive(Clone)]
pub(crate) struct UiContext {
    pub state: Rc<RefCell<AppController>>,
    pub pending_update: Arc<Mutex<Option<updater::ReleaseInfo>>>,
    pub active_progress: Arc<Mutex<Option<Arc<ProgressTracker>>>>,
    pub status_timer: Rc<Timer>,
    pub reopen_as_dashboard: Rc<Cell<bool>>,
    pub action_window: Rc<RefCell<Option<ActionWindow>>>,
}

pub(crate) fn format_progress(tracker: &ProgressTracker) -> Option<(f32, String)> {
    let files_total = tracker.files_total.load(Ordering::Relaxed);
    let files_done = tracker.files_done.load(Ordering::Relaxed);
    let bytes_total = tracker.bytes_total.load(Ordering::Relaxed);
    let bytes_done = tracker.bytes_done.load(Ordering::Relaxed);

    if files_total <= 1 && bytes_total > 0 {
        let ratio = (bytes_done as f64 / bytes_total as f64).clamp(0.0, 1.0) as f32;
        let done_mb = bytes_done as f64 / (1024.0 * 1024.0);
        let total_mb = bytes_total as f64 / (1024.0 * 1024.0);
        Some((
            ratio,
            format!("{done_mb:.1} / {total_mb:.1} MB ({:.0}%)", ratio * 100.0),
        ))
    } else if files_total > 0 {
        let ratio = (files_done as f32 / files_total as f32).clamp(0.0, 1.0);
        Some((
            ratio,
            format!("{files_done} / {files_total} items ({:.0}%)", ratio * 100.0),
        ))
    } else {
        None
    }
}

pub(crate) fn compute_target_summary(ctrl: &AppController) -> Option<(bool, i32, String)> {
    let unlock_targets = ctrl.unlock_targets();
    if !ctrl.pending_lock_paths.is_empty() {
        let count = ctrl.pending_lock_paths.len();
        let summary = if !unlock_targets.is_empty() {
            format!("{count} unlocked · {} locked", unlock_targets.len())
        } else if count == 1 {
            ctrl.pending_lock_paths[0].display().to_string()
        } else {
            format!("{count} items selected")
        };
        return Some((count > 1, unlock_targets.len() as i32, summary));
    }
    if !unlock_targets.is_empty() {
        let summary = if unlock_targets.len() == 1 {
            unlock_targets[0].display().to_string()
        } else {
            format!(
                "{} containers — next: {}",
                unlock_targets.len(),
                unlock_targets[0].display()
            )
        };
        return Some((false, 0, summary));
    }
    if let Some(id) = &ctrl.pending_paused_record_id
        && let Some(store) = ctrl.store.as_ref()
        && let Some(rec) = store.records().iter().find(|r| &r.id == id)
    {
        let verb = if ctrl.unlock_action_mode == UnlockActionMode::Rollback {
            "Rollback"
        } else {
            "Resume"
        };
        return Some((false, 0, format!("{verb}: {}", rec.original_path.display())));
    }
    None
}

pub(crate) fn format_profile_names(ctrl: &AppController) -> ModelRc<SharedString> {
    let mut names = vec![SharedString::from("Custom password")];
    if let Some(store) = ctrl.store.as_ref() {
        for p in store.profiles() {
            names.push(SharedString::from(p.name.as_str()));
        }
    } else {
        for p in &ctrl.presets.profiles {
            names.push(SharedString::from(p.name.as_str()));
        }
    }
    ModelRc::from(Rc::new(VecModel::from(names)))
}

pub(crate) fn refresh_ui(window: &MainWindow, ctrl: &AppController) {
    sync_popup_common(window, ctrl, false);

    let settings = ctrl
        .store
        .as_ref()
        .map(|s| s.settings())
        .unwrap_or(&ctrl.presets.settings);
    let mode_idx = lock_mode_to_index(settings.default_lock_mode);
    window.set_auto_lock_enabled(settings.auto_lock_enabled);
    window.set_default_timeout_text(settings.default_auto_lock_secs.to_string().into());
    window.set_default_lock_mode_index(mode_idx);
    window.set_has_master_password(
        ctrl.store
            .as_ref()
            .is_some_and(vault_db::VaultStore::has_master_password),
    );
    window.set_quick_header_mb_text(settings.quick_header_mb.to_string().into());
    window.set_check_updates_startup(settings.check_updates_on_startup);
    window.set_include_prereleases(settings.include_prereleases);
    window.set_default_delete_protection(settings.default_delete_protection);
    window.set_default_create_recovery(settings.default_create_recovery_key);
    window.set_clear_recent_on_lock(settings.clear_recent_on_lock);
    window.set_lock_on_close(settings.lock_on_close);
    window.set_default_reuse_recovery(settings.default_reuse_recovery_key);

    refresh_lists(window, ctrl);
    sync_popup_item_overrides(window, ctrl);
}

pub(crate) fn refresh_lists(window: &MainWindow, ctrl: &AppController) {
    let Some(store) = ctrl.store.as_ref() else {
        let mut names = vec![SharedString::from("Custom password")];
        for p in &ctrl.presets.profiles {
            names.push(SharedString::from(p.name.as_str()));
        }
        window.set_profile_names(ModelRc::from(Rc::new(VecModel::from(names))));
        return;
    };

    let item_q = window.get_items_search_query().trim().to_ascii_lowercase();
    let profile_q = window
        .get_profiles_search_query()
        .trim()
        .to_ascii_lowercase();

    let default_pid = store.settings().default_profile_id.as_deref();
    let mut profile_names = vec![SharedString::from("Custom password")];
    let mut profile_rows = Vec::new();
    for p in store.profiles() {
        profile_names.push(SharedString::from(p.name.as_str()));
        if !profile_q.is_empty()
            && !p.name.to_ascii_lowercase().contains(&profile_q)
            && !p
                .hint
                .as_deref()
                .is_some_and(|h| h.to_ascii_lowercase().contains(&profile_q))
        {
            continue;
        }
        let cache_label = AppController::profile_secret_label(p);
        let timeout_label = p
            .auto_lock_secs
            .map(format_short_duration)
            .unwrap_or_else(|| "default".to_owned());
        let usage = ctrl.profile_usage_count(&p.id) as i32;
        profile_rows.push(ProfileRow {
            id: p.id.as_str().into(),
            name: p.name.as_str().into(),
            details: format!("auto-lock: {timeout_label}").into(),
            has_secret: cache_label != "prompt",
            mode_label: p.default_mode.label().into(),
            mode_index: lock_mode_to_index(p.default_mode),
            timeout_raw: p
                .auto_lock_secs
                .map(|s| s.to_string())
                .unwrap_or_default()
                .into(),
            hint: p.hint.as_deref().unwrap_or("").into(),
            usage_count: usage,
            secret_source: cache_label.into(),
            is_keyring: cache_label != "prompt",
            is_default: default_pid == Some(p.id.as_str()),
        });
    }
    window.set_profile_names(ModelRc::from(Rc::new(VecModel::from(profile_names))));
    window.set_profiles(ModelRc::from(Rc::new(VecModel::from(profile_rows))));

    let queue_map = crate::relock::queue_timeout_map(&ctrl.db_path);
    let mut locked_count = 0i32;
    let mut unlocked_count = 0i32;
    let mut paused_count = 0i32;
    let mut queued_count = 0i32;
    for r in store.records() {
        match r.state {
            ItemState::Locked => locked_count += 1,
            ItemState::Unlocked => {
                unlocked_count += 1;
                if queue_map.contains_key(&r.id) {
                    queued_count += 1;
                }
            }
            ItemState::Paused => paused_count += 1,
        }
    }

    let mut status_filter = window.get_items_status_filter();
    if (status_filter == 3 && paused_count == 0) || (status_filter == 4 && queued_count == 0) {
        status_filter = 0;
        window.set_items_status_filter(0);
    }

    let mut selected_count = 0i32;
    let mut selected_lock_count = 0i32;
    let mut selected_unlock_count = 0i32;
    let record_rows: Vec<RecordRow> = store
        .records()
        .iter()
        .filter_map(|r| {
            let queued_secs = (r.state == ItemState::Unlocked)
                .then(|| queue_map.get(&r.id).copied())
                .flatten();
            let is_queued = queued_secs.is_some();
            let selected = ctrl.selected_record_ids.contains(&r.id);
            if selected {
                selected_count += 1;
                if r.state == ItemState::Unlocked && r.original_path.exists() {
                    selected_lock_count += 1;
                } else if r.state == ItemState::Locked {
                    selected_unlock_count += 1;
                }
            }
            let matches_filter = match status_filter {
                1 => r.state == ItemState::Locked,
                2 => r.state == ItemState::Unlocked,
                3 => r.state == ItemState::Paused,
                4 => is_queued,
                _ => true,
            };
            if !matches_filter {
                return None;
            }
            let status_owned = if r.state == ItemState::Paused
                && let Some(rp) = &r.resume_path
                && let Ok(summary) = vault_core::inspect_resume(rp)
            {
                format!("Paused ({:.0}%)", summary.percent())
            } else {
                AppController::record_status(r).to_owned()
            };
            let meta = format!(
                "{} · {} · {}",
                r.item_kind.label(),
                r.lock_mode.label(),
                r.vault_path.display()
            );
            if !item_q.is_empty()
                && !r.display_name.to_ascii_lowercase().contains(&item_q)
                && !meta.to_ascii_lowercase().contains(&item_q)
                && !status_owned.to_ascii_lowercase().contains(&item_q)
            {
                return None;
            }
            Some(RecordRow {
                id: r.id.as_str().into(),
                name: r.display_name.as_str().into(),
                meta: meta.into(),
                status: status_owned.into(),
                is_locked: r.state == ItemState::Locked,
                has_recovery: AppController::record_has_recovery_key(&r.id),
                is_paused_row: r.state == ItemState::Paused,
                selected,
                is_queued,
                queued_label: queued_secs
                    .map(|s| format!("Auto {}", format_short_duration(s)))
                    .unwrap_or_default()
                    .into(),
            })
        })
        .collect();
    window.set_locked_count(locked_count);
    window.set_unlocked_count(unlocked_count);
    window.set_paused_count(paused_count);
    window.set_queued_count(queued_count);
    window.set_selected_count(selected_count);
    window.set_selected_lock_count(selected_lock_count);
    window.set_selected_unlock_count(selected_unlock_count);
    window.set_records(ModelRc::from(Rc::new(VecModel::from(record_rows))));
}

pub(crate) fn set_status(window: &MainWindow, timer: &Timer, msg: &str, kind: StatusKind) {
    set_banner(window, timer, msg, kind);
}

pub(crate) fn show_toast(window: &MainWindow, msg: &str, kind: StatusKind, auto_dismiss: bool) {
    let token = bump_status_gen();
    window.set_status_text(msg.into());
    window.set_status_kind(kind.as_str().into());
    window.set_status_nonce(token as i32);
    if !msg.is_empty() && auto_dismiss {
        let delay_ms = kind.default_duration_ms();
        window.set_status_duration_ms(delay_ms as i32);
        let weak = window.as_weak();
        Timer::single_shot(Duration::from_millis(delay_ms), move || {
            if is_status_gen(token)
                && let Some(w) = weak.upgrade()
            {
                w.set_status_text("".into());
            }
        });
    } else {
        window.set_status_duration_ms(0);
    }
}

pub(crate) fn center_window(handle: &slint::Window, screen: Option<(u32, u32)>) {
    let Some((screen_w, screen_h)) = screen else {
        return;
    };
    let size = handle.size();
    let x = screen_w.saturating_sub(size.width) / 2;
    let y = screen_h.saturating_sub(size.height) / 2;
    handle.set_position(PhysicalPosition::new(x as i32, y as i32));
}

pub(crate) fn fit_popup_and_center(window: &MainWindow, screen: Option<(u32, u32)>, view: &str) {
    fit_and_center_popup(window, screen, view);
}

pub(crate) fn resize_and_center(window: &MainWindow, ctrl: &AppController, view: &str) {
    let screen = ctrl.primary_screen_size();
    if view == "dashboard" {
        let weak = window.as_weak();
        Timer::single_shot(Duration::from_millis(20), move || {
            let Some(w) = weak.upgrade() else {
                return;
            };
            let handle = w.window();
            let scale = handle.scale_factor().max(1.0);
            handle.set_size(PhysicalSize::new(
                (860.0 * scale).round() as u32,
                (600.0 * scale).round() as u32,
            ));
            center_window(handle, screen);
        });
        return;
    }
    fit_popup_and_center(window, screen, view);
}

pub(crate) fn lock_mode_from_index(idx: i32) -> LockMode {
    match idx {
        1 => LockMode::QuickHeader,
        2 => LockMode::ShieldAcl,
        _ => LockMode::FullStream,
    }
}

pub(crate) fn lock_mode_to_index(mode: LockMode) -> i32 {
    match mode {
        LockMode::FullStream => 0,
        LockMode::QuickHeader => 1,
        LockMode::ShieldAcl => 2,
    }
}

pub(crate) fn hide_mode_from_index(idx: i32) -> HideMode {
    match idx {
        1 => HideMode::Hidden,
        2 => HideMode::SuperHidden,
        3 => HideMode::Stealth,
        _ => HideMode::None,
    }
}

pub(crate) fn hide_mode_to_index(mode: HideMode) -> i32 {
    match mode {
        HideMode::None => 0,
        HideMode::Hidden => 1,
        HideMode::SuperHidden => 2,
        HideMode::Stealth => 3,
    }
}

pub(crate) fn parse_auto_lock_choice(idx: i32, custom: &str) -> Result<Option<u64>, String> {
    match idx {
        0 => Ok(None),
        1 => Ok(Some(0)),
        2 => Ok(Some(60)),
        3 => Ok(Some(300)),
        4 => Ok(Some(900)),
        _ => {
            let secs = custom
                .trim()
                .parse::<u64>()
                .map_err(|_| "Custom auto-lock must be a positive number of seconds.".to_owned())?;
            if secs == 0 {
                return Err(
                    "Use 'Never (off)' to disable auto-lock, or enter >= 1 second.".to_owned(),
                );
            }
            Ok(Some(secs))
        }
    }
}

pub(crate) fn auto_lock_choice_to_ui(secs: Option<u64>) -> (i32, Option<String>) {
    match secs {
        None => (0, None),
        Some(0) => (1, None),
        Some(60) => (2, None),
        Some(300) => (3, None),
        Some(900) => (4, None),
        Some(custom) => (5, Some(custom.to_string())),
    }
}

pub(crate) fn parse_unlock_auto_lock_choice(
    idx: i32,
    custom: &str,
    allow_keep: bool,
) -> Result<Option<Option<u64>>, String> {
    if allow_keep {
        if idx <= 0 {
            return Ok(None);
        }
        return parse_auto_lock_choice(idx - 1, custom).map(Some);
    }
    parse_auto_lock_choice(idx, custom).map(Some)
}

pub(crate) fn unlock_auto_lock_choice_to_ui(
    consensus: UnlockAutoLockConsensus,
) -> (bool, i32, Option<String>) {
    match consensus {
        UnlockAutoLockConsensus::Mixed => (true, 0, None),
        UnlockAutoLockConsensus::Uniform(secs) => {
            let (idx, custom) = auto_lock_choice_to_ui(secs);
            (false, idx, custom)
        }
    }
}

pub(crate) fn format_short_duration(secs: u64) -> String {
    if secs == 0 {
        "off".to_owned()
    } else if secs >= 3600 && secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs >= 60 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else if secs >= 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}
