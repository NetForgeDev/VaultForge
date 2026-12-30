use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{
    ComponentHandle, ModelRc, PhysicalPosition, PhysicalSize, SharedString, Timer, TimerMode,
    VecModel,
};
use vault_core::{LockMode, ProgressTracker};
use vault_db::{HideMode, ItemState};

use crate::app_state::{AppController, UnlockActionMode};
use crate::ui::{ActionWindow, MainWindow, ProfileRow, RecordRow};
use crate::updater;

static STATUS_GEN: AtomicU64 = AtomicU64::new(0);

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

pub(crate) fn open_lock_view(
    window: &MainWindow,
    state: &Rc<RefCell<AppController>>,
    timer: &Timer,
    paths: Vec<PathBuf>,
) {
    {
        let mut ctrl = state.borrow_mut();
        ctrl.pending_lock_paths = paths;
        ctrl.set_unlock_targets(Vec::new());
    }
    window.set_recovery_key_output("".into());
    window.set_password_input("".into());
    window.set_view_mode("lock".into());
    set_status(window, timer, "", false);
    refresh_ui(window, &state.borrow());
    resize_and_center(window, &state.borrow(), "lock");
    focus_password_soon(window);
}

pub(crate) fn open_unlock_view(
    window: &MainWindow,
    state: &Rc<RefCell<AppController>>,
    timer: &Timer,
    path: PathBuf,
) {
    state.borrow_mut().set_unlock_targets(vec![path]);
    state.borrow_mut().pending_lock_paths.clear();
    state.borrow_mut().unlock_action_mode = UnlockActionMode::Unlock;
    state.borrow_mut().pending_paused_record_id = None;
    window.set_unlock_action_label("Unlock Now".into());
    window.set_recovery_key_output("".into());
    window.set_password_input("".into());
    window.set_view_mode("unlock".into());
    set_status(window, timer, "", false);
    refresh_ui(window, &state.borrow());
    resize_and_center(window, &state.borrow(), "unlock");
    focus_password_soon(window);
}

pub(crate) fn spawn_job_with_progress<T, W, C>(
    window: &MainWindow,
    ctx: &UiContext,
    tracker: Arc<ProgressTracker>,
    initial_label: &str,
    worker: W,
    on_done: C,
) where
    T: Send + 'static,
    W: FnOnce() -> Result<T, String> + Send + 'static,
    C: FnOnce(&MainWindow, &Rc<RefCell<AppController>>, &Timer, Result<T, String>) + 'static,
{
    if let Ok(mut slot) = ctx.active_progress.lock() {
        *slot = Some(Arc::clone(&tracker));
    }

    window.set_is_busy(true);
    window.set_is_paused(false);
    window.set_progress_value(0.0);
    window.set_progress_label(initial_label.into());
    set_status(window, &ctx.status_timer, "", false);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(worker());
    });

    let poll_timer = Rc::new(Timer::default());
    let poll_ref = Rc::clone(&poll_timer);
    let weak_poll = window.as_weak();
    let st_done = Rc::clone(&ctx.state);
    let timer_done = Rc::clone(&ctx.status_timer);
    let prog_done = Arc::clone(&ctx.active_progress);
    let mut on_done = Some(on_done);

    poll_timer.start(TimerMode::Repeated, Duration::from_millis(80), move || {
        if let Some(win) = weak_poll.upgrade() {
            update_progress_ui(&win, &tracker);
        }
        let Ok(outcome) = rx.try_recv() else {
            return;
        };
        poll_ref.stop();
        if let Ok(mut slot) = prog_done.lock() {
            *slot = None;
        }
        let Some(win) = weak_poll.upgrade() else {
            return;
        };
        win.set_is_busy(false);
        win.set_is_paused(false);
        win.set_progress_value(0.0);
        win.set_progress_label("".into());
        if let Some(cb) = on_done.take() {
            cb(&win, &st_done, &timer_done, outcome);
        }
        refresh_ui(&win, &st_done.borrow());
        // Fit popup back to exact content height after VfProgressBar unmounts (e.g. wrong password).
        let view = win.get_view_mode();
        if view != "dashboard" {
            let screen = st_done.borrow().primary_screen_size();
            fit_popup_and_center(&win, screen, view.as_str());
        }
    });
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

pub(crate) fn update_progress_ui(window: &MainWindow, tracker: &ProgressTracker) {
    if let Some((ratio, label)) = format_progress(tracker) {
        window.set_progress_value(ratio);
        window.set_progress_label(label.into());
    }
}

pub(crate) fn compute_target_summary(ctrl: &AppController) -> Option<(bool, i32, String)> {
    let unlock_targets = ctrl.unlock_targets();
    if !ctrl.pending_lock_paths.is_empty() {
        let count = ctrl.pending_lock_paths.len();
        let summary = if !unlock_targets.is_empty() {
            format!("{count} unlocked · {} locked", unlock_targets.len())
        } else if count == 1 {
            format!("Target: {}", ctrl.pending_lock_paths[0].display())
        } else {
            format!("{count} items selected")
        };
        return Some((count > 1, unlock_targets.len() as i32, summary));
    }
    if !unlock_targets.is_empty() {
        let summary = if unlock_targets.len() == 1 {
            format!("Container: {}", unlock_targets[0].display())
        } else {
            format!(
                "{} containers selected — next: {}",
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
    let unlock_targets = ctrl.unlock_targets();
    window.set_has_drive_root(ctrl.has_drive_in_pending_lock());
    window.set_non_ntfs_warning(ctrl.is_pending_lock_non_ntfs());
    window.set_remaining_unlock_count(unlock_targets.len() as i32);
    if let Some((multi, mixed, summary)) = compute_target_summary(ctrl) {
        if !ctrl.pending_lock_paths.is_empty() {
            window.set_multi_select(multi);
        }
        window.set_mixed_unlock_count(mixed);
        window.set_target_summary(summary.into());
    }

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
    window.set_hide_mode_index(hide_mode_to_index(settings.default_hide_mode));
    window.set_quick_header_mb_text(settings.quick_header_mb.to_string().into());
    window.set_check_updates_startup(settings.check_updates_on_startup);
    window.set_auto_close_after_action(settings.auto_close_after_action);
    window.set_default_delete_protection(settings.default_delete_protection);
    window.set_default_create_recovery(settings.default_create_recovery_key);
    window.set_clear_recent_on_lock(settings.clear_recent_on_lock);
    window.set_lock_on_close(settings.lock_on_close);
    window.set_theme_index(i32::from(settings.theme_index.min(3)));
    window.set_default_reuse_recovery(settings.default_reuse_recovery_key);

    // Keep the user's chosen Lock options visible while showing Recovery Key / Switch to Unlock.
    let preserve_lock_form =
        window.get_view_mode() == "lock" && !window.get_recovery_key_output().is_empty();
    if !preserve_lock_form {
        window.set_lock_mode_index(mode_idx);
        window.set_create_recovery(settings.default_create_recovery_key);
        window.set_reuse_recovery_key(settings.default_reuse_recovery_key);
        window.set_obfuscate_names(settings.obfuscate_vault_names);
        window.set_delete_protected(settings.default_delete_protection);
    }

    refresh_lists(window, ctrl);

    if preserve_lock_form {
        return;
    }

    if !ctrl.pending_lock_paths.is_empty() {
        if let Some(defaults) = ctrl.preferred_lock_defaults() {
            window.set_selected_profile_index(defaults.profile_index.unwrap_or(0) as i32);
            window.set_lock_mode_index(lock_mode_to_index(defaults.mode));
            window.set_hide_mode_index(hide_mode_to_index(defaults.hide_mode));
            window.set_obfuscate_names(defaults.obfuscate_name);
            window.set_create_recovery(defaults.create_recovery);
            window.set_reuse_recovery_key(defaults.reuse_recovery_key);
            window.set_delete_protected(defaults.delete_protected);
            apply_auto_lock_to_ui(window, defaults.auto_lock_secs);
        } else {
            window.set_selected_profile_index(0);
            apply_auto_lock_to_ui(window, None);
        }
    } else if !ctrl.unlock_targets().is_empty() {
        apply_auto_lock_to_ui(window, ctrl.preferred_unlock_auto_lock());
    }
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
            .map(|s| format!("{s}s"))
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
        });
    }
    window.set_profile_names(ModelRc::from(Rc::new(VecModel::from(profile_names))));
    window.set_profiles(ModelRc::from(Rc::new(VecModel::from(profile_rows))));

    let mut locked_count = 0i32;
    let mut unlocked_count = 0i32;
    let mut paused_count = 0i32;
    let mut selected_count = 0i32;
    let mut selected_lock_count = 0i32;
    let mut selected_unlock_count = 0i32;
    let record_rows: Vec<RecordRow> = store
        .records()
        .iter()
        .filter_map(|r| {
            match r.state {
                ItemState::Locked => locked_count += 1,
                ItemState::Unlocked => unlocked_count += 1,
                ItemState::Paused => paused_count += 1,
            }
            let selected = ctrl.selected_record_ids.contains(&r.id);
            if selected {
                selected_count += 1;
                if r.state == ItemState::Unlocked && r.original_path.exists() {
                    selected_lock_count += 1;
                } else if r.state == ItemState::Locked {
                    selected_unlock_count += 1;
                }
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
            })
        })
        .collect();
    window.set_locked_count(locked_count);
    window.set_unlocked_count(unlocked_count);
    window.set_paused_count(paused_count);
    window.set_selected_count(selected_count);
    window.set_selected_lock_count(selected_lock_count);
    window.set_selected_unlock_count(selected_unlock_count);
    window.set_records(ModelRc::from(Rc::new(VecModel::from(record_rows))));
}

pub(crate) fn set_status(window: &MainWindow, timer: &Timer, msg: &str, is_error: bool) {
    let token = bump_status_gen();
    timer.stop();
    window.set_status_text(msg.into());
    window.set_is_error(is_error);

    if !msg.is_empty() {
        let weak = window.as_weak();
        let delay = Duration::from_secs(if is_error { 9 } else { 5 });
        timer.start(TimerMode::SingleShot, delay, move || {
            if STATUS_GEN.load(Ordering::Relaxed) == token
                && let Some(w) = weak.upgrade()
            {
                w.set_status_text("".into());
            }
        });
    }
}

pub(crate) fn auto_clear_toast(weak: slint::Weak<MainWindow>, is_error: bool) {
    let token = bump_status_gen();
    let delay = Duration::from_secs(if is_error { 9 } else { 5 });
    Timer::single_shot(delay, move || {
        if STATUS_GEN.load(Ordering::Relaxed) == token
            && let Some(w) = weak.upgrade()
        {
            w.set_status_text("".into());
        }
    });
}

pub(crate) fn focus_password_soon(window: &MainWindow) {
    let weak = window.as_weak();
    Timer::single_shot(Duration::from_millis(40), move || {
        if let Some(w) = weak.upgrade() {
            w.invoke_focus_password();
        }
    });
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
    let logical_w = if view == "lock" { 540.0 } else { 500.0 };
    let weak = window.as_weak();
    Timer::single_shot(Duration::from_millis(25), move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let handle = w.window();
        let scale = handle.scale_factor().max(1.0);
        // Never pass height = 1 to set_size; read the exact Slint layout height directly.
        let logical_h = w.get_content_height().max(180.0);
        let target_w = (logical_w * scale).round() as u32;
        let target_h = (logical_h * scale).round() as u32;
        handle.set_size(PhysicalSize::new(target_w, target_h));
        center_window(handle, screen);
    });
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
                (780.0 * scale).round() as u32,
                (580.0 * scale).round() as u32,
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

pub(crate) fn auto_lock_from_ui(window: &MainWindow) -> Result<Option<u64>, String> {
    parse_auto_lock_choice(
        window.get_item_auto_lock_index(),
        window.get_item_auto_lock_custom().as_str(),
    )
}

pub(crate) fn apply_auto_lock_to_ui(window: &MainWindow, secs: Option<u64>) {
    let (idx, custom) = auto_lock_choice_to_ui(secs);
    window.set_item_auto_lock_index(idx);
    if let Some(c) = custom {
        window.set_item_auto_lock_custom(c.into());
    }
}
