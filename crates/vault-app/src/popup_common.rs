use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, ModelRc, PhysicalSize, SharedString, Timer, TimerMode};
use vault_core::ProgressTracker;

use crate::controller::AppController;
use crate::job_types::{LockJob, LockJobOutcome, LockRequest, UnlockActionMode};
use crate::ui::{ActionWindow, MainWindow};
use crate::ui_helpers::{
    auto_lock_choice_to_ui, bump_status_gen, compute_target_summary, format_profile_names,
    format_progress, hide_mode_from_index, hide_mode_to_index, is_status_gen, lock_mode_from_index,
    lock_mode_to_index, parse_auto_lock_choice,
};

pub(crate) struct PopupEnv {
    pub state: Rc<RefCell<AppController>>,
    pub progress: Arc<Mutex<Option<Arc<ProgressTracker>>>>,
    pub status_timer: Rc<Timer>,
}

/// Shared surface implemented by both `MainWindow` and `ActionWindow` so Lock/Unlock logic stays DRY.
pub(crate) trait PopupSurface: ComponentHandle + 'static {
    fn view_mode(&self) -> SharedString;
    fn set_view_mode(&self, v: SharedString);
    fn content_height(&self) -> f32;
    fn recovery_key_output(&self) -> SharedString;
    fn set_recovery_key_output(&self, v: SharedString);
    fn set_has_drive_root(&self, v: bool);
    fn set_non_ntfs_warning(&self, v: bool);
    fn set_remaining_unlock_count(&self, v: i32);
    fn set_multi_select(&self, v: bool);
    fn set_mixed_unlock_count(&self, v: i32);
    fn set_target_summary(&self, v: SharedString);
    fn set_profile_names(&self, v: ModelRc<SharedString>);
    fn set_auto_close_after_action(&self, v: bool);
    fn set_theme_index(&self, v: i32);
    fn get_selected_profile_index(&self) -> i32;
    fn set_selected_profile_index(&self, v: i32);
    fn get_password_input(&self) -> SharedString;
    fn set_password_input(&self, v: SharedString);
    fn set_password_strength(&self, v: i32);
    fn get_lock_mode_index(&self) -> i32;
    fn set_lock_mode_index(&self, v: i32);
    fn get_hide_mode_index(&self) -> i32;
    fn set_hide_mode_index(&self, v: i32);
    fn get_create_recovery(&self) -> bool;
    fn set_create_recovery(&self, v: bool);
    fn get_reuse_recovery_key(&self) -> bool;
    fn set_reuse_recovery_key(&self, v: bool);
    fn get_bundle_multi(&self) -> bool;
    fn get_obfuscate_names(&self) -> bool;
    fn set_obfuscate_names(&self, v: bool);
    fn get_delete_protected(&self) -> bool;
    fn set_delete_protected(&self, v: bool);
    fn get_item_auto_lock_index(&self) -> i32;
    fn set_item_auto_lock_index(&self, v: i32);
    fn get_item_auto_lock_custom(&self) -> SharedString;
    fn set_item_auto_lock_custom(&self, v: SharedString);
    fn set_multi_keys_generated(&self, v: bool);
    fn set_unlock_action_label(&self, v: SharedString);
    fn set_status_text(&self, v: SharedString);
    fn set_is_error(&self, v: bool);
    fn set_is_busy(&self, v: bool);
    fn set_is_paused(&self, v: bool);
    fn set_progress_value(&self, v: f32);
    fn set_progress_label(&self, v: SharedString);
}

macro_rules! impl_popup_surface {
    ($ty:ty) => {
        impl PopupSurface for $ty {
            fn view_mode(&self) -> SharedString {
                self.get_view_mode()
            }
            fn set_view_mode(&self, v: SharedString) {
                self.set_view_mode(v);
            }
            fn content_height(&self) -> f32 {
                self.get_content_height()
            }
            fn recovery_key_output(&self) -> SharedString {
                self.get_recovery_key_output()
            }
            fn set_recovery_key_output(&self, v: SharedString) {
                self.set_recovery_key_output(v);
            }
            fn set_has_drive_root(&self, v: bool) {
                self.set_has_drive_root(v);
            }
            fn set_non_ntfs_warning(&self, v: bool) {
                self.set_non_ntfs_warning(v);
            }
            fn set_remaining_unlock_count(&self, v: i32) {
                self.set_remaining_unlock_count(v);
            }
            fn set_multi_select(&self, v: bool) {
                self.set_multi_select(v);
            }
            fn set_mixed_unlock_count(&self, v: i32) {
                self.set_mixed_unlock_count(v);
            }
            fn set_target_summary(&self, v: SharedString) {
                self.set_target_summary(v);
            }
            fn set_profile_names(&self, v: ModelRc<SharedString>) {
                self.set_profile_names(v);
            }
            fn set_auto_close_after_action(&self, v: bool) {
                self.set_auto_close_after_action(v);
            }
            fn set_theme_index(&self, v: i32) {
                self.set_theme_index(v);
            }
            fn get_selected_profile_index(&self) -> i32 {
                self.get_selected_profile_index()
            }
            fn set_selected_profile_index(&self, v: i32) {
                self.set_selected_profile_index(v);
            }
            fn get_password_input(&self) -> SharedString {
                self.get_password_input()
            }
            fn set_password_input(&self, v: SharedString) {
                self.set_password_input(v);
            }
            fn set_password_strength(&self, v: i32) {
                self.set_password_strength(v);
            }
            fn get_lock_mode_index(&self) -> i32 {
                self.get_lock_mode_index()
            }
            fn set_lock_mode_index(&self, v: i32) {
                self.set_lock_mode_index(v);
            }
            fn get_hide_mode_index(&self) -> i32 {
                self.get_hide_mode_index()
            }
            fn set_hide_mode_index(&self, v: i32) {
                self.set_hide_mode_index(v);
            }
            fn get_create_recovery(&self) -> bool {
                self.get_create_recovery()
            }
            fn set_create_recovery(&self, v: bool) {
                self.set_create_recovery(v);
            }
            fn get_reuse_recovery_key(&self) -> bool {
                self.get_reuse_recovery_key()
            }
            fn set_reuse_recovery_key(&self, v: bool) {
                self.set_reuse_recovery_key(v);
            }
            fn get_bundle_multi(&self) -> bool {
                self.get_bundle_multi()
            }
            fn get_obfuscate_names(&self) -> bool {
                self.get_obfuscate_names()
            }
            fn set_obfuscate_names(&self, v: bool) {
                self.set_obfuscate_names(v);
            }
            fn get_delete_protected(&self) -> bool {
                self.get_delete_protected()
            }
            fn set_delete_protected(&self, v: bool) {
                self.set_delete_protected(v);
            }
            fn get_item_auto_lock_index(&self) -> i32 {
                self.get_item_auto_lock_index()
            }
            fn set_item_auto_lock_index(&self, v: i32) {
                self.set_item_auto_lock_index(v);
            }
            fn get_item_auto_lock_custom(&self) -> SharedString {
                self.get_item_auto_lock_custom()
            }
            fn set_item_auto_lock_custom(&self, v: SharedString) {
                self.set_item_auto_lock_custom(v);
            }
            fn set_multi_keys_generated(&self, v: bool) {
                self.set_multi_keys_generated(v);
            }
            fn set_unlock_action_label(&self, v: SharedString) {
                self.set_unlock_action_label(v);
            }
            fn set_status_text(&self, v: SharedString) {
                self.set_status_text(v);
            }
            fn set_is_error(&self, v: bool) {
                self.set_is_error(v);
            }
            fn set_is_busy(&self, v: bool) {
                self.set_is_busy(v);
            }
            fn set_is_paused(&self, v: bool) {
                self.set_is_paused(v);
            }
            fn set_progress_value(&self, v: f32) {
                self.set_progress_value(v);
            }
            fn set_progress_label(&self, v: SharedString) {
                self.set_progress_label(v);
            }
        }
    };
}

impl_popup_surface!(MainWindow);
impl_popup_surface!(ActionWindow);

pub(crate) fn set_banner<W: PopupSurface>(win: &W, timer: &Timer, msg: &str, is_error: bool) {
    let token = bump_status_gen();
    timer.stop();
    win.set_status_text(msg.into());
    win.set_is_error(is_error);
    if !msg.is_empty() {
        let weak = win.as_weak();
        let delay = Duration::from_secs(if is_error { 9 } else { 5 });
        timer.start(TimerMode::SingleShot, delay, move || {
            if is_status_gen(token)
                && let Some(w) = weak.upgrade()
            {
                w.set_status_text("".into());
            }
        });
    }
}

pub(crate) fn fit_and_center_popup<W: PopupSurface>(
    win: &W,
    screen: Option<(u32, u32)>,
    view: &str,
) {
    let logical_w = if view == "lock" { 540.0 } else { 480.0 };
    let weak = win.as_weak();
    Timer::single_shot(Duration::from_millis(35), move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let handle = w.window();
        let scale = handle.scale_factor().max(1.0);
        // Never pass height = 1 to set_size; read the exact Slint layout height directly.
        let logical_h = w.content_height().max(180.0);
        let tw = (logical_w * scale).round() as u32;
        let th = (logical_h * scale).round() as u32;
        handle.set_size(PhysicalSize::new(tw, th));
        // Compute position from the new `(tw, th)` directly because `handle.size()` can lag a frame on Windows.
        if let Some((sw, sh)) = screen {
            let usable_h = sh.saturating_sub((52.0 * scale).round() as u32);
            let frame_h = 0u32;
            let total_h = th.saturating_add(frame_h);
            let x = sw.saturating_sub(tw) / 2;
            let y = usable_h.saturating_sub(total_h) / 2;
            handle.set_position(slint::PhysicalPosition::new(x as i32, y as i32));
        }
    });
}

pub(crate) fn apply_auto_lock<W: PopupSurface>(win: &W, secs: Option<u64>) {
    let (idx, custom) = auto_lock_choice_to_ui(secs);
    win.set_item_auto_lock_index(idx);
    if let Some(c) = custom {
        win.set_item_auto_lock_custom(c.into());
    }
}

pub(crate) fn read_auto_lock<W: PopupSurface>(win: &W) -> Result<Option<u64>, String> {
    parse_auto_lock_choice(
        win.get_item_auto_lock_index(),
        win.get_item_auto_lock_custom().as_str(),
    )
}

pub(crate) fn prepare_lock_job_from_ui<W: PopupSurface>(
    win: &W,
    ctrl: &AppController,
) -> Result<LockJob, String> {
    let auto_lock_secs = read_auto_lock(win)?;
    let pw = win.get_password_input();
    let req = LockRequest {
        typed_password: pw.as_str(),
        profile_index: win.get_selected_profile_index().max(0) as usize,
        mode: lock_mode_from_index(win.get_lock_mode_index()),
        create_recovery: win.get_create_recovery(),
        bundle_multi: win.get_bundle_multi(),
        hide_mode: hide_mode_from_index(win.get_hide_mode_index()),
        obfuscate_name: win.get_obfuscate_names(),
        auto_lock_secs,
        delete_protected: win.get_delete_protected(),
        reuse_recovery_key: win.get_reuse_recovery_key(),
    };
    ctrl.prepare_lock_job(&req)
}

pub(crate) struct LockUiOutcome {
    pub is_paused: bool,
    pub show_recovery: bool,
}

pub(crate) fn apply_lock_outcome<W: PopupSurface>(
    win: &W,
    ctrl: &mut AppController,
    timer: &Timer,
    done: LockJobOutcome,
) -> LockUiOutcome {
    win.set_password_input("".into());
    win.set_password_strength(0);
    let multi_keys = done.new_records.len() > 1 && done.recovery_key.is_some();
    if let Some(key) = &done.recovery_key {
        win.set_recovery_key_output(key.as_str().into());
        win.set_multi_keys_generated(multi_keys);
    }
    let msg = done.message.clone();
    let is_err = !done.failed_notes.is_empty();
    let is_paused = done.is_paused;
    let show_recovery = done.recovery_key.is_some() && done.recovery_key_changed;
    let first_vault = done.first_vault_path.clone();
    ctrl.commit_lock_outcome(done);
    if let Some(vp) = first_vault {
        ctrl.set_unlock_targets(vec![vp]);
    }
    set_banner(win, timer, &msg, is_err);
    LockUiOutcome {
        is_paused,
        show_recovery,
    }
}

pub(crate) fn sync_popup_common<W: PopupSurface>(
    win: &W,
    ctrl: &AppController,
    set_profiles: bool,
) {
    let unlock_targets = ctrl.unlock_targets();
    win.set_has_drive_root(ctrl.has_drive_in_pending_lock());
    win.set_non_ntfs_warning(ctrl.is_pending_lock_non_ntfs());
    win.set_remaining_unlock_count(unlock_targets.len() as i32);
    if let Some((multi, mixed, summary)) = compute_target_summary(ctrl) {
        if !ctrl.pending_lock_paths.is_empty() {
            win.set_multi_select(multi);
        }
        win.set_mixed_unlock_count(mixed);
        win.set_target_summary(summary.into());
    }

    let settings = ctrl
        .store
        .as_ref()
        .map(|s| s.settings())
        .unwrap_or(&ctrl.presets.settings);
    if set_profiles {
        win.set_profile_names(format_profile_names(ctrl));
    }
    win.set_auto_close_after_action(settings.auto_close_after_action);
    win.set_theme_index(i32::from(settings.theme_index.min(7)));

    let preserve = win.view_mode() == "lock" && !win.recovery_key_output().is_empty();
    if preserve {
        return;
    }

    win.set_lock_mode_index(lock_mode_to_index(settings.default_lock_mode));
    win.set_hide_mode_index(hide_mode_to_index(settings.default_hide_mode));
    win.set_create_recovery(settings.default_create_recovery_key);
    win.set_reuse_recovery_key(settings.default_reuse_recovery_key);
    win.set_obfuscate_names(settings.obfuscate_vault_names);
    win.set_delete_protected(settings.default_delete_protection);
}

pub(crate) fn sync_popup_item_overrides<W: PopupSurface>(win: &W, ctrl: &AppController) {
    if win.view_mode() == "lock" && !win.recovery_key_output().is_empty() {
        return;
    }
    if !ctrl.pending_lock_paths.is_empty() {
        if let Some(defaults) = ctrl.preferred_lock_defaults() {
            win.set_selected_profile_index(defaults.profile_index.unwrap_or(0) as i32);
            win.set_lock_mode_index(lock_mode_to_index(defaults.mode));
            win.set_hide_mode_index(hide_mode_to_index(defaults.hide_mode));
            win.set_obfuscate_names(defaults.obfuscate_name);
            win.set_create_recovery(defaults.create_recovery);
            win.set_reuse_recovery_key(defaults.reuse_recovery_key);
            win.set_delete_protected(defaults.delete_protected);
            apply_auto_lock(win, defaults.auto_lock_secs);
        } else {
            win.set_selected_profile_index(0);
            apply_auto_lock(win, None);
        }
    } else if !ctrl.unlock_targets().is_empty() {
        apply_auto_lock(win, ctrl.preferred_unlock_auto_lock());
    }
}

pub(crate) fn cancel_active_job(slot: &Arc<Mutex<Option<Arc<ProgressTracker>>>>) {
    if let Ok(guard) = slot.lock()
        && let Some(t) = guard.as_ref()
    {
        t.cancel();
    }
}

pub(crate) fn toggle_active_pause<W: PopupSurface>(
    win: &W,
    slot: &Arc<Mutex<Option<Arc<ProgressTracker>>>>,
) {
    if let Ok(guard) = slot.lock()
        && let Some(t) = guard.as_ref()
    {
        let next = !t.is_paused();
        t.set_paused(next);
        win.set_is_paused(next);
    }
}

pub(crate) fn request_active_save_pause<W: PopupSurface>(
    win: &W,
    slot: &Arc<Mutex<Option<Arc<ProgressTracker>>>>,
) {
    if let Ok(guard) = slot.lock()
        && let Some(t) = guard.as_ref()
    {
        t.request_save_pause();
        win.set_is_paused(false);
        win.set_progress_label("Saving resume checkpoint...".into());
    }
}

pub(crate) fn switch_to_unlock_state<W: PopupSurface>(
    win: &W,
    state: &Rc<RefCell<AppController>>,
    timer: &Timer,
) -> bool {
    let targets = state.borrow().unlock_targets();
    if targets.is_empty() {
        set_banner(win, timer, "No container path available to unlock.", true);
        return false;
    }
    {
        let mut ctrl = state.borrow_mut();
        ctrl.set_unlock_targets(targets);
        ctrl.pending_lock_paths.clear();
        ctrl.unlock_action_mode = UnlockActionMode::Unlock;
        ctrl.pending_paused_record_id = None;
    }
    win.set_unlock_action_label("Unlock Now".into());
    win.set_recovery_key_output("".into());
    win.set_multi_keys_generated(false);
    win.set_password_input("".into());
    win.set_view_mode("unlock".into());
    set_banner(win, timer, "", false);
    true
}

pub(crate) fn skip_unlock_item_state<W: PopupSurface>(
    win: &W,
    state: &Rc<RefCell<AppController>>,
    timer: &Timer,
) -> bool {
    let remaining = state.borrow_mut().skip_first_unlock_target();
    if remaining.is_empty() {
        let _ = win.hide();
        return false;
    }
    win.set_password_input("".into());
    set_banner(win, timer, "Skipped item.", false);
    true
}

pub(crate) fn spawn_surface_job<W, T, F, C>(
    win: &W,
    env: &PopupEnv,
    tracker: Arc<ProgressTracker>,
    initial_label: &str,
    worker: F,
    on_done: C,
) where
    W: PopupSurface,
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
    C: FnOnce(&W, &Rc<RefCell<AppController>>, &Timer, Result<T, String>) + 'static,
{
    if let Ok(mut slot) = env.progress.lock() {
        *slot = Some(Arc::clone(&tracker));
    }
    win.set_is_busy(true);
    win.set_is_paused(false);
    win.set_progress_value(0.0);
    win.set_progress_label(initial_label.into());
    set_banner(win, &env.status_timer, "", false);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(worker());
    });

    let poll_timer = Rc::new(Timer::default());
    let poll_ref = Rc::clone(&poll_timer);
    let weak_poll = win.as_weak();
    let st_done = Rc::clone(&env.state);
    let t_done = Rc::clone(&env.status_timer);
    let prog_done = Arc::clone(&env.progress);
    let mut on_done = Some(on_done);

    poll_timer.start(TimerMode::Repeated, Duration::from_millis(80), move || {
        if let Some(w) = weak_poll.upgrade()
            && let Some((ratio, label)) = format_progress(&tracker)
        {
            w.set_progress_value(ratio);
            w.set_progress_label(label.into());
        }
        let Ok(outcome) = rx.try_recv() else {
            return;
        };
        poll_ref.stop();
        if let Ok(mut slot) = prog_done.lock() {
            *slot = None;
        }
        let Some(w) = weak_poll.upgrade() else {
            return;
        };
        w.set_is_busy(false);
        w.set_is_paused(false);
        w.set_progress_value(0.0);
        w.set_progress_label("".into());
        if let Some(cb) = on_done.take() {
            cb(&w, &st_done, &t_done, outcome);
        }
    });
}

/// Returns a 0..=4 strength score for UI feedback without logging or storing the password.
pub(crate) fn estimate_password_strength(pw: &str) -> i32 {
    if pw.is_empty() {
        return 0;
    }
    let len = pw.chars().count();
    let has_lower = pw.chars().any(char::is_lowercase);
    let has_upper = pw.chars().any(char::is_uppercase);
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_symbol = pw.chars().any(|c| !c.is_alphanumeric());
    let classes = [has_lower, has_upper, has_digit, has_symbol]
        .into_iter()
        .filter(|&b| b)
        .count();

    let mut score = 0i32;
    if len >= 6 {
        score += 1;
    }
    if len >= 10 {
        score += 1;
    }
    if len >= 14 && classes >= 2 {
        score += 1;
    }
    if classes >= 3 && len >= 8 {
        score += 1;
    }
    score.clamp(1, 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_password_strength_ranges() {
        assert_eq!(estimate_password_strength(""), 0);
        assert_eq!(estimate_password_strength("abc"), 1);
        assert_eq!(estimate_password_strength("password"), 1);
        assert_eq!(estimate_password_strength("Password1"), 2);
        assert_eq!(estimate_password_strength("CorrectHorse9!"), 4);
    }
}
