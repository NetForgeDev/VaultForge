use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, ModelRc, PhysicalSize, SharedString, Timer, TimerMode};
use vault_core::ProgressTracker;

use crate::controller::AppController;
use crate::job_types::{
    LockJob, LockJobOutcome, LockRequest, UnlockActionMode, UnlockBatchOutcome,
};
use crate::jobs::{
    execute_lock_job, execute_resume_job, execute_rollback_job, execute_unlock_batch,
};
use crate::ui::{ActionWindow, MainWindow};
use crate::ui_helpers::{
    StatusKind, auto_lock_choice_to_ui, bump_status_gen, compute_target_summary,
    format_profile_names, format_progress, hide_mode_from_index, hide_mode_to_index, is_status_gen,
    lock_mode_from_index, lock_mode_to_index, parse_auto_lock_choice,
    parse_unlock_auto_lock_choice, unlock_auto_lock_choice_to_ui,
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
    fn set_lock_group_label(&self, v: SharedString);
    fn set_remaining_lock_groups(&self, v: i32);
    fn set_can_merge_lock_groups(&self, v: bool);
    fn set_merge_lock_count(&self, v: i32);
    fn set_waiting_next_lock(&self, v: bool);
    fn set_lock_stage_done(&self, v: bool);
    fn set_target_summary(&self, v: SharedString);
    fn set_profile_names(&self, v: ModelRc<SharedString>);
    fn set_auto_close_after_action(&self, v: bool);
    fn set_theme_index(&self, v: i32);
    fn get_selected_profile_index(&self) -> i32;
    fn set_selected_profile_index(&self, v: i32);
    fn get_password_input(&self) -> SharedString;
    fn set_password_input(&self, v: SharedString);
    fn get_hint_input(&self) -> SharedString;
    fn set_hint_input(&self, v: SharedString);
    fn set_hint_open(&self, v: bool);
    fn get_password_hint(&self) -> SharedString;
    fn set_password_hint(&self, v: SharedString);
    fn set_hint_revealed(&self, v: bool);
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
    fn get_unlock_allow_keep_auto_lock(&self) -> bool;
    fn set_unlock_allow_keep_auto_lock(&self, v: bool);
    fn get_item_auto_lock_custom(&self) -> SharedString;
    fn set_item_auto_lock_custom(&self, v: SharedString);
    fn set_multi_keys_generated(&self, v: bool);
    fn set_unlock_action_label(&self, v: SharedString);
    fn set_status_text(&self, v: SharedString);
    fn set_status_kind(&self, v: SharedString);
    fn set_status_duration_ms(&self, v: i32);
    fn set_status_nonce(&self, v: i32);
    fn set_is_busy(&self, v: bool);
    fn set_is_paused(&self, v: bool);
    fn set_progress_value(&self, v: f32);
    fn set_progress_label(&self, v: SharedString);
    fn get_unlock_with_recovery(&self) -> bool;
    fn invoke_focus_password(&self);
    fn on_dismiss_status(&self, f: impl Fn() + 'static);
    fn on_cancel_operation(&self, f: impl Fn() + 'static);
    fn on_toggle_pause(&self, f: impl Fn() + 'static);
    fn on_save_and_pause(&self, f: impl Fn() + 'static);
    fn on_copied_recovery_key(&self, f: impl Fn() + 'static);
    fn on_layout_changed(&self, f: impl Fn() + 'static);
    fn on_password_edited(&self, f: impl Fn(SharedString) + 'static);
    fn on_profile_changed(&self, f: impl Fn(i32) + 'static);
    fn on_switch_to_unlock(&self, f: impl Fn() + 'static);
    fn on_skip_unlock_item(&self, f: impl Fn() + 'static);
    fn on_skip_lock_group(&self, f: impl Fn() + 'static);
    fn on_next_lock_group(&self, f: impl Fn() + 'static);
    fn on_combine_lock_groups(&self, f: impl Fn() + 'static);
    fn on_submit_lock(&self, f: impl Fn() + 'static);
    fn on_submit_unlock(&self, f: impl Fn() + 'static);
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
            fn set_lock_group_label(&self, v: SharedString) {
                self.set_lock_group_label(v);
            }
            fn set_remaining_lock_groups(&self, v: i32) {
                self.set_remaining_lock_groups(v);
            }
            fn set_can_merge_lock_groups(&self, v: bool) {
                self.set_can_merge_lock_groups(v);
            }
            fn set_merge_lock_count(&self, v: i32) {
                self.set_merge_lock_count(v);
            }
            fn set_waiting_next_lock(&self, v: bool) {
                self.set_waiting_next_lock(v);
            }
            fn set_lock_stage_done(&self, v: bool) {
                self.set_lock_stage_done(v);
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
            fn get_hint_input(&self) -> SharedString {
                self.get_hint_input()
            }
            fn set_hint_input(&self, v: SharedString) {
                self.set_hint_input(v);
            }
            fn set_hint_open(&self, v: bool) {
                self.set_hint_open(v);
            }
            fn get_password_hint(&self) -> SharedString {
                self.get_password_hint()
            }
            fn set_password_hint(&self, v: SharedString) {
                self.set_password_hint(v);
            }
            fn set_hint_revealed(&self, v: bool) {
                self.set_hint_revealed(v);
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
            fn get_unlock_allow_keep_auto_lock(&self) -> bool {
                self.get_unlock_allow_keep_auto_lock()
            }
            fn set_unlock_allow_keep_auto_lock(&self, v: bool) {
                self.set_unlock_allow_keep_auto_lock(v);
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
            fn set_status_kind(&self, v: SharedString) {
                self.set_status_kind(v);
            }
            fn set_status_duration_ms(&self, v: i32) {
                self.set_status_duration_ms(v);
            }
            fn set_status_nonce(&self, v: i32) {
                self.set_status_nonce(v);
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
            fn get_unlock_with_recovery(&self) -> bool {
                self.get_unlock_with_recovery()
            }
            fn invoke_focus_password(&self) {
                self.invoke_focus_password();
            }
            fn on_dismiss_status(&self, f: impl Fn() + 'static) {
                self.on_dismiss_status(f);
            }
            fn on_cancel_operation(&self, f: impl Fn() + 'static) {
                self.on_cancel_operation(f);
            }
            fn on_toggle_pause(&self, f: impl Fn() + 'static) {
                self.on_toggle_pause(f);
            }
            fn on_save_and_pause(&self, f: impl Fn() + 'static) {
                self.on_save_and_pause(f);
            }
            fn on_copied_recovery_key(&self, f: impl Fn() + 'static) {
                self.on_copied_recovery_key(f);
            }
            fn on_layout_changed(&self, f: impl Fn() + 'static) {
                self.on_layout_changed(f);
            }
            fn on_password_edited(&self, f: impl Fn(SharedString) + 'static) {
                self.on_password_edited(f);
            }
            fn on_profile_changed(&self, f: impl Fn(i32) + 'static) {
                self.on_profile_changed(f);
            }
            fn on_switch_to_unlock(&self, f: impl Fn() + 'static) {
                self.on_switch_to_unlock(f);
            }
            fn on_skip_unlock_item(&self, f: impl Fn() + 'static) {
                self.on_skip_unlock_item(f);
            }
            fn on_skip_lock_group(&self, f: impl Fn() + 'static) {
                self.on_skip_lock_group(f);
            }
            fn on_next_lock_group(&self, f: impl Fn() + 'static) {
                self.on_next_lock_group(f);
            }
            fn on_combine_lock_groups(&self, f: impl Fn() + 'static) {
                self.on_combine_lock_groups(f);
            }
            fn on_submit_lock(&self, f: impl Fn() + 'static) {
                self.on_submit_lock(f);
            }
            fn on_submit_unlock(&self, f: impl Fn() + 'static) {
                self.on_submit_unlock(f);
            }
        }
    };
}

impl_popup_surface!(MainWindow);
impl_popup_surface!(ActionWindow);

pub(crate) fn set_banner<W: PopupSurface>(win: &W, timer: &Timer, msg: &str, kind: StatusKind) {
    set_banner_ex(win, timer, msg, kind, true);
}

pub(crate) fn set_banner_ex<W: PopupSurface>(
    win: &W,
    timer: &Timer,
    msg: &str,
    kind: StatusKind,
    auto_dismiss: bool,
) {
    let token = bump_status_gen();
    timer.stop();
    win.set_status_text(msg.into());
    win.set_status_kind(kind.as_str().into());
    win.set_status_nonce(token as i32);
    if !msg.is_empty() && auto_dismiss {
        let delay_ms = kind.default_duration_ms();
        win.set_status_duration_ms(delay_ms as i32);
        let weak = win.as_weak();
        timer.start(
            TimerMode::SingleShot,
            Duration::from_millis(delay_ms),
            move || {
                if is_status_gen(token)
                    && let Some(w) = weak.upgrade()
                {
                    w.set_status_text("".into());
                }
            },
        );
    } else {
        win.set_status_duration_ms(0);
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

pub(crate) fn read_unlock_auto_lock<W: PopupSurface>(
    win: &W,
) -> Result<Option<Option<u64>>, String> {
    parse_unlock_auto_lock_choice(
        win.get_item_auto_lock_index(),
        win.get_item_auto_lock_custom().as_str(),
        win.get_unlock_allow_keep_auto_lock(),
    )
}

pub(crate) fn prepare_lock_job_from_ui<W: PopupSurface>(
    win: &W,
    ctrl: &AppController,
) -> Result<LockJob, String> {
    let auto_lock_secs = read_auto_lock(win)?;
    let pw = win.get_password_input();
    let hint = win.get_hint_input();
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
        password_hint: Some(hint.as_str()),
    };
    ctrl.prepare_lock_job(&req)
}

pub(crate) struct LockUiOutcome {
    pub is_paused: bool,
    pub show_recovery: bool,
    pub has_failures: bool,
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
    let msg = done.message.clone();
    let has_failures = !done.failed_notes.is_empty();
    let kind = if has_failures {
        if done.new_records.is_empty() {
            StatusKind::Error
        } else {
            StatusKind::Warning
        }
    } else if done.is_paused {
        StatusKind::Info
    } else {
        StatusKind::Success
    };
    let is_paused = done.is_paused;
    let show_recovery = done.recovery_key.is_some() && done.recovery_key_changed;
    let more_groups = ctrl.remaining_lock_groups() > 0;
    let should_display_key =
        done.recovery_key.is_some() && (show_recovery || !more_groups || has_failures || is_paused);
    if should_display_key && let Some(key) = &done.recovery_key {
        win.set_recovery_key_output(key.as_str().into());
        win.set_multi_keys_generated(multi_keys);
    }

    ctrl.commit_lock_outcome(done);

    if is_paused {
        ctrl.clear_lock_queue();
        win.set_waiting_next_lock(false);
        win.set_lock_stage_done(false);
    } else if has_failures {
        win.set_waiting_next_lock(false);
        win.set_lock_stage_done(false);
    } else if more_groups {
        if show_recovery {
            win.set_waiting_next_lock(true);
            win.set_lock_stage_done(true);
        } else {
            win.set_recovery_key_output("".into());
            win.set_multi_keys_generated(false);
            win.set_waiting_next_lock(false);
            win.set_lock_stage_done(false);
            let _ = ctrl.advance_lock_group();
        }
    } else {
        win.set_waiting_next_lock(false);
        win.set_lock_stage_done(should_display_key);
        // Preserve pre-existing mixed unlock targets; only fall back to the newly locked
        // container for `Switch to Unlock` when no pre-existing locked items were queued.
        if ctrl.unlock_targets().is_empty()
            && let Some(vp) = ctrl.last_locked_vault_path.clone()
        {
            ctrl.set_unlock_targets(vec![vp]);
        }
    }

    set_banner(win, timer, &msg, kind);
    LockUiOutcome {
        is_paused,
        show_recovery,
        has_failures,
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
    let (group_idx, group_total) = ctrl.lock_group_progress();
    let group_label = if group_total > 1 {
        format!("Group {group_idx} of {group_total}")
    } else {
        String::new()
    };
    win.set_lock_group_label(group_label.into());
    win.set_remaining_lock_groups(ctrl.remaining_lock_groups() as i32);
    win.set_can_merge_lock_groups(ctrl.can_merge_lock_groups());
    win.set_merge_lock_count(ctrl.mergeable_item_count() as i32);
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

    let next_hint = ctrl.peek_unlock_hint().unwrap_or_default();
    if win.get_password_hint().as_str() != next_hint {
        win.set_password_hint(next_hint.into());
        win.set_hint_revealed(false);
    }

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
            let prof_idx = defaults.profile_index.unwrap_or(0);
            let hint = defaults
                .password_hint
                .or_else(|| ctrl.profile_hint(prof_idx))
                .unwrap_or_default();
            win.set_selected_profile_index(prof_idx as i32);
            win.set_hint_open(!hint.is_empty());
            win.set_hint_input(hint.into());
            win.set_lock_mode_index(lock_mode_to_index(defaults.mode));
            win.set_hide_mode_index(hide_mode_to_index(defaults.hide_mode));
            win.set_obfuscate_names(defaults.obfuscate_name);
            win.set_create_recovery(defaults.create_recovery);
            win.set_reuse_recovery_key(defaults.reuse_recovery_key);
            win.set_delete_protected(defaults.delete_protected);
            apply_auto_lock(win, defaults.auto_lock_secs);
        } else {
            let def_idx = ctrl.default_profile_index();
            let def_hint = ctrl.profile_hint(def_idx).unwrap_or_default();
            win.set_selected_profile_index(def_idx as i32);
            win.set_hint_open(!def_hint.is_empty());
            win.set_hint_input(def_hint.into());
            apply_auto_lock(win, None);
        }
    } else if !ctrl.unlock_targets().is_empty() {
        let (allow_keep, idx, custom) =
            unlock_auto_lock_choice_to_ui(ctrl.unlock_auto_lock_consensus());
        win.set_unlock_allow_keep_auto_lock(allow_keep);
        win.set_item_auto_lock_index(idx);
        if let Some(c) = custom {
            win.set_item_auto_lock_custom(c.into());
        }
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
        set_banner(
            win,
            timer,
            "No container path available to unlock.",
            StatusKind::Error,
        );
        return false;
    }
    {
        let mut ctrl = state.borrow_mut();
        ctrl.clear_lock_queue();
        ctrl.set_unlock_targets(targets);
        ctrl.unlock_action_mode = UnlockActionMode::Unlock;
        ctrl.pending_paused_record_id = None;
    }
    let (hint, allow_keep, auto_idx, auto_custom) = {
        let ctrl = state.borrow();
        let h = ctrl.peek_unlock_hint().unwrap_or_default();
        let (ak, idx, c) = unlock_auto_lock_choice_to_ui(ctrl.unlock_auto_lock_consensus());
        (h, ak, idx, c)
    };
    win.set_unlock_action_label("Unlock Now".into());
    win.set_unlock_allow_keep_auto_lock(allow_keep);
    win.set_item_auto_lock_index(auto_idx);
    if let Some(c) = auto_custom {
        win.set_item_auto_lock_custom(c.into());
    }
    win.set_recovery_key_output("".into());
    win.set_multi_keys_generated(false);
    win.set_waiting_next_lock(false);
    win.set_lock_stage_done(false);
    win.set_password_input("".into());
    win.set_hint_input("".into());
    win.set_hint_open(false);
    win.set_password_hint(hint.into());
    win.set_hint_revealed(false);
    win.set_view_mode("unlock".into());
    set_banner(win, timer, "", StatusKind::Info);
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
    set_banner(win, timer, "Skipped item.", StatusKind::Info);
    true
}

type StateRef = Rc<RefCell<AppController>>;
type SurfaceHook<W> = Rc<dyn Fn(&W, &AppController)>;
type JobHook<W, T> = Rc<dyn Fn(&W, &StateRef, &Timer, T)>;
type RollbackHook<W> = Rc<dyn Fn(&W, &StateRef, &Timer, String, String)>;

pub(crate) struct PopupHooks<W: PopupSurface> {
    pub on_switched_to_unlock: SurfaceHook<W>,
    pub on_skipped_item: SurfaceHook<W>,
    pub on_lock_group_changed: SurfaceHook<W>,
    pub on_lock_done: JobHook<W, LockUiOutcome>,
    pub on_resume_done: JobHook<W, LockJobOutcome>,
    pub on_rollback_done: RollbackHook<W>,
    pub on_unlock_done: JobHook<W, UnlockBatchOutcome>,
    pub on_job_finished: SurfaceHook<W>,
}

/// Wires all shared Lock/Unlock/Resume/Rollback/Pause/Cancel callbacks onto any `PopupSurface`.
pub(crate) fn wire_popup_surface<W: PopupSurface>(win: &W, env: &PopupEnv, hooks: PopupHooks<W>) {
    let weak = win.as_weak();

    let w_dis = weak.clone();
    let t_dis = Rc::clone(&env.status_timer);
    win.on_dismiss_status(move || {
        bump_status_gen();
        t_dis.stop();
        if let Some(w) = w_dis.upgrade() {
            w.set_status_text("".into());
        }
    });

    let p_cancel = Arc::clone(&env.progress);
    win.on_cancel_operation(move || cancel_active_job(&p_cancel));

    let w_pause = weak.clone();
    let p_pause = Arc::clone(&env.progress);
    win.on_toggle_pause(move || {
        if let Some(w) = w_pause.upgrade() {
            toggle_active_pause(&w, &p_pause);
        }
    });

    let w_save = weak.clone();
    let p_save = Arc::clone(&env.progress);
    win.on_save_and_pause(move || {
        if let Some(w) = w_save.upgrade() {
            request_active_save_pause(&w, &p_save);
        }
    });

    let w_copy = weak.clone();
    let t_copy = Rc::clone(&env.status_timer);
    win.on_copied_recovery_key(move || {
        if let Some(w) = w_copy.upgrade() {
            set_banner(
                &w,
                &t_copy,
                "Recovery Key copied to clipboard.",
                StatusKind::Success,
            );
        }
    });

    let w_lay = weak.clone();
    let st_lay = Rc::clone(&env.state);
    win.on_layout_changed(move || {
        if let Some(w) = w_lay.upgrade() {
            let view = w.view_mode();
            if view != "dashboard" {
                let screen = st_lay.borrow().primary_screen_size();
                fit_and_center_popup(&w, screen, view.as_str());
            }
        }
    });

    let w_pw = weak.clone();
    win.on_password_edited(move |pw| {
        if let Some(w) = w_pw.upgrade() {
            w.set_password_strength(estimate_password_strength(pw.as_str()));
        }
    });

    let w_prof = weak.clone();
    let st_prof = Rc::clone(&env.state);
    win.on_profile_changed(move |idx| {
        if let Some(w) = w_prof.upgrade() {
            let hint = st_prof
                .borrow()
                .profile_hint(idx.max(0) as usize)
                .unwrap_or_default();
            w.set_hint_open(!hint.is_empty());
            w.set_hint_input(hint.into());
            let view = w.view_mode();
            if view != "dashboard" {
                let screen = st_prof.borrow().primary_screen_size();
                fit_and_center_popup(&w, screen, view.as_str());
            }
        }
    });

    let w_sw = weak.clone();
    let st_sw = Rc::clone(&env.state);
    let t_sw = Rc::clone(&env.status_timer);
    let h_sw = Rc::clone(&hooks.on_switched_to_unlock);
    win.on_switch_to_unlock(move || {
        if let Some(w) = w_sw.upgrade()
            && switch_to_unlock_state(&w, &st_sw, &t_sw)
        {
            h_sw(&w, &st_sw.borrow());
            w.invoke_focus_password();
        }
    });

    let w_skip = weak.clone();
    let st_skip = Rc::clone(&env.state);
    let t_skip = Rc::clone(&env.status_timer);
    let h_skip = Rc::clone(&hooks.on_skipped_item);
    win.on_skip_unlock_item(move || {
        if let Some(w) = w_skip.upgrade()
            && skip_unlock_item_state(&w, &st_skip, &t_skip)
        {
            h_skip(&w, &st_skip.borrow());
        }
    });

    let w_slock = weak.clone();
    let st_slock = Rc::clone(&env.state);
    let t_slock = Rc::clone(&env.status_timer);
    let h_slock = Rc::clone(&hooks.on_lock_group_changed);
    win.on_skip_lock_group(move || {
        if let Some(w) = w_slock.upgrade() {
            let advanced = st_slock.borrow_mut().skip_current_lock_group();
            if advanced {
                w.set_password_input("".into());
                w.set_password_strength(0);
                w.set_recovery_key_output("".into());
                w.set_multi_keys_generated(false);
                w.set_waiting_next_lock(false);
                w.set_lock_stage_done(false);
                h_slock(&w, &st_slock.borrow());
                set_banner(&w, &t_slock, "Skipped group.", StatusKind::Info);
                w.invoke_focus_password();
            } else {
                let _ = w.hide();
            }
        }
    });

    let w_next = weak.clone();
    let st_next = Rc::clone(&env.state);
    let t_next = Rc::clone(&env.status_timer);
    let h_next = Rc::clone(&hooks.on_lock_group_changed);
    win.on_next_lock_group(move || {
        if let Some(w) = w_next.upgrade() {
            let advanced = st_next.borrow_mut().advance_lock_group();
            if advanced {
                w.set_password_input("".into());
                w.set_password_strength(0);
                w.set_recovery_key_output("".into());
                w.set_multi_keys_generated(false);
                w.set_waiting_next_lock(false);
                w.set_lock_stage_done(false);
                h_next(&w, &st_next.borrow());
                set_banner(&w, &t_next, "", StatusKind::Info);
                w.invoke_focus_password();
            } else {
                let _ = w.hide();
            }
        }
    });

    let w_merge = weak.clone();
    let st_merge = Rc::clone(&env.state);
    let t_merge = Rc::clone(&env.status_timer);
    let h_merge = Rc::clone(&hooks.on_lock_group_changed);
    win.on_combine_lock_groups(move || {
        if let Some(w) = w_merge.upgrade()
            && st_merge.borrow_mut().merge_item_lock_groups()
        {
            h_merge(&w, &st_merge.borrow());
            set_banner(
                &w,
                &t_merge,
                "Combined all remaining item groups.",
                StatusKind::Info,
            );
        }
    });

    let w_lock = weak.clone();
    let st_lock = Rc::clone(&env.state);
    let t_lock = Rc::clone(&env.status_timer);
    let p_lock = Arc::clone(&env.progress);
    let h_lock = Rc::clone(&hooks.on_lock_done);
    let h_lock_fin = Rc::clone(&hooks.on_job_finished);
    win.on_submit_lock(move || {
        let Some(w) = w_lock.upgrade() else {
            return;
        };
        let job = match prepare_lock_job_from_ui(&w, &st_lock.borrow()) {
            Ok(j) => j,
            Err(e) => {
                set_banner(&w, &t_lock, &e, StatusKind::Error);
                return;
            }
        };
        let tracker = Arc::clone(&job.progress);
        let run_env = PopupEnv {
            state: Rc::clone(&st_lock),
            progress: Arc::clone(&p_lock),
            status_timer: Rc::clone(&t_lock),
        };
        let h_done = Rc::clone(&h_lock);
        let h_fin = Rc::clone(&h_lock_fin);
        spawn_surface_job(
            &w,
            &run_env,
            tracker,
            "Preparing...",
            move || execute_lock_job(job),
            move |surface, st_done, timer_done, outcome| {
                match outcome {
                    Ok(done) => {
                        let ui_res = apply_lock_outcome(
                            surface,
                            &mut st_done.borrow_mut(),
                            timer_done,
                            done,
                        );
                        h_done(surface, st_done, timer_done, ui_res);
                    }
                    Err(e) => set_banner(surface, timer_done, &e, StatusKind::Error),
                }
                h_fin(surface, &st_done.borrow());
            },
        );
    });

    let w_un = weak;
    let st_un = Rc::clone(&env.state);
    let t_un = Rc::clone(&env.status_timer);
    let p_un = Arc::clone(&env.progress);
    let h_res = Rc::clone(&hooks.on_resume_done);
    let h_rb = Rc::clone(&hooks.on_rollback_done);
    let h_unl = Rc::clone(&hooks.on_unlock_done);
    let h_un_fin = Rc::clone(&hooks.on_job_finished);
    win.on_submit_unlock(move || {
        let Some(w) = w_un.upgrade() else {
            return;
        };
        let mode = st_un.borrow().unlock_action_mode;
        let secret = w.get_password_input();
        let use_rec = w.get_unlock_with_recovery();
        let run_env = PopupEnv {
            state: Rc::clone(&st_un),
            progress: Arc::clone(&p_un),
            status_timer: Rc::clone(&t_un),
        };
        match mode {
            UnlockActionMode::Resume => {
                let job = match st_un.borrow().prepare_resume_job(secret.as_str(), use_rec) {
                    Ok(j) => j,
                    Err(e) => {
                        set_banner(&w, &t_un, &e, StatusKind::Error);
                        return;
                    }
                };
                let tracker = Arc::clone(&job.progress);
                let h_done = Rc::clone(&h_res);
                let h_fin = Rc::clone(&h_un_fin);
                spawn_surface_job(
                    &w,
                    &run_env,
                    tracker,
                    "Resuming lock...",
                    move || execute_resume_job(job),
                    move |surface, st_done, timer_done, outcome| {
                        match outcome {
                            Ok(done) => {
                                surface.set_password_input("".into());
                                h_done(surface, st_done, timer_done, done);
                            }
                            Err(e) => {
                                if !surface.get_password_hint().is_empty() {
                                    surface.set_hint_revealed(true);
                                }
                                set_banner(surface, timer_done, &e, StatusKind::Error);
                            }
                        }
                        h_fin(surface, &st_done.borrow());
                    },
                );
            }
            UnlockActionMode::Rollback => {
                let job = match st_un
                    .borrow()
                    .prepare_rollback_job(secret.as_str(), use_rec)
                {
                    Ok(j) => j,
                    Err(e) => {
                        set_banner(&w, &t_un, &e, StatusKind::Error);
                        return;
                    }
                };
                let record_id = job.record_id.clone();
                let h_done = Rc::clone(&h_rb);
                let h_fin = Rc::clone(&h_un_fin);
                spawn_surface_job(
                    &w,
                    &run_env,
                    ProgressTracker::new(),
                    "Rolling back...",
                    move || execute_rollback_job(job),
                    move |surface, st_done, timer_done, outcome| {
                        match outcome {
                            Ok(msg) => {
                                surface.set_password_input("".into());
                                h_done(surface, st_done, timer_done, record_id, msg);
                            }
                            Err(e) => {
                                if !surface.get_password_hint().is_empty() {
                                    surface.set_hint_revealed(true);
                                }
                                set_banner(surface, timer_done, &e, StatusKind::Error);
                            }
                        }
                        h_fin(surface, &st_done.borrow());
                    },
                );
            }
            UnlockActionMode::Unlock => {
                let auto_lock_secs = match read_unlock_auto_lock(&w) {
                    Ok(v) => v,
                    Err(e) => {
                        set_banner(&w, &t_un, &e, StatusKind::Error);
                        return;
                    }
                };
                let job = match st_un.borrow().prepare_unlock_batch_job(
                    secret.as_str(),
                    use_rec,
                    auto_lock_secs,
                ) {
                    Ok(j) => j,
                    Err(e) => {
                        set_banner(&w, &t_un, &e, StatusKind::Error);
                        return;
                    }
                };
                let tracker = Arc::clone(&job.progress);
                let h_done = Rc::clone(&h_unl);
                let h_fin = Rc::clone(&h_un_fin);
                spawn_surface_job(
                    &w,
                    &run_env,
                    tracker,
                    "Unlocking...",
                    move || execute_unlock_batch(job),
                    move |surface, st_done, timer_done, outcome| {
                        match outcome {
                            Ok(batch) => {
                                surface.set_password_input("".into());
                                h_done(surface, st_done, timer_done, batch);
                            }
                            Err(e) => {
                                if !surface.get_password_hint().is_empty() {
                                    surface.set_hint_revealed(true);
                                }
                                set_banner(surface, timer_done, &e, StatusKind::Error);
                            }
                        }
                        h_fin(surface, &st_done.borrow());
                    },
                );
            }
        }
    });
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
    set_banner(win, &env.status_timer, "", StatusKind::Info);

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
    // Single-pass scan capped at 512 chars so pasting huge passphrases never stalls the UI.
    let mut len = 0usize;
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    for ch in pw.chars().take(512) {
        len += 1;
        if ch.is_lowercase() {
            has_lower = true;
        } else if ch.is_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if !ch.is_alphanumeric() {
            has_symbol = true;
        }
    }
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
        assert_eq!(estimate_password_strength(&"Aa1!".repeat(10_000)), 4);
    }
}
