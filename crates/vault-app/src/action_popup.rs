use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, Timer};
use vault_core::ProgressTracker;

use crate::controller::AppController;
use crate::job_types::UnlockActionMode;
use crate::popup_common::{
    PopupEnv, PopupHooks, fit_and_center_popup, set_banner, switch_to_unlock_state,
    sync_popup_common, sync_popup_item_overrides, wire_popup_surface,
};
use crate::ui::{ActionWindow, MainWindow};
use crate::ui_helpers::{StatusKind, UiContext, refresh_lists};

pub(crate) fn open_lock(dash: &MainWindow, ctx: &UiContext, paths: Vec<PathBuf>) {
    open_lock_with_unlock_targets(dash, ctx, paths, Vec::new());
}

pub(crate) fn open_lock_with_unlock_targets(
    dash: &MainWindow,
    ctx: &UiContext,
    lock_paths: Vec<PathBuf>,
    unlock_paths: Vec<PathBuf>,
) {
    let (skipped_os, has_lock, has_unlock) = {
        let mut ctrl = ctx.state.borrow_mut();
        let skipped = ctrl.set_lock_targets_smart(lock_paths);
        ctrl.set_unlock_targets(unlock_paths);
        ctrl.unlock_action_mode = UnlockActionMode::Unlock;
        ctrl.pending_paused_record_id = None;
        (
            skipped,
            !ctrl.pending_lock_paths.is_empty(),
            !ctrl.unlock_targets().is_empty(),
        )
    };
    if !has_lock && !has_unlock {
        if skipped_os > 0 {
            crate::ui_helpers::set_status(
                dash,
                &ctx.status_timer,
                "Cannot lock the operating system drive.",
                StatusKind::Error,
            );
        }
        return;
    }
    if has_lock {
        show_popup(dash, ctx, "lock", "Lock Now");
        if skipped_os > 0
            && let Some(aw) = ctx.action_window.borrow().as_ref()
        {
            aw.set_status_text("Skipped operating system drive (cannot be locked).".into());
            aw.set_status_kind(StatusKind::Warning.as_str().into());
        }
    } else {
        show_popup(dash, ctx, "unlock", "Unlock Now");
    }
}

pub(crate) fn open_unlock(dash: &MainWindow, ctx: &UiContext, paths: Vec<PathBuf>) {
    {
        let mut ctrl = ctx.state.borrow_mut();
        ctrl.set_unlock_targets(paths);
        ctrl.clear_lock_queue();
        ctrl.unlock_action_mode = UnlockActionMode::Unlock;
        ctrl.pending_paused_record_id = None;
    }
    show_popup(dash, ctx, "unlock", "Unlock Now");
}

pub(crate) fn open_paused(
    dash: &MainWindow,
    ctx: &UiContext,
    record_id: String,
    mode: UnlockActionMode,
) {
    {
        let mut ctrl = ctx.state.borrow_mut();
        ctrl.pending_paused_record_id = Some(record_id);
        ctrl.clear_lock_queue();
        ctrl.set_unlock_targets(Vec::new());
        ctrl.unlock_action_mode = mode;
    }
    let label = match mode {
        UnlockActionMode::Resume => "Resume Lock",
        UnlockActionMode::Rollback => "Rollback & Restore",
        UnlockActionMode::Unlock => "Unlock Now",
    };
    show_popup(dash, ctx, "unlock", label);
}

fn show_popup(dash: &MainWindow, ctx: &UiContext, view: &str, unlock_label: &str) {
    if let Some(prev) = ctx.action_window.borrow_mut().take() {
        let _ = prev.hide();
    }
    let Ok(aw) = ActionWindow::new() else {
        return;
    };
    aw.set_view_mode(view.into());
    aw.set_unlock_action_label(unlock_label.into());
    aw.set_password_input("".into());
    aw.set_hint_input("".into());
    aw.set_hint_open(false);
    aw.set_password_hint("".into());
    aw.set_hint_revealed(false);
    aw.set_unlock_allow_keep_auto_lock(false);
    aw.set_recovery_key_output("".into());
    aw.set_multi_keys_generated(false);
    aw.set_waiting_next_lock(false);
    aw.set_lock_stage_done(false);
    aw.set_advanced_open(false);
    aw.set_password_strength(0);
    aw.set_status_text("".into());
    sync_popup(&aw, &ctx.state.borrow());

    let screen = ctx.state.borrow().primary_screen_size();
    let _ = aw.show();
    fit_and_center_popup(&aw, screen, view);
    wire_popup(&aw, dash, ctx);

    let weak = aw.as_weak();
    Timer::single_shot(Duration::from_millis(45), move || {
        if let Some(w) = weak.upgrade() {
            w.invoke_focus_password();
        }
    });
    *ctx.action_window.borrow_mut() = Some(aw);
}

fn sync_popup(aw: &ActionWindow, ctrl: &AppController) {
    sync_popup_common(aw, ctrl, true);
    sync_popup_item_overrides(aw, ctrl);
}

fn finalize_popup(aw: &ActionWindow, ctrl: &AppController) {
    sync_popup(aw, ctrl);
    let view = aw.get_view_mode();
    fit_and_center_popup(aw, ctrl.primary_screen_size(), view.as_str());
}

fn wire_popup(aw: &ActionWindow, dash: &MainWindow, ctx: &UiContext) {
    let weak = aw.as_weak();
    let dash_weak = dash.as_weak();
    aw.on_close_window(move || {
        if let Some(w) = weak.upgrade() {
            let _ = w.hide();
        }
    });

    // Isolate progress tracking per ActionWindow so opening a second popup never hijacks the first job.
    let local_progress: Arc<Mutex<Option<Arc<ProgressTracker>>>> = Arc::new(Mutex::new(None));
    let env = PopupEnv {
        state: Rc::clone(&ctx.state),
        progress: local_progress,
        status_timer: Rc::new(Timer::default()),
    };

    let d_lock = dash_weak.clone();
    let d_res = dash_weak.clone();
    let d_rb = dash_weak.clone();
    let d_un = dash_weak;
    let hooks = PopupHooks {
        on_switched_to_unlock: Rc::new(finalize_popup),
        on_skipped_item: Rc::new(sync_popup),
        on_lock_group_changed: Rc::new(finalize_popup),
        on_lock_done: Rc::new(move |win, st_done, timer_done, ui_res| {
            if let Some(d) = d_lock.upgrade() {
                refresh_lists(&d, &st_done.borrow());
            }
            let finished_all = st_done.borrow().pending_lock_paths.is_empty();
            if !finished_all || ui_res.has_failures || ui_res.is_paused || ui_res.show_recovery {
                return;
            }
            let had_mixed = st_done.borrow().had_mixed_unlocks;
            if had_mixed {
                if switch_to_unlock_state(win, st_done, timer_done) {
                    finalize_popup(win, &st_done.borrow());
                    set_banner(
                        win,
                        timer_done,
                        "Locked items. Unlock remaining locked item(s) below.",
                        StatusKind::Info,
                    );
                    win.invoke_focus_password();
                }
            } else if win.get_auto_close_after_action() {
                let _ = win.hide();
            } else if !st_done.borrow().unlock_targets().is_empty() {
                let prev_msg = win.get_status_text();
                if switch_to_unlock_state(win, st_done, timer_done) {
                    finalize_popup(win, &st_done.borrow());
                    set_banner(win, timer_done, prev_msg.as_str(), StatusKind::Success);
                }
            }
        }),
        on_resume_done: Rc::new(move |win, st_done, timer_done, done| {
            let msg = done.message.clone();
            if !done.is_paused {
                st_done.borrow_mut().commit_lock_outcome(done);
                if let Some(d) = d_res.upgrade() {
                    refresh_lists(&d, &st_done.borrow());
                }
                let _ = win.hide();
            } else {
                set_banner(win, timer_done, &msg, StatusKind::Info);
            }
        }),
        on_rollback_done: Rc::new(move |win, st_done, _timer, record_id, _msg| {
            st_done.borrow_mut().commit_rollback_outcome(&record_id);
            if let Some(d) = d_rb.upgrade() {
                refresh_lists(&d, &st_done.borrow());
            }
            let _ = win.hide();
        }),
        on_unlock_done: Rc::new(move |win, st_done, timer_done, batch| {
            let ok_count = batch.unlocked.len();
            for item in &batch.unlocked {
                st_done.borrow_mut().commit_unlock_outcome(item);
            }
            if let Some(d) = d_un.upgrade() {
                refresh_lists(&d, &st_done.borrow());
            }
            if !batch.auth_failed.is_empty() {
                let rem = batch.auth_failed.len();
                st_done.borrow_mut().set_unlock_targets(batch.auth_failed);
                sync_popup(win, &st_done.borrow());
                if !win.get_password_hint().is_empty() {
                    win.set_hint_revealed(true);
                }
                let extra = if batch.other_errors.is_empty() {
                    String::new()
                } else {
                    format!(" Errors: {}", batch.other_errors.join(" | "))
                };
                let msg = format!(
                    "Unlocked {ok_count} item(s). Wrong password for {rem} remaining item(s).{extra}"
                );
                set_banner(
                    win,
                    timer_done,
                    &msg,
                    if ok_count > 0 {
                        StatusKind::Warning
                    } else {
                        StatusKind::Error
                    },
                );
            } else if !batch.other_errors.is_empty() {
                set_banner(
                    win,
                    timer_done,
                    &batch.other_errors.join(" | "),
                    StatusKind::Error,
                );
            } else {
                let _ = win.hide();
            }
        }),
        on_job_finished: Rc::new(finalize_popup),
    };
    wire_popup_surface(aw, &env, hooks);
}
