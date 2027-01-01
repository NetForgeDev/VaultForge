use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use slint::{ComponentHandle, Timer, TimerMode};

use crate::action_popup;
use crate::controller::AppController;
use crate::job_types::UnlockActionMode;
use crate::popup_common::{PopupEnv, PopupHooks, wire_popup_surface};
use crate::ui::MainWindow;
use crate::ui_helpers::{
    StatusKind, UiContext, fit_popup_and_center, refresh_ui, resize_and_center, set_status,
};

static PICKER_OPEN: AtomicBool = AtomicBool::new(false);

pub(super) fn wire_popup_callbacks(window: &MainWindow, ctx: &UiContext) {
    let env = PopupEnv {
        state: Rc::clone(&ctx.state),
        progress: Arc::clone(&ctx.active_progress),
        status_timer: Rc::clone(&ctx.status_timer),
    };
    let hooks = PopupHooks {
        on_switched_to_unlock: Rc::new(|win, ctrl| {
            refresh_ui(win, ctrl);
            resize_and_center(win, ctrl, "unlock");
        }),
        on_skipped_item: Rc::new(refresh_ui),
        on_lock_group_changed: Rc::new(|win, ctrl| {
            refresh_ui(win, ctrl);
            resize_and_center(win, ctrl, "lock");
        }),
        on_lock_done: Rc::new(|win, st_done, timer_done, ui_res| {
            let finished_all = st_done.borrow().pending_lock_paths.is_empty();
            if !finished_all || ui_res.has_failures {
                return;
            }
            let mixed = st_done.borrow().had_mixed_unlocks;
            if !ui_res.is_paused && !ui_res.show_recovery && mixed {
                if crate::popup_common::switch_to_unlock_state(win, st_done, timer_done) {
                    refresh_ui(win, &st_done.borrow());
                    resize_and_center(win, &st_done.borrow(), "unlock");
                    set_status(
                        win,
                        timer_done,
                        "Locked items. Unlock remaining locked item(s) below.",
                        StatusKind::Info,
                    );
                    win.invoke_focus_password();
                }
            } else if !ui_res.show_recovery && win.get_auto_close_after_action() {
                let _ = win.hide();
            } else if !ui_res.is_paused
                && !ui_res.show_recovery
                && !st_done.borrow().unlock_targets().is_empty()
            {
                win.set_view_mode("unlock".into());
                resize_and_center(win, &st_done.borrow(), "unlock");
            }
        }),
        on_resume_done: Rc::new(|win, st_done, timer_done, done| {
            let msg = done.message.clone();
            let kind = if done.is_paused {
                StatusKind::Info
            } else {
                StatusKind::Success
            };
            if !done.is_paused {
                st_done.borrow_mut().commit_lock_outcome(done);
                st_done.borrow_mut().unlock_action_mode = UnlockActionMode::Unlock;
                win.set_view_mode("dashboard".into());
                resize_and_center(win, &st_done.borrow(), "dashboard");
            }
            set_status(win, timer_done, &msg, kind);
        }),
        on_rollback_done: Rc::new(|win, st_done, timer_done, record_id, msg| {
            st_done.borrow_mut().commit_rollback_outcome(&record_id);
            st_done.borrow_mut().unlock_action_mode = UnlockActionMode::Unlock;
            win.set_view_mode("dashboard".into());
            resize_and_center(win, &st_done.borrow(), "dashboard");
            set_status(win, timer_done, &msg, StatusKind::Success);
        }),
        on_unlock_done: Rc::new(|win, st_done, timer_done, batch| {
            let ok_count = batch.unlocked.len();
            let last_restored = batch.unlocked.last().map(|u| u.restored_path.clone());
            let single_msg = if ok_count == 1 {
                Some(batch.unlocked[0].message.clone())
            } else {
                None
            };
            for item in &batch.unlocked {
                st_done.borrow_mut().commit_unlock_outcome(item);
            }
            if !batch.auth_failed.is_empty() {
                let rem = batch.auth_failed.len();
                st_done.borrow_mut().set_unlock_targets(batch.auth_failed);
                let next_hint = st_done.borrow().peek_unlock_hint().unwrap_or_default();
                win.set_password_hint(next_hint.into());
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
                set_status(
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
                set_status(
                    win,
                    timer_done,
                    &batch.other_errors.join(" | "),
                    StatusKind::Error,
                );
            } else {
                let msg = single_msg.unwrap_or_else(|| format!("Unlocked {ok_count} item(s)."));
                set_status(win, timer_done, &msg, StatusKind::Success);
                if win.get_auto_close_after_action() {
                    let _ = win.hide();
                } else if ok_count == 1
                    && let Some(restored) = last_restored
                {
                    let _ = st_done.borrow_mut().set_lock_targets_smart(vec![restored]);
                    st_done.borrow_mut().set_unlock_targets(Vec::new());
                    win.set_recovery_key_output("".into());
                    win.set_waiting_next_lock(false);
                    win.set_view_mode("lock".into());
                    resize_and_center(win, &st_done.borrow(), "lock");
                }
            }
        }),
        on_job_finished: Rc::new(|win, ctrl| {
            refresh_ui(win, ctrl);
            // Fit popup back to exact content height after VfProgressBar unmounts (e.g. wrong password).
            let view = win.get_view_mode();
            if view != "dashboard" {
                fit_popup_and_center(win, ctrl.primary_screen_size(), view.as_str());
            }
        }),
    };
    wire_popup_surface(window, &env, hooks);

    let weak = window.as_weak();
    let ctx_f = ctx.clone();
    window.on_browse_files(move || {
        if let Some(w) = weak.upgrade() {
            spawn_picker(
                &w,
                &ctx_f,
                || {
                    vault_platform::current_platform()
                        .pick_files("Select files or .vfg containers", false)
                },
                handle_picked_paths,
            );
        }
    });

    let weak = window.as_weak();
    let ctx_d = ctx.clone();
    window.on_browse_folder(move || {
        if let Some(w) = weak.upgrade() {
            spawn_picker(
                &w,
                &ctx_d,
                || vault_platform::current_platform().pick_folder("Select a folder or drive"),
                |win, ctx_done, picked| {
                    if let Some(path) = picked {
                        handle_picked_paths(win, ctx_done, vec![path]);
                    }
                },
            );
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    let reopen = Rc::clone(&ctx.reopen_as_dashboard);
    window.on_open_dashboard(move || {
        if let Some(w) = weak.upgrade() {
            if st.borrow().needs_master_password() {
                reopen.set(true);
                let _ = w.hide();
            } else {
                w.set_view_mode("dashboard".into());
                resize_and_center(&w, &st.borrow(), "dashboard");
                set_status(&w, &timer, "", StatusKind::Info);
                refresh_ui(&w, &st.borrow());
            }
        }
    });
}

fn spawn_picker<T, F, C>(window: &MainWindow, ctx: &UiContext, worker: F, on_picked: C)
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
    C: FnOnce(&MainWindow, &UiContext, T) + 'static,
{
    if PICKER_OPEN.swap(true, Ordering::SeqCst) {
        return;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let picked = worker();
        PICKER_OPEN.store(false, Ordering::SeqCst);
        let _ = tx.send(picked);
    });

    let poll = Rc::new(Timer::default());
    let poll_ref = Rc::clone(&poll);
    let weak = window.as_weak();
    let ctx_done = ctx.clone();
    let mut on_picked = Some(on_picked);
    poll.start(TimerMode::Repeated, Duration::from_millis(80), move || {
        let Ok(picked) = rx.try_recv() else {
            return;
        };
        poll_ref.stop();
        if let Some(w) = weak.upgrade()
            && let Some(cb) = on_picked.take()
        {
            cb(&w, &ctx_done, picked);
        }
    });
}

fn handle_picked_paths(win: &MainWindow, ctx: &UiContext, paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    let (locked, unlocked) = AppController::partition_targets(paths);
    if unlocked.is_empty() && !locked.is_empty() {
        action_popup::open_unlock(win, ctx, locked);
    } else if !unlocked.is_empty() {
        action_popup::open_lock_with_unlock_targets(win, ctx, unlocked, locked);
    }
}
