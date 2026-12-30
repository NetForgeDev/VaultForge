use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use slint::{ComponentHandle, Timer, TimerMode};

use crate::action_popup;
use crate::job_types::UnlockActionMode;
use crate::popup_common::{PopupEnv, PopupHooks, wire_popup_surface};
use crate::ui::MainWindow;
use crate::ui_helpers::{
    UiContext, fit_popup_and_center, open_lock_view, open_unlock_view, refresh_ui,
    resize_and_center, set_status,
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
        on_lock_done: Rc::new(|win, st_done, _timer, ui_res| {
            if !ui_res.show_recovery && win.get_auto_close_after_action() {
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
            if !done.is_paused {
                st_done.borrow_mut().commit_lock_outcome(done);
                st_done.borrow_mut().unlock_action_mode = UnlockActionMode::Unlock;
                win.set_view_mode("dashboard".into());
                resize_and_center(win, &st_done.borrow(), "dashboard");
            }
            set_status(win, timer_done, &msg, false);
        }),
        on_rollback_done: Rc::new(|win, st_done, timer_done, record_id, msg| {
            st_done.borrow_mut().commit_rollback_outcome(&record_id);
            st_done.borrow_mut().unlock_action_mode = UnlockActionMode::Unlock;
            win.set_view_mode("dashboard".into());
            resize_and_center(win, &st_done.borrow(), "dashboard");
            set_status(win, timer_done, &msg, false);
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
                let msg = format!(
                    "Unlocked {ok_count} item(s). Wrong password for {rem} remaining item(s)."
                );
                set_status(win, timer_done, &msg, true);
            } else if !batch.other_errors.is_empty() {
                set_status(win, timer_done, &batch.other_errors.join(" | "), true);
            } else {
                let msg = single_msg.unwrap_or_else(|| format!("Unlocked {ok_count} item(s)."));
                set_status(win, timer_done, &msg, false);
                if win.get_auto_close_after_action() {
                    let _ = win.hide();
                } else if ok_count == 1
                    && let Some(restored) = last_restored
                {
                    st_done.borrow_mut().pending_lock_paths = vec![restored];
                    st_done.borrow_mut().set_unlock_targets(Vec::new());
                    win.set_recovery_key_output("".into());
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
    let ctx_lf = ctx.clone();
    window.on_browse_lock_file(move || {
        if let Some(w) = weak.upgrade() {
            spawn_picker(
                &w,
                &ctx_lf,
                || vault_platform::current_platform().pick_file("Select a file to lock", false),
                handle_picked_for_lock,
            );
        }
    });

    let weak = window.as_weak();
    let ctx_ld = ctx.clone();
    window.on_browse_lock_folder(move || {
        if let Some(w) = weak.upgrade() {
            spawn_picker(
                &w,
                &ctx_ld,
                || vault_platform::current_platform().pick_folder("Select a folder to lock"),
                handle_picked_for_lock,
            );
        }
    });

    let weak = window.as_weak();
    let ctx_uf = ctx.clone();
    window.on_browse_unlock_file(move || {
        if let Some(w) = weak.upgrade() {
            spawn_picker(
                &w,
                &ctx_uf,
                || {
                    vault_platform::current_platform()
                        .pick_file("Select a .vfg container to unlock", true)
                },
                |win, ctx_done, path| {
                    handle_picked_for_unlock(
                        win,
                        ctx_done,
                        path,
                        "Selected file is not a VaultForge container.",
                    );
                },
            );
        }
    });

    let weak = window.as_weak();
    let ctx_ud = ctx.clone();
    window.on_browse_unlock_folder(move || {
        if let Some(w) = weak.upgrade() {
            spawn_picker(
                &w,
                &ctx_ud,
                || {
                    vault_platform::current_platform()
                        .pick_folder("Select a locked folder to unlock")
                },
                |win, ctx_done, path| {
                    handle_picked_for_unlock(
                        win,
                        ctx_done,
                        path,
                        "Selected folder is not locked with VaultForge.",
                    );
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
                set_status(&w, &timer, "", false);
                refresh_ui(&w, &st.borrow());
            }
        }
    });
}

fn spawn_picker<F, C>(window: &MainWindow, ctx: &UiContext, worker: F, on_picked: C)
where
    F: FnOnce() -> Option<PathBuf> + Send + 'static,
    C: FnOnce(&MainWindow, &UiContext, PathBuf) + 'static,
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
        if let Some(path) = picked
            && let Some(w) = weak.upgrade()
            && let Some(cb) = on_picked.take()
        {
            cb(&w, &ctx_done, path);
        }
    });
}

fn handle_picked_for_lock(win: &MainWindow, ctx: &UiContext, path: PathBuf) {
    // Route already-locked files/folders/drives straight to Unlock so users never double-lock them.
    if let Some(vault_target) = vault_core::resolve_vault_target(&path) {
        open_picked_unlock(win, ctx, vault_target);
        return;
    }
    if win.get_view_mode() == "dashboard" {
        action_popup::open_lock(win, ctx, vec![path]);
    } else {
        open_lock_view(win, &ctx.state, &ctx.status_timer, vec![path]);
    }
}

fn handle_picked_for_unlock(
    win: &MainWindow,
    ctx: &UiContext,
    path: PathBuf,
    not_locked_msg: &str,
) {
    let Some(vault_target) = vault_core::resolve_vault_target(&path) else {
        set_status(win, &ctx.status_timer, not_locked_msg, true);
        return;
    };
    open_picked_unlock(win, ctx, vault_target);
}

fn open_picked_unlock(win: &MainWindow, ctx: &UiContext, vault_target: PathBuf) {
    if win.get_view_mode() == "dashboard" {
        action_popup::open_unlock(win, ctx, vec![vault_target]);
    } else {
        open_unlock_view(win, &ctx.state, &ctx.status_timer, vault_target);
    }
}
