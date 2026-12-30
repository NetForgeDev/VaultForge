use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use slint::{ComponentHandle, Timer, TimerMode};

static PICKER_OPEN: AtomicBool = AtomicBool::new(false);

use crate::action_popup;
use crate::job_types::UnlockActionMode;
use crate::jobs::{
    execute_lock_job, execute_resume_job, execute_rollback_job, execute_unlock_batch,
};
use crate::popup_common::{
    apply_lock_outcome, cancel_active_job, estimate_password_strength, fit_and_center_popup,
    prepare_lock_job_from_ui, read_auto_lock, request_active_save_pause, skip_unlock_item_state,
    switch_to_unlock_state, toggle_active_pause,
};
use crate::ui::MainWindow;
use crate::ui_helpers::{
    UiContext, bump_status_gen, open_lock_view, open_unlock_view, refresh_ui, resize_and_center,
    set_status, spawn_job_with_progress,
};

pub(super) fn wire_popup_callbacks(window: &MainWindow, ctx: &UiContext) {
    let weak = window.as_weak();
    let timer = Rc::clone(&ctx.status_timer);
    window.on_dismiss_status(move || {
        bump_status_gen();
        timer.stop();
        if let Some(w) = weak.upgrade() {
            w.set_status_text("".into());
        }
    });

    let active_prog = Arc::clone(&ctx.active_progress);
    window.on_cancel_operation(move || cancel_active_job(&active_prog));

    let weak = window.as_weak();
    let active_prog = Arc::clone(&ctx.active_progress);
    window.on_toggle_pause(move || {
        if let Some(w) = weak.upgrade() {
            toggle_active_pause(&w, &active_prog);
        }
    });

    let weak = window.as_weak();
    let active_prog = Arc::clone(&ctx.active_progress);
    window.on_save_and_pause(move || {
        if let Some(w) = weak.upgrade() {
            request_active_save_pause(&w, &active_prog);
        }
    });

    let weak = window.as_weak();
    let timer = Rc::clone(&ctx.status_timer);
    window.on_copied_recovery_key(move || {
        if let Some(w) = weak.upgrade() {
            set_status(&w, &timer, "Recovery Key copied to clipboard.", false);
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    window.on_layout_changed(move || {
        if let Some(w) = weak.upgrade() {
            let view = w.get_view_mode();
            if view != "dashboard" {
                let screen = st.borrow().primary_screen_size();
                fit_and_center_popup(&w, screen, view.as_str());
            }
        }
    });

    let weak = window.as_weak();
    window.on_password_edited(move |pw| {
        if let Some(w) = weak.upgrade() {
            w.set_password_strength(estimate_password_strength(pw.as_str()));
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_switch_to_unlock(move || {
        if let Some(w) = weak.upgrade()
            && switch_to_unlock_state(&w, &st, &timer)
        {
            refresh_ui(&w, &st.borrow());
            resize_and_center(&w, &st.borrow(), "unlock");
            w.invoke_focus_password();
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_skip_unlock_item(move || {
        if let Some(w) = weak.upgrade()
            && skip_unlock_item_state(&w, &st, &timer)
        {
            refresh_ui(&w, &st.borrow());
        }
    });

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

    let weak = window.as_weak();
    let job_ctx = ctx.clone();
    window.on_submit_lock(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let job = match prepare_lock_job_from_ui(&w, &job_ctx.state.borrow()) {
            Ok(j) => j,
            Err(e) => {
                set_status(&w, &job_ctx.status_timer, &e, true);
                return;
            }
        };

        let tracker = Arc::clone(&job.progress);
        spawn_job_with_progress(
            &w,
            &job_ctx,
            tracker,
            "Preparing...",
            move || execute_lock_job(job),
            |win, st_done, timer_done, outcome| match outcome {
                Ok(done) => {
                    let ui_res =
                        apply_lock_outcome(win, &mut st_done.borrow_mut(), timer_done, done);
                    if ui_res.is_paused {
                        if !ui_res.show_recovery && win.get_auto_close_after_action() {
                            let _ = win.hide();
                        }
                    } else if win.get_auto_close_after_action() && !ui_res.show_recovery {
                        let _ = win.hide();
                    } else if !ui_res.show_recovery && !st_done.borrow().unlock_targets().is_empty()
                    {
                        win.set_view_mode("unlock".into());
                        resize_and_center(win, &st_done.borrow(), "unlock");
                    }
                }
                Err(e) => set_status(win, timer_done, &e, true),
            },
        );
    });

    let weak = window.as_weak();
    let job_ctx = ctx.clone();
    window.on_submit_unlock(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let mode = job_ctx.state.borrow().unlock_action_mode;
        let secret = w.get_password_input();
        let use_rec = w.get_unlock_with_recovery();

        match mode {
            UnlockActionMode::Resume => {
                let job = match job_ctx
                    .state
                    .borrow()
                    .prepare_resume_job(secret.as_str(), use_rec)
                {
                    Ok(j) => j,
                    Err(e) => {
                        set_status(&w, &job_ctx.status_timer, &e, true);
                        return;
                    }
                };
                let tracker = Arc::clone(&job.progress);
                spawn_job_with_progress(
                    &w,
                    &job_ctx,
                    tracker,
                    "Resuming lock...",
                    move || execute_resume_job(job),
                    |win, st_done, timer_done, outcome| match outcome {
                        Ok(done) => {
                            win.set_password_input("".into());
                            let msg = done.message.clone();
                            if !done.is_paused {
                                st_done.borrow_mut().commit_lock_outcome(done);
                                st_done.borrow_mut().unlock_action_mode = UnlockActionMode::Unlock;
                                win.set_view_mode("dashboard".into());
                                resize_and_center(win, &st_done.borrow(), "dashboard");
                            }
                            set_status(win, timer_done, &msg, false);
                        }
                        Err(e) => set_status(win, timer_done, &e, true),
                    },
                );
            }
            UnlockActionMode::Rollback => {
                let job = match job_ctx
                    .state
                    .borrow()
                    .prepare_rollback_job(secret.as_str(), use_rec)
                {
                    Ok(j) => j,
                    Err(e) => {
                        set_status(&w, &job_ctx.status_timer, &e, true);
                        return;
                    }
                };
                let record_id = job.record_id.clone();
                let tracker = vault_core::ProgressTracker::new();
                spawn_job_with_progress(
                    &w,
                    &job_ctx,
                    tracker,
                    "Rolling back...",
                    move || execute_rollback_job(job),
                    move |win, st_done, timer_done, outcome| match outcome {
                        Ok(msg) => {
                            win.set_password_input("".into());
                            st_done.borrow_mut().commit_rollback_outcome(&record_id);
                            st_done.borrow_mut().unlock_action_mode = UnlockActionMode::Unlock;
                            win.set_view_mode("dashboard".into());
                            resize_and_center(win, &st_done.borrow(), "dashboard");
                            set_status(win, timer_done, &msg, false);
                        }
                        Err(e) => set_status(win, timer_done, &e, true),
                    },
                );
            }
            UnlockActionMode::Unlock => {
                let auto_lock_secs = match read_auto_lock(&w) {
                    Ok(v) => v,
                    Err(e) => {
                        set_status(&w, &job_ctx.status_timer, &e, true);
                        return;
                    }
                };
                let job = match job_ctx.state.borrow().prepare_unlock_batch_job(
                    secret.as_str(),
                    use_rec,
                    auto_lock_secs,
                ) {
                    Ok(j) => j,
                    Err(e) => {
                        set_status(&w, &job_ctx.status_timer, &e, true);
                        return;
                    }
                };

                let tracker = Arc::clone(&job.progress);
                spawn_job_with_progress(
                    &w,
                    &job_ctx,
                    tracker,
                    "Unlocking...",
                    move || execute_unlock_batch(job),
                    |win, st_done, timer_done, outcome| match outcome {
                        Ok(batch) => {
                            win.set_password_input("".into());
                            let ok_count = batch.unlocked.len();
                            let last_restored =
                                batch.unlocked.last().map(|u| u.restored_path.clone());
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
                                let msg = single_msg
                                    .unwrap_or_else(|| format!("Unlocked {ok_count} item(s)."));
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
                        }
                        Err(e) => set_status(win, timer_done, &e, true),
                    },
                );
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
