use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{ComponentHandle, Timer};
use vault_core::ProgressTracker;

use crate::app_state::{
    AppController, UnlockActionMode, execute_lock_job, execute_resume_job, execute_rollback_job,
    execute_unlock_batch,
};
use crate::popup_common::{
    PopupEnv, cancel_active_job, estimate_password_strength, fit_and_center_popup,
    prepare_lock_job_from_ui, read_auto_lock, request_active_save_pause, set_banner,
    skip_unlock_item_state, spawn_surface_job, switch_to_unlock_state, sync_popup_common,
    sync_popup_item_overrides, toggle_active_pause,
};
use crate::ui::{ActionWindow, MainWindow};
use crate::ui_helpers::{UiContext, bump_status_gen, refresh_lists};

pub(crate) fn open_lock(dash: &MainWindow, ctx: &UiContext, paths: Vec<PathBuf>) {
    {
        let mut ctrl = ctx.state.borrow_mut();
        ctrl.pending_lock_paths = paths;
        ctrl.set_unlock_targets(Vec::new());
        ctrl.unlock_action_mode = UnlockActionMode::Unlock;
        ctrl.pending_paused_record_id = None;
    }
    show_popup(dash, ctx, "lock", "Lock Now");
}

pub(crate) fn open_unlock(dash: &MainWindow, ctx: &UiContext, paths: Vec<PathBuf>) {
    {
        let mut ctrl = ctx.state.borrow_mut();
        ctrl.set_unlock_targets(paths);
        ctrl.pending_lock_paths.clear();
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
        ctrl.pending_lock_paths.clear();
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
    aw.set_recovery_key_output("".into());
    aw.set_multi_keys_generated(false);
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
    let status_timer = Rc::new(Timer::default());
    // Isolate progress tracking per ActionWindow so opening a second popup never hijacks the first job.
    let local_progress: Arc<Mutex<Option<Arc<ProgressTracker>>>> = Arc::new(Mutex::new(None));

    let w_dis = weak.clone();
    let t_dis = Rc::clone(&status_timer);
    aw.on_dismiss_status(move || {
        bump_status_gen();
        t_dis.stop();
        if let Some(w) = w_dis.upgrade() {
            w.set_status_text("".into());
        }
    });

    let w_close = weak.clone();
    aw.on_close_window(move || {
        if let Some(w) = w_close.upgrade() {
            let _ = w.hide();
        }
    });

    let p_cancel = Arc::clone(&local_progress);
    aw.on_cancel_operation(move || cancel_active_job(&p_cancel));

    let w_pause = weak.clone();
    let p_pause = Arc::clone(&local_progress);
    aw.on_toggle_pause(move || {
        if let Some(w) = w_pause.upgrade() {
            toggle_active_pause(&w, &p_pause);
        }
    });

    let w_save = weak.clone();
    let p_save = Arc::clone(&local_progress);
    aw.on_save_and_pause(move || {
        if let Some(w) = w_save.upgrade() {
            request_active_save_pause(&w, &p_save);
        }
    });

    let w_copy = weak.clone();
    let t_copy = Rc::clone(&status_timer);
    aw.on_copied_recovery_key(move || {
        if let Some(w) = w_copy.upgrade() {
            set_banner(&w, &t_copy, "Recovery Key copied to clipboard.", false);
        }
    });

    let w_lay = weak.clone();
    let st_lay = Rc::clone(&ctx.state);
    aw.on_layout_changed(move || {
        if let Some(w) = w_lay.upgrade() {
            let screen = st_lay.borrow().primary_screen_size();
            let view = w.get_view_mode();
            fit_and_center_popup(&w, screen, view.as_str());
        }
    });

    let w_pw = weak.clone();
    aw.on_password_edited(move |pw| {
        if let Some(w) = w_pw.upgrade() {
            w.set_password_strength(estimate_password_strength(pw.as_str()));
        }
    });

    let w_sw = weak.clone();
    let st_sw = Rc::clone(&ctx.state);
    let t_sw = Rc::clone(&status_timer);
    aw.on_switch_to_unlock(move || {
        if let Some(w) = w_sw.upgrade()
            && switch_to_unlock_state(&w, &st_sw, &t_sw)
        {
            finalize_popup(&w, &st_sw.borrow());
            w.invoke_focus_password();
        }
    });

    let w_skip = weak.clone();
    let st_skip = Rc::clone(&ctx.state);
    let t_skip = Rc::clone(&status_timer);
    aw.on_skip_unlock_item(move || {
        if let Some(w) = w_skip.upgrade()
            && skip_unlock_item_state(&w, &st_skip, &t_skip)
        {
            sync_popup(&w, &st_skip.borrow());
        }
    });

    let w_lock = weak.clone();
    let d_lock = dash_weak.clone();
    let st_lock = Rc::clone(&ctx.state);
    let t_lock = Rc::clone(&status_timer);
    let p_lock = Arc::clone(&local_progress);
    aw.on_submit_lock(move || {
        let Some(w) = w_lock.upgrade() else {
            return;
        };
        let job = match prepare_lock_job_from_ui(&w, &st_lock.borrow()) {
            Ok(j) => j,
            Err(e) => {
                set_banner(&w, &t_lock, &e, true);
                return;
            }
        };
        let tracker = Arc::clone(&job.progress);
        let d_cb = d_lock.clone();
        let env = PopupEnv {
            state: Rc::clone(&st_lock),
            progress: Arc::clone(&p_lock),
            status_timer: Rc::clone(&t_lock),
        };
        spawn_surface_job(
            &w,
            &env,
            tracker,
            "Preparing...",
            move || execute_lock_job(job),
            move |win, st_done, timer_done, outcome| {
                match outcome {
                    Ok(done) => {
                        win.set_password_input("".into());
                        win.set_password_strength(0);
                        let multi_keys = done.new_records.len() > 1 && done.recovery_key.is_some();
                        if let Some(key) = &done.recovery_key {
                            win.set_recovery_key_output(key.as_str().into());
                            win.set_multi_keys_generated(multi_keys);
                        }
                        let msg = done.message.clone();
                        let is_err = !done.failed_notes.is_empty();
                        let show_recovery =
                            done.recovery_key.is_some() && done.recovery_key_changed;
                        let first_vault = done.first_vault_path.clone();
                        st_done.borrow_mut().commit_lock_outcome(done);
                        if let Some(vp) = first_vault {
                            st_done.borrow_mut().set_unlock_targets(vec![vp]);
                        }
                        if let Some(d) = d_cb.upgrade() {
                            refresh_lists(&d, &st_done.borrow());
                        }
                        set_banner(win, timer_done, &msg, is_err);
                        // Stay open on first lock or when the recovery key changed (even on Pause).
                        if !show_recovery && win.get_auto_close_after_action() {
                            let _ = win.hide();
                        }
                    }
                    Err(e) => set_banner(win, timer_done, &e, true),
                }
                finalize_popup(win, &st_done.borrow());
            },
        );
    });

    let w_un = weak;
    let d_un = dash_weak;
    let st_un = Rc::clone(&ctx.state);
    let t_un = status_timer;
    let p_un = local_progress;
    aw.on_submit_unlock(move || {
        let Some(w) = w_un.upgrade() else {
            return;
        };
        let mode = st_un.borrow().unlock_action_mode;
        let secret = w.get_password_input();
        let use_rec = w.get_unlock_with_recovery();
        let env = PopupEnv {
            state: Rc::clone(&st_un),
            progress: Arc::clone(&p_un),
            status_timer: Rc::clone(&t_un),
        };
        match mode {
            UnlockActionMode::Resume => {
                let job = match st_un.borrow().prepare_resume_job(secret.as_str(), use_rec) {
                    Ok(j) => j,
                    Err(e) => {
                        set_banner(&w, &t_un, &e, true);
                        return;
                    }
                };
                let tracker = Arc::clone(&job.progress);
                let d_cb = d_un.clone();
                spawn_surface_job(
                    &w,
                    &env,
                    tracker,
                    "Resuming lock...",
                    move || execute_resume_job(job),
                    move |win, st_done, timer_done, outcome| {
                        match outcome {
                            Ok(done) => {
                                win.set_password_input("".into());
                                let msg = done.message.clone();
                                if !done.is_paused {
                                    st_done.borrow_mut().commit_lock_outcome(done);
                                    if let Some(d) = d_cb.upgrade() {
                                        refresh_lists(&d, &st_done.borrow());
                                    }
                                    let _ = win.hide();
                                } else {
                                    set_banner(win, timer_done, &msg, false);
                                }
                            }
                            Err(e) => set_banner(win, timer_done, &e, true),
                        }
                        finalize_popup(win, &st_done.borrow());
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
                        set_banner(&w, &t_un, &e, true);
                        return;
                    }
                };
                let record_id = job.record_id.clone();
                let d_cb = d_un.clone();
                spawn_surface_job(
                    &w,
                    &env,
                    ProgressTracker::new(),
                    "Rolling back...",
                    move || execute_rollback_job(job),
                    move |win, st_done, timer_done, outcome| {
                        match outcome {
                            Ok(_) => {
                                win.set_password_input("".into());
                                st_done.borrow_mut().commit_rollback_outcome(&record_id);
                                if let Some(d) = d_cb.upgrade() {
                                    refresh_lists(&d, &st_done.borrow());
                                }
                                let _ = win.hide();
                            }
                            Err(e) => set_banner(win, timer_done, &e, true),
                        }
                        finalize_popup(win, &st_done.borrow());
                    },
                );
            }
            UnlockActionMode::Unlock => {
                let auto_lock_secs = match read_auto_lock(&w) {
                    Ok(v) => v,
                    Err(e) => {
                        set_banner(&w, &t_un, &e, true);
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
                        set_banner(&w, &t_un, &e, true);
                        return;
                    }
                };
                let tracker = Arc::clone(&job.progress);
                let d_cb = d_un.clone();
                spawn_surface_job(
                    &w,
                    &env,
                    tracker,
                    "Unlocking...",
                    move || execute_unlock_batch(job),
                    move |win, st_done, timer_done, outcome| {
                        match outcome {
                            Ok(batch) => {
                                win.set_password_input("".into());
                                let ok_count = batch.unlocked.len();
                                for item in &batch.unlocked {
                                    st_done.borrow_mut().commit_unlock_outcome(item);
                                }
                                if let Some(d) = d_cb.upgrade() {
                                    refresh_lists(&d, &st_done.borrow());
                                }
                                if !batch.auth_failed.is_empty() {
                                    let rem = batch.auth_failed.len();
                                    st_done.borrow_mut().set_unlock_targets(batch.auth_failed);
                                    sync_popup(win, &st_done.borrow());
                                    let msg = format!(
                                        "Unlocked {ok_count} item(s). Wrong password for {rem} remaining item(s)."
                                    );
                                    set_banner(win, timer_done, &msg, true);
                                } else if !batch.other_errors.is_empty() {
                                    set_banner(
                                        win,
                                        timer_done,
                                        &batch.other_errors.join(" | "),
                                        true,
                                    );
                                } else {
                                    let _ = win.hide();
                                }
                            }
                            Err(e) => set_banner(win, timer_done, &e, true),
                        }
                        finalize_popup(win, &st_done.borrow());
                    },
                );
            }
        }
    });
}
