use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use slint::{
    ComponentHandle, ModelRc, PhysicalPosition, PhysicalSize, SharedString, Timer, TimerMode,
    VecModel,
};
use vault_core::ProgressTracker;

use crate::app_state::{
    AppController, LockRequest, UnlockActionMode, execute_lock_job, execute_resume_job,
    execute_rollback_job, execute_unlock_batch,
};
use crate::ui::{ActionWindow, MainWindow};
use crate::ui_helpers::{
    UiContext, bump_status_gen, hide_mode_from_index, hide_mode_to_index, is_status_gen,
    lock_mode_from_index, lock_mode_to_index, refresh_lists,
};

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
    aw.set_status_text("".into());
    sync_popup(&aw, &ctx.state.borrow());

    let screen = ctx.state.borrow().primary_screen_size();
    let _ = aw.show();
    fit_and_center(&aw, screen, view);
    wire_popup(&aw, dash, ctx);

    let weak = aw.as_weak();
    Timer::single_shot(Duration::from_millis(45), move || {
        if let Some(w) = weak.upgrade() {
            w.invoke_focus_password();
        }
    });
    *ctx.action_window.borrow_mut() = Some(aw);
}

fn wire_popup(aw: &ActionWindow, dash: &MainWindow, ctx: &UiContext) {
    let weak = aw.as_weak();
    let dash_weak = dash.as_weak();
    let status_timer = Rc::new(Timer::default());

    let w_dis = weak.clone();
    let t_dis = Rc::clone(&status_timer);
    aw.on_dismiss_status(move || {
        bump_status_gen();
        t_dis.stop();
        if let Some(w) = w_dis.upgrade() {
            w.set_status_text("".into());
        }
    });

    let prog_cancel = Arc::clone(&ctx.active_progress);
    aw.on_cancel_operation(move || {
        if let Ok(slot) = prog_cancel.lock()
            && let Some(t) = slot.as_ref()
        {
            t.cancel();
        }
    });

    let w_pause = weak.clone();
    let prog_pause = Arc::clone(&ctx.active_progress);
    aw.on_toggle_pause(move || {
        if let Ok(slot) = prog_pause.lock()
            && let Some(t) = slot.as_ref()
        {
            let next = !t.is_paused();
            t.set_paused(next);
            if let Some(w) = w_pause.upgrade() {
                w.set_is_paused(next);
            }
        }
    });

    let w_save = weak.clone();
    let prog_save = Arc::clone(&ctx.active_progress);
    aw.on_save_and_pause(move || {
        if let Ok(slot) = prog_save.lock()
            && let Some(t) = slot.as_ref()
        {
            t.request_save_pause();
            if let Some(w) = w_save.upgrade() {
                w.set_is_paused(false);
                w.set_progress_label("Saving resume checkpoint...".into());
            }
        }
    });

    let w_copy = weak.clone();
    let t_copy = Rc::clone(&status_timer);
    aw.on_copied_recovery_key(move || {
        if let Some(w) = w_copy.upgrade() {
            set_popup_status(&w, &t_copy, "Recovery Key copied to clipboard.", false);
        }
    });

    let w_sw = weak.clone();
    let st_sw = Rc::clone(&ctx.state);
    let t_sw = Rc::clone(&status_timer);
    aw.on_switch_to_unlock(move || {
        let Some(w) = w_sw.upgrade() else {
            return;
        };
        let has_targets = !st_sw.borrow().unlock_targets().is_empty();
        if !has_targets {
            set_popup_status(&w, &t_sw, "No container path available to unlock.", true);
            return;
        }
        {
            let mut ctrl = st_sw.borrow_mut();
            ctrl.pending_lock_paths.clear();
            ctrl.unlock_action_mode = UnlockActionMode::Unlock;
            ctrl.pending_paused_record_id = None;
        }
        w.set_unlock_action_label("Unlock Now".into());
        w.set_recovery_key_output("".into());
        w.set_multi_keys_generated(false);
        w.set_password_input("".into());
        w.set_view_mode("unlock".into());
        set_popup_status(&w, &t_sw, "", false);
        sync_popup(&w, &st_sw.borrow());
        let screen = st_sw.borrow().primary_screen_size();
        fit_and_center(&w, screen, "unlock");
        w.invoke_focus_password();
    });

    let w_skip = weak.clone();
    let st_skip = Rc::clone(&ctx.state);
    let t_skip = Rc::clone(&status_timer);
    aw.on_skip_unlock_item(move || {
        let Some(w) = w_skip.upgrade() else {
            return;
        };
        let remaining = st_skip.borrow_mut().skip_first_unlock_target();
        if remaining.is_empty() {
            let _ = w.hide();
            return;
        }
        w.set_password_input("".into());
        set_popup_status(&w, &t_skip, "Skipped item.", false);
        sync_popup(&w, &st_skip.borrow());
    });

    let w_lock = weak.clone();
    let d_lock = dash_weak.clone();
    let ctx_lock = ctx.clone();
    let t_lock = Rc::clone(&status_timer);
    aw.on_submit_lock(move || {
        let Some(w) = w_lock.upgrade() else {
            return;
        };
        let auto_lock_secs = match auto_lock_from_index(
            w.get_item_auto_lock_index(),
            w.get_item_auto_lock_custom().as_str(),
        ) {
            Ok(v) => v,
            Err(e) => {
                set_popup_status(&w, &t_lock, &e, true);
                return;
            }
        };
        let pw = w.get_password_input();
        let req = LockRequest {
            typed_password: pw.as_str(),
            profile_index: w.get_selected_profile_index().max(0) as usize,
            mode: lock_mode_from_index(w.get_lock_mode_index()),
            create_recovery: w.get_create_recovery(),
            bundle_multi: w.get_bundle_multi(),
            hide_mode: hide_mode_from_index(w.get_hide_mode_index()),
            obfuscate_name: w.get_obfuscate_names(),
            auto_lock_secs,
            delete_protected: w.get_delete_protected(),
        };
        let job = match ctx_lock.state.borrow().prepare_lock_job(&req) {
            Ok(j) => j,
            Err(e) => {
                set_popup_status(&w, &t_lock, &e, true);
                return;
            }
        };
        let tracker = Arc::clone(&job.progress);
        let d_cb = d_lock.clone();
        spawn_popup_job(
            &w,
            &ctx_lock,
            &t_lock,
            tracker,
            "Preparing...",
            move || execute_lock_job(job),
            move |win, st_done, timer_done, outcome| match outcome {
                Ok(done) => {
                    win.set_password_input("".into());
                    let multi_keys = done.new_records.len() > 1 && done.recovery_key.is_some();
                    if let Some(key) = &done.recovery_key {
                        win.set_recovery_key_output(key.as_str().into());
                        win.set_multi_keys_generated(multi_keys);
                    }
                    let msg = done.message.clone();
                    let is_err = !done.failed_notes.is_empty();
                    let is_paused = done.is_paused;
                    let has_recovery = done.recovery_key.is_some();
                    let first_vault = done.first_vault_path.clone();
                    st_done.borrow_mut().commit_lock_outcome(done);
                    if let Some(vp) = first_vault {
                        st_done.borrow_mut().set_unlock_targets(vec![vp]);
                    }
                    if let Some(d) = d_cb.upgrade() {
                        refresh_lists(&d, &st_done.borrow());
                    }
                    set_popup_status(win, timer_done, &msg, is_err);
                    if (is_paused || !has_recovery) && win.get_auto_close_after_action() {
                        let _ = win.hide();
                    }
                }
                Err(e) => set_popup_status(win, timer_done, &e, true),
            },
        );
    });

    let w_un = weak;
    let d_un = dash_weak;
    let ctx_un = ctx.clone();
    let t_un = status_timer;
    aw.on_submit_unlock(move || {
        let Some(w) = w_un.upgrade() else {
            return;
        };
        let mode = ctx_un.state.borrow().unlock_action_mode;
        let secret = w.get_password_input();
        let use_rec = w.get_unlock_with_recovery();
        match mode {
            UnlockActionMode::Resume => {
                let job = match ctx_un
                    .state
                    .borrow()
                    .prepare_resume_job(secret.as_str(), use_rec)
                {
                    Ok(j) => j,
                    Err(e) => {
                        set_popup_status(&w, &t_un, &e, true);
                        return;
                    }
                };
                let tracker = Arc::clone(&job.progress);
                let d_cb = d_un.clone();
                spawn_popup_job(
                    &w,
                    &ctx_un,
                    &t_un,
                    tracker,
                    "Resuming lock...",
                    move || execute_resume_job(job),
                    move |win, st_done, timer_done, outcome| match outcome {
                        Ok(done) => {
                            win.set_password_input("".into());
                            let msg = done.message.clone();
                            let paused = done.is_paused;
                            if !paused {
                                st_done.borrow_mut().commit_lock_outcome(done);
                                if let Some(d) = d_cb.upgrade() {
                                    refresh_lists(&d, &st_done.borrow());
                                }
                                let _ = win.hide();
                            } else {
                                set_popup_status(win, timer_done, &msg, false);
                            }
                        }
                        Err(e) => set_popup_status(win, timer_done, &e, true),
                    },
                );
            }
            UnlockActionMode::Rollback => {
                let job = match ctx_un
                    .state
                    .borrow()
                    .prepare_rollback_job(secret.as_str(), use_rec)
                {
                    Ok(j) => j,
                    Err(e) => {
                        set_popup_status(&w, &t_un, &e, true);
                        return;
                    }
                };
                let record_id = job.record_id.clone();
                let d_cb = d_un.clone();
                spawn_popup_job(
                    &w,
                    &ctx_un,
                    &t_un,
                    ProgressTracker::new(),
                    "Rolling back...",
                    move || execute_rollback_job(job),
                    move |win, st_done, timer_done, outcome| match outcome {
                        Ok(_) => {
                            win.set_password_input("".into());
                            st_done.borrow_mut().commit_rollback_outcome(&record_id);
                            if let Some(d) = d_cb.upgrade() {
                                refresh_lists(&d, &st_done.borrow());
                            }
                            let _ = win.hide();
                        }
                        Err(e) => set_popup_status(win, timer_done, &e, true),
                    },
                );
            }
            UnlockActionMode::Unlock => {
                let auto_lock_secs = match auto_lock_from_index(
                    w.get_item_auto_lock_index(),
                    w.get_item_auto_lock_custom().as_str(),
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        set_popup_status(&w, &t_un, &e, true);
                        return;
                    }
                };
                let job = match ctx_un.state.borrow().prepare_unlock_batch_job(
                    secret.as_str(),
                    use_rec,
                    auto_lock_secs,
                ) {
                    Ok(j) => j,
                    Err(e) => {
                        set_popup_status(&w, &t_un, &e, true);
                        return;
                    }
                };
                let tracker = Arc::clone(&job.progress);
                let d_cb = d_un.clone();
                spawn_popup_job(
                    &w,
                    &ctx_un,
                    &t_un,
                    tracker,
                    "Unlocking...",
                    move || execute_unlock_batch(job),
                    move |win, st_done, timer_done, outcome| match outcome {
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
                                set_popup_status(win, timer_done, &msg, true);
                            } else if !batch.other_errors.is_empty() {
                                set_popup_status(
                                    win,
                                    timer_done,
                                    &batch.other_errors.join(" | "),
                                    true,
                                );
                            } else {
                                let _ = win.hide();
                            }
                        }
                        Err(e) => set_popup_status(win, timer_done, &e, true),
                    },
                );
            }
        }
    });
}

fn spawn_popup_job<T, W, C>(
    aw: &ActionWindow,
    ctx: &UiContext,
    status_timer: &Rc<Timer>,
    tracker: Arc<ProgressTracker>,
    initial_label: &str,
    worker: W,
    on_done: C,
) where
    T: Send + 'static,
    W: FnOnce() -> Result<T, String> + Send + 'static,
    C: FnOnce(&ActionWindow, &Rc<RefCell<AppController>>, &Timer, Result<T, String>) + 'static,
{
    if let Ok(mut slot) = ctx.active_progress.lock() {
        *slot = Some(Arc::clone(&tracker));
    }
    aw.set_is_busy(true);
    aw.set_is_paused(false);
    aw.set_progress_value(0.0);
    aw.set_progress_label(initial_label.into());
    set_popup_status(aw, status_timer, "", false);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(worker());
    });

    let poll_timer = Rc::new(Timer::default());
    let poll_ref = Rc::clone(&poll_timer);
    let weak_poll = aw.as_weak();
    let st_done = Rc::clone(&ctx.state);
    let t_done = Rc::clone(status_timer);
    let prog_done = Arc::clone(&ctx.active_progress);
    let mut on_done = Some(on_done);

    poll_timer.start(TimerMode::Repeated, Duration::from_millis(80), move || {
        if let Some(win) = weak_poll.upgrade() {
            let files_total = tracker.files_total.load(Ordering::Relaxed);
            let files_done = tracker.files_done.load(Ordering::Relaxed);
            let bytes_total = tracker.bytes_total.load(Ordering::Relaxed);
            let bytes_done = tracker.bytes_done.load(Ordering::Relaxed);
            if files_total <= 1 && bytes_total > 0 {
                let ratio = (bytes_done as f64 / bytes_total as f64).clamp(0.0, 1.0) as f32;
                win.set_progress_value(ratio);
                let dm = bytes_done as f64 / (1024.0 * 1024.0);
                let tm = bytes_total as f64 / (1024.0 * 1024.0);
                win.set_progress_label(
                    format!("{dm:.1} / {tm:.1} MB ({:.0}%)", ratio * 100.0).into(),
                );
            } else if files_total > 0 {
                let ratio = (files_done as f32 / files_total as f32).clamp(0.0, 1.0);
                win.set_progress_value(ratio);
                win.set_progress_label(
                    format!("{files_done} / {files_total} items ({:.0}%)", ratio * 100.0).into(),
                );
            }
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
            cb(&win, &st_done, &t_done, outcome);
        }
        sync_popup(&win, &st_done.borrow());
        let screen = st_done.borrow().primary_screen_size();
        let view = win.get_view_mode();
        fit_and_center(&win, screen, view.as_str());
    });
}

fn sync_popup(aw: &ActionWindow, ctrl: &AppController) {
    let unlock_targets = ctrl.unlock_targets();
    aw.set_has_drive_root(ctrl.has_drive_in_pending_lock());
    aw.set_remaining_unlock_count(unlock_targets.len() as i32);
    if !ctrl.pending_lock_paths.is_empty() {
        let count = ctrl.pending_lock_paths.len();
        aw.set_multi_select(count > 1);
        aw.set_mixed_unlock_count(unlock_targets.len() as i32);
        let summary = if !unlock_targets.is_empty() {
            format!("{count} unlocked · {} locked", unlock_targets.len())
        } else if count == 1 {
            format!("Target: {}", ctrl.pending_lock_paths[0].display())
        } else {
            format!("{count} items selected")
        };
        aw.set_target_summary(summary.into());
    } else if !unlock_targets.is_empty() {
        aw.set_mixed_unlock_count(0);
        let summary = if unlock_targets.len() == 1 {
            format!("Container: {}", unlock_targets[0].display())
        } else {
            format!(
                "{} containers selected — next: {}",
                unlock_targets.len(),
                unlock_targets[0].display()
            )
        };
        aw.set_target_summary(summary.into());
    } else if let Some(id) = &ctrl.pending_paused_record_id
        && let Some(store) = ctrl.store.as_ref()
        && let Some(rec) = store.records().iter().find(|r| &r.id == id)
    {
        let verb = if ctrl.unlock_action_mode == UnlockActionMode::Rollback {
            "Rollback"
        } else {
            "Resume"
        };
        aw.set_target_summary(format!("{verb}: {}", rec.original_path.display()).into());
    }

    let settings = ctrl
        .store
        .as_ref()
        .map(|s| s.settings())
        .unwrap_or(&ctrl.presets.settings);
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
    aw.set_profile_names(ModelRc::from(Rc::new(VecModel::from(names))));
    aw.set_auto_close_after_action(settings.auto_close_after_action);

    let preserve = aw.get_view_mode() == "lock" && !aw.get_recovery_key_output().is_empty();
    if preserve {
        return;
    }

    aw.set_lock_mode_index(lock_mode_to_index(settings.default_lock_mode));
    aw.set_hide_mode_index(hide_mode_to_index(settings.default_hide_mode));
    aw.set_create_recovery(settings.default_create_recovery_key);
    aw.set_obfuscate_names(settings.obfuscate_vault_names);
    aw.set_delete_protected(settings.default_delete_protection);

    if !ctrl.pending_lock_paths.is_empty() {
        if let Some(defaults) = ctrl.preferred_lock_defaults() {
            aw.set_selected_profile_index(defaults.profile_index.unwrap_or(0) as i32);
            aw.set_lock_mode_index(lock_mode_to_index(defaults.mode));
            aw.set_hide_mode_index(hide_mode_to_index(defaults.hide_mode));
            aw.set_obfuscate_names(defaults.obfuscate_name);
            aw.set_create_recovery(defaults.create_recovery);
            aw.set_delete_protected(defaults.delete_protected);
            apply_auto_lock_to_popup(aw, defaults.auto_lock_secs);
        } else {
            aw.set_selected_profile_index(0);
            apply_auto_lock_to_popup(aw, None);
        }
    } else if !unlock_targets.is_empty() {
        apply_auto_lock_to_popup(aw, ctrl.preferred_unlock_auto_lock());
    }
}

fn fit_and_center(aw: &ActionWindow, screen: Option<(u32, u32)>, view: &str) {
    let logical_w = if view == "lock" { 540.0 } else { 500.0 };
    let weak = aw.as_weak();
    Timer::single_shot(Duration::from_millis(25), move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let handle = w.window();
        let scale = handle.scale_factor().max(1.0);
        let logical_h = w.get_content_height().max(180.0);
        let tw = (logical_w * scale).round() as u32;
        let th = (logical_h * scale).round() as u32;
        handle.set_size(PhysicalSize::new(tw, th));
        if let Some((sw, sh)) = screen {
            let x = sw.saturating_sub(tw) / 2;
            let y = sh.saturating_sub(th) / 2;
            handle.set_position(PhysicalPosition::new(x as i32, y as i32));
        }
    });
}

fn set_popup_status(aw: &ActionWindow, timer: &Timer, msg: &str, is_error: bool) {
    let token = bump_status_gen();
    timer.stop();
    aw.set_status_text(msg.into());
    aw.set_is_error(is_error);
    if !msg.is_empty() {
        let weak = aw.as_weak();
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

fn auto_lock_from_index(idx: i32, custom: &str) -> Result<Option<u64>, String> {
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

fn apply_auto_lock_to_popup(aw: &ActionWindow, secs: Option<u64>) {
    match secs {
        None => aw.set_item_auto_lock_index(0),
        Some(0) => aw.set_item_auto_lock_index(1),
        Some(60) => aw.set_item_auto_lock_index(2),
        Some(300) => aw.set_item_auto_lock_index(3),
        Some(900) => aw.set_item_auto_lock_index(4),
        Some(custom) => {
            aw.set_item_auto_lock_index(5);
            aw.set_item_auto_lock_custom(custom.to_string().into());
        }
    }
}
