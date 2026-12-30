use std::rc::Rc;
use std::sync::Arc;

use slint::ComponentHandle;

use crate::action_popup;
use crate::app_state::execute_unlock_batch;
use crate::app_state::{
    AppController, LockRequest, SettingsUpdate, UnlockActionMode, execute_lock_job,
    execute_resume_job, execute_rollback_job,
};
use crate::ui::MainWindow;
use crate::ui_helpers::{
    UiContext, auto_clear_toast, auto_lock_from_ui, bump_status_gen, hide_mode_from_index,
    lock_mode_from_index, open_lock_view, open_unlock_view, refresh_lists, refresh_ui,
    resize_and_center, set_status, spawn_job_with_progress,
};
use crate::updater;

pub(crate) fn wire_callbacks(window: &MainWindow, ctx: &UiContext) {
    wire_popup_callbacks(window, ctx);
    wire_dashboard_callbacks(window, ctx);
    wire_update_callbacks(window, ctx);
}

fn wire_popup_callbacks(window: &MainWindow, ctx: &UiContext) {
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
    window.on_cancel_operation(move || {
        if let Ok(slot) = active_prog.lock()
            && let Some(tracker) = slot.as_ref()
        {
            tracker.cancel();
        }
    });

    let weak = window.as_weak();
    let active_prog = Arc::clone(&ctx.active_progress);
    window.on_toggle_pause(move || {
        if let Ok(slot) = active_prog.lock()
            && let Some(tracker) = slot.as_ref()
        {
            let next = !tracker.is_paused();
            tracker.set_paused(next);
            if let Some(w) = weak.upgrade() {
                w.set_is_paused(next);
            }
        }
    });

    let weak = window.as_weak();
    let active_prog = Arc::clone(&ctx.active_progress);
    window.on_save_and_pause(move || {
        if let Ok(slot) = active_prog.lock()
            && let Some(tracker) = slot.as_ref()
        {
            tracker.request_save_pause();
            if let Some(w) = weak.upgrade() {
                w.set_is_paused(false);
                w.set_progress_label("Saving resume checkpoint...".into());
            }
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
    let timer = Rc::clone(&ctx.status_timer);
    window.on_switch_to_unlock(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        // Drop the immutable RefCell borrow before mutating controller state.
        let targets = st.borrow().unlock_targets();
        if targets.is_empty() {
            set_status(&w, &timer, "No container path available to unlock.", true);
            return;
        }
        {
            let mut ctrl = st.borrow_mut();
            ctrl.set_unlock_targets(targets);
            ctrl.pending_lock_paths.clear();
            ctrl.unlock_action_mode = UnlockActionMode::Unlock;
            ctrl.pending_paused_record_id = None;
        }
        w.set_unlock_action_label("Unlock Now".into());
        w.set_recovery_key_output("".into());
        w.set_multi_keys_generated(false);
        w.set_password_input("".into());
        w.set_view_mode("unlock".into());
        set_status(&w, &timer, "", false);
        refresh_ui(&w, &st.borrow());
        resize_and_center(&w, &st.borrow(), "unlock");
        w.invoke_focus_password();
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_skip_unlock_item(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let remaining = st.borrow_mut().skip_first_unlock_target();
        if remaining.is_empty() {
            let _ = w.hide();
            return;
        }
        w.set_password_input("".into());
        set_status(&w, &timer, "Skipped item.", false);
        refresh_ui(&w, &st.borrow());
    });

    let weak = window.as_weak();
    let ctx_lf = ctx.clone();
    window.on_browse_lock_file(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let picked = ctx_lf
            .state
            .borrow()
            .pick_file("Select a file to lock", false);
        if let Some(path) = picked {
            if w.get_view_mode() == "dashboard" {
                action_popup::open_lock(&w, &ctx_lf, vec![path]);
            } else {
                open_lock_view(&w, &ctx_lf.state, &ctx_lf.status_timer, vec![path]);
            }
        }
    });

    let weak = window.as_weak();
    let ctx_ld = ctx.clone();
    window.on_browse_lock_folder(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let picked = ctx_ld.state.borrow().pick_folder("Select a folder to lock");
        if let Some(path) = picked {
            if w.get_view_mode() == "dashboard" {
                action_popup::open_lock(&w, &ctx_ld, vec![path]);
            } else {
                open_lock_view(&w, &ctx_ld.state, &ctx_ld.status_timer, vec![path]);
            }
        }
    });

    let weak = window.as_weak();
    let ctx_uf = ctx.clone();
    window.on_browse_unlock_file(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let picked = ctx_uf
            .state
            .borrow()
            .pick_file("Select a .vfg container to unlock", true);
        if let Some(path) = picked {
            if w.get_view_mode() == "dashboard" {
                action_popup::open_unlock(&w, &ctx_uf, vec![path]);
            } else {
                open_unlock_view(&w, &ctx_uf.state, &ctx_uf.status_timer, path);
            }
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
        let auto_lock_secs = match auto_lock_from_ui(&w) {
            Ok(v) => v,
            Err(e) => {
                set_status(&w, &job_ctx.status_timer, &e, true);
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
            reuse_recovery_key: w.get_reuse_recovery_key(),
        };
        let job = match job_ctx.state.borrow().prepare_lock_job(&req) {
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
                    set_status(win, timer_done, &msg, is_err);
                    if is_paused {
                        if !has_recovery && win.get_auto_close_after_action() {
                            let _ = win.hide();
                        }
                    } else if win.get_auto_close_after_action() && !has_recovery {
                        let _ = win.hide();
                    } else if !has_recovery && !st_done.borrow().unlock_targets().is_empty() {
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
                            let paused = done.is_paused;
                            if !paused {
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
                let auto_lock_secs = match auto_lock_from_ui(&w) {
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

fn wire_dashboard_callbacks(window: &MainWindow, ctx: &UiContext) {
    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    window.on_filter_changed(move || {
        if let Some(w) = weak.upgrade() {
            refresh_lists(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    window.on_toggle_select_record(move |id| {
        if let Some(w) = weak.upgrade() {
            st.borrow_mut().toggle_record_selected(id.as_str());
            refresh_lists(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    window.on_select_all_records(move || {
        if let Some(w) = weak.upgrade() {
            st.borrow_mut().select_all_records();
            refresh_lists(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    window.on_clear_selection(move || {
        if let Some(w) = weak.upgrade() {
            st.borrow_mut().clear_record_selection();
            refresh_lists(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let ctx_bl = ctx.clone();
    window.on_lock_selected(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let paths = ctx_bl.state.borrow().selected_lock_paths();
        if !paths.is_empty() {
            ctx_bl.state.borrow_mut().clear_record_selection();
            refresh_lists(&w, &ctx_bl.state.borrow());
            action_popup::open_lock(&w, &ctx_bl, paths);
        }
    });

    let weak = window.as_weak();
    let ctx_bu = ctx.clone();
    window.on_unlock_selected(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let paths = ctx_bu.state.borrow().selected_unlock_paths();
        if !paths.is_empty() {
            ctx_bu.state.borrow_mut().clear_record_selection();
            refresh_lists(&w, &ctx_bu.state.borrow());
            action_popup::open_unlock(&w, &ctx_bu, paths);
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_lock_all_pending(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let db_path = st.borrow().db_path.clone();
        let pending = crate::relock::pending_relock_count(&db_path);
        if pending == 0 {
            set_status(&w, &timer, "No unlocked items queued for auto-lock.", false);
            return;
        }
        set_status(&w, &timer, "Locking all queued unlocked items...", false);
        let weak_cb = weak.clone();
        let st_cb_needed = db_path.clone();
        std::thread::spawn(move || {
            let count = crate::relock::relock_all_pending(&st_cb_needed);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = weak_cb.upgrade() {
                    bump_status_gen();
                    win.set_is_error(false);
                    win.set_status_text(
                        format!("Auto-locked {count}/{pending} queued item(s).").into(),
                    );
                    auto_clear_toast(weak_cb.clone(), false);
                }
            });
        });
    });

    let weak = window.as_weak();
    let timer = Rc::clone(&ctx.status_timer);
    window.on_copy_record_recovery(move |id| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        match AppController::get_record_recovery_key(id.as_str()) {
            Ok(key) => {
                w.set_clipboard_staging(key.as_str().into());
                w.invoke_copy_staged();
                w.set_clipboard_staging("".into());
                set_status(&w, &timer, "Recovery Key copied to clipboard.", false);
            }
            Err(e) => set_status(&w, &timer, &e, true),
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_regen_record_recovery(move |id| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        match st.borrow_mut().regenerate_record_recovery_key(id.as_str()) {
            Ok(key) => {
                w.set_clipboard_staging(key.as_str().into());
                w.invoke_copy_staged();
                w.set_clipboard_staging("".into());
                set_status(
                    &w,
                    &timer,
                    "New Recovery Key generated and copied to clipboard.",
                    false,
                );
            }
            Err(e) => set_status(&w, &timer, &e, true),
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_confirm_action(move |kind, target_id| {
        if let Some(w) = weak.upgrade() {
            let res = match kind.as_str() {
                "remove-record" => st.borrow_mut().remove_record(target_id.as_str()),
                "remove-selected" => st.borrow_mut().remove_selected_records().map(|_| ()),
                "clear-records" => st.borrow_mut().clear_all_records().map(|_| ()),
                "remove-profile" => st.borrow_mut().remove_profile(target_id.as_str()),
                "disable-master" => st.borrow_mut().disable_master_password(),
                "unregister-shell" => st.borrow().unregister_shell(),
                _ => Ok(()),
            };
            match res {
                Ok(()) => {
                    let msg = match kind.as_str() {
                        "remove-record" => "Removed from dashboard list (.vfg file kept intact).",
                        "remove-selected" => {
                            "Selected items removed from dashboard (.vfg files kept intact)."
                        }
                        "clear-records" => "All tracked items cleared (.vfg files kept intact).",
                        "remove-profile" => "Profile deleted.",
                        "disable-master" => "Master Password disabled.",
                        "unregister-shell" => "Shell integration removed.",
                        _ => "Done.",
                    };
                    set_status(&w, &timer, msg, false);
                }
                Err(e) => set_status(&w, &timer, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_unlock_master(move |pw| {
        if let Some(w) = weak.upgrade() {
            match st.borrow_mut().unlock_master(pw.as_str()) {
                Ok(()) => {
                    w.set_master_password_input("".into());
                    w.set_view_mode("dashboard".into());
                    refresh_ui(&w, &st.borrow());
                    set_status(&w, &timer, "Dashboard unlocked.", false);
                }
                Err(e) => set_status(&w, &timer, &e, true),
            }
        }
    });

    let weak = window.as_weak();
    let ctx_ur = ctx.clone();
    window.on_unlock_record(move |id| {
        if let Some(w) = weak.upgrade() {
            let path = ctx_ur
                .state
                .borrow()
                .store
                .as_ref()
                .and_then(|s| s.records().iter().find(|r| r.id == id.as_str()))
                .map(|r| r.vault_path.clone());
            if let Some(p) = path {
                action_popup::open_unlock(&w, &ctx_ur, vec![p]);
            }
        }
    });

    let weak = window.as_weak();
    let ctx_lr = ctx.clone();
    window.on_lock_record(move |id| {
        if let Some(w) = weak.upgrade() {
            let path = ctx_lr
                .state
                .borrow()
                .store
                .as_ref()
                .and_then(|s| s.records().iter().find(|r| r.id == id.as_str()))
                .map(|r| r.original_path.clone());
            if let Some(p) = path {
                action_popup::open_lock(&w, &ctx_lr, vec![p]);
            }
        }
    });

    let weak = window.as_weak();
    let ctx_rr = ctx.clone();
    window.on_resume_record(move |id| {
        if let Some(w) = weak.upgrade() {
            action_popup::open_paused(&w, &ctx_rr, id.to_string(), UnlockActionMode::Resume);
        }
    });

    let weak = window.as_weak();
    let ctx_rb = ctx.clone();
    window.on_rollback_record(move |id| {
        if let Some(w) = weak.upgrade() {
            action_popup::open_paused(&w, &ctx_rb, id.to_string(), UnlockActionMode::Rollback);
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_reveal_record(move |id| {
        if let Some(w) = weak.upgrade()
            && let Err(e) = st.borrow().reveal_record(id.as_str())
        {
            set_status(&w, &timer, &e, true);
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_remove_record(move |id| {
        if let Some(w) = weak.upgrade() {
            if let Err(e) = st.borrow_mut().remove_record(id.as_str()) {
                set_status(&w, &timer, &e, true);
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_add_profile(move || {
        if let Some(w) = weak.upgrade() {
            let res = st.borrow_mut().add_profile(
                w.get_new_profile_name().to_string(),
                w.get_new_profile_password().as_str(),
                w.get_new_profile_timeout().as_str(),
                lock_mode_from_index(w.get_new_profile_mode_index()),
                w.get_new_profile_hint().to_string(),
            );
            match res {
                Ok(()) => {
                    w.set_new_profile_name("".into());
                    w.set_new_profile_password("".into());
                    w.set_new_profile_timeout("".into());
                    w.set_new_profile_hint("".into());
                    set_status(&w, &timer, "Profile added.", false);
                    w.set_new_profile_mode_index(w.get_default_lock_mode_index());
                }
                Err(e) => set_status(&w, &timer, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_save_profile_edit(move || {
        if let Some(w) = weak.upgrade() {
            let id = w.get_editing_profile_id();
            let res = st.borrow_mut().update_profile(
                id.as_str(),
                w.get_new_profile_name().to_string(),
                w.get_new_profile_password().as_str(),
                w.get_new_profile_timeout().as_str(),
                lock_mode_from_index(w.get_new_profile_mode_index()),
                w.get_new_profile_hint().to_string(),
            );
            match res {
                Ok(()) => {
                    w.set_editing_profile_id("".into());
                    w.set_new_profile_name("".into());
                    w.set_new_profile_password("".into());
                    w.set_new_profile_timeout("".into());
                    w.set_new_profile_hint("".into());
                    set_status(&w, &timer, "Profile updated.", false);
                    w.set_new_profile_mode_index(w.get_default_lock_mode_index());
                }
                Err(e) => set_status(&w, &timer, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    window.on_cancel_profile_edit(move || {
        if let Some(w) = weak.upgrade() {
            w.set_editing_profile_id("".into());
            w.set_new_profile_name("".into());
            w.set_new_profile_password("".into());
            w.set_new_profile_timeout("".into());
            w.set_new_profile_hint("".into());
            w.set_new_profile_mode_index(w.get_default_lock_mode_index());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_remove_profile(move |id| {
        if let Some(w) = weak.upgrade() {
            if let Err(e) = st.borrow_mut().remove_profile(id.as_str()) {
                set_status(&w, &timer, &e, true);
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_save_settings(move || {
        if let Some(w) = weak.upgrade() {
            let timeout_text = w.get_default_timeout_text();
            let quick_mb_text = w.get_quick_header_mb_text();
            let update = SettingsUpdate {
                auto_lock: w.get_auto_lock_enabled(),
                timeout_text: timeout_text.as_str(),
                default_lock_mode: lock_mode_from_index(w.get_default_lock_mode_index()),
                hide_mode: hide_mode_from_index(w.get_hide_mode_index()),
                obfuscate_names: w.get_obfuscate_names(),
                quick_header_mb_text: quick_mb_text.as_str(),
                check_updates: w.get_check_updates_startup(),
                auto_close: w.get_auto_close_after_action(),
                delete_protection: w.get_default_delete_protection(),
                create_recovery: w.get_default_create_recovery(),
                clear_recent_on_lock: w.get_clear_recent_on_lock(),
                lock_on_close: w.get_lock_on_close(),
                theme_index: w.get_theme_index().clamp(0, 3) as u8,
                default_reuse_recovery_key: w.get_default_reuse_recovery(),
            };
            // Auto-save runs on every edit/toggle; ignore incomplete numeric text while typing.
            if let Err(e) = st.borrow_mut().save_settings(&update)
                && !timeout_text.trim().is_empty()
                && !quick_mb_text.trim().is_empty()
            {
                set_status(&w, &timer, &e, true);
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_set_master_password(move |pw| {
        if let Some(w) = weak.upgrade() {
            match st.borrow_mut().set_master_password(pw.as_str()) {
                Ok(()) => {
                    w.set_master_password_input("".into());
                    set_status(&w, &timer, "Master Password enabled.", false);
                }
                Err(e) => set_status(&w, &timer, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_disable_master_password(move || {
        if let Some(w) = weak.upgrade() {
            match st.borrow_mut().disable_master_password() {
                Ok(()) => set_status(&w, &timer, "Master Password disabled.", false),
                Err(e) => set_status(&w, &timer, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_register_shell(move || {
        if let Some(w) = weak.upgrade() {
            match st.borrow().register_shell() {
                Ok(()) => set_status(
                    &w,
                    &timer,
                    "Context menu and .vfg association registered.",
                    false,
                ),
                Err(e) => set_status(&w, &timer, &e, true),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_unregister_shell(move || {
        if let Some(w) = weak.upgrade() {
            match st.borrow().unregister_shell() {
                Ok(()) => set_status(&w, &timer, "Shell integration removed.", false),
                Err(e) => set_status(&w, &timer, &e, true),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_export_backup(move || {
        if let Some(w) = weak.upgrade() {
            let pw = w.get_backup_password_input();
            match st.borrow().export_backup_text(pw.as_str()) {
                Ok(text) => {
                    w.set_backup_text_input(text.into());
                    set_status(
                        &w,
                        &timer,
                        "Encrypted backup generated. Copy and store it safely.",
                        false,
                    );
                }
                Err(e) => set_status(&w, &timer, &e, true),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_import_backup(move || {
        if let Some(w) = weak.upgrade() {
            let text = w.get_backup_text_input();
            let pw = w.get_backup_password_input();
            match st
                .borrow_mut()
                .import_backup_text(text.as_str(), pw.as_str())
            {
                Ok(()) => {
                    w.set_backup_password_input("".into());
                    set_status(&w, &timer, "Backup restored successfully.", false);
                    refresh_ui(&w, &st.borrow());
                }
                Err(e) => set_status(&w, &timer, &e, true),
            }
        }
    });
}

fn wire_update_callbacks(window: &MainWindow, ctx: &UiContext) {
    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_open_url(move |url| {
        if let Some(w) = weak.upgrade()
            && let Err(e) = st.borrow().open_url(url.as_str())
        {
            set_status(&w, &timer, &e, true);
        }
    });

    let weak = window.as_weak();
    let pending_cb = Arc::clone(&ctx.pending_update);
    window.on_check_updates(move || {
        if let Some(w) = weak.upgrade() {
            bump_status_gen();
            w.set_is_error(false);
            w.set_status_text("Checking GitHub Releases for updates...".into());
        }
        let weak_cb = weak.clone();
        let pending_inner = Arc::clone(&pending_cb);
        std::thread::spawn(move || {
            let result = updater::check_latest_release(env!("CARGO_PKG_VERSION"));
            let _ = slint::invoke_from_event_loop(move || {
                let Some(w) = weak_cb.upgrade() else {
                    return;
                };
                match result {
                    Ok(updater::UpdateCheck::UpToDate(ver)) => {
                        if let Ok(mut slot) = pending_inner.lock() {
                            *slot = None;
                        }
                        w.set_available_update("".into());
                        w.set_is_error(false);
                        w.set_status_text(format!("You are up to date (v{ver}).").into());
                        auto_clear_toast(weak_cb.clone(), false);
                    }
                    Ok(updater::UpdateCheck::Available(info)) => {
                        let ver = info.version.clone();
                        if let Ok(mut slot) = pending_inner.lock() {
                            *slot = Some(info);
                        }
                        bump_status_gen();
                        w.set_available_update(ver.as_str().into());
                        w.set_is_error(false);
                        w.set_status_text(
                            format!("Update v{ver} is available. Click the header badge to download & verify.").into(),
                        );
                    }
                    Err(err) => {
                        w.set_is_error(true);
                        w.set_status_text(err.into());
                        auto_clear_toast(weak_cb.clone(), true);
                    }
                }
            });
        });
    });

    let weak = window.as_weak();
    let pending_dl = Arc::clone(&ctx.pending_update);
    window.on_install_update(move || {
        let Some(info) = pending_dl.lock().ok().and_then(|s| s.clone()) else {
            return;
        };
        if let Some(w) = weak.upgrade() {
            bump_status_gen();
            w.set_is_error(false);
            w.set_status_text(
                format!("Downloading & verifying v{} (SHA-256)...", info.version).into(),
            );
        }
        let weak_cb = weak.clone();
        let fallback_url = info.html_url.clone();
        std::thread::spawn(move || {
            let dest_dir = std::env::temp_dir().join("vaultforge-updates");
            let result = updater::download_and_verify(&info, &dest_dir);
            let _ = slint::invoke_from_event_loop(move || {
                let Some(w) = weak_cb.upgrade() else {
                    return;
                };
                let platform = vault_platform::current_platform();
                match result {
                    Ok(path) => {
                        let is_win_setup = cfg!(target_os = "windows")
                            && path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.ends_with("-setup.exe"));
                        if is_win_setup && std::process::Command::new(&path).spawn().is_ok() {
                            w.set_is_error(false);
                            w.set_status_text("Verified! Launching installer...".into());
                            let _ = w.hide();
                        } else {
                            w.set_is_error(false);
                            w.set_status_text(
                                format!("SHA-256 verified! Saved to {}", path.display()).into(),
                            );
                            auto_clear_toast(weak_cb.clone(), false);
                            let _ = platform.reveal_in_file_manager(&path);
                        }
                    }
                    Err(err) => {
                        w.set_is_error(true);
                        w.set_status_text(format!("{err} Opening release page.").into());
                        auto_clear_toast(weak_cb.clone(), true);
                        let _ = platform.open_url(&fallback_url);
                    }
                }
            });
        });
    });
}
