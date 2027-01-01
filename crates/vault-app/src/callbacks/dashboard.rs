use std::rc::Rc;
use std::time::Duration;

use slint::{ComponentHandle, Model, Timer, TimerMode};

use crate::action_popup;
use crate::controller::AppController;
use crate::job_types::{ItemSettingsUpdate, SettingsUpdate, UnlockActionMode};
use crate::ui::MainWindow;
use crate::ui_helpers::{
    StatusKind, UiContext, auto_lock_choice_to_ui, format_short_duration, hide_mode_from_index,
    hide_mode_to_index, lock_mode_from_index, lock_mode_to_index, parse_auto_lock_choice,
    refresh_lists, refresh_ui, set_status, show_toast,
};

pub(super) fn wire_dashboard_callbacks(window: &MainWindow, ctx: &UiContext) {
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
            let visible_ids: Vec<String> = w
                .get_records()
                .iter()
                .map(|row| row.id.to_string())
                .collect();
            st.borrow_mut().set_selected_record_ids(visible_ids);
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
            set_status(
                &w,
                &timer,
                "No unlocked items queued for auto-lock.",
                StatusKind::Info,
            );
            return;
        }
        set_status(
            &w,
            &timer,
            "Locking all queued unlocked items...",
            StatusKind::Info,
        );
        let weak_cb = weak.clone();
        let st_cb_needed = db_path.clone();
        std::thread::spawn(move || {
            let count = crate::relock::relock_all_pending(&st_cb_needed);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(win) = weak_cb.upgrade() {
                    let kind = if count == pending {
                        StatusKind::Success
                    } else {
                        StatusKind::Warning
                    };
                    show_toast(
                        &win,
                        &format!("Auto-locked {count}/{pending} queued item(s)."),
                        kind,
                        true,
                    );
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
                set_status(
                    &w,
                    &timer,
                    "Recovery Key copied to clipboard.",
                    StatusKind::Success,
                );
            }
            Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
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
                    StatusKind::Success,
                );
            }
            Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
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
                    set_status(&w, &timer, msg, StatusKind::Success);
                }
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
            }
            refresh_ui(&w, &st.borrow());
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
            set_status(&w, &timer, &e, StatusKind::Error);
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_cancel_auto_lock(move |id| {
        if let Some(w) = weak.upgrade() {
            match st.borrow().remove_from_auto_lock_queue(id.as_str()) {
                Ok(()) => {
                    refresh_lists(&w, &st.borrow());
                    set_status(
                        &w,
                        &timer,
                        "Removed from auto-lock queue for this session.",
                        StatusKind::Info,
                    );
                }
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    window.on_open_item_settings(move |id| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let ctrl = st.borrow();
        let Some(store) = ctrl.store.as_ref() else {
            return;
        };
        let Some(rec) = store.records().iter().find(|r| r.id == id.as_str()) else {
            return;
        };
        let queued_secs = (rec.state == vault_db::ItemState::Unlocked)
            .then(|| {
                crate::relock::queue_timeout_map(&ctrl.db_path)
                    .get(&rec.id)
                    .copied()
            })
            .flatten();
        let (auto_idx, auto_custom) = auto_lock_choice_to_ui(rec.auto_lock_secs);
        w.set_item_settings_id(rec.id.as_str().into());
        w.set_item_settings_name(rec.display_name.as_str().into());
        w.set_item_settings_status(AppController::record_status(rec).into());
        w.set_item_settings_locked(rec.state == vault_db::ItemState::Locked);
        w.set_item_settings_paused(rec.state == vault_db::ItemState::Paused);
        w.set_item_settings_has_recovery(AppController::record_has_recovery_key(&rec.id));
        w.set_item_settings_queued(queued_secs.is_some());
        w.set_item_settings_queued_label(
            queued_secs
                .map(format_short_duration)
                .unwrap_or_default()
                .into(),
        );
        w.set_item_settings_profile_index(
            ctrl.profile_index_for_id(rec.profile_id.as_deref()) as i32
        );
        w.set_item_settings_mode_index(lock_mode_to_index(rec.lock_mode));
        w.set_item_settings_hide_index(hide_mode_to_index(rec.hide_mode));
        w.set_item_settings_obfuscate(rec.obfuscate_name);
        w.set_item_settings_delete_protected(rec.delete_protected);
        w.set_item_settings_create_recovery(rec.create_recovery);
        w.set_item_settings_reuse_recovery(rec.reuse_recovery_key);
        w.set_item_settings_auto_lock_index(auto_idx);
        w.set_item_settings_auto_lock_custom(
            auto_custom.unwrap_or_else(|| "120".to_owned()).into(),
        );
        w.set_item_settings_hint(rec.password_hint.as_deref().unwrap_or("").into());
        w.set_item_settings_open(true);
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_save_item_settings(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let auto_lock_secs = match parse_auto_lock_choice(
            w.get_item_settings_auto_lock_index(),
            w.get_item_settings_auto_lock_custom().as_str(),
        ) {
            Ok(v) => v,
            Err(e) => {
                set_status(&w, &timer, &e, StatusKind::Error);
                return;
            }
        };
        let id = w.get_item_settings_id();
        let hint = w.get_item_settings_hint();
        let update = ItemSettingsUpdate {
            id: id.as_str(),
            profile_index: w.get_item_settings_profile_index().max(0) as usize,
            mode: lock_mode_from_index(w.get_item_settings_mode_index()),
            hide_mode: hide_mode_from_index(w.get_item_settings_hide_index()),
            obfuscate_name: w.get_item_settings_obfuscate(),
            create_recovery: w.get_item_settings_create_recovery(),
            reuse_recovery_key: w.get_item_settings_reuse_recovery(),
            delete_protected: w.get_item_settings_delete_protected(),
            auto_lock_secs,
            password_hint: Some(hint.as_str()),
        };
        // Drop RefMut before match arms call `st.borrow()` in `refresh_lists`.
        let result = st.borrow_mut().update_item_settings(&update);
        match result {
            Ok(()) => {
                w.set_item_settings_open(false);
                refresh_lists(&w, &st.borrow());
                set_status(&w, &timer, "Item settings updated.", StatusKind::Success);
            }
            Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_toggle_default_profile(move |id| {
        if let Some(w) = weak.upgrade() {
            match st.borrow_mut().toggle_default_profile(id.as_str()) {
                Ok(true) => set_status(&w, &timer, "Default profile updated.", StatusKind::Success),
                Ok(false) => set_status(&w, &timer, "Default profile cleared.", StatusKind::Info),
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    wire_profile_and_settings_callbacks(window, ctx);
}

fn wire_profile_and_settings_callbacks(window: &MainWindow, ctx: &UiContext) {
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
                    clear_profile_form(&w);
                    set_status(&w, &timer, "Profile added.", StatusKind::Success);
                }
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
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
                    clear_profile_form(&w);
                    set_status(&w, &timer, "Profile updated.", StatusKind::Success);
                }
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    window.on_cancel_profile_edit(move || {
        if let Some(w) = weak.upgrade() {
            clear_profile_form(&w);
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    let save_timer = Rc::new(Timer::default());
    window.on_save_settings(move || {
        // Debounce rapid keystrokes so DB encryption/fsync runs once after editing pauses.
        let w_inner = weak.clone();
        let st_inner = Rc::clone(&st);
        let t_inner = Rc::clone(&timer);
        save_timer.stop();
        save_timer.start(
            TimerMode::SingleShot,
            Duration::from_millis(250),
            move || {
                if let Some(w) = w_inner.upgrade() {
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
                        theme_index: w.get_theme_index().clamp(0, 7) as u8,
                        default_reuse_recovery_key: w.get_default_reuse_recovery(),
                        include_prereleases: w.get_include_prereleases(),
                    };
                    if let Err(e) = st_inner.borrow_mut().save_settings(&update)
                        && !timeout_text.trim().is_empty()
                        && !quick_mb_text.trim().is_empty()
                    {
                        set_status(&w, &t_inner, &e, StatusKind::Error);
                    }
                }
            },
        );
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_set_master_password(move |pw| {
        if let Some(w) = weak.upgrade() {
            match st.borrow_mut().set_master_password(pw.as_str()) {
                Ok(()) => {
                    w.set_master_password_input("".into());
                    set_status(&w, &timer, "Master Password enabled.", StatusKind::Success);
                }
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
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
                    StatusKind::Success,
                ),
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_unregister_shell(move || {
        if let Some(w) = weak.upgrade() {
            match st.borrow().unregister_shell() {
                Ok(()) => set_status(
                    &w,
                    &timer,
                    "Shell integration removed.",
                    StatusKind::Success,
                ),
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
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
                        StatusKind::Success,
                    );
                }
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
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
            // Drop RefMut before `Ok(())` calls `st.borrow()` in `refresh_ui`.
            let result = st
                .borrow_mut()
                .import_backup_text(text.as_str(), pw.as_str());
            match result {
                Ok(()) => {
                    w.set_backup_password_input("".into());
                    set_status(
                        &w,
                        &timer,
                        "Backup restored successfully.",
                        StatusKind::Success,
                    );
                    refresh_ui(&w, &st.borrow());
                }
                Err(e) => set_status(&w, &timer, &e, StatusKind::Error),
            }
        }
    });
}

fn clear_profile_form(w: &MainWindow) {
    w.set_editing_profile_id("".into());
    w.set_new_profile_name("".into());
    w.set_new_profile_password("".into());
    w.set_new_profile_timeout("".into());
    w.set_new_profile_hint("".into());
    w.set_new_profile_mode_index(w.get_default_lock_mode_index());
}
