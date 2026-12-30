use std::rc::Rc;

use slint::ComponentHandle;

use crate::action_popup;
use crate::app_state::{AppController, SettingsUpdate, UnlockActionMode};
use crate::ui::MainWindow;
use crate::ui_helpers::{
    UiContext, auto_clear_toast, bump_status_gen, hide_mode_from_index, lock_mode_from_index,
    refresh_lists, refresh_ui, set_status,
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
                    set_status(&w, &timer, "Profile added.", false);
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
                    clear_profile_form(&w);
                    set_status(&w, &timer, "Profile updated.", false);
                }
                Err(e) => set_status(&w, &timer, &e, true),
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

fn clear_profile_form(w: &MainWindow) {
    w.set_editing_profile_id("".into());
    w.set_new_profile_name("".into());
    w.set_new_profile_password("".into());
    w.set_new_profile_timeout("".into());
    w.set_new_profile_hint("".into());
    w.set_new_profile_mode_index(w.get_default_lock_mode_index());
}
