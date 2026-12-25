#![cfg_attr(all(not(test), target_os = "windows"), windows_subsystem = "windows")]

mod app_state;
mod cli;
mod updater;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use app_state::{AppController, LockRequest, SettingsUpdate};
use cli::{LaunchAction, parse_args};
use slint::{ComponentHandle, ModelRc, PhysicalPosition, SharedString, VecModel};
use vault_core::LockMode;
use vault_db::{HideMode, ItemState};
use vault_ipc::{CollectOutcome, EndpointKind, collect_multi_select, endpoint_name};

#[allow(
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unsafe_code
)]
mod ui {
    slint::include_modules!();
}

use ui::{MainWindow, ProfileRow, RecordRow};

fn main() {
    let action = parse_args(std::env::args().skip(1));
    if action == LaunchAction::Agent {
        vault_agent::run_agent();
        return;
    }

    let mut ctrl = match AppController::new() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("VaultForge failed to start: {err}");
            return;
        }
    };

    let initial_view = match action {
        LaunchAction::RegisterShell => {
            let _ = ctrl.register_shell();
            return;
        }
        LaunchAction::UnregisterShell => {
            let _ = ctrl.unregister_shell();
            return;
        }
        LaunchAction::Agent => return,
        LaunchAction::AutoRelock { .. } => {
            // Silent relock requires an in-memory unlocked password session; avoid data loss.
            return;
        }
        LaunchAction::Unlock { path } => {
            ctrl.pending_unlock_path = Some(path);
            "unlock"
        }
        LaunchAction::Context { paths } => {
            let ep = endpoint_name(EndpointKind::Collector);
            match collect_multi_select(&ep, paths, Duration::from_millis(180)) {
                Ok(CollectOutcome::ForwardedToExisting) => return,
                Ok(CollectOutcome::Collected(collected)) => {
                    if AppController::all_are_vaults(&collected) && collected.len() == 1 {
                        ctrl.pending_unlock_path = collected.into_iter().next();
                        "unlock"
                    } else {
                        ctrl.pending_lock_paths = collected;
                        "lock"
                    }
                }
                Err(_) => return,
            }
        }
        LaunchAction::Dashboard => {
            if ctrl.needs_master_password() {
                "master"
            } else {
                "dashboard"
            }
        }
    };

    let Ok(window) = MainWindow::new() else {
        return;
    };
    let state = Rc::new(RefCell::new(ctrl));
    let pending_update: Arc<Mutex<Option<updater::ReleaseInfo>>> = Arc::new(Mutex::new(None));

    window.set_view_mode(initial_view.into());
    window.set_app_version(env!("CARGO_PKG_VERSION").into());
    refresh_ui(&window, &state.borrow());
    wire_callbacks(&window, Rc::clone(&state), Arc::clone(&pending_update));
    center_window(&window, &state.borrow());
    let check_on_startup = state
        .borrow()
        .store
        .as_ref()
        .is_some_and(|s| s.settings().check_updates_on_startup);
    if check_on_startup {
        spawn_startup_update_check(window.as_weak(), Arc::clone(&pending_update));
    }
    let _ = window.run();
}

fn wire_callbacks(
    window: &MainWindow,
    state: Rc<RefCell<AppController>>,
    pending_update: Arc<Mutex<Option<updater::ReleaseInfo>>>,
) {
    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_unlock_master(move |pw| {
        if let Some(w) = weak.upgrade() {
            let res = st.borrow_mut().unlock_master(pw.as_str());
            match res {
                Ok(()) => {
                    w.set_master_password_input("".into());
                    w.set_view_mode("dashboard".into());
                    set_status(&w, "Dashboard unlocked.", false);
                }
                Err(e) => set_status(&w, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_submit_lock(move || {
        if let Some(w) = weak.upgrade() {
            let pw = w.get_password_input();
            let idx = w.get_selected_profile_index().max(0) as usize;
            let quick = w.get_lock_mode_quick();
            let rec = w.get_create_recovery();
            let bundle = w.get_bundle_multi();
            let hide_mode = hide_mode_from_index(w.get_hide_mode_index());
            let obfuscate = w.get_obfuscate_names();
            let req = LockRequest {
                typed_password: pw.as_str(),
                profile_index: idx,
                quick_mode: quick,
                create_recovery: rec,
                bundle_multi: bundle,
                hide_mode,
                obfuscate_name: obfuscate,
            };
            match st.borrow_mut().lock_selected(&req) {
                Ok((msg, recovery)) => {
                    w.set_password_input("".into());
                    if let Some(key) = recovery {
                        w.set_recovery_key_output(key.as_str().into());
                    }
                    set_status(&w, &msg, false);
                }
                Err(e) => set_status(&w, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_submit_unlock(move || {
        if let Some(w) = weak.upgrade() {
            let secret = w.get_password_input();
            let use_rc = w.get_unlock_with_recovery();
            match st.borrow_mut().unlock_current(secret.as_str(), use_rc) {
                Ok(msg) => {
                    w.set_password_input("".into());
                    set_status(&w, &msg, false);
                }
                Err(e) => set_status(&w, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_open_dashboard(move || {
        if let Some(w) = weak.upgrade() {
            let next = if st.borrow().needs_master_password() {
                "master"
            } else {
                "dashboard"
            };
            w.set_view_mode(next.into());
            set_status(&w, "", false);
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_unlock_record(move |id| {
        if let Some(w) = weak.upgrade() {
            let path = st
                .borrow()
                .store
                .as_ref()
                .and_then(|s| s.records().iter().find(|r| r.id == id.as_str()))
                .map(|r| r.vault_path.clone());
            if let Some(p) = path {
                st.borrow_mut().pending_unlock_path = Some(p);
                w.set_view_mode("unlock".into());
                set_status(&w, "", false);
                refresh_ui(&w, &st.borrow());
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_reveal_record(move |id| {
        if let Some(w) = weak.upgrade()
            && let Err(e) = st.borrow().reveal_record(id.as_str())
        {
            set_status(&w, &e, true);
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_remove_record(move |id| {
        if let Some(w) = weak.upgrade() {
            if let Err(e) = st.borrow_mut().remove_record(id.as_str()) {
                set_status(&w, &e, true);
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_add_profile(move || {
        if let Some(w) = weak.upgrade() {
            let res = st.borrow_mut().add_profile(
                w.get_new_profile_name().to_string(),
                w.get_new_profile_password().as_str(),
                w.get_new_profile_timeout().as_str(),
                w.get_new_profile_cache(),
            );
            match res {
                Ok(()) => {
                    w.set_new_profile_name("".into());
                    w.set_new_profile_password("".into());
                    w.set_new_profile_timeout("".into());
                    set_status(&w, "Profile added.", false);
                }
                Err(e) => set_status(&w, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_remove_profile(move |id| {
        if let Some(w) = weak.upgrade() {
            if let Err(e) = st.borrow_mut().remove_profile(id.as_str()) {
                set_status(&w, &e, true);
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_save_settings(move || {
        if let Some(w) = weak.upgrade() {
            let timeout_text = w.get_default_timeout_text();
            let quick_mb_text = w.get_quick_header_mb_text();
            let update = SettingsUpdate {
                auto_lock: w.get_auto_lock_enabled(),
                timeout_text: timeout_text.as_str(),
                quick_mode: w.get_default_quick_mode(),
                hide_mode: hide_mode_from_index(w.get_hide_mode_index()),
                obfuscate_names: w.get_obfuscate_names(),
                quick_header_mb_text: quick_mb_text.as_str(),
                check_updates: w.get_check_updates_startup(),
            };
            let res = st.borrow_mut().save_settings(&update);
            match res {
                Ok(()) => set_status(&w, "Settings saved.", false),
                Err(e) => set_status(&w, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_set_master_password(move |pw| {
        if let Some(w) = weak.upgrade() {
            match st.borrow_mut().set_master_password(pw.as_str()) {
                Ok(()) => {
                    w.set_master_password_input("".into());
                    set_status(&w, "Master Password enabled.", false);
                }
                Err(e) => set_status(&w, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_disable_master_password(move || {
        if let Some(w) = weak.upgrade() {
            match st.borrow_mut().disable_master_password() {
                Ok(()) => set_status(&w, "Master Password disabled.", false),
                Err(e) => set_status(&w, &e, true),
            }
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_register_shell(move || {
        if let Some(w) = weak.upgrade() {
            match st.borrow().register_shell() {
                Ok(()) => set_status(&w, "Context menu and .vfg association registered.", false),
                Err(e) => set_status(&w, &e, true),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_unregister_shell(move || {
        if let Some(w) = weak.upgrade() {
            match st.borrow().unregister_shell() {
                Ok(()) => set_status(&w, "Shell integration removed.", false),
                Err(e) => set_status(&w, &e, true),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_open_url(move |url| {
        if let Some(w) = weak.upgrade()
            && let Err(e) = st.borrow().open_url(url.as_str())
        {
            set_status(&w, &e, true);
        }
    });

    let weak = window.as_weak();
    let pending_cb = Arc::clone(&pending_update);
    window.on_check_updates(move || {
        if let Some(w) = weak.upgrade() {
            set_status(&w, "Checking GitHub Releases for updates...", false);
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
                        set_status(&w, &format!("You are up to date (v{ver})."), false);
                    }
                    Ok(updater::UpdateCheck::Available(info)) => {
                        let ver = info.version.clone();
                        if let Ok(mut slot) = pending_inner.lock() {
                            *slot = Some(info);
                        }
                        w.set_available_update(ver.as_str().into());
                        set_status(
                            &w,
                            &format!("Update v{ver} is available. Click the header badge to download & verify."),
                            false,
                        );
                    }
                    Err(err) => set_status(&w, &err, true),
                }
            });
        });
    });

    let weak = window.as_weak();
    let pending_dl = Arc::clone(&pending_update);
    window.on_install_update(move || {
        let Some(info) = pending_dl.lock().ok().and_then(|s| s.clone()) else {
            return;
        };
        if let Some(w) = weak.upgrade() {
            set_status(
                &w,
                &format!("Downloading & verifying v{} (SHA-256)...", info.version),
                false,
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
                        set_status(
                            &w,
                            &format!("SHA-256 verified! Update saved to {}", path.display()),
                            false,
                        );
                        let _ = platform.reveal_in_file_manager(&path);
                    }
                    Err(err) => {
                        set_status(&w, &format!("{err} Opening release page."), true);
                        let _ = platform.open_url(&fallback_url);
                    }
                }
            });
        });
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
    window.on_export_backup(move || {
        if let Some(w) = weak.upgrade() {
            let pw = w.get_backup_password_input();
            match st.borrow().export_backup_text(pw.as_str()) {
                Ok(text) => {
                    w.set_backup_text_input(text.into());
                    set_status(
                        &w,
                        "Encrypted backup generated. Copy and store it safely.",
                        false,
                    );
                }
                Err(e) => set_status(&w, &e, true),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&state);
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
                    set_status(&w, "Backup restored successfully.", false);
                    refresh_ui(&w, &st.borrow());
                }
                Err(e) => set_status(&w, &e, true),
            }
        }
    });
}

fn refresh_ui(window: &MainWindow, ctrl: &AppController) {
    if !ctrl.pending_lock_paths.is_empty() {
        let count = ctrl.pending_lock_paths.len();
        window.set_multi_select(count > 1);
        let summary = if count == 1 {
            format!("Target: {}", ctrl.pending_lock_paths[0].display())
        } else {
            format!("{count} items selected")
        };
        window.set_target_summary(summary.into());
    } else if let Some(path) = &ctrl.pending_unlock_path {
        window.set_target_summary(format!("Container: {}", path.display()).into());
    }

    let Some(store) = ctrl.store.as_ref() else {
        return;
    };

    let settings = store.settings();
    window.set_auto_lock_enabled(settings.auto_lock_enabled);
    window.set_default_timeout_text(settings.default_auto_lock_secs.to_string().into());
    window.set_default_quick_mode(settings.default_lock_mode == LockMode::QuickHeader);
    window.set_lock_mode_quick(settings.default_lock_mode == LockMode::QuickHeader);
    window.set_create_recovery(settings.default_create_recovery_key);
    window.set_has_master_password(store.has_master_password());
    window.set_hide_mode_index(hide_mode_to_index(settings.default_hide_mode));
    window.set_obfuscate_names(settings.obfuscate_vault_names);
    window.set_quick_header_mb_text(settings.quick_header_mb.to_string().into());
    window.set_check_updates_startup(settings.check_updates_on_startup);

    let mut profile_names = vec![SharedString::from("Custom password")];
    let profile_rows: Vec<ProfileRow> = store
        .profiles()
        .iter()
        .map(|p| {
            profile_names.push(SharedString::from(p.name.as_str()));
            let cache_label = if p.cached_secret.is_some() {
                "cached"
            } else {
                "prompt"
            };
            let timeout_label = p
                .auto_lock_secs
                .map(|s| format!("{s}s"))
                .unwrap_or_else(|| "default".to_owned());
            ProfileRow {
                id: p.id.as_str().into(),
                name: p.name.as_str().into(),
                details: format!("secret: {cache_label} | auto-lock: {timeout_label}").into(),
                has_secret: p.cached_secret.is_some(),
            }
        })
        .collect();
    window.set_profile_names(ModelRc::from(Rc::new(VecModel::from(profile_names))));
    window.set_profiles(ModelRc::from(Rc::new(VecModel::from(profile_rows))));

    let record_rows: Vec<RecordRow> = store
        .records()
        .iter()
        .map(|r| RecordRow {
            id: r.id.as_str().into(),
            name: r.display_name.as_str().into(),
            meta: format!(
                "{:?} | {:?} | {}",
                r.item_kind,
                r.lock_mode,
                r.vault_path.display()
            )
            .into(),
            status: AppController::record_status(r).into(),
            is_locked: r.state == ItemState::Locked,
        })
        .collect();
    window.set_records(ModelRc::from(Rc::new(VecModel::from(record_rows))));
}

fn set_status(window: &MainWindow, msg: &str, is_error: bool) {
    window.set_status_text(msg.into());
    window.set_is_error(is_error);
}

fn spawn_startup_update_check(
    weak: slint::Weak<MainWindow>,
    pending_update: Arc<Mutex<Option<updater::ReleaseInfo>>>,
) {
    std::thread::spawn(move || {
        if let Ok(updater::UpdateCheck::Available(info)) =
            updater::check_latest_release(env!("CARGO_PKG_VERSION"))
        {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    w.set_available_update(info.version.as_str().into());
                    if let Ok(mut slot) = pending_update.lock() {
                        *slot = Some(info);
                    }
                }
            });
        }
    });
}

fn hide_mode_from_index(idx: i32) -> HideMode {
    match idx {
        1 => HideMode::Hidden,
        2 => HideMode::SuperHidden,
        3 => HideMode::Stealth,
        _ => HideMode::None,
    }
}

fn hide_mode_to_index(mode: HideMode) -> i32 {
    match mode {
        HideMode::None => 0,
        HideMode::Hidden => 1,
        HideMode::SuperHidden => 2,
        HideMode::Stealth => 3,
    }
}

fn center_window(window: &MainWindow, ctrl: &AppController) {
    let Some((screen_w, screen_h)) = ctrl.primary_screen_size() else {
        return;
    };
    let handle = window.window();
    let scale = handle.scale_factor().max(1.0);
    let size = handle.size();
    let win_w = size.width.max((720.0 * scale) as u32);
    let win_h = size.height.max((580.0 * scale) as u32);
    let x = screen_w.saturating_sub(win_w) / 2;
    let y = screen_h.saturating_sub(win_h) / 2;
    handle.set_position(PhysicalPosition::new(x as i32, y as i32));
}
