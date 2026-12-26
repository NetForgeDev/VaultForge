#![cfg_attr(all(not(test), target_os = "windows"), windows_subsystem = "windows")]

mod app_state;
mod cli;
mod updater;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use app_state::{AppController, LockRequest, SettingsUpdate, execute_lock_job, execute_unlock_job};
use cli::{LaunchAction, parse_args};
use slint::{
    ComponentHandle, ModelRc, PhysicalPosition, PhysicalSize, SharedString, Timer, TimerMode,
    VecModel,
};
use vault_core::{LockMode, ProgressTracker};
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

struct UiContext {
    state: Rc<RefCell<AppController>>,
    pending_update: Arc<Mutex<Option<updater::ReleaseInfo>>>,
    active_progress: Arc<Mutex<Option<Arc<ProgressTracker>>>>,
    status_timer: Rc<Timer>,
}

fn install_panic_logger() {
    std::panic::set_hook(Box::new(|info| {
        if let Ok(paths) = vault_platform::current_platform().app_paths() {
            let _ = std::fs::create_dir_all(&paths.config_dir);
            let log_path = paths.config_dir.join("crash.log");
            let _ = std::fs::write(log_path, format!("{info}\n"));
        }
    }));
}

fn auto_clear_toast(weak: slint::Weak<MainWindow>, is_error: bool) {
    let delay = Duration::from_secs(if is_error { 9 } else { 5 });
    Timer::single_shot(delay, move || {
        if let Some(w) = weak.upgrade() {
            w.set_status_text("".into());
        }
    });
}

fn main() {
    install_panic_logger();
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
        LaunchAction::Agent => return,
        LaunchAction::RegisterShell => {
            let _ = ctrl.register_shell();
            return;
        }
        LaunchAction::UnregisterShell => {
            let _ = ctrl.unregister_shell();
            return;
        }
        LaunchAction::AutoRelock { .. } => return,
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
    let ctx = UiContext {
        state: Rc::new(RefCell::new(ctrl)),
        pending_update: Arc::new(Mutex::new(None)),
        active_progress: Arc::new(Mutex::new(None)),
        status_timer: Rc::new(Timer::default()),
    };

    window.set_view_mode(initial_view.into());
    window.set_app_version(env!("CARGO_PKG_VERSION").into());
    window.set_is_portable(ctx.state.borrow().is_portable());
    refresh_ui(&window, &ctx.state.borrow());
    resize_and_center(&window, &ctx.state.borrow(), initial_view);
    wire_callbacks(&window, &ctx);

    let check_on_startup = ctx
        .state
        .borrow()
        .store
        .as_ref()
        .is_some_and(|s| s.settings().check_updates_on_startup);
    if check_on_startup {
        spawn_startup_update_check(window.as_weak(), Arc::clone(&ctx.pending_update));
    }

    let _ = window.run();
}

fn wire_callbacks(window: &MainWindow, ctx: &UiContext) {
    let weak = window.as_weak();
    let timer = Rc::clone(&ctx.status_timer);
    window.on_dismiss_status(move || {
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
        if let Some(w) = weak.upgrade() {
            w.set_recovery_key_output("".into());
            w.set_password_input("".into());
            w.set_view_mode("unlock".into());
            sync_popup_height(&w);
            resize_and_center(&w, &st.borrow(), "unlock");
            set_status(&w, &timer, "", false);
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_browse_lock_file(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let picked = st.borrow().pick_file("Select a file to lock", false);
        if let Some(path) = picked {
            st.borrow_mut().pending_lock_paths = vec![path];
            w.set_view_mode("lock".into());
            w.set_recovery_key_output("".into());
            resize_and_center(&w, &st.borrow(), "lock");
            set_status(&w, &timer, "", false);
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_browse_lock_folder(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let picked = st.borrow().pick_folder("Select a folder to lock");
        if let Some(path) = picked {
            st.borrow_mut().pending_lock_paths = vec![path];
            w.set_view_mode("lock".into());
            w.set_recovery_key_output("".into());
            resize_and_center(&w, &st.borrow(), "lock");
            set_status(&w, &timer, "", false);
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_browse_unlock_file(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let picked = st
            .borrow()
            .pick_file("Select a .vfg container to unlock", true);
        if let Some(path) = picked {
            st.borrow_mut().pending_unlock_path = Some(path);
            w.set_view_mode("unlock".into());
            resize_and_center(&w, &st.borrow(), "unlock");
            set_status(&w, &timer, "", false);
            refresh_ui(&w, &st.borrow());
        }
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
    window.on_confirm_action(move |kind, target_id| {
        if let Some(w) = weak.upgrade() {
            let res = match kind.as_str() {
                "remove-record" => st.borrow_mut().remove_record(target_id.as_str()),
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
                    let screen = st.borrow().primary_screen_size();
                    let weak_resize = w.as_weak();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(win) = weak_resize.upgrade() {
                            let (lw, lh) = popup_dimensions(&win, "dashboard");
                            let handle = win.window();
                            let scale = handle.scale_factor().max(1.0);
                            let ww = (lw * scale) as u32;
                            let wh = (lh * scale) as u32;
                            handle.set_size(PhysicalSize::new(ww, wh));
                            if let Some((sw, sh)) = screen {
                                let x = sw.saturating_sub(ww) / 2;
                                let y = sh.saturating_sub(wh) / 2;
                                handle.set_position(PhysicalPosition::new(x as i32, y as i32));
                            }
                        }
                    });
                }
                Err(e) => set_status(&w, &timer, &e, true),
            }
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    let active_prog = Arc::clone(&ctx.active_progress);
    window.on_submit_lock(move || {
        let Some(w) = weak.upgrade() else {
            return;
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
        };
        let job = match st.borrow().prepare_lock_job(&req) {
            Ok(j) => j,
            Err(e) => {
                set_status(&w, &timer, &e, true);
                return;
            }
        };

        let tracker = Arc::clone(&job.progress);
        if let Ok(mut slot) = active_prog.lock() {
            *slot = Some(Arc::clone(&tracker));
        }

        w.set_is_busy(true);
        w.set_progress_value(0.0);
        w.set_progress_label("Preparing...".into());
        set_status(&w, &timer, "", false);

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let outcome = execute_lock_job(job);
            let _ = tx.send(outcome);
        });

        let poll_timer = Rc::new(Timer::default());
        let poll_ref = Rc::clone(&poll_timer);
        let weak_poll = weak.clone();
        let st_done = Rc::clone(&st);
        let timer_done = Rc::clone(&timer);
        let prog_done = Arc::clone(&active_prog);
        poll_timer.start(TimerMode::Repeated, Duration::from_millis(80), move || {
            if let Some(win) = weak_poll.upgrade() {
                update_progress_ui(&win, &tracker);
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
            win.set_progress_value(0.0);
            win.set_progress_label("".into());
            match outcome {
                Ok(done) => {
                    win.set_password_input("".into());
                    if let Some(key) = &done.recovery_key {
                        win.set_recovery_key_output(key.as_str().into());
                    }
                    let msg = done.message.clone();
                    let has_recovery = done.recovery_key.is_some();
                    let first_vault = done.first_vault_path.clone();
                    st_done.borrow_mut().commit_lock_outcome(done);
                    if let Some(vp) = first_vault {
                        st_done.borrow_mut().pending_unlock_path = Some(vp);
                    }
                    set_status(&win, &timer_done, &msg, false);
                    if win.get_auto_close_after_action() && !has_recovery {
                        let _ = win.hide();
                    } else if !has_recovery && st_done.borrow().pending_unlock_path.is_some() {
                        win.set_view_mode("unlock".into());
                        resize_and_center(&win, &st_done.borrow(), "unlock");
                    }
                }
                Err(e) => set_status(&win, &timer_done, &e, true),
            }
            refresh_ui(&win, &st_done.borrow());
        });
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    let active_prog = Arc::clone(&ctx.active_progress);
    window.on_submit_unlock(move || {
        let Some(w) = weak.upgrade() else {
            return;
        };
        let secret = w.get_password_input();
        let job = match st
            .borrow()
            .prepare_unlock_job(secret.as_str(), w.get_unlock_with_recovery())
        {
            Ok(j) => j,
            Err(e) => {
                set_status(&w, &timer, &e, true);
                return;
            }
        };

        let tracker = Arc::clone(&job.progress);
        if let Ok(mut slot) = active_prog.lock() {
            *slot = Some(Arc::clone(&tracker));
        }

        w.set_is_busy(true);
        w.set_progress_value(0.0);
        w.set_progress_label("Unlocking...".into());
        set_status(&w, &timer, "", false);

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let outcome = execute_unlock_job(job);
            let _ = tx.send(outcome);
        });

        let poll_timer = Rc::new(Timer::default());
        let poll_ref = Rc::clone(&poll_timer);
        let weak_poll = weak.clone();
        let st_done = Rc::clone(&st);
        let timer_done = Rc::clone(&timer);
        let prog_done = Arc::clone(&active_prog);
        poll_timer.start(TimerMode::Repeated, Duration::from_millis(80), move || {
            if let Some(win) = weak_poll.upgrade() {
                update_progress_ui(&win, &tracker);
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
            win.set_progress_value(0.0);
            win.set_progress_label("".into());
            match outcome {
                Ok(done) => {
                    win.set_password_input("".into());
                    let restored = done.restored_path.clone();
                    st_done.borrow_mut().commit_unlock_outcome(&done);
                    set_status(&win, &timer_done, &done.message, false);
                    if win.get_auto_close_after_action() {
                        let _ = win.hide();
                    } else {
                        st_done.borrow_mut().pending_lock_paths = vec![restored];
                        st_done.borrow_mut().pending_unlock_path = None;
                        win.set_recovery_key_output("".into());
                        win.set_view_mode("lock".into());
                        resize_and_center(&win, &st_done.borrow(), "lock");
                    }
                }
                Err(e) => set_status(&win, &timer_done, &e, true),
            }
            refresh_ui(&win, &st_done.borrow());
        });
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_open_dashboard(move || {
        if let Some(w) = weak.upgrade() {
            let next = if st.borrow().needs_master_password() {
                "master"
            } else {
                "dashboard"
            };
            w.set_view_mode(next.into());
            resize_and_center(&w, &st.borrow(), next);
            set_status(&w, &timer, "", false);
            refresh_ui(&w, &st.borrow());
        }
    });

    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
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
                resize_and_center(&w, &st.borrow(), "unlock");
                set_status(&w, &timer, "", false);
                refresh_ui(&w, &st.borrow());
            }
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
            );
            match res {
                Ok(()) => {
                    w.set_new_profile_name("".into());
                    w.set_new_profile_password("".into());
                    w.set_new_profile_timeout("".into());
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
            };
            match st.borrow_mut().save_settings(&update) {
                Ok(()) => set_status(&w, &timer, "Settings saved.", false),
                Err(e) => set_status(&w, &timer, &e, true),
            }
            refresh_ui(&w, &st.borrow());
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

fn update_progress_ui(window: &MainWindow, tracker: &ProgressTracker) {
    let files_total = tracker.files_total.load(Ordering::Relaxed);
    let files_done = tracker.files_done.load(Ordering::Relaxed);
    let bytes_total = tracker.bytes_total.load(Ordering::Relaxed);
    let bytes_done = tracker.bytes_done.load(Ordering::Relaxed);

    if files_total <= 1 && bytes_total > 0 {
        let ratio = (bytes_done as f64 / bytes_total as f64).clamp(0.0, 1.0) as f32;
        window.set_progress_value(ratio);
        let done_mb = bytes_done as f64 / (1024.0 * 1024.0);
        let total_mb = bytes_total as f64 / (1024.0 * 1024.0);
        window.set_progress_label(
            format!("{done_mb:.1} / {total_mb:.1} MB ({:.0}%)", ratio * 100.0).into(),
        );
    } else if files_total > 0 {
        let ratio = (files_done as f32 / files_total as f32).clamp(0.0, 1.0);
        window.set_progress_value(ratio);
        window.set_progress_label(
            format!("{files_done} / {files_total} files ({:.0}%)", ratio * 100.0).into(),
        );
    }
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
    let mode_idx = lock_mode_to_index(settings.default_lock_mode);
    window.set_auto_lock_enabled(settings.auto_lock_enabled);
    window.set_default_timeout_text(settings.default_auto_lock_secs.to_string().into());
    window.set_default_lock_mode_index(mode_idx);
    window.set_lock_mode_index(mode_idx);
    window.set_create_recovery(settings.default_create_recovery_key);
    window.set_has_master_password(store.has_master_password());
    window.set_hide_mode_index(hide_mode_to_index(settings.default_hide_mode));
    window.set_obfuscate_names(settings.obfuscate_vault_names);
    window.set_quick_header_mb_text(settings.quick_header_mb.to_string().into());
    window.set_check_updates_startup(settings.check_updates_on_startup);
    window.set_auto_close_after_action(settings.auto_close_after_action);

    let mut profile_names = vec![SharedString::from("Custom password")];
    let profile_rows: Vec<ProfileRow> = store
        .profiles()
        .iter()
        .map(|p| {
            profile_names.push(SharedString::from(p.name.as_str()));
            let cache_label = AppController::profile_secret_label(p);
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
    // Set ComboBox model before selecting index so Slint does not reset current-index to 0.
    window.set_profile_names(ModelRc::from(Rc::new(VecModel::from(profile_names))));
    window.set_profiles(ModelRc::from(Rc::new(VecModel::from(profile_rows))));

    // Apply per-item remembered defaults LAST so they override global settings.
    if !ctrl.pending_lock_paths.is_empty() {
        if let Some(defaults) = ctrl.preferred_lock_defaults() {
            window.set_selected_profile_index(defaults.profile_index.unwrap_or(0) as i32);
            window.set_lock_mode_index(lock_mode_to_index(defaults.mode));
            window.set_hide_mode_index(hide_mode_to_index(defaults.hide_mode));
            window.set_obfuscate_names(defaults.obfuscate_name);
            window.set_create_recovery(defaults.create_recovery);
        } else {
            window.set_selected_profile_index(0);
        }
    }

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
            has_recovery: AppController::record_has_recovery_key(&r.id),
        })
        .collect();
    window.set_records(ModelRc::from(Rc::new(VecModel::from(record_rows))));
}

fn set_status(window: &MainWindow, timer: &Timer, msg: &str, is_error: bool) {
    timer.stop();
    window.set_status_text(msg.into());
    window.set_is_error(is_error);

    if !msg.is_empty() {
        let weak = window.as_weak();
        let delay = Duration::from_secs(if is_error { 9 } else { 5 });
        timer.start(TimerMode::SingleShot, delay, move || {
            if let Some(w) = weak.upgrade() {
                w.set_status_text("".into());
            }
        });
    }
}

fn resize_and_center(window: &MainWindow, ctrl: &AppController, view: &str) {
    let (logical_w, logical_h) = match view {
        "dashboard" => (780.0, 580.0),
        "lock" => popup_dimensions(window, "lock"),
        _ => popup_dimensions(window, view),
    };
    let handle = window.window();
    let scale = handle.scale_factor().max(1.0);
    let win_w = (logical_w * scale) as u32;
    let win_h = (logical_h * scale) as u32;
    handle.set_size(PhysicalSize::new(win_w, win_h));

    if let Some((screen_w, screen_h)) = ctrl.primary_screen_size() {
        let x = screen_w.saturating_sub(win_w) / 2;
        let y = screen_h.saturating_sub(win_h) / 2;
        handle.set_position(PhysicalPosition::new(x as i32, y as i32));
    }
}

fn popup_dimensions(window: &MainWindow, view: &str) -> (f32, f32) {
    match view {
        "dashboard" => (780.0, 580.0),
        "lock" => {
            let h = 492.0
                + if window.get_multi_select() { 30.0 } else { 0.0 }
                + if !window.get_recovery_key_output().is_empty() {
                    86.0
                } else {
                    0.0
                }
                + if window.get_is_busy() { 44.0 } else { 0.0 };
            (540.0, h)
        }
        "unlock" => {
            let h = 276.0 + if window.get_is_busy() { 44.0 } else { 0.0 };
            (500.0, h)
        }
        _ => (500.0, 280.0),
    }
}

fn sync_popup_height(window: &MainWindow) {
    let view = window.get_view_mode();
    if view == "dashboard" {
        return;
    }
    let (logical_w, logical_h) = popup_dimensions(window, view.as_str());
    let handle = window.window();
    let scale = handle.scale_factor().max(1.0);
    handle.set_size(PhysicalSize::new(
        (logical_w * scale) as u32,
        (logical_h * scale) as u32,
    ));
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

fn lock_mode_from_index(idx: i32) -> LockMode {
    match idx {
        1 => LockMode::QuickHeader,
        2 => LockMode::ShieldAcl,
        _ => LockMode::FullStream,
    }
}

fn lock_mode_to_index(mode: LockMode) -> i32 {
    match mode {
        LockMode::FullStream => 0,
        LockMode::QuickHeader => 1,
        LockMode::ShieldAcl => 2,
    }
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
