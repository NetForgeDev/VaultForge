#![cfg_attr(all(not(test), target_os = "windows"), windows_subsystem = "windows")]

mod action_popup;
mod callbacks;
mod cli;
mod controller;
mod job_types;
mod jobs;
mod op_lock;
mod pending_sync;
mod popup_common;
mod presets;
mod relock;
mod ui_helpers;
mod updater;

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use callbacks::wire_callbacks;
use cli::{LaunchAction, parse_args};
use controller::AppController;
use slint::{ComponentHandle, Timer, TimerMode};
use ui::{MainWindow, MasterDialog};
use ui_helpers::{UiContext, center_window, refresh_lists, refresh_ui, resize_and_center};
use vault_ipc::{CollectOutcome, EndpointKind, collect_multi_select, endpoint_name};

#[allow(
    clippy::all,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unsafe_code
)]
pub(crate) mod ui {
    slint::include_modules!();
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

fn main() {
    install_panic_logger();
    let action = parse_args(std::env::args().skip(1));
    if action == LaunchAction::Agent {
        vault_agent::run_agent_with(relock::perform_auto_relock);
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
        LaunchAction::AutoRelock { record_id } => {
            let _ = relock::perform_auto_relock(&record_id);
            return;
        }
        LaunchAction::RelockAll => {
            let _ = relock::relock_all_pending(&ctrl.db_path);
            return;
        }
        LaunchAction::CheckLocked => {
            std::process::exit(if ctrl.has_any_locked_items() { 2 } else { 0 });
        }
        LaunchAction::Unlock { path } => match route_shell_paths(&mut ctrl, vec![path]) {
            Some(view) => view,
            None => return,
        },
        LaunchAction::Context { paths } => match route_shell_paths(&mut ctrl, paths) {
            Some(view) => view,
            None => return,
        },
        LaunchAction::Dashboard => "dashboard",
    };

    let state = Rc::new(RefCell::new(ctrl));
    if initial_view == "dashboard"
        && state.borrow().needs_master_password()
        && !run_master_gate(Rc::clone(&state))
    {
        return;
    }

    if launch_main_window(Rc::clone(&state), initial_view) && run_master_gate(Rc::clone(&state)) {
        let _ = launch_main_window(state, "dashboard");
    }
}

fn route_shell_paths(ctrl: &mut AppController, paths: Vec<PathBuf>) -> Option<&'static str> {
    let ep = endpoint_name(EndpointKind::Collector);
    match collect_multi_select(&ep, paths, Duration::from_millis(180)) {
        Ok(CollectOutcome::ForwardedToExisting) | Err(_) => None,
        Ok(CollectOutcome::Collected(collected)) => {
            let (locked, unlocked) = AppController::partition_targets(collected);
            let _skipped_os = ctrl.set_lock_targets_smart(unlocked);
            if ctrl.pending_lock_paths.is_empty() && !locked.is_empty() {
                ctrl.set_unlock_targets(locked);
                Some("unlock")
            } else if !ctrl.pending_lock_paths.is_empty() {
                ctrl.set_unlock_targets(locked);
                Some("lock")
            } else {
                None
            }
        }
    }
}

fn launch_main_window(state: Rc<RefCell<AppController>>, initial_view: &str) -> bool {
    let Ok(window) = MainWindow::new() else {
        return false;
    };
    let ctx = UiContext {
        state,
        pending_update: Arc::new(Mutex::new(None)),
        active_progress: Arc::new(Mutex::new(None)),
        status_timer: Rc::new(Timer::default()),
        reopen_as_dashboard: Rc::new(Cell::new(false)),
        action_window: Rc::new(RefCell::new(None)),
    };

    window.set_view_mode(initial_view.into());
    window.set_app_version(env!("CARGO_PKG_VERSION").into());
    window.set_is_portable(ctx.state.borrow().is_portable());
    refresh_ui(&window, &ctx.state.borrow());
    // Position synchronously before run() so Windows never flashes the frame at top-left.
    position_centered_estimate(
        window.window(),
        ctx.state.borrow().primary_screen_size(),
        initial_view,
    );
    resize_and_center(&window, &ctx.state.borrow(), initial_view);
    wire_callbacks(&window, &ctx);
    let weak_close = window.as_weak();
    window.on_close_window(move || {
        if let Some(w) = weak_close.upgrade() {
            let _ = w.hide();
        }
    });
    let weak_init = window.as_weak();
    Timer::single_shot(Duration::from_millis(40), move || {
        if let Some(w) = weak_init.upgrade() {
            w.invoke_focus_password();
        }
    });

    let (check_on_startup, include_prereleases) = {
        let ctrl = ctx.state.borrow();
        let s = ctrl
            .store
            .as_ref()
            .map(|s| s.settings())
            .unwrap_or(&ctrl.presets.settings);
        (s.check_updates_on_startup, s.include_prereleases)
    };
    if check_on_startup {
        spawn_startup_update_check(
            window.as_weak(),
            Arc::clone(&ctx.pending_update),
            include_prereleases,
        );
    }

    // Poll disk changes every 2s while Dashboard is open so external lock/unlock/auto-relock appear live.
    let watch_timer = Timer::default();
    let weak_watch = window.as_weak();
    let st_watch = Rc::clone(&ctx.state);
    let mut last_mtime = st_watch.borrow().db_modified_time();
    watch_timer.start(TimerMode::Repeated, Duration::from_secs(2), move || {
        if let Some(w) = weak_watch.upgrade()
            && w.get_view_mode() == "dashboard"
            && st_watch
                .borrow_mut()
                .reload_if_externally_changed(&mut last_mtime)
        {
            refresh_lists(&w, &st_watch.borrow());
        }
    });

    let _ = window.run();
    let reopen = ctx.reopen_as_dashboard.get();
    if !reopen && initial_view == "dashboard" && ctx.state.borrow().lock_on_close_enabled() {
        let db_path = ctx.state.borrow().db_path.clone();
        let _ = relock::relock_all_pending(&db_path);
    }
    reopen
}

fn run_master_gate(state: Rc<RefCell<AppController>>) -> bool {
    let Ok(dialog) = MasterDialog::new() else {
        return false;
    };
    dialog.set_app_version(env!("CARGO_PKG_VERSION").into());
    dialog.set_theme_index(i32::from(
        state.borrow().presets.settings.theme_index.min(7),
    ));
    position_centered_estimate(
        dialog.window(),
        state.borrow().primary_screen_size(),
        "master",
    );

    let screen = state.borrow().primary_screen_size();
    let weak_center = dialog.as_weak();
    Timer::single_shot(Duration::from_millis(30), move || {
        if let Some(d) = weak_center.upgrade() {
            center_window(d.window(), screen);
            d.invoke_focus_password();
        }
    });

    let unlocked = Rc::new(Cell::new(false));
    let weak = dialog.as_weak();
    let st = Rc::clone(&state);
    let ok_flag = Rc::clone(&unlocked);
    let weak_dclose = dialog.as_weak();
    dialog.on_close_window(move || {
        if let Some(d) = weak_dclose.upgrade() {
            let _ = d.hide();
        }
    });
    dialog.on_submit(move |pw| {
        let Some(d) = weak.upgrade() else {
            return;
        };
        let db_path = st.borrow().db_path.clone();
        let password = zeroize::Zeroizing::new(pw.to_string());
        d.set_is_busy(true);
        d.set_error_text("".into());

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = vault_db::VaultStore::open_or_create(&db_path, Some(password.as_str()))
                .map_err(|e| e.to_string());
            let _ = tx.send(res);
        });

        let poll = Rc::new(Timer::default());
        let poll_ref = Rc::clone(&poll);
        let weak_poll = weak.clone();
        let st_done = Rc::clone(&st);
        let ok_done = Rc::clone(&ok_flag);
        poll.start(TimerMode::Repeated, Duration::from_millis(30), move || {
            let Ok(outcome) = rx.try_recv() else {
                return;
            };
            poll_ref.stop();
            let Some(d) = weak_poll.upgrade() else {
                return;
            };
            d.set_is_busy(false);
            match outcome {
                Ok(store) => {
                    {
                        let mut ctrl = st_done.borrow_mut();
                        ctrl.store = Some(store);
                        ctrl.flush_pending_sync();
                        ctrl.sync_presets();
                        ctrl.scan_interrupted_journals();
                    }
                    ok_done.set(true);
                    let _ = d.hide();
                }
                Err(e) => {
                    d.set_password_input("".into());
                    d.set_error_text(e.into());
                }
            }
        });
    });

    let _ = dialog.run();
    unlocked.get()
}

fn position_centered_estimate(handle: &slint::Window, screen: Option<(u32, u32)>, view: &str) {
    let Some((sw, sh)) = screen else {
        return;
    };
    let (lw, lh) = match view {
        "dashboard" => (860.0, 600.0),
        "lock" => (540.0, 410.0),
        "master" => (440.0, 265.0),
        _ => (480.0, 285.0),
    };
    let scale = handle.scale_factor().max(1.0);
    let ww = (lw * scale).round() as u32;
    let wh = (lh * scale).round() as u32;
    let x = sw.saturating_sub(ww) / 2;
    let y = sh.saturating_sub(wh) / 2;
    handle.set_position(slint::PhysicalPosition::new(x as i32, y as i32));
}

fn spawn_startup_update_check(
    weak: slint::Weak<MainWindow>,
    pending_update: Arc<Mutex<Option<updater::ReleaseInfo>>>,
    include_prereleases: bool,
) {
    std::thread::spawn(move || {
        if let Ok(updater::UpdateCheck::Available(info)) =
            updater::check_latest_release(env!("CARGO_PKG_VERSION"), include_prereleases)
        {
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    w.set_available_update(info.version.as_str().into());
                    w.set_available_update_is_pre(info.is_prerelease);
                    if let Ok(mut slot) = pending_update.lock() {
                        *slot = Some(info);
                    }
                }
            });
        }
    });
}
