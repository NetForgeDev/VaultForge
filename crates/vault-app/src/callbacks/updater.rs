use std::rc::Rc;
use std::sync::Arc;

use slint::ComponentHandle;

use crate::ui::MainWindow;
use crate::ui_helpers::{StatusKind, UiContext, set_status, show_toast};
use crate::updater;

pub(super) fn wire_update_callbacks(window: &MainWindow, ctx: &UiContext) {
    let weak = window.as_weak();
    let st = Rc::clone(&ctx.state);
    let timer = Rc::clone(&ctx.status_timer);
    window.on_open_url(move |url| {
        if let Some(w) = weak.upgrade()
            && let Err(e) = st.borrow().open_url(url.as_str())
        {
            set_status(&w, &timer, &e, StatusKind::Error);
        }
    });

    let weak = window.as_weak();
    let pending_cb = Arc::clone(&ctx.pending_update);
    let st_upd = Rc::clone(&ctx.state);
    window.on_check_updates(move || {
        let include_pre = {
            let ctrl = st_upd.borrow();
            ctrl.store
                .as_ref()
                .map(|s| s.settings().include_prereleases)
                .unwrap_or(ctrl.presets.settings.include_prereleases)
        };
        if let Some(w) = weak.upgrade() {
            show_toast(
                &w,
                "Checking GitHub Releases for updates...",
                StatusKind::Info,
                false,
            );
        }
        let weak_cb = weak.clone();
        let pending_inner = Arc::clone(&pending_cb);
        std::thread::spawn(move || {
            let result = updater::check_latest_release(env!("CARGO_PKG_VERSION"), include_pre);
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
                        w.set_available_update_is_pre(false);
                        show_toast(
                            &w,
                            &format!("You are up to date (v{ver})."),
                            StatusKind::Success,
                            true,
                        );
                    }
                    Ok(updater::UpdateCheck::Available(info)) => {
                        let ver = info.version.clone();
                        let is_pre = info.is_prerelease;
                        if let Ok(mut slot) = pending_inner.lock() {
                            *slot = Some(info);
                        }
                        w.set_available_update(ver.as_str().into());
                        w.set_available_update_is_pre(is_pre);
                        let label = if is_pre { "Pre-release" } else { "Update" };
                        show_toast(
                            &w,
                            &format!(
                                "{label} v{ver} is available. Click the sidebar badge to download & verify."
                            ),
                            StatusKind::Info,
                            false,
                        );
                    }
                    Err(err) => {
                        show_toast(&w, &err, StatusKind::Error, true);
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
            show_toast(
                &w,
                &format!("Downloading & verifying v{} (SHA-256)...", info.version),
                StatusKind::Info,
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
                        let is_win_setup = cfg!(target_os = "windows")
                            && path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .is_some_and(|n| n.ends_with("-setup.exe"));
                        if is_win_setup && std::process::Command::new(&path).spawn().is_ok() {
                            show_toast(
                                &w,
                                "Verified! Launching installer...",
                                StatusKind::Success,
                                false,
                            );
                            let _ = w.hide();
                        } else {
                            show_toast(
                                &w,
                                &format!("SHA-256 verified! Saved to {}", path.display()),
                                StatusKind::Success,
                                true,
                            );
                            let _ = platform.reveal_in_file_manager(&path);
                        }
                    }
                    Err(err) => {
                        show_toast(
                            &w,
                            &format!("{err} Opening release page."),
                            StatusKind::Error,
                            true,
                        );
                        let _ = platform.open_url(&fallback_url);
                    }
                }
            });
        });
    });
}
