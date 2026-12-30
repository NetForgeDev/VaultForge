use std::rc::Rc;
use std::sync::Arc;

use slint::ComponentHandle;

use crate::ui::MainWindow;
use crate::ui_helpers::{UiContext, auto_clear_toast, bump_status_gen, set_status};
use crate::updater;

pub(super) fn wire_update_callbacks(window: &MainWindow, ctx: &UiContext) {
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
