pub mod adapter;
pub mod keyring_store;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

pub use adapter::{
    APP_DIR_NAME, DB_FILE_NAME, IntegrationConfig, PlatformAdapter, PlatformError, PlatformPaths,
    PlatformResult,
};
pub use keyring_store::{
    delete_pending_sync, delete_profile_secret, delete_recovery_key, delete_relock_spec,
    load_or_create_queue_key, load_pending_sync, load_profile_secret, load_recovery_key,
    load_relock_spec, store_pending_sync, store_profile_secret, store_recovery_key,
    store_relock_spec,
};

pub fn current_platform() -> Box<dyn PlatformAdapter> {
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsAdapter)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacosAdapter)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxAdapter)
    }
}

pub fn is_process_alive(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    {
        windows::is_process_alive(pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(true)
    }
}
