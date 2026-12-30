use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Debug, Default)]
pub struct ProgressTracker {
    pub files_done: AtomicU64,
    pub files_total: AtomicU64,
    pub bytes_done: AtomicU64,
    pub bytes_total: AtomicU64,
    pub cancelled: AtomicBool,
    pub paused: AtomicBool,
    pub save_requested: AtomicBool,
}

impl ProgressTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Relaxed);
    }

    pub fn is_save_requested(&self) -> bool {
        self.save_requested.load(Ordering::Relaxed)
    }

    pub fn request_save_pause(&self) {
        self.save_requested.store(true, Ordering::Relaxed);
        self.paused.store(false, Ordering::Relaxed);
    }

    /// Blocks cleanly while paused and returns `true` if cancelled.
    pub fn wait_while_paused(&self) -> bool {
        while self.is_paused() && !self.is_cancelled() && !self.is_save_requested() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        self.is_cancelled()
    }
}
