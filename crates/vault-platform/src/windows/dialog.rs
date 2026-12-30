#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use vault_core::format::FOLDER_META_FILE;
use windows::Win32::Foundation::{E_ABORT, E_NOTIMPL, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
    CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FDE_OVERWRITE_RESPONSE, FDE_SHAREVIOLATION_RESPONSE, FOS_ALLOWMULTISELECT, FOS_FILEMUSTEXIST,
    FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog, IFileDialog,
    IFileDialogEvents, IFileDialogEvents_Impl, IFileOpenDialog, IShellItem, SIGDN_FILESYSPATH,
};
use windows::core::{Error, HRESULT, PCWSTR, PWSTR, Ref, Result, implement};

pub(super) fn pick_file(title: &str, vault_only: bool) -> Option<PathBuf> {
    open_item_dialog(title, false, vault_only, false)
        .into_iter()
        .next()
}

pub(super) fn pick_files(title: &str, vault_only: bool) -> Vec<PathBuf> {
    open_item_dialog(title, false, vault_only, true)
}

pub(super) fn pick_folder(title: &str) -> Option<PathBuf> {
    open_item_dialog(title, true, false, false)
        .into_iter()
        .next()
}

struct ComGuard(bool);

impl ComGuard {
    fn init_sta() -> Self {
        // SAFETY: Initializes COM STA on the current picker worker thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
        Self(hr == S_OK || hr == S_FALSE)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: Matches a successful CoInitializeEx on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

struct AdviseGuard<'a> {
    dialog: &'a IFileOpenDialog,
    cookie: u32,
}

impl Drop for AdviseGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: `cookie` was returned by `self.dialog.Advise` and is unadvised once before drop.
        let _ = unsafe { self.dialog.Unadvise(self.cookie) };
    }
}

#[implement(IFileDialogEvents)]
struct VaultFolderEvents {
    intercepted: Arc<Mutex<Option<PathBuf>>>,
}

impl IFileDialogEvents_Impl for VaultFolderEvents_Impl {
    fn OnFileOk(&self, _pfd: Ref<'_, IFileDialog>) -> Result<()> {
        Ok(())
    }

    fn OnFolderChanging(
        &self,
        pfd: Ref<'_, IFileDialog>,
        psifolder: Ref<'_, IShellItem>,
    ) -> Result<()> {
        let Some(item) = psifolder.as_ref() else {
            return Ok(());
        };
        let Some(path) = shell_item_path(item) else {
            return Ok(());
        };
        // Intercept NTFS-locked folders before Shell tries to list them (avoiding Access Denied)
        // and let the caller route the folder straight to the Unlock popup.
        if path.join(FOLDER_META_FILE).is_file() {
            if let Ok(mut slot) = self.intercepted.lock() {
                *slot = Some(path);
            }
            if let Some(dialog) = pfd.as_ref() {
                // SAFETY: Valid dialog interface pointer supplied by Windows Shell callback.
                let _ = unsafe { dialog.Close(HRESULT(0)) };
            }
            return Err(Error::from_hresult(E_ABORT));
        }
        Ok(())
    }

    fn OnFolderChange(&self, _pfd: Ref<'_, IFileDialog>) -> Result<()> {
        Ok(())
    }

    fn OnSelectionChange(&self, _pfd: Ref<'_, IFileDialog>) -> Result<()> {
        Ok(())
    }

    fn OnShareViolation(
        &self,
        _pfd: Ref<'_, IFileDialog>,
        _psi: Ref<'_, IShellItem>,
    ) -> Result<FDE_SHAREVIOLATION_RESPONSE> {
        Err(Error::from_hresult(E_NOTIMPL))
    }

    fn OnTypeChange(&self, _pfd: Ref<'_, IFileDialog>) -> Result<()> {
        Ok(())
    }

    fn OnOverwrite(
        &self,
        _pfd: Ref<'_, IFileDialog>,
        _psi: Ref<'_, IShellItem>,
    ) -> Result<FDE_OVERWRITE_RESPONSE> {
        Err(Error::from_hresult(E_NOTIMPL))
    }
}

fn open_item_dialog(
    title: &str,
    folder_mode: bool,
    vault_only: bool,
    allow_multi: bool,
) -> Vec<PathBuf> {
    let _com = ComGuard::init_sta();
    // SAFETY: COM is initialized on this thread; creates standard FileOpenDialog class.
    let Ok(dialog) = (unsafe {
        CoCreateInstance::<_, IFileOpenDialog>(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
    }) else {
        return Vec::new();
    };

    let mut opts = FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_FILEMUSTEXIST;
    if folder_mode {
        opts |= FOS_PICKFOLDERS;
    } else if allow_multi {
        opts |= FOS_ALLOWMULTISELECT;
    }
    // SAFETY: Setting standard FILEOPENDIALOGOPTIONS flags on a valid dialog instance.
    unsafe {
        if let Ok(current) = dialog.GetOptions() {
            let _ = dialog.SetOptions(current | opts);
        } else {
            let _ = dialog.SetOptions(opts);
        }
    }

    let wide_title = to_wide_null(title);
    // SAFETY: `wide_title` is null-terminated UTF-16 living through `Show`.
    let _ = unsafe { dialog.SetTitle(PCWSTR(wide_title.as_ptr())) };

    let label_vfg = to_wide_null("VaultForge Containers (*.vfg)");
    let spec_vfg = to_wide_null("*.vfg");
    let label_all = to_wide_null("All files (*.*)");
    let spec_all = to_wide_null("*.*");
    if !folder_mode {
        let filters = if vault_only {
            [
                COMDLG_FILTERSPEC {
                    pszName: PCWSTR(label_vfg.as_ptr()),
                    pszSpec: PCWSTR(spec_vfg.as_ptr()),
                },
                COMDLG_FILTERSPEC {
                    pszName: PCWSTR(label_all.as_ptr()),
                    pszSpec: PCWSTR(spec_all.as_ptr()),
                },
            ]
        } else {
            [
                COMDLG_FILTERSPEC {
                    pszName: PCWSTR(label_all.as_ptr()),
                    pszSpec: PCWSTR(spec_all.as_ptr()),
                },
                COMDLG_FILTERSPEC {
                    pszName: PCWSTR(label_vfg.as_ptr()),
                    pszSpec: PCWSTR(spec_vfg.as_ptr()),
                },
            ]
        };
        // SAFETY: Filter strings outlive `SetFileTypes` and `Show`.
        let _ = unsafe { dialog.SetFileTypes(&filters) };
    }

    let intercepted = Arc::new(Mutex::new(None));
    let events: IFileDialogEvents = VaultFolderEvents {
        intercepted: Arc::clone(&intercepted),
    }
    .into();
    // SAFETY: `events` is a valid COM object implementing IFileDialogEvents.
    let Ok(cookie) = (unsafe { dialog.Advise(&events) }) else {
        return Vec::new();
    };
    let _advise = AdviseGuard {
        dialog: &dialog,
        cookie,
    };

    // SAFETY: Displays modal dialog on this STA picker worker thread.
    let show_res = unsafe { dialog.Show(None) };
    if let Ok(slot) = intercepted.lock()
        && let Some(locked_folder) = slot.clone()
    {
        return vec![locked_folder];
    }
    if show_res.is_err() {
        return Vec::new();
    }

    if allow_multi {
        // SAFETY: `Show` succeeded with FOS_ALLOWMULTISELECT so `GetResults` yields IShellItemArray.
        let Ok(array) = (unsafe { dialog.GetResults() }) else {
            return Vec::new();
        };
        // SAFETY: Valid IShellItemArray pointer.
        let count = unsafe { array.GetCount().unwrap_or(0) };
        let mut out = Vec::with_capacity(count as usize);
        for idx in 0..count {
            // SAFETY: `idx < count` on valid IShellItemArray.
            if let Ok(item) = (unsafe { array.GetItemAt(idx) })
                && let Some(path) = shell_item_path(&item)
            {
                out.push(path);
            }
        }
        out
    } else {
        // SAFETY: `Show` succeeded so `GetResult` yields the chosen IShellItem.
        let Ok(item) = (unsafe { dialog.GetResult() }) else {
            return Vec::new();
        };
        shell_item_path(&item).into_iter().collect()
    }
}

fn shell_item_path(item: &IShellItem) -> Option<PathBuf> {
    // SAFETY: `item` is a valid IShellItem pointer.
    let raw: PWSTR = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH).ok()? };
    let text = pwstr_to_string_and_free(raw)?;
    let path = Path::new(&text);
    (!text.is_empty()).then(|| path.to_path_buf())
}

fn pwstr_to_string_and_free(pwstr: PWSTR) -> Option<String> {
    if pwstr.is_null() {
        return None;
    }
    // SAFETY: `pwstr` was allocated by Shell with CoTaskMemAlloc and is null-terminated UTF-16.
    let parsed = unsafe { pwstr.to_string().ok() };
    // SAFETY: Releases the Shell-allocated buffer regardless of UTF-16 validity.
    unsafe { CoTaskMemFree(Some(pwstr.0.cast())) };
    parsed
}

fn to_wide_null(text: &str) -> Vec<u16> {
    OsStr::new(text)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
