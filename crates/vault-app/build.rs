fn main() -> Result<(), slint_build::CompileError> {
    slint_build::compile("ui/main.slint")?;

    #[cfg(target_os = "windows")]
    embed_windows_resources();

    Ok(())
}

#[cfg(target_os = "windows")]
fn embed_windows_resources() {
    let icon = std::path::Path::new("../../assets/vaultforge-app.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    if !icon.exists() {
        return;
    }

    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/vaultforge-app.ico");
    res.set("ProductName", "VaultForge");
    res.set("FileDescription", "VaultForge File, Folder & App Locker");
    res.set("OriginalFilename", "VaultForge.exe");
    res.set("CompanyName", "NetForgeDev");
    if let Err(err) = res.compile() {
        println!("cargo:warning=failed to embed Windows resource: {err}");
    }
}
