fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest.join("../../assets/icon.ico");
    let app_manifest = manifest.join("../../assets/app.manifest");
    println!("cargo:rerun-if-changed={}", icon.display());
    println!("cargo:rerun-if-changed={}", app_manifest.display());

    let mut resource = winres::WindowsResource::new();
    resource.set_icon(&icon.display().to_string());
    resource.set_manifest(include_str!("../../assets/app.manifest"));
    resource.set("FileDescription", "Virus Check Desktop");
    resource.set("ProductName", "Virus Check Desktop");
    resource.set("CompanyName", "Virus Check Desktop");
    resource.set("LegalCopyright", "Copyright (C) 2026 Virus Check Desktop");
    resource.set("OriginalFilename", "virus-check-desktop.exe");
    resource
        .compile()
        .expect("embed the Windows icon and version resources");
}
