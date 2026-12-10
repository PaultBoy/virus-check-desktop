fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest.join("../../assets/icon.ico");
    println!("cargo:rerun-if-changed={}", icon.display());

    let mut resource = winres::WindowsResource::new();
    resource.set_icon(&icon.display().to_string());
    resource
        .compile()
        .expect("embed the Windows icon and version resources");
}
