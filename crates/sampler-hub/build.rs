//icon and company shown in the windows file properties
fn main() {
    println!("cargo:rerun-if-env-changed=SAMPLER_HUB_RELEASE_TAG");
    if let Ok(tag) = std::env::var("SAMPLER_HUB_RELEASE_TAG") {
        let version = tag.trim().trim_start_matches('v');
        if !version.is_empty() {
            println!("cargo:rustc-env=SAMPLER_HUB_VERSION={version}");
        }
    }
    //check target os for cross builds
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut resource = tauri_winres::WindowsResource::new();
        resource
            .set_icon("assets/icons/icon.ico")
            .set("ProductName", "Sampler-Hub")
            .set("FileDescription", "Sampler-Hub")
            .set("CompanyName", "Maestro AI")
            .set("LegalCopyright", "© Maestro AI");
        resource.compile().expect("windows resources");
    }
}
