fn main() {
    println!("cargo:rerun-if-changed=src/keychain.m");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var_os("CARGO_FEATURE_LAB").is_none()
    {
        cc::Build::new()
            .file("src/keychain.m")
            .flag("-fobjc-arc")
            .compile("keychain");
        for name in ["Foundation", "Security", "LocalAuthentication"] {
            println!("cargo:rustc-link-lib=framework={name}");
        }
    }
}
