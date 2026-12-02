fn main() {
    // Npcap's DLLs live in System32\Npcap unless it was installed in WinPcap-compatible mode.
    // Delay-loading them lets the app start (and explain what's missing) when Npcap isn't on
    // the default DLL search path or isn't installed at all; main() adds Npcap's folder first.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-arg-bins=/DELAYLOAD:wpcap.dll");
        println!("cargo:rustc-link-arg-bins=delayimp.lib");
    }
    tauri_build::build();
}
