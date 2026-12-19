use std::path::Path;

// File presence is a troubleshooting hint only. Don't load third-party DLLs
// into this process or infer whether a browser can use them.
pub fn installed_products() -> Vec<&'static str> {
    #[cfg(windows)]
    let candidates = [
        (
            "OpenSC",
            r"C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
        ),
        (
            "OpenSC (32-bit)",
            r"C:\Program Files (x86)\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
        ),
        (
            "ActivClient",
            r"C:\Program Files\HID Global\ActivClient\acpkcs211.dll",
        ),
        (
            "ActivClient (32-bit)",
            r"C:\Program Files (x86)\HID Global\ActivClient\acpkcs211.dll",
        ),
        ("SafeNet", r"C:\Windows\System32\eTPKCS11.dll"),
    ];
    #[cfg(target_os = "macos")]
    let candidates = [
        ("OpenSC", "/opt/homebrew/lib/opensc-pkcs11.so"),
        ("OpenSC", "/usr/local/lib/opensc-pkcs11.so"),
        ("OpenSC", "/Library/OpenSC/lib/opensc-pkcs11.so"),
        ("PKard", "/Library/Frameworks/PKard.framework/PKard"),
    ];
    #[cfg(not(any(windows, target_os = "macos")))]
    let candidates: [(&str, &str); 0] = [];
    let mut found: Vec<_> = candidates
        .into_iter()
        .filter(|(_, path)| Path::new(path).is_file())
        .map(|(name, _)| name)
        .collect();
    found.dedup();
    found
}
