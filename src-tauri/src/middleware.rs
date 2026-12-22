use std::path::{Path, PathBuf};

// File presence is a troubleshooting hint only. Don't load third-party DLLs
// into this process or infer whether a browser can use them.
pub fn installed_products() -> Vec<&'static str> {
    #[cfg(windows)]
    let candidates: Vec<(&'static str, PathBuf)> = {
        let env_dir = |var: &str, fallback: &str| {
            std::env::var_os(var)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(fallback))
        };
        let pf = env_dir("ProgramFiles", r"C:\Program Files");
        let pf86 = env_dir("ProgramFiles(x86)", r"C:\Program Files (x86)");
        let sysroot = env_dir("SystemRoot", r"C:\Windows");
        vec![
            (
                "OpenSC",
                pf.join(r"OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll"),
            ),
            (
                "OpenSC (32-bit)",
                pf86.join(r"OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll"),
            ),
            (
                "ActivClient",
                pf.join(r"HID Global\ActivClient\acpkcs211.dll"),
            ),
            (
                "ActivClient (32-bit)",
                pf86.join(r"HID Global\ActivClient\acpkcs211.dll"),
            ),
            ("SafeNet", sysroot.join(r"System32\eTPKCS11.dll")),
        ]
    };
    #[cfg(target_os = "macos")]
    let candidates: Vec<(&'static str, PathBuf)> = vec![
        (
            "OpenSC",
            PathBuf::from("/opt/homebrew/lib/opensc-pkcs11.so"),
        ),
        ("OpenSC", PathBuf::from("/usr/local/lib/opensc-pkcs11.so")),
        (
            "OpenSC",
            PathBuf::from("/Library/OpenSC/lib/opensc-pkcs11.so"),
        ),
        (
            "PKard",
            PathBuf::from("/Library/Frameworks/PKard.framework/PKard"),
        ),
    ];
    #[cfg(not(any(windows, target_os = "macos")))]
    let candidates: Vec<(&'static str, PathBuf)> = Vec::new();

    let mut found = Vec::new();
    for (name, path) in candidates {
        if Path::new(&path).is_file() && !found.contains(&name) {
            found.push(name);
        }
    }
    found
}
