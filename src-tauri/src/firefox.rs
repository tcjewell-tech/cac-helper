use serde::Serialize;
use std::{
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

const MAX_PROFILE_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Default, Serialize)]
pub struct FirefoxCheck {
    #[serde(flatten)]
    install: Install,
    policy: Policy,
    profiles: usize,
    skipped: usize,
    client_certs_disabled: bool,
    roots_disabled: bool,
    extra_module: bool,
}

#[derive(Default, Serialize, Debug, PartialEq, Eq)]
struct Install {
    version: Option<String>,
    esr: bool,
}

// None means that no policy sets the value.
#[derive(Default, Serialize, Debug, PartialEq, Eq)]
struct Policy {
    import_roots: Option<bool>,
    client_certs: Option<bool>,
}

impl Policy {
    fn or(self, other: Policy) -> Policy {
        Policy {
            import_roots: self.import_roots.or(other.import_roots),
            client_certs: self.client_certs.or(other.client_certs),
        }
    }
}

// shortcut: one install only, extend when users report side-by-side ESR setups.
#[cfg(windows)]
fn install_dir() -> Option<PathBuf> {
    use crate::windows_env::read_string;
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Mozilla\Mozilla Firefox"),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Mozilla\Mozilla Firefox",
        ),
        (HKEY_CURRENT_USER, r"SOFTWARE\Mozilla\Mozilla Firefox"),
    ]
    .into_iter()
    .find_map(|(root, key)| {
        let current = read_string(root, key, "CurrentVersion")?;
        read_string(root, &format!(r"{key}\{current}\Main"), "Install Directory")
    })
    .map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn install_dir() -> Option<PathBuf> {
    let dir = PathBuf::from("/Applications/Firefox.app/Contents/Resources");
    dir.is_dir().then_some(dir)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn install_dir() -> Option<PathBuf> {
    None
}

fn parse_application_ini(content: &str) -> Install {
    let value = |key: &str| {
        content
            .lines()
            .find_map(|line| line.trim().strip_prefix(key)?.strip_prefix('='))
    };
    Install {
        // The version reaches the support report, so accept only its known form.
        version: value("Version")
            .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()) && v.len() <= 20)
            .map(str::to_owned),
        esr: value("SourceRepository").is_some_and(|v| v.contains("esr")),
    }
}

// A preference policy is a bare value or an object with Value and Status.
// "clear" returns the preference to its default and ignores Value.
fn preference(preferences: &serde_json::Value, key: &str) -> Option<bool> {
    let entry = preferences.get(key)?;
    if entry.get("Status").and_then(|s| s.as_str()) == Some("clear") {
        return None;
    }
    entry
        .as_bool()
        .or_else(|| entry.get("Value").and_then(|v| v.as_bool()))
}

fn parse_policies_json(content: &str) -> Policy {
    let json: serde_json::Value = serde_json::from_str(content).unwrap_or_default();
    let policies = &json["policies"];
    Policy {
        import_roots: policies["Certificates"]["ImportEnterpriseRoots"].as_bool(),
        client_certs: preference(&policies["Preferences"], CLIENT_CERTS),
    }
}

#[cfg(windows)]
fn group_policy() -> Policy {
    use crate::windows_env::{read_dword, read_string};
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    const KEY: &str = r"SOFTWARE\Policies\Mozilla\Firefox";
    let read = |root| Policy {
        import_roots: read_dword(
            root,
            &format!(r"{KEY}\Certificates"),
            "ImportEnterpriseRoots",
        )
        .map(|v| v != 0),
        client_certs: read_string(root, KEY, "Preferences")
            .and_then(|text| serde_json::from_str(&text).ok())
            .and_then(|json| preference(&json, CLIENT_CERTS)),
    };
    read(HKEY_LOCAL_MACHINE).or(read(HKEY_CURRENT_USER))
}

// macOS configuration profiles are not read. The page says so.
#[cfg(not(windows))]
fn group_policy() -> Policy {
    Policy::default()
}

fn firefox_root_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("Mozilla").join("Firefox"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library")
                .join("Application Support")
                .join("Firefox")
        })
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        None
    }
}

fn parse_profiles_ini(content: &str, root: &Path) -> Vec<(String, PathBuf)> {
    let mut profiles = Vec::new();
    let mut in_profile = false;
    let mut name: Option<String> = None;
    let mut path: Option<String> = None;
    let mut is_relative = true;

    let flush = |name: &mut Option<String>,
                 path: &mut Option<String>,
                 is_relative: bool,
                 out: &mut Vec<(String, PathBuf)>| {
        if let (Some(n), Some(p)) = (name.take(), path.take()) {
            let full = if is_relative {
                root.join(&p)
            } else {
                PathBuf::from(&p)
            };
            out.push((n, full));
        }
    };

    for line in content.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            flush(&mut name, &mut path, is_relative, &mut profiles);
            is_relative = true;
            in_profile = line.starts_with("[Profile");
        } else if !in_profile {
            continue;
        } else if let Some(v) = line.strip_prefix("Name=") {
            name = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("Path=") {
            path = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("IsRelative=") {
            is_relative = v.trim() == "1";
        }
    }
    flush(&mut name, &mut path, is_relative, &mut profiles);

    profiles
}

const CLIENT_CERTS: &str = "security.osclientcerts.autoload";
const ROOTS: &str = "security.enterprise_roots.enabled";

// Inspect literal Firefox preferences only. Never evaluate profile JavaScript.
fn disabled(content: &str, key: &str) -> Option<bool> {
    content.lines().rev().find_map(|line| {
        let line = line.trim();
        let rest = line
            .strip_prefix("user_pref")?
            .trim_start()
            .strip_prefix('(')?;
        let end = rest.find(')')?;
        let after = rest[end + 1..].trim_start().strip_prefix(';')?.trim_start();
        if !after.is_empty() && !after.starts_with("//") {
            return None;
        }
        let (name, value) = rest[..end].split_once(',')?;
        let name = name.trim();
        let unquoted = name
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| name.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))?;
        if unquoted != key {
            return None;
        }
        value.trim().parse::<bool>().ok().map(|v| !v)
    })
}

fn is_extra_library(library: &str) -> bool {
    let library = library.trim().trim_matches(|c| c == '"' || c == '\'');
    if library.is_empty() {
        return false;
    }
    let file_name = library
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(library)
        .to_ascii_lowercase();
    !matches!(
        file_name.as_str(),
        "nssckbi.dll" | "libnssckbi.so" | "libnssckbi.dylib"
    )
}

fn inspect_profile(report: &mut FirefoxCheck, prefs: &str, overrides: &str, modules: &str) {
    report.profiles += 1;
    let off = |key| {
        disabled(overrides, key)
            .or_else(|| disabled(prefs, key))
            .unwrap_or(false)
    };
    report.client_certs_disabled |= off(CLIENT_CERTS);
    report.roots_disabled |= off(ROOTS);
    report.extra_module |= modules.lines().any(|line| {
        line.trim()
            .strip_prefix("library=")
            .is_some_and(is_extra_library)
    });
}

fn is_safe_profile_path(root: &Path, path: &Path) -> bool {
    if path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    #[cfg(windows)]
    {
        let mut root_parts = root.components();
        let mut path_parts = path.components();
        for expected in &mut root_parts {
            let Some(actual) = path_parts.next() else {
                return false;
            };
            if !expected
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&actual.as_os_str().to_string_lossy())
            {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        path.starts_with(root)
    }
}

fn read_bounded(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PROFILE_FILE_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_PROFILE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_PROFILE_FILE_BYTES {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn check_in(root: &Path) -> FirefoxCheck {
    let mut report = FirefoxCheck::default();
    let Some(ini) = read_bounded(&root.join("profiles.ini")) else {
        return report;
    };
    for (_, path) in parse_profiles_ini(&ini, root) {
        // Skip external paths, symlinks, and network shares.
        if !is_safe_profile_path(root, &path)
            || fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink())
        {
            report.skipped += 1;
            continue;
        }
        let Some(prefs) = read_bounded(&path.join("prefs.js")) else {
            report.skipped += 1;
            continue;
        };
        let overrides = read_bounded(&path.join("user.js")).unwrap_or_default();
        let modules = read_bounded(&path.join("pkcs11.txt")).unwrap_or_default();
        inspect_profile(&mut report, &prefs, &overrides, &modules);
    }
    report
}

pub fn check() -> FirefoxCheck {
    let mut report = firefox_root_dir().map_or_else(FirefoxCheck::default, |root| check_in(&root));
    report.policy = group_policy();
    if let Some(dir) = install_dir() {
        let read = |path: &str| read_bounded(&dir.join(path)).unwrap_or_default();
        report.install = parse_application_ini(&read("application.ini"));
        // Group Policy takes precedence over the file.
        report.policy = report
            .policy
            .or(parse_policies_json(&read("distribution/policies.json")));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_version_and_esr_and_rejects_unexpected_text() {
        let release = "[App]\r\nName=Firefox\r\nVersion=162.0.1\r\nSourceRepository=https://hg.mozilla.org/releases/mozilla-release\r\n[Gecko]\r\nMinVersion=162.0.1\r\n";
        let install = parse_application_ini(release);
        assert_eq!(install.version.as_deref(), Some("162.0.1"));
        assert!(!install.esr);
        assert!(
            parse_application_ini(
                "SourceRepository=https://hg.mozilla.org/releases/mozilla-esr115"
            )
            .esr
        );
        assert_eq!(parse_application_ini("Version=<b>").version, None);
        assert_eq!(parse_application_ini(""), Install::default());
    }

    #[test]
    fn policies_report_only_values_they_set() {
        let policy = parse_policies_json(
            r#"{"policies":{"Certificates":{"ImportEnterpriseRoots":true},
                "Preferences":{"security.osclientcerts.autoload":{"Value":false,"Status":"locked"}}}}"#,
        );
        assert_eq!(policy.import_roots, Some(true));
        assert_eq!(policy.client_certs, Some(false));
        let cleared = r#"{"policies":{"Preferences":{"security.osclientcerts.autoload":{"Value":false,"Status":"clear"}}}}"#;
        assert_eq!(parse_policies_json(cleared), Policy::default());
        for text in ["", "not json", "[]", r#"{"policies":7}"#] {
            assert_eq!(parse_policies_json(text), Policy::default());
        }
    }

    #[test]
    fn group_policy_wins_over_the_policy_file() {
        let group = Policy {
            import_roots: Some(false),
            client_certs: None,
        };
        let file = Policy {
            import_roots: Some(true),
            client_certs: Some(true),
        };
        assert_eq!(
            group.or(file),
            Policy {
                import_roots: Some(false),
                client_certs: Some(true)
            }
        );
    }

    #[test]
    fn parses_relative_and_absolute_profiles() {
        let ini = "[General]\r\nStartWithLastProfile=1\r\n\r\n\
                   [Profile0]\r\nName=default-release\r\nIsRelative=1\r\nPath=Profiles/abc.default-release\r\n\r\n\
                   [Install308046B0AF4A39CB]\r\nDefault=Profiles/abc.default-release\r\n\r\n\
                   [Profile1]\r\nName=work\r\nIsRelative=0\r\nPath=/ff/work\r\n";
        let root = Path::new("root");
        assert_eq!(
            parse_profiles_ini(ini, root),
            vec![
                (
                    "default-release".to_string(),
                    root.join("Profiles/abc.default-release")
                ),
                ("work".to_string(), PathBuf::from("/ff/work")),
            ]
        );
    }

    #[test]
    fn section_without_name_is_skipped() {
        assert!(parse_profiles_ini("[Profile0]\nPath=x\n", Path::new("r")).is_empty());
    }

    #[test]
    fn literal_user_override_takes_precedence_and_module_is_only_a_hint() {
        let mut result = FirefoxCheck::default();
        inspect_profile(
            &mut result,
            r#"user_pref("security.osclientcerts.autoload", false);"#,
            "user_pref('security.osclientcerts.autoload', true); // enabled\nuser_pref(\"security.enterprise_roots.enabled\", false); // disabled",
            "library=\nlibrary=nssckbi.dll\nlibrary=/tmp/something.so",
        );
        assert!(!result.client_certs_disabled);
        assert!(result.roots_disabled);
        assert!(result.extra_module);
        assert_eq!(result.profiles, 1);

        let mut builtin_only = FirefoxCheck::default();
        inspect_profile(
            &mut builtin_only,
            "",
            "user_pref(\"security.osclientcerts.autoload\", false); evil()",
            "library=\nlibrary=/usr/lib/libnssckbi.so\n",
        );
        assert!(!builtin_only.client_certs_disabled);
        assert!(!builtin_only.extra_module);
    }

    #[test]
    fn rejects_external_and_traversal_profile_paths() {
        let root = Path::new(r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox");
        assert!(is_safe_profile_path(
            root,
            &root.join("Profiles/abc.default-release")
        ));
        assert!(!is_safe_profile_path(root, &root.join("../secret")));
        assert!(!is_safe_profile_path(root, Path::new(r"\\server\share\p")));
        #[cfg(windows)]
        assert!(is_safe_profile_path(
            root,
            Path::new(r"c:\users\alice\appdata\roaming\mozilla\firefox\Profiles\p")
        ));
    }

    #[test]
    fn check_in_skips_unsafe_and_missing_profiles() {
        let base = std::env::temp_dir().join(format!(
            "cac-helper-ff-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let good = base.join("Profiles").join("good");
        fs::create_dir_all(&good).unwrap();
        fs::write(
            base.join("profiles.ini"),
            "[Profile0]\nName=good\nIsRelative=1\nPath=Profiles/good\n\
             [Profile1]\nName=escape\nIsRelative=1\nPath=../escape\n\
             [Profile2]\nName=empty\nIsRelative=1\nPath=Profiles/empty\n",
        )
        .unwrap();
        fs::write(
            good.join("prefs.js"),
            r#"user_pref("security.enterprise_roots.enabled", false);"#,
        )
        .unwrap();
        let report = check_in(&base);
        let _ = fs::remove_dir_all(&base);
        assert_eq!(report.profiles, 1);
        assert_eq!(report.skipped, 2);
        assert!(report.roots_disabled);
        assert!(!report.client_certs_disabled);
    }
}
