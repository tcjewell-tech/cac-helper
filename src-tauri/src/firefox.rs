use serde::Serialize;
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

#[derive(Default, Serialize)]
pub struct FirefoxCheck {
    profiles: usize,
    skipped: usize,
    client_certs_disabled: bool,
    roots_disabled: bool,
    extra_module: bool,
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
        let body = line.trim().strip_prefix("user_pref(")?.strip_suffix(");")?;
        let (name, value) = body.split_once(',')?;
        if name.trim().strip_prefix('"')?.strip_suffix('"')? != key {
            return None;
        }
        value.trim().parse::<bool>().ok().map(|v| !v)
    })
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
            .is_some_and(|path| !path.trim().is_empty())
    });
}

pub fn check() -> FirefoxCheck {
    let mut report = FirefoxCheck::default();
    let Some(root) = firefox_root_dir() else {
        return report;
    };
    let Ok(ini) = fs::read_to_string(root.join("profiles.ini")) else {
        return report;
    };
    for (_, path) in parse_profiles_ini(&ini, &root) {
        // Skip external paths, including network shares.
        if !path.starts_with(&root) || path.components().any(|c| c == Component::ParentDir) {
            report.skipped += 1;
            continue;
        }
        let Ok(prefs) = fs::read_to_string(path.join("prefs.js")) else {
            report.skipped += 1;
            continue;
        };
        let overrides = fs::read_to_string(path.join("user.js")).unwrap_or_default();
        let modules = fs::read_to_string(path.join("pkcs11.txt")).unwrap_or_default();
        inspect_profile(&mut report, &prefs, &overrides, &modules);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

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
        inspect_profile(&mut result,
            r#"user_pref("security.osclientcerts.autoload", false);"#,
            "user_pref(\"security.osclientcerts.autoload\", true);\nuser_pref(\"security.enterprise_roots.enabled\", false);",
            "library=\nlibrary=/tmp/something.so");
        assert!(!result.client_certs_disabled);
        assert!(result.roots_disabled);
        assert!(result.extra_module);
        assert_eq!(result.profiles, 1);
    }
}
