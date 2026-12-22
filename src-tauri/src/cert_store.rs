use serde::Serialize;

// SHA-256 of the full DER, verified against the DISA DoD PKI bundle in
// docs/VERIFICATION.md E1. CA 4 is optional, not a reason to warn.
const ROOTS: [(&str, &str); 3] = [
    (
        "DoD Root CA 3",
        "b107b33f453e5510f68e513110c6f6944bacc263df0137f821c1b3c2f8f863d2",
    ),
    (
        "DoD Root CA 5",
        "1f4ede9dc2a241f6521bf518424acd49ebe84420e69daf5bac57af1f8ee294a9",
    ),
    (
        "DoD Root CA 6",
        "2a5e41aca93df7cc496d2369b7a0a037045d502f1abaaf76975fc07c6660cf93",
    ),
];

#[cfg(windows)]
pub fn is_required_root(sha256: &str) -> bool {
    ROOTS.iter().any(|(_, hash)| *hash == sha256)
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub enum Location {
    #[cfg(windows)]
    Machine,
    #[cfg(windows)]
    Account,
    #[cfg(windows)]
    Blocked,
    #[cfg(windows)]
    NotCurrent,
    #[cfg(windows)]
    IntermediateOnly,
    #[cfg(target_os = "macos")]
    SystemKeychain,
    Missing,
    Unknown,
}

#[derive(Serialize, Debug)]
pub struct TrustCheck {
    roots: Vec<(&'static str, Location)>,
    misplaced: bool,
}

#[cfg(windows)]
pub fn check_trust_status() -> TrustCheck {
    summarize(crate::windows_store::inventory().ok().as_ref())
}

#[cfg(windows)]
fn summarize(stores: Option<&crate::windows_store::Inventory>) -> TrustCheck {
    use crate::windows_store::Root;
    let roots = ROOTS
        .into_iter()
        .map(|(name, hash)| {
            let Some(s) = stores else {
                return (name, Location::Unknown);
            };
            let matches = |root: &Root| root.sha256 == hash;
            let current = |root: &Root| matches(root) && root.current;
            // Windows can merge machine roots into the current user's view.
            let location = if s.blocked.iter().any(matches) {
                Location::Blocked
            } else if s.machine.iter().any(current) {
                Location::Machine
            } else if s.user.iter().any(current) {
                Location::Account
            } else if s.machine.iter().chain(&s.user).any(matches) {
                Location::NotCurrent
            } else if s.intermediates.iter().any(matches) {
                Location::IntermediateOnly
            } else {
                Location::Missing
            };
            (name, location)
        })
        .collect();
    TrustCheck {
        roots,
        misplaced: stores.is_some_and(|s| s.misplaced),
    }
}

#[cfg(target_os = "macos")]
pub fn check_trust_status() -> TrustCheck {
    // Presence in the System keychain is not proof of admin trust settings.
    let listing = std::process::Command::new("/usr/bin/security")
        .args([
            "find-certificate",
            "-a",
            "-Z",
            "/Library/Keychains/System.keychain",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_ascii_lowercase());
    let roots = ROOTS
        .into_iter()
        .map(|(name, hash)| {
            let location = match &listing {
                Some(text) if text.split_whitespace().any(|s| s == hash) => {
                    Location::SystemKeychain
                }
                Some(_) => Location::Missing,
                None => Location::Unknown,
            };
            (name, location)
        })
        .collect();
    TrustCheck {
        roots,
        misplaced: false,
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn check_trust_status() -> TrustCheck {
    TrustCheck {
        roots: ROOTS.iter().map(|r| (r.0, Location::Unknown)).collect(),
        misplaced: false,
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::windows_store::{Inventory, Root};

    fn root(i: usize) -> Root {
        Root {
            sha256: ROOTS[i].1.into(),
            current: true,
        }
    }

    #[test]
    fn account_and_machine_roots_count_but_intermediates_do_not() {
        let stores = Inventory {
            machine: vec![root(0)],
            user: vec![root(0), root(1)],
            intermediates: vec![root(2)],
            ..Default::default()
        };
        let r = summarize(Some(&stores));
        assert_eq!(r.roots[0].1, Location::Machine);
        assert_eq!(r.roots[1].1, Location::Account);
        assert_eq!(r.roots[2].1, Location::IntermediateOnly);
    }

    #[test]
    fn blocked_outdated_missing_and_unavailable_are_distinct() {
        let stores = Inventory {
            machine: vec![
                root(0),
                Root {
                    current: false,
                    ..root(1)
                },
            ],
            blocked: vec![root(0)],
            ..Default::default()
        };
        let r = summarize(Some(&stores));
        assert_eq!(r.roots[0].1, Location::Blocked);
        assert_eq!(r.roots[1].1, Location::NotCurrent);
        assert_eq!(r.roots[2].1, Location::Missing);
        assert_eq!(summarize(None).roots[0].1, Location::Unknown);
    }
}
