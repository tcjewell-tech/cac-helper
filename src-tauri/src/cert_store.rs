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
    #[cfg(any(target_os = "macos", test))]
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
const fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex digit in root fingerprint"),
    }
}

#[cfg(windows)]
const fn decode_sha256(hex: &str) -> [u8; 32] {
    let bytes = hex.as_bytes();
    assert!(bytes.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (hex_nibble(bytes[i * 2]) << 4) | hex_nibble(bytes[i * 2 + 1]);
        i += 1;
    }
    out
}

#[cfg(windows)]
const ROOT_HASHES: [[u8; 32]; 3] = [
    decode_sha256(ROOTS[0].1),
    decode_sha256(ROOTS[1].1),
    decode_sha256(ROOTS[2].1),
];

#[cfg(windows)]
pub fn check_trust_status() -> TrustCheck {
    summarize(crate::windows_store::inventory(&ROOT_HASHES).ok().as_ref())
}

#[cfg(windows)]
fn summarize(stores: Option<&crate::windows_store::Inventory>) -> TrustCheck {
    use crate::windows_store::Root;
    let roots = ROOTS
        .into_iter()
        .zip(ROOT_HASHES)
        .map(|((name, _), hash)| {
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

#[cfg(any(target_os = "macos", test))]
fn parse_macos_security_output(listing: Option<&str>) -> TrustCheck {
    let hashes: Vec<&str> = listing
        .into_iter()
        .flat_map(str::lines)
        .filter_map(|line| {
            let (prefix, value) = line.trim().split_once(':')?;
            prefix
                .eq_ignore_ascii_case("sha-256 hash")
                .then(|| value.trim())
        })
        .collect();
    let roots = ROOTS
        .into_iter()
        .map(|(name, hash)| {
            let location = if listing.is_none() {
                Location::Unknown
            } else if hashes.iter().any(|h| h.eq_ignore_ascii_case(hash)) {
                Location::SystemKeychain
            } else {
                Location::Missing
            };
            (name, location)
        })
        .collect();
    TrustCheck {
        roots,
        misplaced: false,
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
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    parse_macos_security_output(listing.as_deref())
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn check_trust_status() -> TrustCheck {
    TrustCheck {
        roots: ROOTS.iter().map(|r| (r.0, Location::Unknown)).collect(),
        misplaced: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_security_output_requires_sha256_hash_line() {
        let listing = format!(
            "SHA-256 hash: {}\nSHA-1 hash: deadbeef\nkeychain: \"/Library/Keychains/System.keychain\"\n\
             \"labl\"<blob>=\"{}\"\n\
             sha-256 hash: {}\n",
            ROOTS[0].1.to_ascii_uppercase(),
            ROOTS[1].1,
            ROOTS[2].1,
        );
        let parsed = parse_macos_security_output(Some(&listing));
        assert_eq!(parsed.roots[0].1, Location::SystemKeychain);
        assert_eq!(parsed.roots[1].1, Location::Missing);
        assert_eq!(parsed.roots[2].1, Location::SystemKeychain);
        assert_eq!(
            parse_macos_security_output(None).roots[0].1,
            Location::Unknown
        );
    }

    #[cfg(windows)]
    fn root(i: usize) -> crate::windows_store::Root {
        crate::windows_store::Root {
            sha256: ROOT_HASHES[i],
            current: true,
        }
    }

    #[cfg(windows)]
    #[test]
    fn account_and_machine_roots_count_but_intermediates_do_not() {
        let stores = crate::windows_store::Inventory {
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

    #[cfg(windows)]
    #[test]
    fn blocked_outdated_missing_and_unavailable_are_distinct() {
        let stores = crate::windows_store::Inventory {
            machine: vec![
                root(0),
                crate::windows_store::Root {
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
