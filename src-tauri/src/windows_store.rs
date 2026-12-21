//! Read-only Windows store access. Scanning queries only public properties.
//! The separate, user-confirmed key test borrows a matching context in visit.
use crate::reader::Authentication;
use sha2::{Digest, Sha256};
use std::{ptr, slice};
use windows_sys::Win32::{
    Foundation::{GetLastError, CRYPT_E_NOT_FOUND, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES},
    Security::Cryptography::*,
};

#[derive(Default)]
pub struct Inventory {
    pub machine: Vec<Root>,
    pub user: Vec<Root>,
    pub blocked: Vec<Root>,
    pub intermediates: Vec<Root>,
    pub misplaced: bool,
}

pub struct Root {
    pub sha256: [u8; 32],
    pub current: bool,
}

pub fn inventory(targets: &[[u8; 32]]) -> Result<Inventory, ()> {
    let mut stores = Inventory::default();
    for location in [
        CERT_SYSTEM_STORE_LOCAL_MACHINE,
        CERT_SYSTEM_STORE_CURRENT_USER,
    ] {
        for name in ["ROOT", "Disallowed", "CA"] {
            visit(location, name, |cert| {
                if name == "ROOT" {
                    stores.misplaced |= cert.is_interop_cross_certificate();
                }
                let digest: [u8; 32] = Sha256::digest(cert.der()).into();
                if !targets.contains(&digest) {
                    return;
                }
                let entry = Root {
                    sha256: digest,
                    current: cert.current(),
                };
                match name {
                    "Disallowed" => stores.blocked.push(entry),
                    "CA" => stores.intermediates.push(entry),
                    _ if location == CERT_SYSTEM_STORE_LOCAL_MACHINE => stores.machine.push(entry),
                    _ => stores.user.push(entry),
                }
            })?;
        }
    }
    Ok(stores)
}

fn auth_rank(auth: Authentication) -> u8 {
    match auth {
        Authentication::Matched => 5,
        Authentication::OtherProvider => 4,
        Authentication::NoKeyLink => 3,
        Authentication::NotCurrent => 2,
        Authentication::StoreUnavailable => 1,
        Authentication::NotInWindows | Authentication::CertificateUnreadable => 0,
    }
}

fn prefer_authentication(current: Authentication, candidate: Authentication) -> Authentication {
    if auth_rank(candidate) > auth_rank(current) {
        candidate
    } else {
        current
    }
}

pub fn authentication(der: &[u8]) -> Authentication {
    let mut result = Authentication::NotInWindows;
    let scanned = visit(CERT_SYSTEM_STORE_CURRENT_USER, "MY", |cert| {
        if cert.der() == der && result != Authentication::Matched {
            let candidate = classify(cert.current(), cert.provider());
            result = prefer_authentication(result, candidate);
        }
    });
    if scanned.is_err() {
        Authentication::StoreUnavailable
    } else {
        result
    }
}

#[derive(Clone, Copy)]
enum Provider {
    MicrosoftSmartCard,
    Other,
    Missing,
    Unreadable,
}

fn classify(current: bool, provider: Provider) -> Authentication {
    match (current, provider) {
        (false, _) => Authentication::NotCurrent,
        (_, Provider::Missing) => Authentication::NoKeyLink,
        (_, Provider::Unreadable) => Authentication::StoreUnavailable,
        (_, Provider::Other) => Authentication::OtherProvider,
        (_, Provider::MicrosoftSmartCard) => Authentication::Matched,
    }
}

pub fn with_test_certificate<T>(
    target: [u8; 32],
    action: impl FnOnce(&CERT_CONTEXT) -> T,
) -> Result<Option<T>, ()> {
    let mut action = Some(action);
    let mut result = None;
    visit(CERT_SYSTEM_STORE_CURRENT_USER, "MY", |cert| {
        if action.is_some()
            && Sha256::digest(cert.der())[..] == target
            && cert.current()
            && matches!(cert.provider(), Provider::MicrosoftSmartCard)
        {
            result = action.take().map(|run| run(cert.0));
        }
    })?;
    Ok(result)
}

// CryptoAPI returns a packed structure with pointers into the caller's
// buffer. Only inspect the bounded provider name, never the container ID.
fn provider_name(buffer: &[usize], len: usize) -> Option<String> {
    if len < size_of::<CRYPT_KEY_PROV_INFO>() || len > size_of_val(buffer) {
        return None;
    }
    // SAFETY: the buffer has pointer alignment and contains the full struct.
    let info = unsafe { &*buffer.as_ptr().cast::<CRYPT_KEY_PROV_INFO>() };
    let offset = (info.pwszProvName as usize).checked_sub(buffer.as_ptr() as usize)?;
    if offset >= len || offset % 2 != 0 {
        return None;
    }
    // SAFETY: this slice lies entirely within the initialized buffer.
    let units = unsafe { slice::from_raw_parts(buffer.as_ptr().cast::<u16>(), len / 2) };
    let name = &units[offset / 2..];
    let end = name.iter().position(|&v| v == 0)?;
    String::from_utf16(&name[..end]).ok()
}

// SAFETY: Only visit constructs this wrapper, while the enumerator owns the
// live context. No reference can outlive the closure call.
struct Certificate<'a>(&'a CERT_CONTEXT);

impl Certificate<'_> {
    fn der(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.0.pbCertEncoded, self.0.cbCertEncoded as usize) }
    }

    fn current(&self) -> bool {
        unsafe { CertVerifyTimeValidity(ptr::null(), self.0.pCertInfo) == 0 }
    }

    fn provider(&self) -> Provider {
        let mut len = 0;
        // SAFETY: first query the required size, then provide aligned storage
        // of at least that size. No provider is opened by this property query.
        let property = CERT_KEY_PROV_INFO_PROP_ID;
        if unsafe { CertGetCertificateContextProperty(self.0, property, ptr::null_mut(), &mut len) }
            == 0
        {
            return if unsafe { GetLastError() } == CRYPT_E_NOT_FOUND as u32 {
                Provider::Missing
            } else {
                Provider::Unreadable
            };
        }
        if len == 0 || len > 65536 {
            return Provider::Unreadable;
        }
        let mut buffer = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
        if unsafe {
            CertGetCertificateContextProperty(
                self.0,
                property,
                buffer.as_mut_ptr().cast(),
                &mut len,
            )
        } == 0
        {
            return Provider::Unreadable;
        }
        match provider_name(&buffer, len as usize).as_deref() {
            Some(
                "Microsoft Base Smart Card Crypto Provider"
                | "Microsoft Smart Card Key Storage Provider",
            ) => Provider::MicrosoftSmartCard,
            Some(_) => Provider::Other,
            None => Provider::Unreadable,
        }
    }

    // A name can only raise a warning. It can never establish trust.
    fn is_interop_cross_certificate(&self) -> bool {
        let name = |flags| {
            let mut buf = [0u16; 256];
            let len = unsafe {
                CertGetNameStringW(
                    self.0,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    flags,
                    ptr::null(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                )
            };
            String::from_utf16_lossy(&buf[..len.saturating_sub(1) as usize])
        };
        is_interop_names(&name(0), &name(CERT_NAME_ISSUER_FLAG))
    }
}

fn is_interop_names(subject: &str, issuer: &str) -> bool {
    let subject = subject.to_ascii_lowercase();
    let issuer = issuer.to_ascii_lowercase();
    let interop = |s: &str| s.contains("interoperability root") || s.contains("irca");
    (subject.starts_with("dod root ca ") && interop(&issuer))
        || (issuer.starts_with("dod root ca ") && interop(&subject))
}

fn visit(location: u32, name: &str, mut action: impl FnMut(Certificate<'_>)) -> Result<(), ()> {
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    // SAFETY: wide is NUL-terminated and alive through CertOpenStore.
    // Each call to CertEnumCertificatesInStore releases the previous
    // context, including the final call at the end of the store.
    unsafe {
        let store = CertOpenStore(
            CERT_STORE_PROV_SYSTEM_W,
            0,
            0,
            location | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
            wide.as_ptr().cast(),
        );
        if store.is_null() {
            return if GetLastError() == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(())
            };
        }
        let mut ctx = ptr::null_mut();
        let result = loop {
            ctx = CertEnumCertificatesInStore(store, ctx);
            if ctx.is_null() {
                let err = GetLastError();
                break if err == CRYPT_E_NOT_FOUND as u32 || err == ERROR_NO_MORE_FILES {
                    Ok(())
                } else {
                    Err(())
                };
            }
            action(Certificate(&*ctx));
        };
        CertCloseStore(store, 0);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cached_copy_alone_is_insufficient() {
        assert_eq!(
            classify(false, Provider::MicrosoftSmartCard),
            Authentication::NotCurrent
        );
        assert_eq!(classify(true, Provider::Missing), Authentication::NoKeyLink);
        assert_eq!(
            classify(true, Provider::Other),
            Authentication::OtherProvider
        );
        assert_eq!(
            classify(true, Provider::Unreadable),
            Authentication::StoreUnavailable
        );
        assert_eq!(
            classify(true, Provider::MicrosoftSmartCard),
            Authentication::Matched
        );
    }

    #[test]
    fn higher_precedence_authentication_status_is_preserved() {
        assert_eq!(
            prefer_authentication(Authentication::OtherProvider, Authentication::NoKeyLink),
            Authentication::OtherProvider
        );
        assert_eq!(
            prefer_authentication(Authentication::NoKeyLink, Authentication::OtherProvider),
            Authentication::OtherProvider
        );
        assert_eq!(
            prefer_authentication(Authentication::OtherProvider, Authentication::Matched),
            Authentication::Matched
        );
    }

    #[test]
    fn identifies_interop_cross_certificate_names() {
        assert!(is_interop_names(
            "DoD Root CA 3",
            "DoD Interoperability Root CA 2"
        ));
        assert!(is_interop_names(
            "US DoD CCEB Interoperability Root CA 2",
            "DoD Root CA 5"
        ));
        assert!(is_interop_names("DoD Root CA 6", "DoD IRCA 2"));
        assert!(!is_interop_names("DoD Root CA 3", "DoD Root CA 3"));
        assert!(!is_interop_names("Example CA", "Example Root"));
    }

    #[test]
    fn provider_name_validates_bounds_alignment_and_termination() {
        let wide: Vec<u16> = "Microsoft Smart Card Key Storage Provider"
            .encode_utf16()
            .chain([0])
            .collect();
        let struct_bytes = size_of::<CRYPT_KEY_PROV_INFO>();
        let total_bytes = struct_bytes + wide.len() * 2;
        let mut buffer = vec![0usize; total_bytes.div_ceil(size_of::<usize>())];
        let base = buffer.as_mut_ptr().cast::<u8>();
        unsafe {
            let prov_ptr = base.add(struct_bytes).cast::<u16>();
            ptr::copy_nonoverlapping(wide.as_ptr(), prov_ptr, wide.len());
            let info = base.cast::<CRYPT_KEY_PROV_INFO>();
            (*info).pwszProvName = prov_ptr;
        }
        assert_eq!(
            provider_name(&buffer, total_bytes).as_deref(),
            Some("Microsoft Smart Card Key Storage Provider")
        );
        // Truncated length cuts off NUL terminator.
        assert_eq!(provider_name(&buffer, total_bytes - 2), None);
        // Length smaller than header or larger than backing slice.
        assert_eq!(provider_name(&buffer, struct_bytes - 1), None);
        assert_eq!(provider_name(&buffer, size_of_val(buffer.as_slice()) + 2), None);
        // Misaligned (odd byte offset) pointer.
        unsafe {
            let info = buffer.as_mut_ptr().cast::<CRYPT_KEY_PROV_INFO>();
            (*info).pwszProvName = base.add(struct_bytes + 1).cast::<u16>();
        }
        assert_eq!(provider_name(&buffer, total_bytes), None);
        // Out-of-bounds and NULL pointers.
        unsafe {
            let info = buffer.as_mut_ptr().cast::<CRYPT_KEY_PROV_INFO>();
            (*info).pwszProvName = base.add(total_bytes).cast::<u16>();
        }
        assert_eq!(provider_name(&buffer, total_bytes), None);
        unsafe {
            let info = buffer.as_mut_ptr().cast::<CRYPT_KEY_PROV_INFO>();
            (*info).pwszProvName = ptr::null_mut();
        }
        assert_eq!(provider_name(&buffer, total_bytes), None);
    }

    #[test]
    fn missing_store_is_treated_as_empty() {
        let mut seen = 0;
        let result = visit(
            CERT_SYSTEM_STORE_CURRENT_USER,
            "CACHelperNonExistentTestStore_9F2A",
            |_| seen += 1,
        );
        assert_eq!(result, Ok(()));
        assert_eq!(seen, 0);
    }
}
