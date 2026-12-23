//! One user-confirmed, local proof of possession. No caller-supplied content,
//! signing key, signature, PIN, or certificate crosses the IPC boundary.
use crate::{reader, windows_store};
use std::{ffi::CStr, ptr, slice};
use windows_sys::{
    core::w,
    Win32::{Foundation::*, Security::Cryptography::*, UI::WindowsAndMessaging::*},
};

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub enum Outcome {
    Verified,
    Cancelled,
    CheckAgain,
    Busy,
    PinRejected,
    PinBlocked,
    ProviderFailed,
    VerificationFailed,
    Unavailable,
}

pub fn confirm(owner: HWND) -> Result<(), Outcome> {
    // Native, default-cancel confirmation even if the webview invokes the
    // command directly or Windows can use a cached PIN. Must be called on
    // the thread that owns `owner`.
    let response = unsafe {
        MessageBoxW(
            owner,
            w!("Use your CAC authentication key for one local test?\n\nWindows will sign a random test value and CAC Helper will verify it on this computer. Nothing is sent to a website.\n\nIf prompted, enter your PIN only in Windows Security. Cancel if you are unsure of your PIN."),
            w!("CAC Helper — Confirm authentication test"),
            MB_OKCANCEL | MB_DEFBUTTON2 | MB_ICONQUESTION,
        )
    };
    if response == IDOK {
        Ok(())
    } else if response == IDCANCEL {
        Err(Outcome::Cancelled)
    } else {
        Err(Outcome::Unavailable)
    }
}

pub fn run_confirmed(expected: [u8; 32]) -> Outcome {
    // Finish the PC/SC transaction and release the reader before Windows
    // opens the key. Require the same, unambiguous card as the last scan.
    if reader::detect_readers().test_target() != Some(expected) {
        return Outcome::CheckAgain;
    }
    match windows_store::with_test_certificate(expected, prove) {
        Ok(Some(outcome)) => outcome,
        Ok(None) => Outcome::CheckAgain,
        Err(()) => Outcome::Unavailable,
    }
}

fn failure(code: u32) -> Outcome {
    match code as i32 {
        SCARD_W_CANCELLED_BY_USER | SCARD_E_CANCELLED | NTE_USER_CANCELLED => Outcome::Cancelled,
        SCARD_W_WRONG_CHV | NTE_INCORRECT_PASSWORD => Outcome::PinRejected,
        SCARD_W_CHV_BLOCKED => Outcome::PinBlocked,
        SCARD_E_SHARING_VIOLATION => Outcome::Busy,
        SCARD_W_REMOVED_CARD
        | SCARD_W_RESET_CARD
        | SCARD_E_NO_SMARTCARD
        | SCARD_E_NO_READERS_AVAILABLE
        | SCARD_E_NO_SERVICE
        | SCARD_E_SERVICE_STOPPED
        | NTE_DEVICE_NOT_FOUND
        | NTE_DEVICE_NOT_READY => Outcome::CheckAgain,
        _ if code == ERROR_CANCELLED || code == 0x800704c7 => Outcome::Cancelled,
        _ if code == ERROR_WRONG_PASSWORD
            || code == 0x8007052b
            || code == ERROR_INVALID_PASSWORD
            || code == 0x80070056 =>
        {
            Outcome::PinRejected
        }
        _ => Outcome::ProviderFailed,
    }
}

fn challenge() -> Result<Vec<u8>, Outcome> {
    let mut nonce = [0u8; 32];
    // SAFETY: a null handle selects the system RNG with this flag.
    if unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            nonce.as_mut_ptr(),
            nonce.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return Err(Outcome::Unavailable);
    }
    let mut data = b"CAC Helper local authentication check v1\0".to_vec();
    data.extend_from_slice(&nonce);
    Ok(data)
}

fn prove(cert: &CERT_CONTEXT) -> Outcome {
    let Ok(data) = challenge() else {
        return Outcome::Unavailable;
    };
    let signature = match sign(cert, &data) {
        Ok(signature) => signature,
        Err(err) => return err,
    };
    if verify(cert, &data, &signature) {
        Outcome::Verified
    } else {
        Outcome::VerificationFailed
    }
}

const ENCODING: u32 = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;

fn hash_algorithm_for(cert: &CERT_CONTEXT) -> *const u8 {
    // NIST SP 800-78 PIV cards with ECDSA P-384 keys can require SHA-384.
    if cert.pCertInfo.is_null() {
        return szOID_NIST_sha256;
    }
    // SAFETY: pCertInfo is owned by the live CERT_CONTEXT; pszObjId is a
    // NUL-terminated ASCII OID string when non-null.
    let spki = unsafe { &(*cert.pCertInfo).SubjectPublicKeyInfo };
    let is_ecc = !spki.Algorithm.pszObjId.is_null()
        && unsafe {
            CStr::from_ptr(spki.Algorithm.pszObjId.cast())
                == CStr::from_ptr(szOID_ECC_PUBLIC_KEY.cast())
        };
    if is_ecc {
        match spki.PublicKey.cbData {
            133.. => szOID_NIST_sha512,
            97..=132 => szOID_NIST_sha384,
            _ => szOID_NIST_sha256,
        }
    } else {
        szOID_NIST_sha256
    }
}

fn sign(cert: &CERT_CONTEXT, data: &[u8]) -> Result<Vec<u8>, Outcome> {
    let mut signer = ptr::from_ref(cert).cast_mut();
    let params = CRYPT_SIGN_MESSAGE_PARA {
        cbSize: size_of::<CRYPT_SIGN_MESSAGE_PARA>() as u32,
        dwMsgEncodingType: ENCODING,
        pSigningCert: cert,
        HashAlgorithm: CRYPT_ALGORITHM_IDENTIFIER {
            pszObjId: hash_algorithm_for(cert).cast_mut(),
            ..Default::default()
        },
        cMsgCert: 1,
        rgpMsgCert: &mut signer,
        ..Default::default()
    };
    // One call, no size probe or automatic retry. A detached CMS message
    // containing a single PIV certificate fits well within this bound.
    let mut signature = vec![0; 128 * 1024];
    let mut len = signature.len() as u32;
    // SAFETY: the store keeps the certificate alive and both arrays have
    // exactly one entry. The Windows key provider owns all PIN interaction.
    let success = unsafe {
        CryptSignMessage(
            &params,
            1,
            1,
            &data.as_ptr(),
            &(data.len() as u32),
            signature.as_mut_ptr(),
            &mut len,
        )
    };
    if success == 0 {
        return Err(failure(unsafe { GetLastError() }));
    }
    signature.truncate(len as usize);
    Ok(signature)
}

fn verify(cert: &CERT_CONTEXT, data: &[u8], signature: &[u8]) -> bool {
    let params = CRYPT_VERIFY_MESSAGE_PARA {
        cbSize: size_of::<CRYPT_VERIFY_MESSAGE_PARA>() as u32,
        dwMsgAndCertEncodingType: ENCODING,
        ..Default::default()
    };
    let mut signer = ptr::null_mut();
    // SAFETY: inputs are live for the call. Windows returns a referenced
    // context on success. Compare full DER before releasing that reference.
    unsafe {
        let verified = CryptVerifyDetachedMessageSignature(
            &params,
            0,
            signature.as_ptr(),
            signature.len() as u32,
            1,
            &data.as_ptr(),
            &(data.len() as u32),
            &mut signer,
        );
        if signer.is_null() {
            return false;
        }
        let matched = verified != 0
            && (*signer).cbCertEncoded == cert.cbCertEncoded
            && slice::from_raw_parts((*signer).pbCertEncoded, (*signer).cbCertEncoded as usize)
                == slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize);
        CertFreeCertificateContext(signer);
        matched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_pin_cancel_and_removal() {
        assert_eq!(failure(ERROR_CANCELLED), Outcome::Cancelled);
        assert_eq!(
            failure(SCARD_W_CANCELLED_BY_USER as u32),
            Outcome::Cancelled
        );
        assert_eq!(failure(SCARD_W_WRONG_CHV as u32), Outcome::PinRejected);
        assert_eq!(failure(ERROR_WRONG_PASSWORD), Outcome::PinRejected);
        assert_eq!(failure(0x8007052b), Outcome::PinRejected);
        assert_eq!(failure(ERROR_INVALID_PASSWORD), Outcome::PinRejected);
        assert_eq!(failure(0x80070056), Outcome::PinRejected);
        assert_eq!(failure(SCARD_W_CHV_BLOCKED as u32), Outcome::PinBlocked);
        assert_eq!(failure(SCARD_E_SHARING_VIOLATION as u32), Outcome::Busy);
        assert_eq!(failure(SCARD_W_REMOVED_CARD as u32), Outcome::CheckAgain);
        assert_eq!(failure(SCARD_E_NO_SERVICE as u32), Outcome::CheckAgain);
        assert_eq!(failure(NTE_BAD_KEYSET as u32), Outcome::ProviderFailed);
    }

    unsafe fn ephemeral_cert(
        key_alg: *const u16,
        sig_oid: *const u8,
        subject_name: *const u16,
    ) -> (NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE, *const CERT_CONTEXT) {
        let mut provider = 0;
        assert_eq!(
            NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0),
            0
        );
        let mut key = 0;
        assert_eq!(
            NCryptCreatePersistedKey(provider, &mut key, key_alg, ptr::null(), 0, 0),
            0
        );
        assert_eq!(NCryptFinalizeKey(key, 0), 0);
        let mut name = [0u8; 128];
        let mut len = name.len() as u32;
        assert_ne!(
            CertStrToNameW(
                X509_ASN_ENCODING,
                subject_name,
                CERT_X500_NAME_STR,
                ptr::null(),
                name.as_mut_ptr(),
                &mut len,
                ptr::null_mut()
            ),
            0
        );
        let subject = CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: name.as_mut_ptr(),
        };
        let algorithm = CRYPT_ALGORITHM_IDENTIFIER {
            pszObjId: sig_oid.cast_mut(),
            ..Default::default()
        };
        let cert = CertCreateSelfSignCertificate(
            key,
            &subject,
            CERT_CREATE_SELFSIGN_NO_KEY_INFO,
            ptr::null(),
            &algorithm,
            ptr::null(),
            ptr::null(),
            ptr::null(),
        );
        assert!(!cert.is_null(), "certificate error {:x}", GetLastError());
        let context = CERT_KEY_CONTEXT {
            cbSize: size_of::<CERT_KEY_CONTEXT>() as u32,
            Anonymous: CERT_KEY_CONTEXT_0 { hNCryptKey: key },
            dwKeySpec: CERT_NCRYPT_KEY_SPEC,
        };
        assert_ne!(
            CertSetCertificateContextProperty(
                cert,
                CERT_KEY_CONTEXT_PROP_ID,
                CERT_STORE_NO_CRYPT_RELEASE_FLAG,
                ptr::from_ref(&context).cast()
            ),
            0
        );
        (provider, key, cert)
    }

    #[test]
    fn windows_round_trip_with_ephemeral_software_key() {
        // A null CNG key name creates an ephemeral software key.
        // No persistent key container, system store edits, or real card.
        unsafe {
            let (provider, key, cert) = ephemeral_cert(
                NCRYPT_RSA_ALGORITHM,
                szOID_RSA_SHA256RSA,
                w!("CN=CAC Helper unit test"),
            );
            let (other_provider, other_key, other_cert) = ephemeral_cert(
                NCRYPT_ECDSA_P384_ALGORITHM,
                szOID_ECDSA_SHA384,
                w!("CN=CAC Helper P-384 unit test"),
            );
            let data = challenge().unwrap();
            let signature = sign(&*cert, &data).unwrap();
            assert!(verify(&*cert, &data, &signature));
            assert!(!verify(&*cert, &challenge().unwrap(), &signature));
            // Tampered signature and mismatched certificate must fail.
            let mut tampered = signature.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xff;
            assert!(!verify(&*cert, &data, &tampered));
            assert!(!verify(&*other_cert, &data, &signature));
            assert_eq!(
                CStr::from_ptr(hash_algorithm_for(&*cert).cast()),
                CStr::from_ptr(szOID_NIST_sha256.cast())
            );
            assert_eq!(prove(&*cert), Outcome::Verified);
            // ECDSA P-384 uses SHA-384 and round-trips cleanly.
            assert_eq!(
                CStr::from_ptr(hash_algorithm_for(&*other_cert).cast()),
                CStr::from_ptr(szOID_NIST_sha384.cast())
            );
            assert_eq!(prove(&*other_cert), Outcome::Verified);
            CertFreeCertificateContext(other_cert);
            NCryptFreeObject(other_key);
            NCryptFreeObject(other_provider);
            CertFreeCertificateContext(cert);
            NCryptFreeObject(key);
            NCryptFreeObject(provider);
        }
    }
}
