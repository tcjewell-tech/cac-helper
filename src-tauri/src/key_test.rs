//! One user-confirmed, local proof of possession. No caller-supplied content,
//! signing key, signature, PIN, or certificate crosses the IPC boundary.
use crate::{reader, windows_store};
use std::{ptr, slice};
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

pub fn run(expected: [u8; 32], owner: HWND) -> Outcome {
    // Native, default-cancel confirmation even if the webview invokes the
    // command directly or Windows can use a cached PIN.
    let response = unsafe {
        MessageBoxW(
            owner,
            w!("Use your CAC authentication key for one local test?\n\nWindows will sign a random test value and CAC Helper will verify it on this PC. Nothing is sent to a website.\n\nIf prompted, enter your PIN only in Windows Security. Cancel if you are unsure of your PIN."),
            w!("CAC Helper — Confirm authentication test"),
            MB_OKCANCEL | MB_DEFBUTTON2 | MB_ICONQUESTION,
        )
    };
    if response != IDOK {
        return if response == IDCANCEL {
            Outcome::Cancelled
        } else {
            Outcome::Unavailable
        };
    }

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
        SCARD_W_REMOVED_CARD
        | SCARD_W_RESET_CARD
        | SCARD_E_NO_SMARTCARD
        | SCARD_E_NO_READERS_AVAILABLE
        | NTE_DEVICE_NOT_FOUND
        | NTE_DEVICE_NOT_READY => Outcome::CheckAgain,
        _ if code == ERROR_CANCELLED || code == 0x800704c7 => Outcome::Cancelled,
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

fn sign(cert: &CERT_CONTEXT, data: &[u8]) -> Result<Vec<u8>, Outcome> {
    let mut signer = ptr::from_ref(cert).cast_mut();
    let params = CRYPT_SIGN_MESSAGE_PARA {
        cbSize: size_of::<CRYPT_SIGN_MESSAGE_PARA>() as u32,
        dwMsgEncodingType: ENCODING,
        pSigningCert: cert,
        HashAlgorithm: CRYPT_ALGORITHM_IDENTIFIER {
            pszObjId: szOID_NIST_sha256.cast_mut(),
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
        assert_eq!(failure(SCARD_W_CHV_BLOCKED as u32), Outcome::PinBlocked);
        assert_eq!(failure(SCARD_W_REMOVED_CARD as u32), Outcome::CheckAgain);
        assert_eq!(failure(NTE_BAD_KEYSET as u32), Outcome::ProviderFailed);
    }

    #[test]
    fn windows_round_trip_with_ephemeral_software_key() {
        // A null CNG key name creates an ephemeral software key.
        // No persistent key container, system store edits, or real card.
        unsafe {
            let mut provider = 0;
            assert_eq!(
                NCryptOpenStorageProvider(&mut provider, MS_KEY_STORAGE_PROVIDER, 0),
                0
            );
            let mut key = 0;
            assert_eq!(
                NCryptCreatePersistedKey(
                    provider,
                    &mut key,
                    NCRYPT_RSA_ALGORITHM,
                    ptr::null(),
                    0,
                    0
                ),
                0
            );
            assert_eq!(NCryptFinalizeKey(key, 0), 0);
            let mut name = [0u8; 128];
            let mut len = name.len() as u32;
            assert_ne!(
                CertStrToNameW(
                    X509_ASN_ENCODING,
                    w!("CN=CAC Helper unit test"),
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
                pszObjId: szOID_RSA_SHA256RSA.cast_mut(),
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
            let data = challenge().unwrap();
            let signature = sign(&*cert, &data).unwrap();
            assert!(verify(&*cert, &data, &signature));
            assert!(!verify(&*cert, &challenge().unwrap(), &signature));
            assert_eq!(prove(&*cert), Outcome::Verified);
            CertFreeCertificateContext(cert);
            NCryptFreeObject(key);
            NCryptFreeObject(provider);
        }
    }
}
