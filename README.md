# CAC Helper

A desktop assistant for using a Common Access Card (CAC) on a personal PC. Automatic checks are read-only. Windows users can also run an optional local authentication test. Unofficial and not endorsed by DoD. Use a device and network authorized by your organization.

## Use it on Windows

1. Plug in your smart card reader, insert the CAC and wait about 10 seconds.
2. Open **CAC Helper** or select **Check again**. Expand a check for details. If the Smart Card service is idle, try connecting the reader before changing any service settings.
3. If DoD roots are missing, follow [DISA’s getting started instructions](https://www.cyber.mil/pki-pke/end-users/getting-started) and use [InstallRoot](https://www.cyber.mil/pki-pke/tools-configuration-files/). Run the tool after installing it, select the DoD certificates for Microsoft and choose **Install Certificates**. Check again. Stop on signature or trust warnings and contact [DoD PKI support](https://www.cyber.mil/pki-pke/help/).
4. Check **Middleware readiness**. To test the key, leave one PIV card inserted, choose **Test authentication** and confirm in the Windows dialog. Enter a PIN only in the Windows smart card prompt. Windows may already have your PIN cached. If a PIN is rejected, stop to avoid locking the card.
5. In Chrome or Edge, open the CAC-enabled site you need or try **Login with DoD CAC** at [DoD Cyber Exchange](https://www.cyber.mil/). Select the [PIV Authentication certificate](https://www.dmdc.osd.mil/appj/dps/static/authagent/help/Topics/60logging_on_with_smartcard.htm).
6. **It worked** and **It failed** record your answer for the current view. Only a successful sign-in verifies access to that site. Other services may need an account, a managed device or an approved network.

## What the checks cover

- **Reader and card** uses PC/SC to check readers, skipping UICC and change-notification entries. It selects the PIV application and checks for legacy applets if PIV is absent. A PIV response alone doesn’t identify the issuer.
- **PIV authentication** reads the public PIV Authentication certificate (object `5FC105`) on Windows. It looks for the exact same certificate in the current user’s Personal store, checks its dates and looks for a key provider link. It never requests a PIN or uses a private key. Certificate contents and personal certificate identifiers stay out of the UI and logs. See [NIST SP 800-73, part 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt1-5.pdf) and [part 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-73pt2-5.pdf).
- **DoD roots** compares SHA-256 fingerprints of DoD Root CA 3, 5 and 6 against the [verified baseline](docs/VERIFICATION.md). Windows checks both account and machine stores, validity dates, explicit distrust, misplaced roots and possible interoperability cross-certificates. This is an inventory, not full chain or revocation validation for a particular site.
- **Middleware readiness** checks for the Microsoft smart card CSP or KSP linked to the live certificate. A match means the Windows provider is configured. Missing links, legacy cards and other providers receive separate guidance. Finding third-party files never establishes readiness. [Windows includes PIV support](https://learn.microsoft.com/en-us/windows-hardware/drivers/smartcard/windows-inbox-smart-card-minidriver).
- **Test authentication** rechecks the live certificate against the last scan, releases the reader and asks Windows to [sign](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptsignmessage) a single fresh random challenge. It [verifies the signature](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptverifydetachedmessagesignature) locally and checks the signer matches the PIV certificate. No automatic retry, website, arbitrary document signing or PIN input in the app. Success verifies local use of the key. It does not establish chain trust, revocation status or site access.
- **Firefox preferences** reports literal profile overrides and additional modules. It doesn’t evaluate policy or edit profiles.
- **macOS** has a limited reader and System keychain presence check. Confirm client certificate availability and trust manually. The Windows build does not establish macOS compatibility.

The app makes no certificate, driver or browser configuration changes. Only the three fixed DoD links open externally, on request. There is no automatic login or background site probe.

## Build and test

Use Rust stable, Tauri CLI 2 and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). Run from the repository root. Node 24 or newer runs the UI logic tests without installing packages.

```sh
cargo test --manifest-path src-tauri/Cargo.toml --locked
cargo clippy --manifest-path src-tauri/Cargo.toml --locked --all-targets -- -D warnings
node --test tests/guide.test.mjs
cargo tauri dev
cargo tauri build --no-bundle -- --locked
```

The local Windows executable is `src-tauri/target/release/cac-helper.exe`. It is unsigned and intended for local testing. To run the read-only hardware diagnostic without the GUI, use `cargo test --manifest-path src-tauri/Cargo.toml --locked --lib local_diagnostic -- --ignored --nocapture`.

## Project notes

[Plan](docs/PLAN.md) · [Design decisions](docs/DECISIONS.md) · [Evidence and open questions](docs/VERIFICATION.md) · [Test matrix](docs/TEST-MATRIX.md)

The planning documents describe the longer-term release. This local build does not close the Windows 11 or macOS real-card checks, signing or distribution milestones.
