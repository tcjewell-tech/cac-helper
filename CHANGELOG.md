# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html):
- **MAJOR** for breaking changes or a public release milestone
- **MINOR** for a new module or user-facing capability
- **PATCH** for fixes

## [Unreleased]

### Microsoft Store
- Build an unsigned MSIX package for the Microsoft Store on GitHub (`.github/workflows/store-msix.yml`). The Store signs it after review. The package version is one major number higher than the app version, because the Store doesn't accept 0 (ADR-010).

### Guidance from user reviews and common CAC problems
- List the four certificates on the card by purpose, with days left and issuer. Mark the one for website sign-in and say how to find it in the browser's list.
- Show the PIN tries left without using a try. When one try is left, make that the main message and turn off the optional key test (ADR-008). After a failed sign-in or a canceled key test, ask for a new check instead of showing the old count.
- Show who issued the card certificate, up to the DoD root, and name the certificate that is missing.
- Find a connected USB reader that has a driver problem and explain its Device Manager code. Give steps when a reader doesn't see the card.
- Explain a pasted browser or Windows error message. The text is not stored or added to the report.
- Save the check results after a confirmed sign-in and show what changed since then. Data stays on the computer and can be deleted with **Forget this sign-in**.
- Add steps for failed sign-in, PDF signing and encrypted email. Link to milConnect and the ID card office site.
- Check service states, certificate expiry, expired DoD certificates, the Firefox version and policies, and the default browser.
- Check again when a reader or card changes, and wait for Windows to copy the certificate.
- Add a support report without names, card numbers, serial numbers or PINs.
- Give tested steps for DISA InstallRoot when DoD roots are missing. Add DoD Root CA 6 first, because InstallRoot can't update without it (ADR-009).
- Run all UI tests in CI.

### Visual design
- Make the top of the window a close view of the CAC in the reader. The four checks are the contacts of the gold chip, and **Check again** is its center. A contact turns gold when its check passes and stays dark where there is a problem. Select a contact to see its details.
- Join the chip to the steps with one path. The path is gold as far as you have come. Select the number of a fix step when you finish it. A new check keeps your place.
- Put the button for a step directly under that step.
- Print the certificate time left and the PIN tries left on the card, with the time of the check.
- Put sign-in in three steps: open a site, choose the certificate, then enter the PIN. The issuer is in large text, because the browser's list shows the issuer.
- Replace the list box for a failed sign-in with a list of answers. The steps open under the answer that you select.
- Keep the last results on screen during a new check. An automatic check changes the page only when it finds something new.
- Number the steps and put the thumbprint in its own box.
- Show the installed app as **CAC Helper** from tcjewell-tech. It was "cac-helper" from "github".
- Set macOS 12.4 as the minimum. An older Mac can't show the window correctly.
- Say "computer" instead of "PC" in the app, because the text also shows on a Mac.
- Improve the dark theme, the narrow layout, the high contrast mode and the contrast of borders and text.

### Local Windows build
- Added middleware readiness based on the live card's Windows key provider and an optional, user-confirmed local authentication test. Windows handles PIN prompts and signs a fresh random challenge. CAC Helper verifies the signature locally.
- Added a single read-only check and guided browser sign-in. Reader checks filter SIM readers and distinguish service, card, PIV and legacy application responses.
- Compare the live PIV Authentication certificate with Windows Personal store entries. Check date validity and the key provider link without requesting a PIN.
- Check the three required DoD root fingerprints with SHA-256 in the machine and user stores. Report blocked, outdated and misplaced certificates. Link to DISA for setup.
- Removed the scaffold's privileged certificate imports and Firefox registration commands. Middleware files and saved Firefox preferences are optional diagnostics. macOS still needs manual trust and login verification.
- Added Windows certificate, PC/SC response, Firefox preference and user guidance tests.

### Added
- Planning docs: `docs/PLAN.md`, `docs/VERIFICATION.md`, `docs/DECISIONS.md`, `docs/TEST-MATRIX.md`.
- Pass / warning / fail status badges before each status headline (`.badge`, built in `showResult()` in `src/main.js`).
- CI (`.github/workflows/ci.yml`): `cargo test` on Windows and macOS, plus a check that the UI has no `innerHTML` (P2.10).
- Unit tests for the reader outcome mapping and the `profiles.ini` parser, now pure functions (`outcome_for`, `parse_profiles_ini`) (P2.10).

### Security
- The UI is built from DOM nodes and `textContent` instead of `innerHTML`, so backend strings (reader and profile names, paths, tool errors) can never become markup (P2.9). This replaces the earlier escaping.
- Strict Content Security Policy instead of none.
- Removed privileged certificate import, `modutil` registration, and third-party PKCS#11 DLL loading.

### Fixed
- The disclaimer no longer says the app fetches certs and drivers. It doesn't; it points to DISA and vendor sources (P2.9).
- Reader detection now filters SIM/notification readers and distinguishes PIV, legacy, busy, and unreadable card states instead of treating any responding card as ready (VER-025).
- Hint and path text contrast: `#888` → `#767676` (4.54:1 on white).
- Button and input border contrast: `#ccc` → `#8f8f8f` (3.2:1 on white).

### Planned releases (see docs/PLAN.md)
| Version | Phase | Contents |
|---|---|---|
| 0.1.1 | 0 | The scaffold compiles and runs on Windows and macOS (build and API-drift fixes only) |
| 0.1.2 | 1 | Verified constants (DoD root thumbprints, DISA URL, middleware paths) |
| 0.2.0 | 2 | Layered reader/middleware/trust outcomes (PIV + legacy CAC card check), Windows check-and-guide to DISA InstallRoot, macOS native file picker with `.p7b`/`.zip` parsing and install |
| 0.3.0 | 3 | Firefox diagnostic replaces `modutil` registration (**breaking:** `register_nss` removed) |
| 0.4.0 | 4 | Browser extension + Native Messaging host |
| 0.5.0 | 5 | Unified "Check everything" guided setup |
| 0.9.0 | 6 | Signed and notarized installers, auto-update (first public beta) |
| 1.0.0 | 7 | Public release after the hardware beta |

## [0.1.0] - 2026-10-21

### Added
- Scaffold for modules 1–4 (never compiled):
  - Reader detection (PC/SC)
  - Middleware detection with a `C_GetFunctionList` check
  - DoD root trust check and a scoped-elevation cert install
  - Firefox profile discovery with `modutil` registration
