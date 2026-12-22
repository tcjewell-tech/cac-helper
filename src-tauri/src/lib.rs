mod cert_store;
mod firefox;
#[cfg(windows)]
mod key_test;
mod middleware;
mod reader;
#[cfg(windows)]
mod windows_devices;
#[cfg(windows)]
mod windows_env;
#[cfg(windows)]
mod windows_store;

// Serialize all PC/SC work with the optional Windows provider operation.
// Only an internal fingerprint survives a scan, never a PIN or key handle.
#[cfg(windows)]
static CHECKED_CARD: std::sync::Mutex<Option<[u8; 32]>> = std::sync::Mutex::new(None);

#[derive(serde::Serialize)]
struct Diagnostic {
    platform: &'static str,
    // Taken before the reader scan, so a card that moves during it is noticed.
    presence: reader::Presence,
    reader: reader::DetectionResult,
    trust: cert_store::TrustCheck,
    middleware: Vec<&'static str>,
    firefox: firefox::FirefoxCheck,
    // Device Manager problem codes, with 0 for a working reader.
    #[cfg(windows)]
    usb_readers: Option<Vec<u32>>,
    #[cfg(windows)]
    services: windows_env::Services,
    #[cfg(windows)]
    system: windows_env::System,
    // None means that the Personal store could not be read.
    #[cfg(windows)]
    expired_certificates: Option<usize>,
}

fn diagnose() -> Diagnostic {
    Diagnostic {
        platform: std::env::consts::OS,
        presence: reader::presence(),
        reader: reader::detect_readers(),
        trust: cert_store::check_trust_status(),
        middleware: middleware::installed_products(),
        firefox: firefox::check(),
        #[cfg(windows)]
        usb_readers: windows_devices::usb_readers(),
        #[cfg(windows)]
        services: windows_env::services(),
        #[cfg(windows)]
        system: windows_env::system(),
        #[cfg(windows)]
        expired_certificates: windows_store::expired_dod_certificates().ok(),
    }
}

#[cfg(windows)]
fn try_lock_checked_card() -> Option<std::sync::MutexGuard<'static, Option<[u8; 32]>>> {
    match CHECKED_CARD.try_lock() {
        Ok(guard) => Some(guard),
        Err(std::sync::TryLockError::WouldBlock) => None,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => {
            let mut guard = poisoned.into_inner();
            *guard = None;
            Some(guard)
        }
    }
}

#[tauri::command]
async fn check_all() -> Result<Diagnostic, String> {
    tauri::async_runtime::spawn_blocking(|| {
        #[cfg(windows)]
        let mut target = try_lock_checked_card().ok_or("Check already in progress")?;
        let result = diagnose();
        #[cfg(windows)]
        {
            *target = result.reader.test_target();
        }
        Ok(result)
    })
    .await
    .map_err(|_| "The local checks could not finish. Try again.")?
}

// Counts only. The page polls this to notice a reader or card that moved.
#[tauri::command]
async fn card_presence() -> Result<reader::Presence, String> {
    tauri::async_runtime::spawn_blocking(reader::presence)
        .await
        .map_err(|_| "Reader status unavailable".into())
}

#[cfg(windows)]
#[tauri::command]
async fn test_authentication(window: tauri::WebviewWindow) -> Result<key_test::Outcome, String> {
    use key_test::Outcome;
    tauri::async_runtime::spawn_blocking(move || {
        let Some(mut target) = try_lock_checked_card() else {
            return Outcome::Busy;
        };
        let Some(expected) = *target else {
            return Outcome::CheckAgain;
        };
        // Show the modal confirmation on the UI thread that owns the window.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let ui_window = window.clone();
        if window
            .run_on_main_thread(move || {
                let result = ui_window
                    .hwnd()
                    .map_err(|_| Outcome::Unavailable)
                    .and_then(|hwnd| key_test::confirm(hwnd.0));
                let _ = tx.send(result);
            })
            .is_err()
        {
            return Outcome::Unavailable;
        }
        let outcome = match rx.recv() {
            Ok(Ok(())) => key_test::run_confirmed(expected),
            Ok(Err(outcome)) => outcome,
            Err(_) => Outcome::Unavailable,
        };
        if outcome != Outcome::Cancelled {
            *target = None;
        }
        outcome
    })
    .await
    .map_err(|_| "Authentication test unavailable".into())
}

// Only these fixed destinations can be opened from the webview.
#[derive(serde::Deserialize)]
enum Page {
    Tools,
    Help,
    SignIn,
    MilConnect,
    IdCardOffice,
}

#[tauri::command]
async fn open_page(page: Page) -> Result<(), String> {
    let url = match page {
        Page::Tools => "https://www.cyber.mil/pki-pke/tools-configuration-files/",
        Page::Help => "https://www.cyber.mil/pki-pke/help/",
        Page::SignIn => "https://www.cyber.mil/",
        Page::MilConnect => "https://milconnect.dmdc.osd.mil/",
        Page::IdCardOffice => "https://idco.dmdc.osd.mil/idco/",
    };
    tauri::async_runtime::spawn_blocking(move || {
        open::that(url).map_err(|_| format!("Open {url} in your browser."))
    })
    .await
    .map_err(|_| format!("Open {url} in your browser."))?
}

pub fn run() {
    let app = tauri::Builder::default();
    #[cfg(windows)]
    let app = app.invoke_handler(tauri::generate_handler![
        check_all,
        card_presence,
        open_page,
        test_authentication
    ]);
    #[cfg(not(windows))]
    let app = app.invoke_handler(tauri::generate_handler![
        check_all,
        card_presence,
        open_page
    ]);
    app.run(tauri::generate_context!())
        .expect("error while running CAC Helper");
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "live read-only check of the local smart card and stores"]
    fn local_diagnostic() {
        let mut result = serde_json::to_value(super::diagnose()).unwrap();
        // Reader labels can include serial numbers. Never print those.
        for reader in result["reader"]["readers"].as_array_mut().unwrap() {
            reader.as_object_mut().unwrap().remove("name");
        }
        println!("{}", serde_json::to_string_pretty(&result).unwrap());
    }
}
