//! Read-only facts about this PC: service configuration, policy, Windows build
//! and the default browser. Nothing here starts a service or writes a value.
use serde::Serialize;
use std::ptr;
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS},
    System::{Registry::*, Services::*},
};

#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceState {
    Running,
    // The normal state with no reader. Windows starts these on demand.
    Idle,
    Disabled,
    Missing,
    Unknown,
}

#[derive(Serialize)]
pub struct Services {
    smart_card: ServiceState,
    propagation: ServiceState,
    device_enumeration: ServiceState,
    propagation_policy_off: bool,
}

#[derive(Serialize)]
pub struct System {
    build: Option<String>,
    release: Option<String>,
    default_browser: Option<&'static str>,
}

pub fn services() -> Services {
    // SAFETY: null names select the local machine and its active database.
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    let state = |name| {
        if manager.is_null() {
            ServiceState::Unknown
        } else {
            service_state(manager, name)
        }
    };
    let result = Services {
        smart_card: state("SCardSvr"),
        propagation: state("CertPropSvc"),
        device_enumeration: state("ScDeviceEnum"),
        propagation_policy_off: read_dword(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Windows\CertProp",
            "CertPropEnabled",
        ) == Some(0),
    };
    if !manager.is_null() {
        unsafe { CloseServiceHandle(manager) };
    }
    result
}

fn service_state(manager: SC_HANDLE, name: &str) -> ServiceState {
    let name = wide(name);
    // SAFETY: name is NUL-terminated. The buffer is pointer-aligned, its real
    // byte size is passed, and the config is read only after success.
    unsafe {
        let service = OpenServiceW(
            manager,
            name.as_ptr(),
            SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
        );
        if service.is_null() {
            return if GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST {
                ServiceState::Missing
            } else {
                ServiceState::Unknown
            };
        }
        // 8 KiB is the documented maximum for this structure and its strings.
        let mut buffer = [0usize; 8192 / size_of::<usize>()];
        let mut needed = 0;
        let start_type = (QueryServiceConfigW(
            service,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut needed,
        ) != 0)
            .then(|| (*buffer.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()).dwStartType);
        let mut status = SERVICE_STATUS::default();
        let current =
            (QueryServiceStatus(service, &mut status) != 0).then_some(status.dwCurrentState);
        CloseServiceHandle(service);
        classify_service(start_type, current)
    }
}

fn classify_service(start_type: Option<u32>, current: Option<u32>) -> ServiceState {
    match (start_type, current) {
        // A disabled service can keep running until the next restart.
        (_, Some(SERVICE_RUNNING | SERVICE_START_PENDING)) => ServiceState::Running,
        (Some(SERVICE_DISABLED), _) => ServiceState::Disabled,
        (Some(_), Some(_)) => ServiceState::Idle,
        _ => ServiceState::Unknown,
    }
}

pub fn system() -> System {
    const VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    System {
        build: read_string(HKEY_LOCAL_MACHINE, VERSION, "CurrentBuildNumber"),
        release: read_string(HKEY_LOCAL_MACHINE, VERSION, "DisplayVersion"),
        default_browser: read_string(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
            "ProgId",
        )
        .map(|id| browser_name(&id)),
    }
}

fn browser_name(prog_id: &str) -> &'static str {
    [
        ("MSEdgeHTM", "Microsoft Edge"),
        ("ChromeHTML", "Google Chrome"),
        ("FirefoxURL", "Firefox"),
        ("FirefoxHTML", "Firefox"),
    ]
    .into_iter()
    .find(|(prefix, _)| prog_id.starts_with(prefix))
    .map_or("Other", |(_, name)| name)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Reads REG_SZ, or REG_MULTI_SZ with its lines joined by a newline.
pub fn read_string(root: HKEY, key: &str, value: &str) -> Option<String> {
    let (key, value) = (wide(key), wide(value));
    let mut buffer = vec![0u16; 32 * 1024];
    let mut bytes = (buffer.len() * 2) as u32;
    // SAFETY: both names are NUL-terminated and bytes is the true buffer size.
    let status = unsafe {
        RegGetValueW(
            root,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_MULTI_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let text = String::from_utf16(&buffer[..bytes as usize / 2]).ok()?;
    Some(text.trim_end_matches('\0').replace('\0', "\n"))
}

pub fn read_dword(root: HKEY, key: &str, value: &str) -> Option<u32> {
    let (key, value) = (wide(key), wide(value));
    let mut data = 0u32;
    let mut bytes = size_of::<u32>() as u32;
    // SAFETY: both names are NUL-terminated and data is exactly four bytes.
    let status = unsafe {
        RegGetValueW(
            root,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            ptr::from_mut(&mut data).cast(),
            &mut bytes,
        )
    };
    (status == ERROR_SUCCESS).then_some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_idle_service_is_not_a_disabled_service() {
        const DEMAND: u32 = SERVICE_DEMAND_START;
        for (start, current, expected) in [
            (Some(DEMAND), Some(SERVICE_STOPPED), ServiceState::Idle),
            (Some(DEMAND), Some(SERVICE_RUNNING), ServiceState::Running),
            (
                Some(SERVICE_DISABLED),
                Some(SERVICE_STOPPED),
                ServiceState::Disabled,
            ),
            (
                Some(SERVICE_DISABLED),
                Some(SERVICE_RUNNING),
                ServiceState::Running,
            ),
            (None, Some(SERVICE_STOPPED), ServiceState::Unknown),
            (Some(DEMAND), None, ServiceState::Unknown),
        ] {
            assert_eq!(classify_service(start, current), expected);
        }
    }

    #[test]
    fn missing_service_and_registry_value_are_reported_without_error() {
        let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        assert!(!manager.is_null());
        assert_eq!(
            service_state(manager, "CacHelperNoSuchService"),
            ServiceState::Missing
        );
        unsafe { CloseServiceHandle(manager) };
        assert_eq!(read_string(HKEY_LOCAL_MACHINE, "SOFTWARE", "NoSuch"), None);
        assert_eq!(read_dword(HKEY_LOCAL_MACHINE, "SOFTWARE", "NoSuch"), None);
        assert!(system().build.unwrap().parse::<u32>().is_ok());
    }

    #[test]
    fn default_browser_ids_with_suffixes_are_recognized() {
        assert_eq!(browser_name("MSEdgeHTM"), "Microsoft Edge");
        assert_eq!(browser_name("ChromeHTML.ABC"), "Google Chrome");
        assert_eq!(browser_name("FirefoxURL-308046B0AF4A39CB"), "Firefox");
        assert_eq!(browser_name("BraveHTML"), "Other");
    }
}
