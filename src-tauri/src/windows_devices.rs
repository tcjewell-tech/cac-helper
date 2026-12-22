//! Finds smart card readers that Windows sees on USB, even when a driver
//! problem hides them from PC/SC. Read-only, and no device names leave here.
use std::{collections::BTreeSet, ptr};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;

const READER_CLASS: &str = "{50dd5230-ba8a-11d1-bf5d-0000f805f530}";

/// One Device Manager problem code for each connected reader. 0 means that
/// Windows reports no problem. None means that the list could not be read.
pub fn usb_readers() -> Option<Vec<u32>> {
    let by_class = device_ids(READER_CLASS, CM_GETIDLIST_FILTER_CLASS)?;
    let on_usb = device_ids("USB", CM_GETIDLIST_FILTER_ENUMERATOR)?;
    // A reader without a driver has no class yet. Its USB interface still
    // says that it is a smart card reader.
    let readers: BTreeSet<_> = by_class
        .into_iter()
        .filter(|id| is_usb(id))
        .chain(on_usb.into_iter().filter(|id| {
            locate(id)
                .and_then(compatible_ids)
                .is_some_and(|ids| is_reader_interface(&ids))
        }))
        .collect();
    Some(readers.iter().filter_map(|id| problem(id)).collect())
}

fn is_usb(id: &str) -> bool {
    id.to_ascii_uppercase().starts_with(r"USB\")
}

// USB class 0Bh is Smart Card.
fn is_reader_interface(compatible: &[String]) -> bool {
    compatible
        .iter()
        .any(|id| id.to_ascii_uppercase().starts_with(r"USB\CLASS_0B"))
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn split_list(units: &[u16]) -> Vec<String> {
    units
        .split(|&unit| unit == 0)
        .filter(|part| !part.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

fn device_ids(filter: &str, kind: u32) -> Option<Vec<String>> {
    let filter = wide(filter);
    let flags = kind | CM_GETIDLIST_FILTER_PRESENT;
    // A device can appear between the two calls, so try more than once.
    for _ in 0..3 {
        let mut len = 0;
        // SAFETY: filter is NUL-terminated and the buffer has the length that
        // is passed. Windows never writes past that length.
        let status = unsafe {
            if CM_Get_Device_ID_List_SizeW(&mut len, filter.as_ptr(), flags) != CR_SUCCESS {
                return None;
            }
            let mut buffer = vec![0u16; len.max(1) as usize];
            let status = CM_Get_Device_ID_ListW(
                filter.as_ptr(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                flags,
            );
            if status == CR_SUCCESS {
                return Some(split_list(&buffer));
            }
            status
        };
        if status != CR_BUFFER_SMALL {
            return None;
        }
    }
    None
}

fn locate(id: &str) -> Option<u32> {
    let id = wide(id);
    let mut node = 0;
    // SAFETY: id is NUL-terminated and node is a valid output.
    let status = unsafe { CM_Locate_DevNodeW(&mut node, id.as_ptr(), CM_LOCATE_DEVNODE_NORMAL) };
    (status == CR_SUCCESS).then_some(node)
}

fn compatible_ids(node: u32) -> Option<Vec<String>> {
    let mut buffer = [0u16; 2048];
    let mut bytes = size_of_val(&buffer) as u32;
    // SAFETY: bytes is the true buffer size, and on return the used size.
    let status = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            node,
            CM_DRP_COMPATIBLEIDS,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
            0,
        )
    };
    (status == CR_SUCCESS).then(|| split_list(&buffer[..bytes as usize / 2]))
}

fn problem(id: &str) -> Option<u32> {
    let node = locate(id)?;
    let (mut status, mut code) = (0, 0);
    // SAFETY: node came from Windows and both outputs are valid.
    let result = unsafe { CM_Get_DevNode_Status(&mut status, &mut code, node, 0) };
    (result == CR_SUCCESS).then_some(if status & DN_HAS_PROBLEM != 0 {
        code
    } else {
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reader_without_a_driver_is_known_by_its_usb_class() {
        let ids = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_reader_interface(&ids(&[
            r"USB\Class_0B&SubClass_00&Prot_00",
            r"USB\Class_0B"
        ])));
        assert!(!is_reader_interface(&ids(&[
            r"USB\Class_03",
            r"USB\COMPOSITE"
        ])));
        assert!(!is_reader_interface(&[]));
        assert!(is_usb(r"USB\VID_0000&PID_0000\1"));
        assert!(!is_usb(r"ROOT\SMARTCARDREADER\0000"));
    }

    #[test]
    fn windows_device_lists_can_be_read() {
        let on_usb = device_ids("USB", CM_GETIDLIST_FILTER_ENUMERATOR).unwrap();
        assert!(on_usb.iter().all(|id| is_usb(id)));
        assert!(usb_readers().is_some());
        assert_eq!(locate(r"USB\NO_SUCH_DEVICE\0"), None);
        assert_eq!(split_list(&[65, 0, 66, 67, 0, 0]), ["A", "BC"]);
    }
}
