// BSD 3-Clause License
// Copyright (c) 2026, Virtual Cable S.L.
// All rights reserved.
// Authors: Adolfo Gómez, dkmaster at dkmon dot com

//! PC/SC Lite IFDHandler for the UDS virtual smartcard reader.
//!
//! This first stage exposes a permanent reader with no inserted card. It does
//! not open the session socket: absence of the UDS server therefore has the
//! same immediate, non-blocking result as any other missing card.

// The exported names and generated C declarations are fixed by PC/SC Lite.
#![cfg(target_os = "linux")]
#![allow(non_snake_case)]

#[allow(
    dead_code,
    missing_docs,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    clippy::all,
    clippy::pedantic
)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

mod reader;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use reader::Reader;
use udsscard_proto::MAX_PAYLOAD;

pub use ffi::SCARD_IO_HEADER;
use ffi::{
    DWORD, IFD_COMMUNICATION_ERROR, IFD_ERROR_INSUFFICIENT_BUFFER, IFD_ERROR_TAG,
    IFD_ERROR_VALUE_READ_ONLY, IFD_ICC_NOT_PRESENT, IFD_NOT_SUPPORTED, IFD_PROTOCOL_NOT_SUPPORTED,
    IFD_SUCCESS, LPDWORD, LPSTR, PDWORD, PSCARD_IO_HEADER, PUCHAR, RESPONSECODE, SCARD_PROTOCOL_T0,
    SCARD_PROTOCOL_T1, TAG_IFD_ATR, UCHAR,
};

const SOCKET_ROOT: &str = "/run/uds-rp/smartcard";
static READERS: OnceLock<Mutex<HashMap<DWORD, Arc<Reader>>>> = OnceLock::new();

pub(crate) fn debug(message: &str) {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if *ENABLED.get_or_init(|| std::env::var_os("UDSRP_IFD_DEBUG").is_some()) {
        eprintln!("udsrp-ifd: {message}");
    }
}

const fn rc(code: u32) -> RESPONSECODE {
    code as RESPONSECODE
}

fn readers() -> &'static Mutex<HashMap<DWORD, Arc<Reader>>> {
    READERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn reader(lun: DWORD) -> Option<Arc<Reader>> {
    readers()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&lun)
        .cloned()
}

fn open_reader(lun: DWORD) -> RESPONSECODE {
    let mut readers = readers()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if readers.contains_key(&lun) {
        return rc(IFD_COMMUNICATION_ERROR);
    }
    let path = std::path::PathBuf::from(format!("{SOCKET_ROOT}/{}.sock", lun >> 16));
    match Reader::spawn(path) {
        Ok(reader) => {
            debug(&format!("open lun={lun}"));
            readers.insert(lun, Arc::new(reader));
            rc(IFD_SUCCESS)
        }
        Err(error) => {
            debug(&format!("open failed lun={lun}: {error}"));
            rc(IFD_COMMUNICATION_ERROR)
        }
    }
}

fn zero_length(length: PDWORD) -> Result<(), RESPONSECODE> {
    if length.is_null() {
        return Err(rc(IFD_COMMUNICATION_ERROR));
    }
    // SAFETY: the caller provided a non-null output pointer, as required by
    // the IFDHandler contract. No reference is retained after this call.
    unsafe {
        *length = 0;
    }
    Ok(())
}

unsafe fn write_output(data: &[u8], output: PUCHAR, length: PDWORD) -> RESPONSECODE {
    if length.is_null() {
        return rc(IFD_COMMUNICATION_ERROR);
    }
    // SAFETY: `length` is a valid output pointer under the C ABI contract.
    let capacity = unsafe { *length };
    let Ok(capacity) = usize::try_from(capacity) else {
        return rc(IFD_COMMUNICATION_ERROR);
    };
    let Ok(data_length) = DWORD::try_from(data.len()) else {
        return rc(IFD_COMMUNICATION_ERROR);
    };
    // SAFETY: the same valid pointer remains owned by the caller.
    unsafe {
        *length = 0;
    }
    if data.len() > capacity {
        // SAFETY: report the required capacity without touching the buffer.
        unsafe {
            *length = data_length;
        }
        return rc(IFD_ERROR_INSUFFICIENT_BUFFER);
    }
    if !data.is_empty() {
        if output.is_null() {
            return rc(IFD_COMMUNICATION_ERROR);
        }
        // SAFETY: the caller advertised at least `data.len()` writable bytes
        // and the capacity was checked above. The regions cannot overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), output, data.len());
            *length = data_length;
        }
    }
    rc(IFD_SUCCESS)
}

/// Opens a reader identified by its configured device name.
///
/// The socket path comes from the LUN, not from the device string. An absent
/// server leaves the reader present but empty.
///
/// # Safety
/// `device_name` must be null or point to a PC/SC-owned string valid for the
/// duration of the call. It is never dereferenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHCreateChannelByName(lun: DWORD, device_name: LPSTR) -> RESPONSECODE {
    if device_name.is_null() {
        rc(IFD_COMMUNICATION_ERROR)
    } else {
        open_reader(lun)
    }
}

/// Opens a reader identified by its legacy numeric channel.
///
/// # Safety
/// No pointers are involved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHCreateChannel(lun: DWORD, _channel: DWORD) -> RESPONSECODE {
    open_reader(lun)
}

/// Closes a reader and cancels its pending operation.
///
/// # Safety
/// No pointers are involved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHCloseChannel(lun: DWORD) -> RESPONSECODE {
    if let Some(reader) = readers()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(&lun)
    {
        debug(&format!("close lun={lun}"));
        reader.shutdown();
    }
    rc(IFD_SUCCESS)
}

/// Returns the cached ATR when a card is present.
///
/// # Safety
/// `length` must be a valid output pointer. `value` must describe the
/// advertised writable capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHGetCapabilities(
    lun: DWORD,
    tag: DWORD,
    length: PDWORD,
    value: PUCHAR,
) -> RESPONSECODE {
    if tag != TAG_IFD_ATR.into() {
        let _ = zero_length(length);
        return rc(IFD_ERROR_TAG);
    }
    let result = if let Some(atr) = reader(lun).and_then(|reader| reader.atr()) {
        unsafe { write_output(&atr, value, length) }
    } else {
        let _ = zero_length(length);
        rc(IFD_ICC_NOT_PRESENT)
    };
    debug(&format!("ATR lun={lun} result={result}"));
    result
}

/// Rejects attempts to modify reader capabilities.
///
/// # Safety
/// No pointer is dereferenced.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHSetCapabilities(
    _lun: DWORD,
    _tag: DWORD,
    _length: DWORD,
    _value: PUCHAR,
) -> RESPONSECODE {
    rc(IFD_ERROR_VALUE_READ_ONLY)
}

/// Accepts the already negotiated T=0/T=1 protocol when a card is present.
///
/// # Safety
/// No pointers are involved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHSetProtocolParameters(
    lun: DWORD,
    protocol: DWORD,
    _flags: UCHAR,
    _pts1: UCHAR,
    _pts2: UCHAR,
    _pts3: UCHAR,
) -> RESPONSECODE {
    let result = if protocol != SCARD_PROTOCOL_T0.into() && protocol != SCARD_PROTOCOL_T1.into() {
        rc(IFD_PROTOCOL_NOT_SUPPORTED)
    } else if reader(lun).is_some_and(|reader| reader.is_present()) {
        rc(IFD_SUCCESS)
    } else {
        rc(IFD_ICC_NOT_PRESENT)
    };
    debug(&format!(
        "protocol lun={lun} protocol={protocol} result={result}"
    ));
    result
}

/// Powers or resets the current card and returns its cached ATR.
///
/// # Safety
/// `atr_length` must be a valid output pointer. `atr` must describe the
/// advertised writable capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHPowerICC(
    lun: DWORD,
    action: DWORD,
    atr: PUCHAR,
    atr_length: PDWORD,
) -> RESPONSECODE {
    if atr_length.is_null() {
        return rc(IFD_COMMUNICATION_ERROR);
    }
    let result = match reader(lun) {
        Some(reader) => reader.power(action),
        None => Err(rc(IFD_ICC_NOT_PRESENT)),
    };
    let code = match result {
        Ok(Some(atr_data)) => unsafe { write_output(&atr_data, atr, atr_length) },
        Ok(None) => {
            if zero_length(atr_length).is_err() {
                rc(IFD_COMMUNICATION_ERROR)
            } else {
                rc(IFD_SUCCESS)
            }
        }
        Err(code) => {
            let _ = zero_length(atr_length);
            code
        }
    };
    debug(&format!("power lun={lun} action={action} result={code}"));
    code
}

/// Exchanges one APDU with the current card.
///
/// # Safety
/// All buffer pointers must satisfy the PC/SC Lite contract and remain valid
/// for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHTransmitToICC(
    lun: DWORD,
    send_pci: SCARD_IO_HEADER,
    tx_buffer: PUCHAR,
    tx_length: DWORD,
    rx_buffer: PUCHAR,
    rx_length: PDWORD,
    recv_pci: PSCARD_IO_HEADER,
) -> RESPONSECODE {
    if tx_length == 0
        || tx_length > MAX_PAYLOAD as DWORD
        || tx_buffer.is_null()
        || rx_length.is_null()
        || recv_pci.is_null()
    {
        let _ = zero_length(rx_length);
        return rc(IFD_COMMUNICATION_ERROR);
    }
    // SAFETY: `rx_length` was checked non-null and remains caller-owned.
    let capacity = unsafe { *rx_length };
    let _ = zero_length(rx_length);
    let Ok(apdu_length) = usize::try_from(tx_length) else {
        return rc(IFD_COMMUNICATION_ERROR);
    };
    // SAFETY: PC/SC supplied a non-null APDU of the validated bounded length.
    let apdu = unsafe { std::slice::from_raw_parts(tx_buffer, apdu_length) };
    let result = match reader(lun) {
        Some(reader) => reader.transmit(apdu),
        None => Err(rc(IFD_ICC_NOT_PRESENT)),
    };
    match result {
        Ok(response) => {
            // SAFETY: restore the input capacity for the checked output copy.
            unsafe {
                *rx_length = capacity;
            }
            let code = unsafe { write_output(&response, rx_buffer, rx_length) };
            if code == rc(IFD_SUCCESS) {
                // SAFETY: `recv_pci` was checked non-null above.
                unsafe {
                    (*recv_pci).Protocol = send_pci.Protocol;
                    (*recv_pci).Length = size_of::<SCARD_IO_HEADER>() as DWORD;
                }
            }
            code
        }
        Err(code) => code,
    }
}

/// Reports whether the virtual reader currently contains a card.
///
/// # Safety
/// No pointers are involved.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHICCPresence(lun: DWORD) -> RESPONSECODE {
    let result = if reader(lun).is_some_and(|reader| reader.is_present()) {
        rc(IFD_SUCCESS)
    } else {
        rc(IFD_ICC_NOT_PRESENT)
    };
    debug(&format!("presence lun={lun} result={result}"));
    result
}

/// Rejects vendor-specific controls and returns an empty response.
///
/// # Safety
/// `bytes_returned` must be a valid output pointer. Buffer pointers are not
/// accessed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn IFDHControl(
    _lun: DWORD,
    _control_code: DWORD,
    _tx_buffer: PUCHAR,
    _tx_length: DWORD,
    _rx_buffer: PUCHAR,
    _rx_length: DWORD,
    bytes_returned: LPDWORD,
) -> RESPONSECODE {
    if zero_length(bytes_returned).is_err() {
        return rc(IFD_COMMUNICATION_ERROR);
    }
    rc(IFD_NOT_SUPPORTED)
}

macro_rules! assert_ifd_abi {
    ($name:ident, $signature:ty) => {
        const _: $signature = $name;
        const _: $signature = ffi::$name;
    };
}

assert_ifd_abi!(
    IFDHCreateChannelByName,
    unsafe extern "C" fn(DWORD, LPSTR) -> RESPONSECODE
);
assert_ifd_abi!(
    IFDHCreateChannel,
    unsafe extern "C" fn(DWORD, DWORD) -> RESPONSECODE
);
assert_ifd_abi!(
    IFDHCloseChannel,
    unsafe extern "C" fn(DWORD) -> RESPONSECODE
);
assert_ifd_abi!(
    IFDHGetCapabilities,
    unsafe extern "C" fn(DWORD, DWORD, PDWORD, PUCHAR) -> RESPONSECODE
);
assert_ifd_abi!(
    IFDHSetCapabilities,
    unsafe extern "C" fn(DWORD, DWORD, DWORD, PUCHAR) -> RESPONSECODE
);
assert_ifd_abi!(
    IFDHSetProtocolParameters,
    unsafe extern "C" fn(DWORD, DWORD, UCHAR, UCHAR, UCHAR, UCHAR) -> RESPONSECODE
);
assert_ifd_abi!(
    IFDHPowerICC,
    unsafe extern "C" fn(DWORD, DWORD, PUCHAR, PDWORD) -> RESPONSECODE
);
assert_ifd_abi!(
    IFDHTransmitToICC,
    unsafe extern "C" fn(
        DWORD,
        SCARD_IO_HEADER,
        PUCHAR,
        DWORD,
        PUCHAR,
        PDWORD,
        PSCARD_IO_HEADER,
    ) -> RESPONSECODE
);
assert_ifd_abi!(IFDHICCPresence, unsafe extern "C" fn(DWORD) -> RESPONSECODE);
assert_ifd_abi!(
    IFDHControl,
    unsafe extern "C" fn(DWORD, DWORD, PUCHAR, DWORD, PUCHAR, DWORD, LPDWORD) -> RESPONSECODE
);

#[cfg(test)]
mod tests {
    use super::*;
    use ffi::IFD_POWER_UP;
    use std::ffi::CString;

    #[test]
    fn named_channel_is_available_without_a_server() {
        let name = CString::new("/dev/null").unwrap();
        let result = unsafe { IFDHCreateChannelByName(0, name.as_ptr().cast_mut()) };
        assert_eq!(result, rc(IFD_SUCCESS));
        assert_eq!(unsafe { IFDHCloseChannel(0) }, rc(IFD_SUCCESS));
    }

    #[test]
    fn reader_reports_no_card() {
        assert_eq!(unsafe { IFDHICCPresence(0) }, rc(IFD_ICC_NOT_PRESENT));
    }

    #[test]
    fn power_without_card_zeroes_atr_length() {
        let mut atr = [0u8; 33];
        let mut atr_length = 33;
        let result = unsafe {
            IFDHPowerICC(
                0,
                IFD_POWER_UP.into(),
                atr.as_mut_ptr(),
                &raw mut atr_length,
            )
        };
        assert_eq!(result, rc(IFD_ICC_NOT_PRESENT));
        assert_eq!(atr_length, 0);
    }

    #[test]
    fn null_atr_length_is_rejected() {
        let mut atr = [0u8; 33];
        let result = unsafe {
            IFDHPowerICC(
                0,
                IFD_POWER_UP.into(),
                atr.as_mut_ptr(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, rc(IFD_COMMUNICATION_ERROR));
    }

    #[test]
    fn transmit_without_card_zeroes_response_length() {
        let command = [0x00, 0xA4, 0x04, 0x00];
        let mut response = [0u8; 64];
        let mut response_length = 64;
        let send_pci = SCARD_IO_HEADER {
            Protocol: 1,
            Length: 4,
        };
        let mut receive_pci = SCARD_IO_HEADER::default();
        let result = unsafe {
            IFDHTransmitToICC(
                0,
                send_pci,
                command.as_ptr().cast_mut(),
                4,
                response.as_mut_ptr(),
                &raw mut response_length,
                &raw mut receive_pci,
            )
        };
        assert_eq!(result, rc(IFD_ICC_NOT_PRESENT));
        assert_eq!(response_length, 0);
    }

    #[test]
    fn null_transmit_length_is_rejected() {
        let command = [0x00, 0xA4, 0x04, 0x00];
        let mut response = [0u8; 64];
        let send_pci = SCARD_IO_HEADER {
            Protocol: 1,
            Length: 4,
        };
        let mut receive_pci = SCARD_IO_HEADER::default();
        let result = unsafe {
            IFDHTransmitToICC(
                0,
                send_pci,
                command.as_ptr().cast_mut(),
                4,
                response.as_mut_ptr(),
                std::ptr::null_mut(),
                &raw mut receive_pci,
            )
        };
        assert_eq!(result, rc(IFD_COMMUNICATION_ERROR));
    }

    #[test]
    fn control_is_not_supported_and_zeroes_output_length() {
        let mut response_length = 64;
        let result = unsafe {
            IFDHControl(
                0,
                0,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
                &raw mut response_length,
            )
        };
        assert_eq!(result, rc(IFD_NOT_SUPPORTED));
        assert_eq!(response_length, 0);
    }

    #[test]
    fn unknown_capability_is_rejected_without_reading_value() {
        let mut length = 32;
        let result =
            unsafe { IFDHGetCapabilities(0, 0xFFFF, &raw mut length, std::ptr::null_mut()) };
        assert_eq!(result, rc(IFD_ERROR_TAG));
        assert_eq!(length, 0);
    }

    #[test]
    fn numeric_channel_can_be_opened_and_closed() {
        assert_eq!(unsafe { IFDHCreateChannel(0, 0) }, rc(IFD_SUCCESS));
        assert_eq!(unsafe { IFDHCloseChannel(0) }, rc(IFD_SUCCESS));
    }

    #[test]
    fn capabilities_are_read_only() {
        let result = unsafe { IFDHSetCapabilities(0, TAG_IFD_ATR.into(), 0, std::ptr::null_mut()) };
        assert_eq!(result, rc(IFD_ERROR_VALUE_READ_ONLY));
    }

    #[test]
    fn protocol_negotiation_requires_a_card() {
        assert_eq!(
            unsafe { IFDHSetProtocolParameters(0, ffi::SCARD_PROTOCOL_T0.into(), 0, 0, 0, 0) },
            rc(IFD_ICC_NOT_PRESENT)
        );
    }

    #[test]
    fn t1_is_a_known_protocol_even_without_a_card() {
        assert_eq!(
            unsafe { IFDHSetProtocolParameters(0, ffi::SCARD_PROTOCOL_T1.into(), 0, 0, 0, 0) },
            rc(IFD_ICC_NOT_PRESENT)
        );
    }

    #[test]
    fn null_control_length_is_rejected() {
        let result = unsafe {
            IFDHControl(
                0,
                0,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, rc(IFD_COMMUNICATION_ERROR));
    }

    #[test]
    fn output_copy_checks_capacity() {
        let data = [0x3B, 0x00];
        let mut output = [0u8; 1];
        let mut length = output.len() as DWORD;
        let result = unsafe { write_output(&data, output.as_mut_ptr(), &raw mut length) };
        assert_eq!(result, rc(ffi::IFD_ERROR_INSUFFICIENT_BUFFER));
        assert_eq!(length, data.len() as DWORD);
    }

    #[test]
    fn output_copy_writes_exactly_the_response() {
        let data = [0x90, 0x00];
        let mut output = [0u8; 4];
        let mut length = output.len() as DWORD;
        let result = unsafe { write_output(&data, output.as_mut_ptr(), &raw mut length) };
        assert_eq!(result, rc(IFD_SUCCESS));
        assert_eq!(length, data.len() as DWORD);
        assert_eq!(&output[..2], &data);
    }
}
