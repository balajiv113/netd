//! The resolver of macOS, through its public functions (`dns_sd.h`). It knows
//! what the programs of the Mac know: the nameservers of a VPN for their
//! domains, `/etc/hosts`, `.local`, and settings for encrypted DNS.

use std::ffi::{CStr, CString, c_char, c_void};
use std::os::fd::RawFd;
use std::time::Instant;

use crate::protocol::dns::{ANY, Record, from_text};

type Ref = *mut c_void;
type Callback = unsafe extern "C" fn(Ref, u32, u32, i32, *const c_char, u16, u16, u16, *const c_void, u32, *mut c_void);

unsafe extern "C" {
    fn DNSServiceQueryRecord(
        r: *mut Ref,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: u16,
        class: u16,
        f: Callback,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(r: Ref) -> RawFd;
    fn DNSServiceProcessResult(r: Ref) -> i32;
    fn DNSServiceRefDeallocate(r: Ref);
}

const MORE_COMING: u32 = 1;
const ADD: u32 = 2;
/// Report aliases, and names that do not exist.
const RETURN_INTERMEDIATES: u32 = 0x1000;
const INTERNET: u16 = 1;
const NO_SUCH_NAME: i32 = -65538;
const NO_SUCH_RECORD: i32 = -65554;

#[derive(PartialEq, Eq, Debug)]
pub enum Failed {
    /// There is no resolver, or it does not take the question.
    Error,
    TimedOut,
}

struct Asked {
    kind: u16,
    records: Vec<Record>,
    done: Option<Result<(), Failed>>,
}

struct Service(Ref);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: it was made by DNSServiceQueryRecord, and is not used again.
        unsafe { DNSServiceRefDeallocate(self.0) }
    }
}

/// The records of `name`, in the form of `dns::to_text`, and the aliases that
/// lead to them. None at all if it has no such record, or does not exist.
pub fn query(name: &str, kind: u16, until: Instant) -> Result<Vec<Record>, Failed> {
    let name = CString::new(name).map_err(|_| Failed::Error)?;
    let mut asked = Asked { kind, records: vec![], done: None };
    let context: *mut Asked = &mut asked;
    let mut r = std::ptr::null_mut();
    // SAFETY: `context` outlives `service`, and `answer` only runs within
    // DNSServiceProcessResult, while nothing here borrows it.
    unsafe {
        if DNSServiceQueryRecord(&mut r, RETURN_INTERMEDIATES, 0, name.as_ptr(), kind, INTERNET, answer, context.cast())
            != 0
        {
            return Err(Failed::Error);
        }
        let service = Service(r);
        while (*context).done.is_none() {
            if !super::readable(&[DNSServiceRefSockFD(service.0)], Some(until))[0] {
                return Err(Failed::TimedOut);
            }
            if DNSServiceProcessResult(service.0) != 0 {
                return Err(Failed::Error);
            }
        }
    }
    asked.done.unwrap_or(Ok(())).map(|()| asked.records)
}

/// # Safety
/// Called by the system with the context of `query` and what `dns_sd.h` says.
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn answer(
    _: Ref,
    flags: u32,
    _: u32,
    error: i32,
    name: *const c_char,
    kind: u16,
    _: u16,
    len: u16,
    data: *const c_void,
    ttl: u32,
    context: *mut c_void,
) {
    let asked = unsafe { &mut *context.cast::<Asked>() };
    match error {
        0 if flags & ADD != 0 => {
            let data = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len.into()) }.to_vec();
            if let Some(name) = from_text(unsafe { CStr::from_ptr(name) }.to_bytes()) {
                let record = Record { name, kind, ttl, data };
                // The same can come from two interfaces.
                if !asked.records.contains(&record) {
                    asked.records.push(record);
                }
            }
        }
        0 => {}
        NO_SUCH_NAME | NO_SUCH_RECORD => asked.done = Some(Ok(())),
        _ => asked.done = Some(Err(Failed::Error)),
    }
    // An alias alone is not the end.
    if flags & MORE_COMING == 0
        && asked.done.is_none()
        && asked.records.iter().any(|r| r.kind == asked.kind || asked.kind == ANY)
    {
        asked.done = Some(Ok(()));
    }
}
