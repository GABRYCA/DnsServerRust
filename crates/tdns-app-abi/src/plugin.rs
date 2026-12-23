//! Ergonomic, allocation-friendly layer for plugin authors.
//!
//! Implement [`App`] and call [`export_app!`](crate::export_app) with your type.
//! The generated `extern "C"` shims validate everything the host passes in,
//! convert it to owned Rust values and serialize the reply back into the
//! host's buffer. `unsafe` stays inside this module; plugin code is ordinary
//! safe Rust.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::{
    ffi::c_void,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::abi::*;

/// What the request-controller hook decides for a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerAction {
    Allow,
    Drop,
    Refuse,
}

impl ControllerAction {
    fn as_abi(self) -> u8 {
        match self {
            Self::Allow => CONTROLLER_ALLOW,
            Self::Drop => CONTROLLER_DROP,
            Self::Refuse => CONTROLLER_REFUSE,
        }
    }
}

/// One resource record in a reply. `name` is presentation form, `rdata` is
/// wire format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRecord {
    pub name: String,
    pub record_type: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

impl AppRecord {
    pub fn raw(name: &str, record_type: u16, ttl: u32, rdata: Vec<u8>) -> Self {
        Self {
            name: String::from(name),
            record_type,
            ttl,
            rdata,
        }
    }

    pub fn a(name: &str, ttl: u32, address: Ipv4Addr) -> Self {
        Self::raw(name, 1, ttl, address.octets().to_vec())
    }

    pub fn aaaa(name: &str, ttl: u32, address: Ipv6Addr) -> Self {
        Self::raw(name, 28, ttl, address.octets().to_vec())
    }

    /// TXT record split into 255-byte character strings.
    pub fn txt(name: &str, ttl: u32, text: &str) -> Self {
        Self::raw(name, 16, ttl, txt_rdata(text))
    }

    pub fn cname(name: &str, ttl: u32, target: &str) -> Result<Self, String> {
        Ok(Self::raw(name, 5, ttl, wire_name(target)?))
    }

    pub fn ptr(name: &str, ttl: u32, target: &str) -> Result<Self, String> {
        Ok(Self::raw(name, 12, ttl, wire_name(target)?))
    }

    pub fn ns(name: &str, ttl: u32, target: &str) -> Result<Self, String> {
        Ok(Self::raw(name, 2, ttl, wire_name(target)?))
    }
}

/// A reply produced by an app hook.
#[derive(Debug, Clone, Default)]
pub struct AppReply {
    pub rcode: u16,
    pub authoritative: bool,
    pub answers: Vec<AppRecord>,
    pub authorities: Vec<AppRecord>,
    pub additionals: Vec<AppRecord>,
}

impl AppReply {
    pub fn noerror() -> Self {
        Self::default()
    }

    /// NOERROR with the AA bit.
    pub fn authoritative() -> Self {
        Self {
            authoritative: true,
            ..Self::default()
        }
    }

    pub fn with_rcode(rcode: u16) -> Self {
        Self {
            rcode,
            ..Self::default()
        }
    }

    pub fn answer(mut self, record: AppRecord) -> Self {
        self.answers.push(record);
        self
    }
}

/// Owned view of the request passed to an app hook.
#[derive(Debug, Clone, Default)]
pub struct AppRequest {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub client_ip: String,
    pub transport: u8,
    pub recursion_desired: bool,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
    pub zone_name: String,
    pub app_record_name: String,
    pub app_record_ttl: u32,
    pub app_name: String,
    pub class_path: String,
    pub app_data: String,
}

/// A DNS app implemented in safe Rust.
///
/// The host may call the hooks concurrently from many query tasks, so `Self`
/// must be `Send + Sync`.
pub trait App: Send + Sync + 'static {
    /// Unique app name, matched against the APP record's app name.
    const NAME: &'static str;
    /// Class path of the APP handler, matched exactly.
    const CLASS_PATH: &'static str;
    const DESCRIPTION: &'static str = "";
    const VERSION: &'static str = "";
    /// `CAP_*` bits. The shims export both hooks, so the default advertises
    /// the controller as well.
    const CAPABILITIES: u64 = CAP_APP_RECORD | CAP_REQUEST_CONTROLLER;

    /// Parse the configuration string. Returning `Err` makes the host skip
    /// this app with a warning.
    fn new(config: &str) -> Result<Self, String>
    where
        Self: Sized;

    /// Handle an APP record owned by this app.
    fn process_app_record(&self, request: &AppRequest) -> Option<AppReply> {
        let _ = request;
        None
    }

    /// Filter queries before resolution.
    fn request_controller(&self, request: &AppRequest) -> ControllerAction {
        let _ = request;
        ControllerAction::Allow
    }
}

/// Build the C descriptor for `A` (used by [`export_app!`](crate::export_app)).
pub const fn app_descriptor<A: App>() -> TdnsApp {
    TdnsApp {
        struct_size: core::mem::size_of::<TdnsApp>() as u32,
        abi_major: ABI_MAJOR,
        abi_minor: ABI_MINOR,
        capabilities: A::CAPABILITIES,
        name: TdnsStr::from_str(A::NAME),
        class_path: TdnsStr::from_str(A::CLASS_PATH),
        description: TdnsStr::from_str(A::DESCRIPTION),
        version: TdnsStr::from_str(A::VERSION),
        create_instance: Some(create_instance::<A>),
        destroy_instance: Some(destroy_instance::<A>),
        request_controller: Some(request_controller::<A>),
        process_app_record: Some(process_app_record::<A>),
    }
}

// ---- FFI shims ------------------------------------------------------------

/// # Safety
/// `config` must be a valid `TdnsStr` for the call; `host` may be null.
unsafe extern "C" fn create_instance<A: App>(
    config: TdnsStr,
    host: *const TdnsHostApi,
) -> *mut c_void {
    let Some(config) = (unsafe { read_str(config, MAX_APP_DATA) }) else {
        return core::ptr::null_mut();
    };
    match A::new(&config) {
        Ok(app) => Box::into_raw(Box::new(app)).cast::<c_void>(),
        Err(error) => {
            if let Some(host) = unsafe { host.as_ref() }
                && let Some(log) = host.log
            {
                // SAFETY: the message outlives the call.
                unsafe { log(LOG_ERROR, TdnsStr::from_str(&error)) };
            }
            core::ptr::null_mut()
        }
    }
}

/// # Safety
/// `instance` must be a pointer previously returned by
/// `create_instance::<A>` and not used afterwards.
unsafe extern "C" fn destroy_instance<A: App>(instance: *mut c_void) {
    if instance.is_null() {
        return;
    }
    // SAFETY: guaranteed by the caller (the host destroys each instance once).
    drop(unsafe { Box::from_raw(instance.cast::<A>()) });
}

/// # Safety
/// `instance` must be a live instance of `A`; `request` must be valid for the
/// call.
unsafe extern "C" fn request_controller<A: App>(
    instance: *mut c_void,
    request: *const TdnsRequest,
) -> u8 {
    let Some(app) = (unsafe { instance_ref::<A>(instance) }) else {
        return CONTROLLER_ALLOW;
    };
    let Some(request) = (unsafe { read_request(request) }) else {
        return CONTROLLER_ALLOW;
    };
    app.request_controller(&request).as_abi()
}

/// # Safety
/// `instance` must be a live instance of `A`; `request` must be a valid,
/// writable request for the call (only `response.len` may be modified).
unsafe extern "C" fn process_app_record<A: App>(
    instance: *mut c_void,
    request: *mut TdnsRequest,
) -> i32 {
    let Some(app) = (unsafe { instance_ref::<A>(instance) }) else {
        return APP_RESULT_ERROR;
    };
    let Some(response) = (unsafe { request.as_ref() }).map(|raw| raw.response) else {
        return APP_RESULT_ERROR;
    };
    let Some(parsed) = (unsafe { read_request(request) }) else {
        return APP_RESULT_ERROR;
    };
    match app.process_app_record(&parsed) {
        Some(reply) => match encode_reply(&reply, response) {
            Ok(written) => {
                // SAFETY: the request pointer is valid and writable for the call, and no
                // reference to it is alive anymore (read_request returned owned data).
                unsafe { (*request).response.len = written };
                APP_RESULT_RESPONSE
            }
            Err(()) => APP_RESULT_ERROR,
        },
        None => APP_RESULT_NONE,
    }
}

// ---- Validation and conversion helpers ------------------------------------

/// # Safety
/// `instance` must be either null or a live instance created for `A`.
unsafe fn instance_ref<'a, A: App>(instance: *mut c_void) -> Option<&'a A> {
    if instance.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller: the pointer came from create_instance::<A> and
    // the host keeps it alive for the call. The returned reference must not outlive it.
    Some(unsafe { &*instance.cast::<A>() })
}

/// # Safety
/// `field.ptr` must be valid for `field.len` readable bytes for the call.
unsafe fn read_str(field: TdnsStr, max: usize) -> Option<String> {
    if field.len > max {
        return None;
    }
    if field.len == 0 {
        return Some(String::new());
    }
    if field.ptr.is_null() {
        return None;
    }
    // SAFETY: guaranteed by the caller; `len` was bounded by `max`.
    let bytes = unsafe { core::slice::from_raw_parts(field.ptr, field.len) };
    core::str::from_utf8(bytes).ok().map(String::from)
}

/// # Safety
/// `request` must be null or valid for the call.
unsafe fn read_request(request: *const TdnsRequest) -> Option<AppRequest> {
    // SAFETY: guaranteed by the caller.
    let raw = unsafe { request.as_ref() }?;
    if raw.struct_size < REQUEST_MIN_SIZE || raw.abi_major != ABI_MAJOR || raw.abi_minor > ABI_MINOR
    {
        return None;
    }
    Some(AppRequest {
        qname: unsafe { read_str(raw.qname, MAX_SHORT_STRING) }?,
        qtype: raw.qtype,
        qclass: raw.qclass,
        client_ip: unsafe { read_str(raw.client_ip, MAX_SHORT_STRING) }?,
        transport: raw.transport,
        recursion_desired: raw.flags & FLAG_RECURSION_DESIRED != 0,
        dnssec_ok: raw.flags & FLAG_DNSSEC_OK != 0,
        checking_disabled: raw.flags & FLAG_CHECKING_DISABLED != 0,
        zone_name: unsafe { read_str(raw.zone_name, MAX_SHORT_STRING) }?,
        app_record_name: unsafe { read_str(raw.app_record_name, MAX_SHORT_STRING) }?,
        app_record_ttl: raw.app_record_ttl,
        app_name: unsafe { read_str(raw.app_name, MAX_SHORT_STRING) }?,
        class_path: unsafe { read_str(raw.class_path, MAX_SHORT_STRING) }?,
        app_data: unsafe { read_str(raw.app_data, MAX_APP_DATA) }?,
    })
}

// ---- Reply encoding -------------------------------------------------------

/// Bounds-checked writer into the host-provided buffer.
struct Writer {
    ptr: *mut u8,
    cap: usize,
    len: usize,
}

impl Writer {
    fn bytes(&mut self, bytes: &[u8]) -> Result<(), ()> {
        let end = self
            .len
            .checked_add(bytes.len())
            .filter(|end| *end <= self.cap)
            .ok_or(())?;
        if !bytes.is_empty() {
            // SAFETY: the host guarantees `ptr` is valid for `cap` writable bytes for the
            // call and `end <= cap`; the source is plugin-owned memory and cannot overlap.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.ptr.add(self.len), bytes.len())
            };
        }
        self.len = end;
        Ok(())
    }

    fn u8(&mut self, value: u8) -> Result<(), ()> {
        self.bytes(&[value])
    }

    fn u16(&mut self, value: u16) -> Result<(), ()> {
        self.bytes(&value.to_be_bytes())
    }

    fn u32(&mut self, value: u32) -> Result<(), ()> {
        self.bytes(&value.to_be_bytes())
    }
}

/// Serialize `reply` into `buffer`, returning the number of bytes written.
fn encode_reply(reply: &AppReply, buffer: TdnsBufMut) -> Result<usize, ()> {
    if buffer.ptr.is_null() {
        return Err(());
    }
    let mut writer = Writer {
        ptr: buffer.ptr,
        cap: buffer.cap,
        len: 0,
    };
    writer.u16(reply.rcode)?;
    writer.u8(if reply.authoritative {
        RESPONSE_FLAG_AUTHORITATIVE
    } else {
        0
    })?;
    writer.u8(0)?;
    for count in [
        reply.answers.len(),
        reply.authorities.len(),
        reply.additionals.len(),
    ] {
        writer.u16(u16::try_from(count).map_err(|_| ())?)?;
    }
    for record in reply
        .answers
        .iter()
        .chain(reply.authorities.iter())
        .chain(reply.additionals.iter())
    {
        let name = record.name.as_bytes();
        if name.len() > 255 {
            return Err(());
        }
        writer.u8(u8::try_from(name.len()).map_err(|_| ())?)?;
        writer.bytes(name)?;
        writer.u16(record.record_type)?;
        writer.u32(record.ttl)?;
        writer.u16(u16::try_from(record.rdata.len()).map_err(|_| ())?)?;
        writer.bytes(&record.rdata)?;
    }
    Ok(writer.len)
}

// ---- RDATA helpers --------------------------------------------------------

/// Wire-format domain name (labels + root), ASCII only.
fn wire_name(name: &str) -> Result<Vec<u8>, String> {
    let trimmed = name.trim();
    let absolute = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let mut out = Vec::new();
    if !absolute.is_empty() {
        for label in absolute.split('.') {
            if label.is_empty() {
                return Err(format!("empty label in {name:?}"));
            }
            if !label.is_ascii() {
                return Err(format!("non-ASCII label in {name:?}; use punycode"));
            }
            if label.len() > 63 {
                return Err(format!("label too long in {name:?}"));
            }
            out.push(u8::try_from(label.len()).map_err(|_| "label too long")?);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    if out.len() > 255 {
        return Err(format!("name {name:?} is longer than 255 bytes"));
    }
    Ok(out)
}

/// TXT RDATA: one or more 255-byte character strings.
fn txt_rdata(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        let mut end = (start + 255).min(bytes.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        // At most 255, fits in a byte.
        out.push(u8::try_from(end - start).unwrap_or(255));
        out.extend_from_slice(&bytes[start..end]);
        start = end;
    }
    if out.is_empty() {
        out.push(0);
    }
    out
}

/// Convenience for apps that want to answer with an address of either family.
pub fn address_record(name: &str, ttl: u32, address: IpAddr) -> AppRecord {
    match address {
        IpAddr::V4(address) => AppRecord::a(name, ttl, address),
        IpAddr::V6(address) => AppRecord::aaaa(name, ttl, address),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn wire_names_are_encoded_and_validated() {
        assert_eq!(wire_name(".").unwrap(), vec![0]);
        assert_eq!(
            wire_name("www.example.com.").unwrap(),
            b"\x03www\x07example\x03com\x00"
        );
        assert_eq!(wire_name("www.example.com").unwrap().len(), 17);
        assert!(wire_name("a..b").is_err());
        assert!(wire_name(&format!("{}.com", "x".repeat(64))).is_err());
    }

    #[test]
    fn txt_is_chunked_on_char_boundaries() {
        let text = "é".repeat(200); // 400 bytes
        let rdata = txt_rdata(&text);
        // Two chunks: 254 bytes (a 2-byte char never splits) then 146.
        assert_eq!(rdata[0], 254);
        assert_eq!(rdata[1 + 254], 146);
        assert_eq!(rdata.len(), 2 + 400);
    }

    #[test]
    fn empty_txt_is_one_empty_string() {
        assert_eq!(txt_rdata(""), vec![0]);
    }

    #[test]
    fn reply_encoding_is_bounds_checked() {
        let reply =
            AppReply::authoritative().answer(AppRecord::a("example.com.", 60, Ipv4Addr::LOCALHOST));
        let mut buffer = alloc::vec![0u8; 1024];
        let tdns = TdnsBufMut {
            ptr: buffer.as_mut_ptr(),
            cap: buffer.len(),
            len: 0,
        };
        let written = encode_reply(&reply, tdns).unwrap();
        assert!(written > RESPONSE_HEADER_LEN);
        // rcode 0, flags authoritative, one answer.
        assert_eq!(&buffer[..4], &[0, 0, 1, 0]);
        assert_eq!(&buffer[4..8], &[0, 1, 0, 0]);

        // A too-small buffer is an error, not a partial write.
        let small = TdnsBufMut {
            ptr: buffer.as_mut_ptr(),
            cap: 4,
            len: 0,
        };
        assert_eq!(encode_reply(&reply, small), Err(()));
        // A null buffer is an error.
        assert_eq!(
            encode_reply(
                &reply,
                TdnsBufMut {
                    ptr: core::ptr::null_mut(),
                    cap: 0,
                    len: 0
                }
            ),
            Err(())
        );
    }
}
