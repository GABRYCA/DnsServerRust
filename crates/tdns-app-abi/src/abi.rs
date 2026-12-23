//! Raw C ABI types shared by the host and plugins.

use core::ffi::c_void;

/// ABI major version. A host only loads plugins of the same major version;
/// the entry symbol name itself encodes it (`tdns_app_entry_v1`).
pub const ABI_MAJOR: u16 = 1;

/// ABI minor version. Plugins may target an older minor than the host;
/// a plugin built for a newer minor is rejected.
pub const ABI_MINOR: u16 = 0;

/// Versioned entry symbol (NUL terminated for `dlsym`).
pub const ENTRY_SYMBOL: &[u8] = b"tdns_app_entry_v1\0";

/// The app can process APP records (`process_app_record` is set).
pub const CAP_APP_RECORD: u64 = 1 << 0;

/// The app has a request-controller hook (`request_controller` is set).
pub const CAP_REQUEST_CONTROLLER: u64 = 1 << 1;

/// Maximum number of app descriptors accepted from one library.
pub const MAX_APPS: u32 = 64;

/// Maximum length of a metadata string (name, class path, description,
/// version, question name, zone name, ...).
pub const MAX_SHORT_STRING: usize = 4096;

/// Maximum length of the APP record data string.
pub const MAX_APP_DATA: usize = 65535;

/// Maximum response bytes the host offers to a plugin.
pub const MAX_RESPONSE_LEN: usize = 65535;

/// Request-controller results.
pub const CONTROLLER_ALLOW: u8 = 0;
pub const CONTROLLER_DROP: u8 = 1;
pub const CONTROLLER_REFUSE: u8 = 2;

/// APP record handler results.
pub const APP_RESULT_NONE: i32 = 0;
pub const APP_RESULT_RESPONSE: i32 = 1;
pub const APP_RESULT_ERROR: i32 = -1;

/// Log levels passed to [`TdnsHostApi::log`].
pub const LOG_DEBUG: u8 = 0;
pub const LOG_INFO: u8 = 1;
pub const LOG_WARNING: u8 = 2;
pub const LOG_ERROR: u8 = 3;

/// Request flag bits.
pub const FLAG_RECURSION_DESIRED: u32 = 1 << 0;
pub const FLAG_DNSSEC_OK: u32 = 1 << 1;
pub const FLAG_CHECKING_DISABLED: u32 = 1 << 2;

/// Transport values.
pub const TRANSPORT_UDP: u8 = 0;
pub const TRANSPORT_TCP: u8 = 1;
pub const TRANSPORT_TLS: u8 = 2;
pub const TRANSPORT_QUIC: u8 = 3;
pub const TRANSPORT_HTTPS: u8 = 4;

/// Response flags written into the response header.
pub const RESPONSE_FLAG_AUTHORITATIVE: u8 = 1 << 0;

/// Fixed response header size: rcode `u16`, flags `u8`, reserved `u8`,
/// answer/authority/additional counts (`u16` each).
pub const RESPONSE_HEADER_LEN: usize = 8;

/// A borrowed UTF-8 string. `ptr` is only valid for the duration of the call
/// that carries it; `len` is untrusted until the receiver validates it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TdnsStr {
    pub ptr: *const u8,
    pub len: usize,
}

impl TdnsStr {
    pub const EMPTY: Self = Self {
        ptr: core::ptr::null(),
        len: 0,
    };

    /// Borrow `bytes` (must outlive the call).
    pub const fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            ptr: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    /// Borrow `value` (must outlive the call).
    pub const fn from_str(value: &str) -> Self {
        Self::from_bytes(value.as_bytes())
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// A writable output buffer owned by the host. The plugin writes at most
/// `cap` bytes and reports how many it wrote in `len`; the host re-checks
/// `len <= cap` afterwards.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TdnsBufMut {
    pub ptr: *mut u8,
    pub cap: usize,
    pub len: usize,
}

/// A query as seen by an app hook.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TdnsRequest {
    pub struct_size: u32,
    pub abi_major: u16,
    pub abi_minor: u16,
    /// Question name in presentation form (ASCII, trailing dot).
    pub qname: TdnsStr,
    pub qtype: u16,
    pub qclass: u16,
    /// Client address in presentation form.
    pub client_ip: TdnsStr,
    pub transport: u8,
    /// `FLAG_*` bits.
    pub flags: u32,
    /// Zone the APP record belongs to (empty when the hook is not APP
    /// driven).
    pub zone_name: TdnsStr,
    /// APP record owner (empty when the hook is not APP driven).
    pub app_record_name: TdnsStr,
    pub app_record_ttl: u32,
    /// App name from the APP record.
    pub app_name: TdnsStr,
    /// Class path from the APP record.
    pub class_path: TdnsStr,
    /// App-defined data from the APP record.
    pub app_data: TdnsStr,
    /// Response buffer. For `process_app_record` the plugin fills it and
    /// updates `len`; for other hooks it is empty.
    pub response: TdnsBufMut,
}

/// Minimum accepted [`TdnsRequest`] size.
pub const REQUEST_MIN_SIZE: u32 = core::mem::size_of::<TdnsRequest>() as u32;

/// One record in a response written by a plugin: a presentation-form owner
/// name, the numeric type, TTL and wire-format RDATA.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TdnsRecordView {
    pub name: TdnsStr,
    pub record_type: u16,
    pub ttl: u32,
    pub rdata: TdnsStr,
}

/// Log callback: `log(level, message)`.
pub type HostApiLogFn = unsafe extern "C" fn(level: u8, message: TdnsStr);

/// Services the host offers to a plugin. The table is owned by the host and
/// valid for the plugin's whole lifetime; plugins must not retain it past the
/// calls that use it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TdnsHostApi {
    pub struct_size: u32,
    pub abi_major: u16,
    pub abi_minor: u16,
    /// Log one message. The plugin passes a string valid for the call.
    pub log: Option<HostApiLogFn>,
}

/// Minimum accepted [`TdnsHostApi`] size.
pub const HOST_API_MIN_SIZE: u32 = core::mem::size_of::<TdnsHostApi>() as u32;

/// `create_instance(config, host_api) -> instance` (null on failure).
pub type CreateInstanceFn =
    unsafe extern "C" fn(config: TdnsStr, host: *const TdnsHostApi) -> *mut c_void;

/// `destroy_instance(instance)`.
pub type DestroyInstanceFn = unsafe extern "C" fn(instance: *mut c_void);

/// `request_controller(instance, request) -> CONTROLLER_*`.
pub type RequestControllerFn =
    unsafe extern "C" fn(instance: *mut c_void, request: *const TdnsRequest) -> u8;

/// `process_app_record(instance, request) -> APP_RESULT_*`.
///
/// The request pointer is mutable only so the plugin can report the number of
/// response bytes written in `request.response.len`; nothing else may be
/// modified.
pub type AppRecordFn =
    unsafe extern "C" fn(instance: *mut c_void, request: *mut TdnsRequest) -> i32;

/// Entry point: returns the descriptor table (never null on success).
pub type AppEntryFn = unsafe extern "C" fn() -> *const TdnsAppList;

/// One DNS app exported by a plugin library.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TdnsApp {
    /// Size of this struct as compiled by the plugin, for forward
    /// compatibility (the host reads only fields within its own size).
    pub struct_size: u32,
    pub abi_major: u16,
    pub abi_minor: u16,
    /// `CAP_*` bits. A set bit requires the matching function pointer.
    pub capabilities: u64,
    pub name: TdnsStr,
    pub class_path: TdnsStr,
    pub description: TdnsStr,
    pub version: TdnsStr,
    pub create_instance: Option<CreateInstanceFn>,
    pub destroy_instance: Option<DestroyInstanceFn>,
    pub request_controller: Option<RequestControllerFn>,
    pub process_app_record: Option<AppRecordFn>,
}

/// Minimum accepted [`TdnsApp`] size.
pub const APP_MIN_SIZE: u32 = core::mem::size_of::<TdnsApp>() as u32;

impl TdnsApp {
    /// All-zero descriptor, usable in `static` initializers.
    pub const EMPTY: Self = Self {
        struct_size: 0,
        abi_major: 0,
        abi_minor: 0,
        capabilities: 0,
        name: TdnsStr::EMPTY,
        class_path: TdnsStr::EMPTY,
        description: TdnsStr::EMPTY,
        version: TdnsStr::EMPTY,
        create_instance: None,
        destroy_instance: None,
        request_controller: None,
        process_app_record: None,
    };
}

/// Descriptor table returned by the entry point.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TdnsAppList {
    pub struct_size: u32,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub count: u32,
    /// Pointer to `count` contiguous [`TdnsApp`] descriptors.
    pub apps: *const TdnsApp,
}

/// Minimum accepted [`TdnsAppList`] size.
pub const APP_LIST_MIN_SIZE: u32 = core::mem::size_of::<TdnsAppList>() as u32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_is_c_stable() {
        // Pointer and length pairs, no Rust-only types.
        assert_eq!(
            core::mem::size_of::<TdnsStr>(),
            core::mem::size_of::<usize>() * 2
        );
        assert_eq!(
            REQUEST_MIN_SIZE as usize,
            core::mem::size_of::<TdnsRequest>()
        );
        let app = APP_MIN_SIZE;
        let list = APP_LIST_MIN_SIZE;
        let host_api = HOST_API_MIN_SIZE;
        assert!(app >= list);
        assert!(host_api > 0);
    }
}
