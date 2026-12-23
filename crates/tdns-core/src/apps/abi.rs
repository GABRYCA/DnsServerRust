//! Host side of the [`tdns_app_abi`] C ABI: descriptor validation, plugin
//! instance lifetime and the adapter from a plugin hook to [`DnsApp`].
//!
//! This module is the only place in the DNS engine that dereferences pointers
//! coming from dynamically loaded code. Every `unsafe` block documents the
//! contract it relies on. A native plugin runs in the same address space and
//! can do anything a Rust function can, so the validation here protects
//! against buggy plugins and ABI mismatches, not against malicious code: only
//! load plugins you trust.

use std::{
    ffi::c_void,
    sync::{Arc, Mutex, OnceLock},
};

use hickory_proto::serialize::binary::{BinDecoder, Restrict};
use tdns_app_abi::{
    ABI_MAJOR, ABI_MINOR, APP_LIST_MIN_SIZE, APP_MIN_SIZE, APP_RESULT_ERROR, APP_RESULT_NONE,
    APP_RESULT_RESPONSE, AppEntryFn, AppRecordFn, CAP_APP_RECORD, CAP_REQUEST_CONTROLLER,
    CONTROLLER_DROP, CONTROLLER_REFUSE, CreateInstanceFn, DestroyInstanceFn, ENTRY_SYMBOL,
    FLAG_CHECKING_DISABLED, FLAG_DNSSEC_OK, FLAG_RECURSION_DESIRED, HOST_API_MIN_SIZE,
    HostApiLogFn, LOG_DEBUG, LOG_ERROR, LOG_INFO, LOG_WARNING, MAX_APP_DATA, MAX_APPS,
    MAX_RESPONSE_LEN, MAX_SHORT_STRING, REQUEST_MIN_SIZE, RESPONSE_FLAG_AUTHORITATIVE,
    RequestControllerFn, TRANSPORT_HTTPS, TRANSPORT_QUIC, TRANSPORT_TCP, TRANSPORT_TLS,
    TRANSPORT_UDP, TdnsApp, TdnsAppList, TdnsBufMut, TdnsHostApi, TdnsRequest, TdnsStr,
};
use tdns_proto::dns::{Name, RData, Record, RecordType, ResponseCode};
use tdns_proto::message::Transport;
use tracing::{debug, error, info, warn};

use super::{AppRecordContext, AppResponse, ControllerAction, DnsApp, RequestInfo};

/// A validated, owned copy of one descriptor from a plugin.
///
/// No pointer from the plugin survives validation: names are copied into
/// `String`s and the function pointers are plain values.
#[derive(Clone)]
pub struct AppDescriptor {
    pub name: String,
    pub class_path: String,
    pub description: String,
    pub version: String,
    pub capabilities: u64,
    create_instance: Option<CreateInstanceFn>,
    destroy_instance: Option<DestroyInstanceFn>,
    request_controller: Option<RequestControllerFn>,
    process_app_record: Option<AppRecordFn>,
}

impl std::fmt::Debug for AppDescriptor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppDescriptor")
            .field("name", &self.name)
            .field("class_path", &self.class_path)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// Log sink handed to plugins through [`TdnsHostApi`].
///
/// # Safety
/// `message` must be a valid `TdnsStr` for the duration of the call.
unsafe extern "C" fn host_log(level: u8, message: TdnsStr) {
    // SAFETY: guaranteed by the caller; the length is bounded and null checked
    // by `copy_str`.
    let message = match unsafe { copy_str(message, MAX_SHORT_STRING, "log message") } {
        Ok(message) => message,
        Err(error) => {
            warn!(%error, "plugin sent an invalid log message");
            return;
        }
    };
    match level {
        LOG_DEBUG => debug!(target: "dns_app", "{message}"),
        LOG_INFO => info!(target: "dns_app", "{message}"),
        LOG_WARNING => warn!(target: "dns_app", "{message}"),
        LOG_ERROR => error!(target: "dns_app", "{message}"),
        _ => debug!(target: "dns_app", level, "{message}"),
    }
}

/// The host services table. It contains no raw pointers, only a function
/// pointer, so it is safely shareable and lives forever.
static HOST_API: TdnsHostApi = TdnsHostApi {
    struct_size: HOST_API_MIN_SIZE,
    abi_major: ABI_MAJOR,
    abi_minor: ABI_MINOR,
    log: Some(host_log as HostApiLogFn),
};

/// Copy a plugin-provided string, validating length, null and UTF-8.
///
/// # Safety
/// `field.ptr` must be valid for `field.len` readable bytes for the call, as
/// promised by the ABI.
unsafe fn copy_str(field: TdnsStr, max: usize, what: &str) -> Result<String, String> {
    if field.len > max {
        return Err(format!(
            "{what} is too long ({} bytes, maximum {max})",
            field.len
        ));
    }
    if field.len == 0 {
        return Ok(String::new());
    }
    if field.ptr.is_null() {
        return Err(format!("{what} has a null pointer"));
    }
    // SAFETY: guaranteed by the caller; `len` was bounded by `max` above.
    let bytes = unsafe { std::slice::from_raw_parts(field.ptr, field.len) };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| format!("{what} is not valid UTF-8"))
}

/// Validate one descriptor and copy out everything the host needs.
///
/// # Safety
/// `raw` must point to a readable `TdnsApp` whose `struct_size` covers at least
/// the v1 fields, as promised by the ABI.
unsafe fn validate_descriptor(raw: &TdnsApp) -> Result<AppDescriptor, String> {
    if raw.struct_size < APP_MIN_SIZE {
        return Err(format!(
            "descriptor struct_size {} is smaller than the v1 minimum {APP_MIN_SIZE}",
            raw.struct_size
        ));
    }
    if raw.abi_major != ABI_MAJOR {
        return Err(format!(
            "descriptor ABI major {} does not match host ABI {ABI_MAJOR}",
            raw.abi_major
        ));
    }
    if raw.abi_minor > ABI_MINOR {
        return Err(format!(
            "descriptor ABI minor {} is newer than host ABI minor {ABI_MINOR}",
            raw.abi_minor
        ));
    }
    // SAFETY: the descriptor's string fields follow the ABI contract; copy_str
    // bounds-checks every length before reading.
    let name = unsafe { copy_str(raw.name, MAX_SHORT_STRING, "app name") }?;
    if name.is_empty() {
        return Err("descriptor has an empty app name".into());
    }
    // SAFETY: as above.
    let class_path = unsafe { copy_str(raw.class_path, MAX_SHORT_STRING, "class path") }?;
    if class_path.is_empty() {
        return Err(format!("app {name:?} has an empty class path"));
    }
    // SAFETY: as above.
    let description = unsafe { copy_str(raw.description, MAX_SHORT_STRING, "description") }?;
    // SAFETY: as above.
    let version = unsafe { copy_str(raw.version, MAX_SHORT_STRING, "version") }?;

    if raw.create_instance.is_none() || raw.destroy_instance.is_none() {
        return Err(format!(
            "app {name:?} must provide create_instance and destroy_instance"
        ));
    }
    if raw.capabilities & CAP_APP_RECORD != 0 && raw.process_app_record.is_none() {
        return Err(format!(
            "app {name:?} advertises APP record support without a handler"
        ));
    }
    if raw.capabilities & CAP_REQUEST_CONTROLLER != 0 && raw.request_controller.is_none() {
        return Err(format!(
            "app {name:?} advertises request-controller support without a hook"
        ));
    }

    Ok(AppDescriptor {
        name,
        class_path,
        description,
        version,
        capabilities: raw.capabilities,
        create_instance: raw.create_instance,
        destroy_instance: raw.destroy_instance,
        request_controller: raw.request_controller,
        process_app_record: raw.process_app_record,
    })
}

/// A loaded plugin library together with its validated descriptors.
///
/// The library must be kept alive (the host never unloads it) for as long as
/// any descriptor's function pointers are used.
pub struct LoadedPlugin {
    pub library: libloading::Library,
    pub descriptors: Vec<AppDescriptor>,
}

/// Load a plugin library and validate its descriptor table.
///
/// This runs native code from `path`. The caller is responsible for the trust
/// decision: only libraries inside the operator-controlled apps folder are
/// ever passed here, after canonicalization and confinement checks.
pub fn load_plugin(path: &std::path::Path) -> Result<LoadedPlugin, String> {
    // SAFETY: loading a shared library runs its initialization code. The path
    // is canonicalized and confined to the configured apps folder by the
    // caller; only trusted native code is installed there.
    let library = unsafe { libloading::Library::new(path) }
        .map_err(|error| format!("cannot load app library {}: {error}", path.display()))?;
    // SAFETY: the symbol is looked up in `library`, which is returned to the
    // caller (and kept loaded for the process lifetime), so the entry point
    // and every pointer it returns stay valid.
    let entry = unsafe { library.get::<AppEntryFn>(ENTRY_SYMBOL) }.map_err(|error| {
        format!(
            "app library {} does not export tdns_app_entry_v1: {error}",
            path.display()
        )
    })?;
    // SAFETY: `entry` is the plugin's versioned entry point and the library
    // stays loaded.
    let descriptors = unsafe { validate_entry(*entry) }
        .map_err(|error| format!("invalid app library {}: {error}", path.display()))?;
    Ok(LoadedPlugin {
        library,
        descriptors,
    })
}

/// Call a plugin's entry point and validate its whole descriptor table.
///
/// # Safety
/// `entry` must be the `tdns_app_entry_v1` symbol resolved from a loaded
/// library, and that library must stay loaded (the host never unloads).
pub unsafe fn validate_entry(entry: AppEntryFn) -> Result<Vec<AppDescriptor>, String> {
    // SAFETY: guaranteed by the caller: the symbol is the plugin's entry point.
    let list_ptr = unsafe { entry() };
    // SAFETY: the ABI requires the entry point to return a pointer to a static,
    // immutable list (or null, which `as_ref` rejects).
    let list: &TdnsAppList = unsafe { list_ptr.as_ref() }
        .ok_or_else(|| "entry point returned a null descriptor table".to_string())?;
    if list.struct_size < APP_LIST_MIN_SIZE {
        return Err(format!(
            "descriptor table struct_size {} is smaller than the v1 minimum {APP_LIST_MIN_SIZE}",
            list.struct_size
        ));
    }
    if list.abi_major != ABI_MAJOR {
        return Err(format!(
            "plugin ABI major {} does not match host ABI {ABI_MAJOR}",
            list.abi_major
        ));
    }
    if list.abi_minor > ABI_MINOR {
        return Err(format!(
            "plugin ABI minor {} is newer than host ABI minor {ABI_MINOR}",
            list.abi_minor
        ));
    }
    if list.count == 0 {
        return Err("descriptor table is empty".into());
    }
    if list.count > MAX_APPS {
        return Err(format!(
            "descriptor table has {} entries, maximum is {MAX_APPS}",
            list.count
        ));
    }
    if list.apps.is_null() {
        return Err("descriptor table has a null apps pointer".into());
    }
    let count = usize::try_from(list.count).map_err(|_| "descriptor count overflow")?;
    let mut descriptors = Vec::with_capacity(count);
    for index in 0..count {
        // SAFETY: the ABI promises `apps` points to `count` contiguous
        // descriptors and the library stays loaded for the process lifetime.
        let raw = unsafe { &*list.apps.add(index) };
        descriptors.push(unsafe { validate_descriptor(raw) }?);
    }
    Ok(descriptors)
}

// ---- Instance lifetime ----------------------------------------------------

/// One plugin instance. Kept alive by the global instance store until
/// shutdown, so a reload never destroys an instance that a plugin's own
/// static state might still reference.
pub struct InstanceSlot {
    instance: *mut c_void,
    destroy: Option<DestroyInstanceFn>,
}

// SAFETY: the opaque instance pointer is only ever passed back to the plugin's
// own hooks. The ABI requires plugin instances to be callable from multiple
// threads concurrently (the host runs hooks on many query tasks); the host
// itself never reads or writes through the pointer.
unsafe impl Send for InstanceSlot {}

// SAFETY: as above.
unsafe impl Sync for InstanceSlot {}

impl Drop for InstanceSlot {
    fn drop(&mut self) {
        if let Some(destroy) = self.destroy
            && !self.instance.is_null()
        {
            // SAFETY: this slot owns the instance and is destroyed exactly
            // once, after the last hook call finished (Arc lifetime).
            unsafe { destroy(self.instance) };
        }
    }
}

fn retained_instances() -> &'static Mutex<Vec<Arc<InstanceSlot>>> {
    static INSTANCES: OnceLock<Mutex<Vec<Arc<InstanceSlot>>>> = OnceLock::new();
    INSTANCES.get_or_init(|| Mutex::new(Vec::new()))
}

fn retain_instance(slot: Arc<InstanceSlot>) {
    match retained_instances().lock() {
        Ok(mut instances) => instances.push(slot),
        Err(_) => error!("app instance store is poisoned; instance leaked"),
    }
}

/// Destroy every loaded app instance. Called on shutdown only; the libraries
/// themselves are never unloaded. Without a call the OS reclaims everything
/// at process exit.
pub fn shutdown_instances() {
    match retained_instances().lock() {
        Ok(mut instances) => instances.clear(),
        Err(_) => error!("app instance store is poisoned"),
    }
}

// ---- The DnsApp adapter ---------------------------------------------------

/// A [`DnsApp`] backed by a dynamically loaded plugin instance.
pub struct AbiApp {
    instance: Arc<InstanceSlot>,
    name: String,
    class_path: String,
    description: String,
    version: String,
    folder: String,
    preference: u32,
    request_controller: Option<RequestControllerFn>,
    process_app_record: Option<AppRecordFn>,
}

impl std::fmt::Debug for AbiApp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AbiApp")
            .field("name", &self.name)
            .field("class_path", &self.class_path)
            .field("version", &self.version)
            .field("preference", &self.preference)
            .finish_non_exhaustive()
    }
}

impl AbiApp {
    /// Create and initialize one plugin instance.
    pub fn instantiate(
        descriptor: &AppDescriptor,
        config: &str,
        preference: u32,
        folder: &str,
    ) -> Result<Self, String> {
        let create = descriptor
            .create_instance
            .ok_or_else(|| format!("app {:?} has no create_instance", descriptor.name))?;
        let config = TdnsStr::from_str(config);
        // SAFETY: `create` is the plugin's own function pointer (validated to be
        // present); `config` points to host memory valid for the call; the host
        // API table is static and valid forever.
        let instance = unsafe { create(config, &HOST_API) };
        if instance.is_null() {
            return Err(format!(
                "app {:?} ({}) failed to initialize",
                descriptor.name, descriptor.class_path
            ));
        }
        let slot = Arc::new(InstanceSlot {
            instance,
            destroy: descriptor.destroy_instance,
        });
        retain_instance(Arc::clone(&slot));
        Ok(Self {
            instance: slot,
            name: descriptor.name.clone(),
            class_path: descriptor.class_path.clone(),
            description: descriptor.description.clone(),
            version: descriptor.version.clone(),
            folder: folder.to_owned(),
            preference,
            request_controller: descriptor.request_controller,
            process_app_record: descriptor.process_app_record,
        })
    }
}

/// Host-owned strings for one ABI call. The [`TdnsStr`] fields of the raw
/// request point into this struct, so it must outlive the call.
struct OwnedRequest {
    qname: String,
    qtype: u16,
    qclass: u16,
    client_ip: String,
    transport: u8,
    flags: u32,
    zone: String,
    owner: String,
    app_ttl: u32,
    app_name: String,
    class_path: String,
    app_data: String,
}

impl OwnedRequest {
    fn new(info: &RequestInfo, context: Option<&AppRecordContext<'_>>) -> Self {
        let transport = match info.transport {
            Transport::Udp => TRANSPORT_UDP,
            Transport::Tcp => TRANSPORT_TCP,
            Transport::Dot => TRANSPORT_TLS,
            Transport::Doq => TRANSPORT_QUIC,
            Transport::Doh => TRANSPORT_HTTPS,
        };
        let mut flags = 0;
        if info.recursion_desired {
            flags |= FLAG_RECURSION_DESIRED;
        }
        if info.dnssec_ok {
            flags |= FLAG_DNSSEC_OK;
        }
        if info.checking_disabled {
            flags |= FLAG_CHECKING_DISABLED;
        }
        let mut owned = Self {
            qname: info.name.to_string(),
            qtype: u16::from(info.qtype),
            qclass: u16::from(info.qclass),
            client_ip: info.peer.to_string(),
            transport,
            flags,
            zone: String::new(),
            owner: String::new(),
            app_ttl: 0,
            app_name: String::new(),
            class_path: String::new(),
            app_data: String::new(),
        };
        if let Some(context) = context {
            owned.zone = context.zone.to_string();
            owned.owner = context.owner.to_string();
            owned.app_ttl = context.ttl;
            owned.app_name = context.data.app_name().to_owned();
            owned.class_path = context.data.class_path().to_owned();
            owned.app_data = context.data.data().to_owned();
        }
        owned
    }

    fn raw(&self, response: TdnsBufMut) -> TdnsRequest {
        TdnsRequest {
            struct_size: REQUEST_MIN_SIZE,
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
            qname: TdnsStr::from_str(&self.qname),
            qtype: self.qtype,
            qclass: self.qclass,
            client_ip: TdnsStr::from_str(&self.client_ip),
            transport: self.transport,
            flags: self.flags,
            zone_name: TdnsStr::from_str(&self.zone),
            app_record_name: TdnsStr::from_str(&self.owner),
            app_record_ttl: self.app_ttl,
            app_name: TdnsStr::from_str(&self.app_name),
            class_path: TdnsStr::from_str(&self.class_path),
            app_data: TdnsStr::from_str(&self.app_data),
            response,
        }
    }
}

impl DnsApp for AbiApp {
    fn name(&self) -> &str {
        &self.name
    }

    fn preference(&self) -> u32 {
        self.preference
    }

    fn app_class_path(&self) -> Option<&str> {
        Some(&self.class_path)
    }

    fn description(&self) -> Option<&str> {
        (!self.description.is_empty()).then_some(self.description.as_str())
    }

    fn version(&self) -> Option<&str> {
        (!self.version.is_empty()).then_some(self.version.as_str())
    }

    fn folder(&self) -> Option<&str> {
        Some(&self.folder)
    }

    fn request_controller(&self, request: &RequestInfo) -> ControllerAction {
        let Some(function) = self.request_controller else {
            return ControllerAction::Allow;
        };
        let owned = OwnedRequest::new(request, None);
        let raw = owned.raw(TdnsBufMut::default());
        // SAFETY: `owned` outlives the call and its strings back every TdnsStr
        // in `raw`; the function pointer was validated at load time; the
        // instance stays alive through `self`.
        match unsafe { function(self.instance.instance, &raw) } {
            CONTROLLER_DROP => ControllerAction::DropSilently,
            CONTROLLER_REFUSE => ControllerAction::Refuse,
            _ => ControllerAction::Allow,
        }
    }

    fn app_record(
        &self,
        request: &RequestInfo,
        context: &AppRecordContext<'_>,
    ) -> Option<AppResponse> {
        let function = self.process_app_record?;
        let owned = OwnedRequest::new(request, Some(context));
        let mut buffer = vec![0u8; MAX_RESPONSE_LEN];
        let mut raw = owned.raw(TdnsBufMut {
            ptr: buffer.as_mut_ptr(),
            cap: buffer.len(),
            len: 0,
        });
        // SAFETY: `owned` outlives the call; `raw` is a valid mutable request
        // for the call and points into `buffer`, which the plugin may only
        // write for up to `cap` bytes; the function pointer was validated at
        // load time; the instance stays alive through `self`.
        let result = unsafe { function(self.instance.instance, &mut raw) };
        match result {
            APP_RESULT_RESPONSE => {
                // Hostile length: clamp-check against the real capacity.
                let length = raw.response.len;
                if length > buffer.len() {
                    warn!(
                        app = %self.name,
                        length,
                        capacity = buffer.len(),
                        "plugin reported an oversized response"
                    );
                    return Some(app_failure());
                }
                match decode_reply(&buffer[..length]) {
                    Ok(response) => Some(response),
                    Err(error) => {
                        warn!(app = %self.name, %error, "plugin returned a malformed response");
                        Some(app_failure())
                    }
                }
            }
            APP_RESULT_NONE => None,
            APP_RESULT_ERROR => {
                warn!(app = %self.name, "plugin APP record handler failed");
                Some(app_failure())
            }
            other => {
                warn!(app = %self.name, result = other, "plugin returned an unknown result code");
                Some(app_failure())
            }
        }
    }
}

/// SERVFAIL without records; the pipeline adds the SOA.
fn app_failure() -> AppResponse {
    AppResponse {
        rcode: ResponseCode::ServFail,
        authoritative: true,
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
    }
}

// ---- Response decoding ----------------------------------------------------

/// Bounds-checked reader over the plugin's response buffer.
struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .position
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| "truncated plugin response".to_string())?;
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

fn decode_record(cursor: &mut Cursor<'_>) -> Result<Record, String> {
    let name_length = usize::from(cursor.u8()?);
    if name_length == 0 || name_length > 255 {
        return Err(format!("invalid record owner length {name_length}"));
    }
    let name_bytes = cursor.take(name_length)?;
    let name_text = std::str::from_utf8(name_bytes).map_err(|_| "owner is not UTF-8")?;
    let name = Name::from_ascii(name_text).map_err(|error| format!("invalid owner: {error}"))?;
    let record_type = RecordType::from(cursor.u16()?);
    if super::record::is_app_type(record_type) {
        return Err("plugins must not emit APP records".into());
    }
    let ttl = cursor.u32()?;
    let rdata_length = cursor.u16()?;
    let rdata = cursor.take(usize::from(rdata_length))?;
    let mut decoder = BinDecoder::new(rdata);
    let parsed = RData::read(&mut decoder, record_type, Restrict::new(rdata_length))
        .map_err(|error| format!("invalid RDATA for {record_type}: {error}"))?;
    if decoder.index() != rdata.len() {
        return Err(format!("RDATA for {record_type} has trailing bytes"));
    }
    Ok(Record::from_rdata(name, ttl, parsed))
}

/// Decode a response written by a plugin (see the ABI README for the format).
fn decode_reply(bytes: &[u8]) -> Result<AppResponse, String> {
    let mut cursor = Cursor::new(bytes);
    let rcode: ResponseCode = cursor.u16()?.into();
    let flags = cursor.u8()?;
    let _reserved = cursor.u8()?;
    let answers = usize::from(cursor.u16()?);
    let authorities = usize::from(cursor.u16()?);
    let additionals = usize::from(cursor.u16()?);
    // Smallest record: 1 name-length + 1 name + 2 type + 4 ttl + 2 rdata-length.
    let total = answers
        .checked_add(authorities)
        .and_then(|count| count.checked_add(additionals))
        .ok_or_else(|| "record count overflow".to_string())?;
    if total > cursor.remaining() / 10 {
        return Err(format!("{total} records do not fit in the response buffer"));
    }
    let mut read = |count: usize| -> Result<Vec<Record>, String> {
        (0..count).map(|_| decode_record(&mut cursor)).collect()
    };
    let answers = read(answers)?;
    let authorities = read(authorities)?;
    let additionals = read(additionals)?;
    if cursor.remaining() != 0 {
        return Err("trailing bytes after the plugin response".into());
    }
    Ok(AppResponse {
        rcode,
        authoritative: flags & RESPONSE_FLAG_AUTHORITATIVE != 0,
        answers,
        authorities,
        additionals,
    })
}

/// Maximum APP data accepted by the ABI (shared with the plugin layer).
pub const MAX_PLUGIN_APP_DATA: usize = MAX_APP_DATA;

#[cfg(test)]
mod tests {
    use super::*;
    use tdns_app_abi::{AppArray, Entry};

    fn descriptor(name: &str) -> TdnsApp {
        TdnsApp {
            struct_size: APP_MIN_SIZE,
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
            capabilities: 0,
            name: TdnsStr::from_str(name),
            class_path: TdnsStr::from_str("Test.App"),
            ..TdnsApp::EMPTY
        }
    }

    #[test]
    fn descriptors_are_validated() {
        let app = descriptor("Test App");
        // A descriptor without instance functions is rejected.
        let error = unsafe { validate_descriptor(&app) }.unwrap_err();
        assert!(error.contains("create_instance"), "{error}");

        // A wrong major version is rejected.
        let mut wrong = app;
        wrong.create_instance = Some(create_stub);
        wrong.destroy_instance = Some(destroy_stub);
        wrong.abi_major = ABI_MAJOR + 1;
        let error = unsafe { validate_descriptor(&wrong) }.unwrap_err();
        assert!(error.contains("ABI major"), "{error}");

        // A valid one is accepted.
        let mut valid = app;
        valid.create_instance = Some(create_stub);
        valid.destroy_instance = Some(destroy_stub);
        let descriptor = unsafe { validate_descriptor(&valid) }.unwrap();
        assert_eq!(descriptor.name, "Test App");
        assert_eq!(descriptor.class_path, "Test.App");
    }

    #[test]
    fn descriptor_strings_are_bounded() {
        let mut app = descriptor("Test");
        app.create_instance = Some(create_stub);
        app.destroy_instance = Some(destroy_stub);
        app.name = TdnsStr {
            ptr: b"x".as_ptr(),
            len: MAX_SHORT_STRING + 1,
        };
        let error = unsafe { validate_descriptor(&app) }.unwrap_err();
        assert!(error.contains("too long"), "{error}");

        app.name = TdnsStr {
            ptr: std::ptr::null(),
            len: 4,
        };
        let error = unsafe { validate_descriptor(&app) }.unwrap_err();
        assert!(error.contains("null"), "{error}");
    }

    #[test]
    fn entry_table_is_validated() {
        static APPS: AppArray<1> = AppArray([TdnsApp {
            struct_size: APP_MIN_SIZE,
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
            name: TdnsStr::from_str("Test"),
            class_path: TdnsStr::from_str("Test.App"),
            create_instance: Some(create_stub),
            destroy_instance: Some(destroy_stub),
            ..TdnsApp::EMPTY
        }]);
        static ENTRY: Entry = Entry(TdnsAppList {
            struct_size: APP_LIST_MIN_SIZE,
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
            count: 1,
            apps: &raw const APPS.0 as *const TdnsApp,
        });
        unsafe extern "C" fn entry() -> *const TdnsAppList {
            &raw const ENTRY.0
        }

        // SAFETY: the table above is a valid static descriptor table.
        let descriptors = unsafe { validate_entry(entry) }.unwrap();
        assert_eq!(descriptors.len(), 1);
        assert_eq!(descriptors[0].name, "Test");
    }

    #[test]
    fn reply_decoding_checks_bounds() {
        // rcode 0, flags authoritative, 1 answer: A record.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.push(RESPONSE_FLAG_AUTHORITATIVE);
        bytes.push(0);
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.push(12);
        bytes.extend_from_slice(b"example.com.");
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&60u32.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&[192, 0, 2, 1]);

        let response = decode_reply(&bytes).unwrap();
        assert!(response.authoritative);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(
            response.answers[0].name,
            Name::from_ascii("example.com.").unwrap()
        );

        // Truncated.
        assert!(decode_reply(&bytes[..bytes.len() - 1]).is_err());
        // Trailing garbage.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_reply(&trailing).is_err());
        // A record count that cannot fit.
        let mut lying = bytes.clone();
        lying[4..6].copy_from_slice(&600u16.to_be_bytes());
        assert!(decode_reply(&lying).is_err());
        // APP records are rejected.
        let mut app = bytes.clone();
        app[14..16].copy_from_slice(&65282u16.to_be_bytes());
        assert!(decode_reply(&app).is_err());
    }

    unsafe extern "C" fn create_stub(_config: TdnsStr, _host: *const TdnsHostApi) -> *mut c_void {
        std::ptr::null_mut()
    }

    unsafe extern "C" fn destroy_stub(_instance: *mut c_void) {}
}
