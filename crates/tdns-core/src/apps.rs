//! DNS app plugin system: the hook trait, the in-process registry, the
//! built-in example apps, the APP record codec and the dynamic loader.
//!
//! Upstream Technitium loads DNS apps as .NET assemblies from
//! `<config>/apps/<Name>/`, each optionally implementing a set of hook
//! interfaces, ordered by preference and initialized with a configuration
//! string. The Rust ABI is unstable, so this implementation defines its own
//! stable C ABI in the `tdns-app-abi` crate: native plugins (`cdylib`) are
//! loaded with `libloading` from `apps.folder`, validated, and wrapped as
//! [`DnsApp`] instances. Built-in apps are still enabled from `[apps]`.
//!
//! Hooks (in pipeline order):
//!
//! 1. [`DnsApp::request_controller`] - allow, refuse or silently drop a query.
//! 2. [`DnsApp::blocking`] - force-block or bypass the block list.
//! 3. [`DnsApp::authoritative`] - synthesize an authoritative answer.
//! 4. [`DnsApp::app_record`] - handle a query that matched an APP record.
//! 5. [`DnsApp::post_process`] - inspect or drop the completed response.
//! 6. [`DnsApp::log_query`] - observe the completed response.
//!
//! [`DnsApp::initialize`] runs once at registry build time.
//!
//! The registry can be swapped atomically at runtime ([`AppRegistry::replace`]),
//! so an app reload never changes the app set in the middle of a query.

use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub mod abi;
pub mod loader;
pub mod record;

use arc_swap::ArcSwap;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Deserialize;
use tdns_proto::{
    dns::{DNSClass, Message, Name, OpCode, RData, Record, RecordType, ResponseCode},
    message::{RequestView, Transport},
    name::NameExt,
    record as rr,
};
use tracing::{debug, error, warn};

use crate::config::AppsConfig;

/// Everything an app hook may inspect about the query being resolved.
#[derive(Debug, Clone)]
pub struct RequestInfo {
    /// Client address.
    pub peer: IpAddr,
    /// Transport the query arrived on.
    pub transport: Transport,
    /// Query name, as received (matching is case-insensitive).
    pub name: Name,
    pub qtype: RecordType,
    pub qclass: DNSClass,
    pub recursion_desired: bool,
    pub dnssec_ok: bool,
    pub checking_disabled: bool,
    pub opcode: OpCode,
}

impl RequestInfo {
    pub fn from_request(request: &RequestView<'_>, peer: IpAddr, transport: Transport) -> Self {
        let question = request.question();
        Self {
            peer,
            transport,
            name: question.name().clone(),
            qtype: question.query_type(),
            qclass: question.query_class(),
            recursion_desired: request.recursion_desired(),
            dnssec_ok: request.dnssec_ok(),
            checking_disabled: request.checking_disabled(),
            opcode: request.op_code(),
        }
    }
}

/// A DNS response as seen by the app hooks.
///
/// Only the fields below are exposed: header bits outside this set (TC, RA,
/// AD, EDNS) are not modelled and stay as the pipeline built them.
#[derive(Debug, Clone)]
pub struct AppResponse {
    pub rcode: ResponseCode,
    pub authoritative: bool,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

impl AppResponse {
    /// Snapshot `message` for the hooks.
    pub fn from_message(message: &Message) -> Self {
        Self {
            rcode: message.metadata.response_code,
            authoritative: message.metadata.authoritative,
            answers: message.answers.clone(),
            authorities: message.authorities.clone(),
            additionals: message.additionals.clone(),
        }
    }

    /// Copy the (possibly modified) fields back onto `message`.
    pub fn apply_to(&self, message: &mut Message) {
        message.metadata.response_code = self.rcode;
        message.metadata.authoritative = self.authoritative;
        message.answers = self.answers.clone();
        message.authorities = self.authorities.clone();
        message.additionals = self.additionals.clone();
    }
}

/// What the request-controller hook decides for a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerAction {
    /// Continue normal resolution.
    Allow,
    /// Send nothing back.
    DropSilently,
    /// Answer REFUSED.
    Refuse,
}

/// What the post-resolution hook decides for a completed response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostAction {
    /// Keep the (possibly modified) response.
    Continue,
    /// Send nothing back.
    Drop,
}

/// Context passed to a DNS app that handles an APP record.
#[derive(Debug, Clone)]
pub struct AppRecordContext<'a> {
    /// Zone the APP record belongs to.
    pub zone: &'a Name,
    /// Owner of the APP record (may be an ancestor of the question or a
    /// wildcard).
    pub owner: &'a Name,
    pub ttl: u32,
    /// Decoded APP record data (app name, class path, app data).
    pub data: &'a record::AppRecordData,
}

/// One DNS app. Every method has an abstaining default, so an app implements
/// only the hooks it needs - mirroring upstream's optional hook interfaces.
pub trait DnsApp: Send + Sync {
    /// Unique name, e.g. `"synthesizer"`.
    fn name(&self) -> &str;

    /// Execution order: lower runs first. Upstream's default is 100.
    fn preference(&self) -> u32 {
        100
    }

    /// Class path handled for APP records, if this app processes them. The
    /// registry keys APP dispatch on the exact `(name, class path)` pair.
    fn app_class_path(&self) -> Option<&str> {
        None
    }

    /// Every class path handled for APP records. Defaults to the single
    /// [`app_class_path`](DnsApp::app_class_path); apps with several handlers
    /// (upstream's `WeightedRoundRobin.Address` + `.CNAME`) override this.
    fn app_class_paths(&self) -> Vec<&str> {
        self.app_class_path().into_iter().collect()
    }

    /// Compiled into this build rather than loaded from `apps.folder`.
    fn builtin(&self) -> bool {
        false
    }

    /// Human readable description (shown by the apps API).
    fn description(&self) -> Option<&str> {
        None
    }

    /// App version (shown by the apps API).
    fn version(&self) -> Option<&str> {
        None
    }

    /// Installation folder name for dynamically loaded apps (shown by the
    /// apps API).
    fn folder(&self) -> Option<&str> {
        None
    }

    /// Parse the app's configuration string (JSON for the built-ins).
    fn initialize(&mut self, config: &str) -> Result<(), String> {
        let _ = config;
        Ok(())
    }

    /// Server identity hint, provided once at registry build time before
    /// [`initialize`](DnsApp::initialize). Apps that synthesize responses
    /// naming the server (e.g. an SOA) override this.
    fn set_server_domain(&mut self, _domain: &str) {}

    /// First hook: run before built-ins and zone lookup.
    fn request_controller(&self, request: &RequestInfo) -> ControllerAction {
        let _ = request;
        ControllerAction::Allow
    }

    /// Answer a query from the app instead of a zone or recursion.
    fn authoritative(&self, request: &RequestInfo) -> Option<AppResponse> {
        let _ = request;
        None
    }

    /// Influence the block-list decision. `Some(true)` bypasses the block
    /// list, `Some(false)` forces a block, `None` abstains.
    fn blocking(&self, request: &RequestInfo) -> Option<bool> {
        let _ = request;
        None
    }

    /// Handle a query that matched an APP record owned by this app.
    ///
    /// `None` (or an answer without records) asks the pipeline for the default
    /// negative answer: NODATA when the question equals the APP owner (or the
    /// owner is a wildcard), NXDOMAIN otherwise, with the zone SOA. Forwarder
    /// zones fall through to forwarding instead.
    fn app_record(
        &self,
        request: &RequestInfo,
        context: &AppRecordContext<'_>,
    ) -> Option<AppResponse> {
        let _ = (request, context);
        None
    }

    /// Last hook before the response is sent: inspect, modify or drop it.
    fn post_process(&self, request: &RequestInfo, response: &mut AppResponse) -> PostAction {
        let _ = (request, response);
        PostAction::Continue
    }

    /// Observe the completed response.
    fn log_query(&self, request: &RequestInfo, response: &AppResponse) {
        let _ = (request, response);
    }
}

/// Immutable snapshot of the enabled apps, in execution order, plus the APP
/// handler index. The registry swaps whole snapshots so a query always sees
/// one consistent set of apps.
#[derive(Default)]
pub struct AppSnapshot {
    apps: Vec<Arc<dyn DnsApp>>,
    /// `(app name, class path)` -> handler. Built from the apps that declare
    /// an APP class path, first app in preference order wins.
    app_handlers: HashMap<(String, String), Arc<dyn DnsApp>>,
}

impl std::fmt::Debug for AppSnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_list()
            .entries(self.apps.iter().map(|app| app.name()))
            .finish()
    }
}

impl AppSnapshot {
    /// Sort `apps` by preference (ascending), then name, and index the APP
    /// handlers.
    pub fn new(apps: Vec<Arc<dyn DnsApp>>) -> Self {
        let mut apps = apps;
        apps.sort_by(|a, b| {
            a.preference()
                .cmp(&b.preference())
                .then_with(|| a.name().cmp(b.name()))
        });
        let mut app_handlers = HashMap::new();
        for app in &apps {
            for class_path in app.app_class_paths() {
                app_handlers
                    .entry((app.name().to_owned(), class_path.to_owned()))
                    .or_insert_with(|| Arc::clone(app));
            }
        }
        Self { apps, app_handlers }
    }

    /// The enabled apps in execution order.
    pub fn apps(&self) -> &[Arc<dyn DnsApp>] {
        &self.apps
    }

    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }

    pub fn len(&self) -> usize {
        self.apps.len()
    }

    /// Exact `(app name, class path)` handler for an APP record.
    pub fn app_handler(&self, app_name: &str, class_path: &str) -> Option<Arc<dyn DnsApp>> {
        self.app_handlers
            .get(&(app_name.to_owned(), class_path.to_owned()))
            .cloned()
    }
}

/// Description of one app for the management API.
#[derive(Debug, Clone, Default)]
pub struct AppInfo {
    pub name: String,
    pub preference: u32,
    pub class_path: Option<String>,
    /// Every APP class path this app handles (first is `class_path`).
    pub class_paths: Vec<String>,
    pub description: Option<String>,
    pub version: Option<String>,
    /// Installation folder of a dynamically loaded app.
    pub folder: Option<String>,
    /// Compiled into this build rather than loaded from `apps.folder`.
    pub builtin: bool,
}

impl AppInfo {
    fn from_app(app: &dyn DnsApp) -> Self {
        let class_paths: Vec<String> = app
            .app_class_paths()
            .into_iter()
            .map(str::to_owned)
            .collect();
        Self {
            name: app.name().to_owned(),
            preference: app.preference(),
            class_path: class_paths.first().cloned(),
            class_paths,
            description: app.description().map(str::to_owned),
            version: app.version().map(str::to_owned),
            folder: app.folder().map(str::to_owned),
            builtin: app.builtin(),
        }
    }
}

/// The enabled apps. The contents can be swapped at runtime (app reload) while
/// queries hold a snapshot of the old set.
pub struct AppRegistry {
    current: ArcSwap<AppSnapshot>,
}

impl Default for AppRegistry {
    fn default() -> Self {
        Self {
            current: ArcSwap::from_pointee(AppSnapshot::default()),
        }
    }
}

impl std::fmt::Debug for AppRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.current.load().fmt(formatter)
    }
}

impl AppRegistry {
    /// No apps: every hook is skipped on the hot path.
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn new(apps: Vec<Arc<dyn DnsApp>>) -> Self {
        Self {
            current: ArcSwap::from_pointee(AppSnapshot::new(apps)),
        }
    }

    /// Build the registry described by `[apps]`.
    ///
    /// Unknown names and initialization failures are collected as warnings
    /// (and logged) and the app is skipped: a bad app config must not stop the
    /// server from booting.
    pub fn from_config(config: &AppsConfig, server_domain: &str) -> (Self, Vec<String>) {
        let (apps, warnings) = build_apps(config, server_domain);
        (Self::new(apps), warnings)
    }

    /// The current snapshot. Cheap (one atomic load plus an `Arc` clone); hold
    /// it for the duration of one query so every hook sees the same apps.
    pub fn snapshot(&self) -> Arc<AppSnapshot> {
        self.current.load_full()
    }

    /// Atomically replace every app. Queries already running keep their old
    /// snapshot until they finish.
    pub fn replace(&self, apps: Vec<Arc<dyn DnsApp>>) {
        self.current.store(Arc::new(AppSnapshot::new(apps)));
    }

    pub fn is_empty(&self) -> bool {
        self.snapshot().is_empty()
    }

    pub fn len(&self) -> usize {
        self.snapshot().len()
    }

    /// Find an app by name.
    pub fn find(&self, name: &str) -> Option<Arc<dyn DnsApp>> {
        self.snapshot()
            .apps()
            .iter()
            .find(|app| app.name() == name)
            .cloned()
    }

    /// Exact `(app name, class path)` handler for an APP record.
    pub fn app_handler(&self, app_name: &str, class_path: &str) -> Option<Arc<dyn DnsApp>> {
        self.snapshot().app_handler(app_name, class_path)
    }

    /// Metadata of the enabled apps, in execution order.
    pub fn infos(&self) -> Vec<AppInfo> {
        let snapshot = self.snapshot();
        snapshot
            .apps()
            .iter()
            .map(|app| AppInfo::from_app(app.as_ref()))
            .collect()
    }
}

/// Names of the apps compiled into this build.
pub fn builtin_names() -> &'static [&'static str] {
    &[
        "synthesizer",
        "refuse-list",
        "query-logger",
        "weighted-round-robin",
        "dns-rebinding-protection",
        "nxdomain-override",
        "nx-domain",
        "drop-requests",
    ]
}

/// Build the complete app list described by `[apps]`: the enabled built-ins
/// first, then the dynamically loaded apps installed in `apps.folder`.
///
/// Never fails: every problem is a warning, so a broken app cannot stop the
/// server (or a reload) from working.
pub fn build_apps(config: &AppsConfig, server_domain: &str) -> (Vec<Arc<dyn DnsApp>>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut apps: Vec<Arc<dyn DnsApp>> = Vec::new();
    let mut seen = HashSet::new();
    for name in &config.enabled {
        if !seen.insert(name.as_str()) {
            let warning = format!("app {name:?} is enabled more than once; ignoring the duplicate");
            warn!(%warning, "app skipped");
            warnings.push(warning);
            continue;
        }
        let mut app: Box<dyn DnsApp> = match name.as_str() {
            "synthesizer" => Box::new(SynthesizerApp::default()),
            "refuse-list" => Box::new(RefuseListApp::default()),
            "query-logger" => Box::new(QueryLoggerApp::default()),
            "weighted-round-robin" => Box::new(WeightedRoundRobinApp),
            "dns-rebinding-protection" => Box::new(RebindingProtectionApp::default()),
            "nxdomain-override" => Box::new(NxDomainOverrideApp::default()),
            "nx-domain" => Box::new(NxDomainApp::default()),
            "drop-requests" => Box::new(DropRequestsApp::default()),
            other => {
                let warning = format!(
                    "unknown app {other:?}; built-in apps are {:?}",
                    builtin_names()
                );
                warn!(%warning, "app skipped");
                warnings.push(warning);
                continue;
            }
        };
        app.set_server_domain(server_domain);
        let app_config = config.configs.get(name).map(String::as_str).unwrap_or("");
        if let Err(error) = app.initialize(app_config) {
            let warning = format!("app {name:?} failed to initialize: {error}");
            warn!(%warning, "app skipped");
            warnings.push(warning);
            continue;
        }
        apps.push(Arc::from(app));
    }
    loader::load_dynamic_apps(config, &mut apps, &mut warnings);
    (apps, warnings)
}

// ---- Panic isolation ------------------------------------------------------
//
// App code is third-party by nature: a panic in one hook must not take the
// query task down. The pipeline only calls these wrappers, never the trait
// methods directly. Note that the release profile builds with
// `panic = "abort"`, where a panic aborts the process regardless; the
// isolation is effective in the (unwind) dev/test and default profiles.

pub(crate) fn call_controller(app: &dyn DnsApp, request: &RequestInfo) -> ControllerAction {
    catch_unwind(AssertUnwindSafe(|| app.request_controller(request))).unwrap_or_else(|_| {
        error!(
            app = app.name(),
            "app panicked in request_controller; allowing"
        );
        ControllerAction::Allow
    })
}

pub(crate) fn call_authoritative(app: &dyn DnsApp, request: &RequestInfo) -> Option<AppResponse> {
    catch_unwind(AssertUnwindSafe(|| app.authoritative(request))).unwrap_or_else(|_| {
        error!(app = app.name(), "app panicked in authoritative; ignoring");
        None
    })
}

pub(crate) fn call_app_record(
    app: &dyn DnsApp,
    request: &RequestInfo,
    context: &AppRecordContext<'_>,
) -> Option<AppResponse> {
    catch_unwind(AssertUnwindSafe(|| app.app_record(request, context))).unwrap_or_else(|_| {
        error!(app = app.name(), "app panicked in app_record; ignoring");
        None
    })
}

pub(crate) fn call_blocking(app: &dyn DnsApp, request: &RequestInfo) -> Option<bool> {
    catch_unwind(AssertUnwindSafe(|| app.blocking(request))).unwrap_or_else(|_| {
        error!(app = app.name(), "app panicked in blocking; abstaining");
        None
    })
}

pub(crate) fn call_post_process(
    app: &dyn DnsApp,
    request: &RequestInfo,
    response: &mut AppResponse,
) -> PostAction {
    catch_unwind(AssertUnwindSafe(|| app.post_process(request, response))).unwrap_or_else(|_| {
        error!(app = app.name(), "app panicked in post_process; continuing");
        PostAction::Continue
    })
}

pub(crate) fn call_log_query(app: &dyn DnsApp, request: &RequestInfo, response: &AppResponse) {
    if catch_unwind(AssertUnwindSafe(|| app.log_query(request, response))).is_err() {
        error!(app = app.name(), "app panicked in log_query; ignoring");
    }
}

// ---- Built-in apps --------------------------------------------------------

fn default_app_ttl() -> u32 {
    60
}

/// Parse a configuration value into an absolute DNS name.
fn parse_fqdn(value: &str) -> Result<Name, String> {
    let value = value.trim();
    if value.is_empty() {
        return Err("name must not be empty".into());
    }
    let absolute = if value.ends_with('.') {
        value.to_owned()
    } else {
        format!("{value}.")
    };
    Name::from_ascii(&absolute).map_err(|error| format!("invalid DNS name {value:?}: {error}"))
}

#[derive(Debug, Deserialize)]
struct SynthesizerConfig {
    suffix: String,
    #[serde(default)]
    a: Option<String>,
    #[serde(default)]
    aaaa: Option<String>,
    #[serde(default = "default_app_ttl")]
    ttl: u32,
}

/// `synthesizer`: answers A/AAAA for a name suffix with a fixed address.
///
/// Configuration: `{"suffix":"synth.example.com","a":"192.0.2.1",
/// "aaaa":"2001:db8::1","ttl":60}`. The suffix itself and every name below it
/// match; other record types get an authoritative empty NOERROR (NODATA).
/// Unlike a real authoritative zone there is no SOA on the NODATA answer
/// (documented deviation: negative caching is the client's problem).
#[derive(Debug, Default)]
pub struct SynthesizerApp {
    suffix: Option<Name>,
    a: Option<Ipv4Addr>,
    aaaa: Option<Ipv6Addr>,
    ttl: u32,
}

impl DnsApp for SynthesizerApp {
    fn name(&self) -> &'static str {
        "synthesizer"
    }

    fn builtin(&self) -> bool {
        true
    }

    fn initialize(&mut self, config: &str) -> Result<(), String> {
        let parsed: SynthesizerConfig = serde_json::from_str(config)
            .map_err(|error| format!("invalid synthesizer config: {error}"))?;
        let suffix = parse_fqdn(&parsed.suffix)?;
        let a = parsed
            .a
            .as_deref()
            .map(|value| {
                value
                    .trim()
                    .parse()
                    .map_err(|error| format!("invalid A address {value:?}: {error}"))
            })
            .transpose()?;
        let aaaa = parsed
            .aaaa
            .as_deref()
            .map(|value| {
                value
                    .trim()
                    .parse()
                    .map_err(|error| format!("invalid AAAA address {value:?}: {error}"))
            })
            .transpose()?;
        self.suffix = Some(suffix);
        self.a = a;
        self.aaaa = aaaa;
        self.ttl = parsed.ttl;
        Ok(())
    }

    fn authoritative(&self, request: &RequestInfo) -> Option<AppResponse> {
        let suffix = self.suffix.as_ref()?;
        if !request.name.is_subdomain_of(suffix) {
            return None;
        }
        let mut answers = Vec::new();
        match request.qtype {
            RecordType::A => {
                if let Some(address) = self.a {
                    answers.push(rr::a(request.name.clone(), self.ttl, address));
                }
            }
            RecordType::AAAA => {
                if let Some(address) = self.aaaa {
                    answers.push(rr::aaaa(request.name.clone(), self.ttl, address));
                }
            }
            _ => {}
        }
        Some(AppResponse {
            rcode: ResponseCode::NoError,
            authoritative: true,
            answers,
            authorities: Vec::new(),
            additionals: Vec::new(),
        })
    }
}

#[derive(Debug, Deserialize)]
struct RefuseListConfig {
    names: Vec<String>,
}

/// `refuse-list`: refuses queries for configured names and their subdomains.
///
/// Configuration: `{"names":["blocked.example.com"]}`.
#[derive(Debug, Default)]
pub struct RefuseListApp {
    names: Vec<Name>,
}

impl DnsApp for RefuseListApp {
    fn name(&self) -> &'static str {
        "refuse-list"
    }

    fn builtin(&self) -> bool {
        true
    }

    fn initialize(&mut self, config: &str) -> Result<(), String> {
        let parsed: RefuseListConfig = serde_json::from_str(config)
            .map_err(|error| format!("invalid refuse-list config: {error}"))?;
        self.names = parsed
            .names
            .iter()
            .map(|name| parse_fqdn(name))
            .collect::<Result<_, _>>()?;
        Ok(())
    }

    fn request_controller(&self, request: &RequestInfo) -> ControllerAction {
        if self
            .names
            .iter()
            .any(|name| request.name.is_subdomain_of(name))
        {
            ControllerAction::Refuse
        } else {
            ControllerAction::Allow
        }
    }
}

#[derive(Debug, Deserialize)]
struct QueryLoggerConfig {
    path: String,
}

/// `query-logger`: appends one line per completed query to a file.
///
/// Configuration: `{"path":"queries.log"}`. Line format:
/// `{unix} {peer} {name} {qtype} {rcode}`. The file is opened and appended
/// synchronously on the query path - acceptable for a low-volume builtin,
/// but a future loader should hand this to a background task. I/O errors are
/// ignored (logged at debug level).
#[derive(Debug, Default)]
pub struct QueryLoggerApp {
    path: Option<PathBuf>,
}

impl DnsApp for QueryLoggerApp {
    fn name(&self) -> &'static str {
        "query-logger"
    }

    fn builtin(&self) -> bool {
        true
    }

    fn initialize(&mut self, config: &str) -> Result<(), String> {
        let parsed: QueryLoggerConfig = serde_json::from_str(config)
            .map_err(|error| format!("invalid query-logger config: {error}"))?;
        let path = parsed.path.trim();
        if path.is_empty() {
            return Err("query-logger path must not be empty".into());
        }
        self.path = Some(PathBuf::from(path));
        Ok(())
    }

    fn log_query(&self, request: &RequestInfo, response: &AppResponse) {
        let Some(path) = &self.path else {
            return;
        };
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let line = format!(
            "{unix} {} {} {} {:?}\n",
            request.peer, request.name, request.qtype, response.rcode
        );
        let written = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut file| file.write_all(line.as_bytes()));
        if let Err(error) = written {
            debug!(%error, path = %path.display(), "query-logger write failed");
        }
    }
}

/// `Weighted Round Robin` builtin: weighted-random A/AAAA/CNAME answers
/// from APP records (port of upstream's WeightedRoundRobinApp; enable with
/// `[apps] enabled = ["weighted-round-robin"]`).
///
/// The Address handler (`WeightedRoundRobin.Address`) reads
/// `{"ipv4Addresses":[{"address":"1.1.1.1","weight":5,"enabled":true}],"ipv6Addresses":[...]}`;
/// the CNAME handler (`WeightedRoundRobin.CNAME`) reads
/// `{"cnames":[{"domain":"example.com","weight":5,"enabled":true}]}`.
/// Selection mirrors upstream's weighted 1..100 ranges. Deviations: at the
/// zone apex upstream answers its proprietary ANAME type, which this server
/// does not implement, so CNAME is answered there too; malformed entries
/// (bad address/domain, missing or non-positive weight, non-boolean
/// `enabled`) are skipped instead of failing the whole handler.
#[derive(Debug, Default)]
pub struct WeightedRoundRobinApp;

fn wrr_enabled(entry: &serde_json::Map<String, serde_json::Value>) -> bool {
    match entry.get("enabled") {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::Bool(enabled)) => *enabled,
        Some(_) => false,
    }
}

fn wrr_weight(entry: &serde_json::Map<String, serde_json::Value>) -> Option<i64> {
    let weight = entry.get("weight")?.as_i64()?;
    (weight >= 1).then_some(weight)
}

/// Upstream's selection: a uniform 1..=100 draw walks cumulative
/// `weight * 100 / total` ranges (integer division), with the last entry
/// extended to 100.
fn wrr_pick(weights: &[i64], selection: i64) -> Option<usize> {
    let total: i64 = weights.iter().sum();
    if total <= 0 || !(1..=100).contains(&selection) {
        return None;
    }
    let mut range_to: i64 = 0;
    for (index, weight) in weights.iter().enumerate() {
        let range_from = range_to + 1;
        if index == weights.len() - 1 {
            range_to = 100;
        } else {
            range_to += weight * 100 / total;
        }
        if (range_from..=range_to).contains(&selection) {
            return Some(index);
        }
    }
    None
}

fn wrr_addresses(data: &str, property: &str, ipv6: bool) -> Vec<(IpAddr, i64)> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(data) else {
        return Vec::new();
    };
    let Some(entries) = value.get(property).and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        if !wrr_enabled(entry) {
            continue;
        }
        let Some(address) = entry
            .get("address")
            .and_then(serde_json::Value::as_str)
            .and_then(|text| text.trim().parse::<IpAddr>().ok())
        else {
            continue;
        };
        if address.is_ipv6() != ipv6 {
            continue;
        }
        let Some(weight) = wrr_weight(entry) else {
            continue;
        };
        out.push((address, weight));
    }
    out
}

fn wrr_cnames(data: &str) -> Vec<(Name, i64)> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(data) else {
        return Vec::new();
    };
    let Some(entries) = value.get("cnames").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        if !wrr_enabled(entry) {
            continue;
        }
        let Some(domain) = entry
            .get("domain")
            .and_then(serde_json::Value::as_str)
            .and_then(|text| parse_fqdn(text).ok())
        else {
            continue;
        };
        let Some(weight) = wrr_weight(entry) else {
            continue;
        };
        out.push((domain, weight));
    }
    out
}

impl DnsApp for WeightedRoundRobinApp {
    fn name(&self) -> &'static str {
        "Weighted Round Robin"
    }

    fn builtin(&self) -> bool {
        true
    }

    fn app_class_path(&self) -> Option<&str> {
        Some("WeightedRoundRobin.Address")
    }

    fn app_class_paths(&self) -> Vec<&str> {
        vec!["WeightedRoundRobin.Address", "WeightedRoundRobin.CNAME"]
    }

    fn description(&self) -> Option<&str> {
        Some("Returns A, AAAA and CNAME records using weighted round-robin load balancing.")
    }

    fn version(&self) -> Option<&str> {
        Some("5.0")
    }

    fn app_record(
        &self,
        request: &RequestInfo,
        context: &AppRecordContext<'_>,
    ) -> Option<AppResponse> {
        let wildcard = context.owner.to_string().starts_with('*');
        if request.name.canonical() != context.owner.canonical() && !wildcard {
            return None;
        }
        let ttl = context.ttl;
        let answer = match context.data.class_path() {
            "WeightedRoundRobin.Address" => {
                let (property, ipv6) = match request.qtype {
                    RecordType::A => ("ipv4Addresses", false),
                    RecordType::AAAA => ("ipv6Addresses", true),
                    _ => return None,
                };
                let entries = wrr_addresses(context.data.data(), property, ipv6);
                if entries.is_empty() {
                    return None;
                }
                let weights: Vec<i64> = entries.iter().map(|entry| entry.1).collect();
                let index = wrr_pick(&weights, rand::random_range(1..=100))?;
                match entries[index].0 {
                    IpAddr::V4(address) => rr::a(request.name.clone(), ttl, address),
                    IpAddr::V6(address) => rr::aaaa(request.name.clone(), ttl, address),
                }
            }
            "WeightedRoundRobin.CNAME" => {
                // Upstream answers regardless of qtype; keep that.
                let entries = wrr_cnames(context.data.data());
                if entries.is_empty() {
                    return None;
                }
                let weights: Vec<i64> = entries.iter().map(|entry| entry.1).collect();
                let index = wrr_pick(&weights, rand::random_range(1..=100))?;
                rr::cname(request.name.clone(), ttl, entries[index].0.clone())
            }
            _ => return None,
        };
        Some(AppResponse {
            rcode: ResponseCode::NoError,
            authoritative: true,
            answers: vec![answer],
            authorities: Vec::new(),
            additionals: Vec::new(),
        })
    }
}

/// Upstream `dnsApp.config` defaults for DNS rebinding protection.
const REBINDING_DEFAULT_NETWORKS: &[&str] = &[
    "10.0.0.0/8",
    "127.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RebindingConfig {
    #[serde(default = "default_true")]
    enable_protection: bool,
    #[serde(default)]
    bypass_networks: Vec<String>,
    #[serde(default = "default_private_networks")]
    private_networks: Vec<String>,
    #[serde(default = "default_private_domains")]
    private_domains: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_private_networks() -> Vec<String> {
    REBINDING_DEFAULT_NETWORKS
        .iter()
        .map(|network| (*network).to_owned())
        .collect()
}

fn default_private_domains() -> Vec<String> {
    vec!["home.arpa".to_owned()]
}

fn parse_networks(texts: &[String]) -> Result<Vec<IpNet>, String> {
    texts
        .iter()
        .map(|text| {
            let text = text.trim();
            match text.parse::<IpNet>() {
                Ok(network) => Ok(network),
                Err(_) => text
                    .parse::<IpAddr>()
                    .map(IpNet::from)
                    .map_err(|error| format!("invalid network {text:?}: {error}")),
            }
        })
        .collect()
}

fn network_contains(networks: &[IpNet], address: IpAddr) -> bool {
    networks
        .iter()
        .any(|network| match (network.addr(), address) {
            (IpAddr::V4(net_addr), IpAddr::V4(addr)) => {
                Ipv4Net::new(net_addr, network.prefix_len()).is_ok_and(|net| net.contains(&addr))
            }
            (IpAddr::V6(net_addr), IpAddr::V6(addr)) => {
                Ipv6Net::new(net_addr, network.prefix_len()).is_ok_and(|net| net.contains(&addr))
            }
            _ => false,
        })
}

/// `DNS Rebinding Protection` builtin: strips private-network A/AAAA
/// answers from non-authoritative responses unless the owner is under a
/// configured private domain or the client is on a bypass network (port of
/// upstream's DnsRebindingProtectionApp; enable with
/// `[apps] enabled = ["dns-rebinding-protection"]`).
///
/// Configuration (JSON): `enableProtection` (default true),
/// `privateNetworks` (default: the upstream `dnsApp.config` list),
/// `privateDomains` (default `["home.arpa"]`), `bypassNetworks` (default
/// none). An empty configuration uses those defaults. Deviation: blocked
/// responses are not distinguishable in the modelled response, so the
/// upstream blocked-response exemption cannot be honoured; block-list
/// address-mode answers in a private range would be stripped too.
#[derive(Debug, Default)]
pub struct RebindingProtectionApp {
    enable: bool,
    private_networks: Vec<IpNet>,
    private_domains: HashSet<String>,
    bypass_networks: Vec<IpNet>,
}

impl RebindingProtectionApp {
    fn is_private_domain(&self, name: &Name) -> bool {
        let full = name.to_string();
        let mut domain = full.trim_end_matches('.').to_ascii_lowercase();
        loop {
            if self.private_domains.contains(domain.as_str()) {
                return true;
            }
            match domain.find('.') {
                Some(index) => domain.drain(..=index),
                None => return false,
            };
        }
    }

    fn is_rebinding_attempt(&self, record: &Record) -> bool {
        let address = match &record.data {
            RData::A(address) => IpAddr::V4(address.0),
            RData::AAAA(address) => IpAddr::V6(address.0),
            _ => return false,
        };
        !self.is_private_domain(&record.name) && network_contains(&self.private_networks, address)
    }
}

impl DnsApp for RebindingProtectionApp {
    fn name(&self) -> &'static str {
        "DNS Rebinding Protection"
    }

    fn builtin(&self) -> bool {
        true
    }

    fn description(&self) -> Option<&str> {
        Some("Protects from DNS rebinding attacks using configured private domains and networks.")
    }

    fn initialize(&mut self, config: &str) -> Result<(), String> {
        let parsed: RebindingConfig = if config.trim().is_empty() {
            RebindingConfig {
                enable_protection: true,
                bypass_networks: Vec::new(),
                private_networks: default_private_networks(),
                private_domains: default_private_domains(),
            }
        } else {
            serde_json::from_str(config)
                .map_err(|error| format!("invalid dns-rebinding-protection config: {error}"))?
        };
        self.enable = parsed.enable_protection;
        self.private_networks = parse_networks(&parsed.private_networks)?;
        self.bypass_networks = parse_networks(&parsed.bypass_networks)?;
        self.private_domains = parsed
            .private_domains
            .into_iter()
            .map(|domain| domain.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|domain| !domain.is_empty())
            .collect();
        Ok(())
    }

    fn post_process(&self, request: &RequestInfo, response: &mut AppResponse) -> PostAction {
        // Do not filter authoritative responses: rebinding there is
        // intentional (the zone is hosted locally).
        if !self.enable || response.authoritative {
            return PostAction::Continue;
        }
        if network_contains(&self.bypass_networks, request.peer) {
            return PostAction::Continue;
        }
        response
            .answers
            .retain(|record| !self.is_rebinding_attempt(record));
        PostAction::Continue
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NxDomainOverrideConfig {
    #[serde(default = "default_true")]
    enable_override: bool,
    #[serde(default = "default_override_ttl")]
    default_ttl: u32,
    #[serde(default)]
    domain_set_map: std::collections::HashMap<String, Vec<String>>,
    #[serde(default)]
    sets: Vec<NxDomainSet>,
}

fn default_override_ttl() -> u32 {
    300
}

#[derive(Debug, Deserialize)]
struct NxDomainSet {
    name: String,
    #[serde(default)]
    addresses: Vec<String>,
}

/// `NX Domain Override` builtin: answers NXDOMAIN responses with configured
/// A/AAAA addresses (port of upstream's NxDomainOverrideApp; enable with
/// `[apps] enabled = ["nxdomain-override"]`).
///
/// Configuration (JSON): `enableOverride` (default true), `defaultTtl`
/// (default 300), `domainSetMap` (`{"example.com":["set1"],"*":["set2"]}`),
/// `sets` (`[{"name":"set1","addresses":["192.168.10.1"]}]`). Mapping walks
/// the qname, each `*.parent`, each parent, and finally `*`. Non-A/AAAA
/// NXDOMAIN answers become NOERROR with their sections kept; A/AAAA
/// overrides append the set addresses (owner: the CNAME target when the
/// NXDOMAIN answer carries a CNAME, else the qname) and drop the
/// authority/additional sections, like upstream. DNSSEC-requesting queries
/// (DO) and non-query opcodes are never overridden.
#[derive(Debug, Default)]
pub struct NxDomainOverrideApp {
    enable: bool,
    default_ttl: u32,
    domain_set_map: HashMap<String, Vec<String>>,
    sets: HashMap<String, Vec<IpAddr>>,
}

impl NxDomainOverrideApp {
    fn mapped_sets(&self, domain: &Name) -> Option<&Vec<String>> {
        let full = domain.to_string();
        let mut current = full.trim_end_matches('.').to_ascii_lowercase();
        loop {
            if let Some(sets) = self.domain_set_map.get(current.as_str()) {
                return Some(sets);
            }
            match current.find('.') {
                None => return self.domain_set_map.get("*"),
                Some(index) => {
                    let parent = &current[index + 1..];
                    let wildcard = format!("*.{parent}");
                    if let Some(sets) = self.domain_set_map.get(wildcard.as_str()) {
                        return Some(sets);
                    }
                    current = parent.to_owned();
                }
            }
        }
    }
}

impl DnsApp for NxDomainOverrideApp {
    fn name(&self) -> &'static str {
        "NX Domain Override"
    }

    fn builtin(&self) -> bool {
        true
    }

    fn description(&self) -> Option<&str> {
        Some(
            "Overrides NX Domain response with custom A/AAAA record response for configured domain names.",
        )
    }

    fn initialize(&mut self, config: &str) -> Result<(), String> {
        let parsed: NxDomainOverrideConfig = serde_json::from_str(config)
            .map_err(|error| format!("invalid nxdomain-override config: {error}"))?;
        self.enable = parsed.enable_override;
        self.default_ttl = parsed.default_ttl;
        self.domain_set_map = parsed
            .domain_set_map
            .into_iter()
            .map(|(domain, sets)| {
                (
                    domain.trim().trim_end_matches('.').to_ascii_lowercase(),
                    sets,
                )
            })
            .collect();
        self.sets = HashMap::new();
        for set in parsed.sets {
            let mut addresses = Vec::with_capacity(set.addresses.len());
            for text in &set.addresses {
                let address: IpAddr = text.trim().parse().map_err(|error| {
                    format!("invalid address {text:?} in set {:?}: {error}", set.name)
                })?;
                addresses.push(address);
            }
            self.sets.insert(set.name, addresses);
        }
        Ok(())
    }

    fn post_process(&self, request: &RequestInfo, response: &mut AppResponse) -> PostAction {
        if !self.enable
            || request.dnssec_ok
            || request.opcode != OpCode::Query
            || response.rcode != ResponseCode::NXDomain
        {
            return PostAction::Continue;
        }
        if !matches!(request.qtype, RecordType::A | RecordType::AAAA) {
            // NO DATA conversion: sections are kept, only the rcode changes.
            response.rcode = ResponseCode::NoError;
            return PostAction::Continue;
        }
        let mut nx_domain = request.name.clone();
        for record in &response.answers {
            if let RData::CNAME(target) = &record.data {
                nx_domain = target.0.clone();
            }
        }
        let Some(set_names) = self.mapped_sets(&nx_domain) else {
            return PostAction::Continue;
        };
        let want_ipv6 = request.qtype == RecordType::AAAA;
        let mut additions = Vec::new();
        for set_name in set_names.clone() {
            if let Some(addresses) = self.sets.get(&set_name) {
                for address in addresses {
                    match (*address, want_ipv6) {
                        (IpAddr::V4(ip), false) => {
                            additions.push(rr::a(nx_domain.clone(), self.default_ttl, ip))
                        }
                        (IpAddr::V6(ip), true) => {
                            additions.push(rr::aaaa(nx_domain.clone(), self.default_ttl, ip))
                        }
                        _ => {}
                    }
                }
            }
        }
        response.answers.extend(additions);
        response.authorities.clear();
        response.additionals.clear();
        response.rcode = ResponseCode::NoError;
        PostAction::Continue
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NxDomainConfig {
    #[serde(default = "default_app_preference")]
    app_preference: u32,
    enable_blocking: bool,
    allow_txt_blocking_report: bool,
    #[serde(default)]
    blocked: Vec<String>,
}

fn default_app_preference() -> u32 {
    20
}

/// `NX Domain` builtin: blocks configured domains and their subdomains with
/// NXDOMAIN (port of upstream's NxDomainApp; enable with
/// `[apps] enabled = ["nx-domain"]`).
///
/// Configuration (JSON): `appPreference` (default 20), `enableBlocking` and
/// `allowTxtBlockingReport` (required), `blocked` (domain list). Blocked
/// names get NXDOMAIN with a synthesized SOA (serial 1, refresh 14400,
/// retry 3600, expire 604800, minimum 60, TTL 60) owned by the blocked
/// domain's parent; with the TXT report allowed, TXT queries instead get
/// `source=nx-domain-app; domain=<blocked domain>`. Deviations: the EDE
/// (Extended DNS Error) option cannot be expressed in the modelled app
/// response and is omitted; local zones are consulted before this app in
/// the pipeline, so a blocked name inside a local zone resolves normally.
#[derive(Debug, Default)]
pub struct NxDomainApp {
    preference_value: u32,
    enable: bool,
    allow_txt: bool,
    blocked: HashSet<String>,
    server_domain: Option<Name>,
}

impl NxDomainApp {
    fn blocked_match(&self, name: &Name) -> Option<String> {
        let full = name.to_string();
        let mut domain = full.trim_end_matches('.').to_ascii_lowercase();
        loop {
            if self.blocked.contains(domain.as_str()) {
                return Some(domain);
            }
            let index = domain.find('.')?;
            domain.drain(..=index);
        }
    }

    fn synthetic_soa(&self, parent: &str) -> Option<Record> {
        let owner = if parent.is_empty() {
            Name::from_ascii(".").ok()?
        } else {
            parse_fqdn(parent).ok()?
        };
        let mname = self.server_domain.clone().unwrap_or_else(|| owner.clone());
        let rname_text = if mname.to_string() == "." {
            "hostmaster.".to_owned()
        } else {
            format!("hostmaster.{mname}")
        };
        let rname = parse_fqdn(&rname_text).ok()?;
        Some(rr::soa(
            owner.clone(),
            60,
            mname,
            rname,
            1,
            14400,
            3600,
            604_800,
            60,
        ))
    }
}

impl DnsApp for NxDomainApp {
    fn name(&self) -> &'static str {
        "NX Domain"
    }

    fn builtin(&self) -> bool {
        true
    }

    fn preference(&self) -> u32 {
        self.preference_value
    }

    fn description(&self) -> Option<&str> {
        Some("Blocks configured domain names with a NX Domain response.")
    }

    fn set_server_domain(&mut self, domain: &str) {
        self.server_domain = parse_fqdn(domain).ok();
    }

    fn initialize(&mut self, config: &str) -> Result<(), String> {
        let parsed: NxDomainConfig = serde_json::from_str(config)
            .map_err(|error| format!("invalid nx-domain config: {error}"))?;
        if parsed.app_preference > u32::from(u8::MAX) {
            return Err(format!(
                "appPreference must be at most 255, got {}",
                parsed.app_preference
            ));
        }
        self.preference_value = parsed.app_preference;
        self.enable = parsed.enable_blocking;
        self.allow_txt = parsed.allow_txt_blocking_report;
        self.blocked = parsed
            .blocked
            .into_iter()
            .map(|domain| domain.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|domain| !domain.is_empty())
            .collect();
        Ok(())
    }

    fn authoritative(&self, request: &RequestInfo) -> Option<AppResponse> {
        if !self.enable {
            return None;
        }
        let blocked_domain = self.blocked_match(&request.name)?;
        if self.allow_txt && request.qtype == RecordType::TXT {
            let text = format!("source=nx-domain-app; domain={blocked_domain}");
            return Some(AppResponse {
                rcode: ResponseCode::NoError,
                authoritative: false,
                answers: vec![rr::txt(request.name.clone(), 60, text)],
                authorities: Vec::new(),
                additionals: Vec::new(),
            });
        }
        let parent = match blocked_domain.find('.') {
            Some(index) => &blocked_domain[index + 1..],
            None => "",
        };
        let soa = self.synthetic_soa(parent)?;
        Some(AppResponse {
            rcode: ResponseCode::NXDomain,
            authoritative: false,
            answers: Vec::new(),
            authorities: vec![soa],
            additionals: Vec::new(),
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DropRequestsConfig {
    enable_blocking: bool,
    #[serde(default)]
    drop_malformed_requests: bool,
    #[serde(default)]
    allowed_networks: Vec<String>,
    #[serde(default)]
    blocked_networks: Vec<String>,
    #[serde(default)]
    allowed_local_end_points: Vec<String>,
    #[serde(default)]
    blocked_questions: Vec<BlockedQuestionConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlockedQuestionConfig {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    block_zone: bool,
    #[serde(default, rename = "type")]
    record_type: Option<String>,
}

#[derive(Debug, Clone)]
struct BlockedQuestion {
    /// Normalized lower-case name without trailing dot, when configured.
    name: Option<String>,
    block_zone: bool,
    qtype: Option<RecordType>,
}

impl BlockedQuestion {
    fn matches(&self, name: &Name, qtype: RecordType) -> bool {
        let full = name.to_string();
        let qname = full.trim_end_matches('.').to_ascii_lowercase();
        if let Some(blocked) = &self.name {
            if self.block_zone {
                if !blocked.is_empty()
                    && qname != *blocked
                    && !qname.ends_with(&format!(".{blocked}"))
                {
                    return false;
                }
            } else if qname != *blocked {
                return false;
            }
        }
        self.qtype.is_none_or(|wanted| wanted == qtype)
    }
}

fn validate_local_endpoint(text: &str) -> Result<(), String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("allowedLocalEndPoints entry must not be empty".into());
    }
    let host: &str = if let Some(rest) = text.strip_prefix('[') {
        let (host, port) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid local endpoint {text:?}"))?;
        if !port.is_empty() {
            let port = port
                .strip_prefix(':')
                .ok_or_else(|| format!("invalid local endpoint {text:?}"))?;
            port.parse::<u16>()
                .map_err(|_| format!("invalid port in local endpoint {text:?}"))?;
        }
        host
    } else if text.parse::<IpAddr>().is_ok() {
        text
    } else if let Some((host, port)) = text.rsplit_once(':') {
        port.parse::<u16>()
            .map_err(|_| format!("invalid port in local endpoint {text:?}"))?;
        host
    } else {
        text
    };
    if host.is_empty() {
        return Err(format!("invalid local endpoint {text:?}"));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("invalid local endpoint {text:?}"));
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
        {
            return Err(format!("invalid local endpoint {text:?}"));
        }
    }
    Ok(())
}

/// `Drop Requests` builtin: silently drops queries from blocked networks or
/// matching the configured blocked questions (port of upstream's
/// DropRequestsApp; enable with `[apps] enabled = ["drop-requests"]`).
///
/// Configuration (JSON): `enableBlocking` (required), `allowedNetworks`
/// (always allowed, checked before blocks), `blockedNetworks`,
/// `blockedQuestions` (entries with optional `name`, `blockZone` and
/// `type`), plus `dropMalformedRequests` and `allowedLocalEndPoints`, which
/// are accepted for config compatibility. Deviations: malformed packets
/// never reach app hooks (they are dropped or answered FORMERR by the
/// pipeline) so `dropMalformedRequests` has no effect, and the request
/// carries no local-endpoint metadata, so a non-empty
/// `allowedLocalEndPoints` fails closed: after the allowed and blocked
/// network checks, requests are dropped silently.
#[derive(Debug, Default)]
pub struct DropRequestsApp {
    enable: bool,
    allowed_networks: Vec<IpNet>,
    blocked_networks: Vec<IpNet>,
    has_allowed_local_endpoints: bool,
    blocked_questions: Vec<BlockedQuestion>,
}

impl DnsApp for DropRequestsApp {
    fn name(&self) -> &'static str {
        "Drop Requests"
    }

    fn builtin(&self) -> bool {
        true
    }

    fn description(&self) -> Option<&str> {
        Some(
            "Drops incoming DNS requests that match list of blocked networks or blocked questions.",
        )
    }

    fn version(&self) -> Option<&str> {
        Some("8.1")
    }

    fn initialize(&mut self, config: &str) -> Result<(), String> {
        let parsed: DropRequestsConfig = serde_json::from_str(config)
            .map_err(|error| format!("invalid drop-requests config: {error}"))?;
        if parsed.drop_malformed_requests {
            debug!(
                "drop-requests: dropMalformedRequests cannot be enforced in the app hook; \
                 malformed packets are handled before app hooks"
            );
        }
        self.enable = parsed.enable_blocking;
        self.allowed_networks = parse_networks(&parsed.allowed_networks)?;
        self.blocked_networks = parse_networks(&parsed.blocked_networks)?;
        for endpoint in &parsed.allowed_local_end_points {
            validate_local_endpoint(endpoint)?;
        }
        self.has_allowed_local_endpoints = !parsed.allowed_local_end_points.is_empty();
        let mut blocked_questions = Vec::with_capacity(parsed.blocked_questions.len());
        for entry in parsed.blocked_questions {
            let qtype = match entry
                .record_type
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                Some(value) => Some(
                    value
                        .to_ascii_uppercase()
                        .parse::<RecordType>()
                        .map_err(|_| format!("DNS record type is not supported: {value}"))?,
                ),
                None => None,
            };
            let name = entry
                .name
                .map(|value| value.trim().trim_end_matches('.').to_ascii_lowercase());
            blocked_questions.push(BlockedQuestion {
                name,
                block_zone: entry.block_zone,
                qtype,
            });
        }
        self.blocked_questions = blocked_questions;
        Ok(())
    }

    fn request_controller(&self, request: &RequestInfo) -> ControllerAction {
        if !self.enable {
            return ControllerAction::Allow;
        }
        if network_contains(&self.allowed_networks, request.peer) {
            return ControllerAction::Allow;
        }
        if network_contains(&self.blocked_networks, request.peer) {
            return ControllerAction::DropSilently;
        }
        if self.has_allowed_local_endpoints {
            return ControllerAction::DropSilently;
        }
        if self
            .blocked_questions
            .iter()
            .any(|question| question.matches(&request.name, request.qtype))
        {
            return ControllerAction::DropSilently;
        }
        ControllerAction::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tdns_proto::dns::Query;

    #[derive(Debug)]
    struct TestApp {
        name: &'static str,
        preference: u32,
    }

    impl DnsApp for TestApp {
        fn name(&self) -> &'static str {
            self.name
        }

        fn preference(&self) -> u32 {
            self.preference
        }
    }

    #[derive(Debug)]
    struct PanicApp;

    impl DnsApp for PanicApp {
        fn name(&self) -> &'static str {
            "panic"
        }

        fn request_controller(&self, _request: &RequestInfo) -> ControllerAction {
            panic!("controller panic");
        }

        fn authoritative(&self, _request: &RequestInfo) -> Option<AppResponse> {
            panic!("authoritative panic");
        }
    }

    #[test]
    fn wrr_pick_matches_upstream_weighted_ranges() {
        // Template weights 5 and 3: total 8, first range 1..=62, last 63..=100.
        assert_eq!(wrr_pick(&[5, 3], 1), Some(0));
        assert_eq!(wrr_pick(&[5, 3], 62), Some(0));
        assert_eq!(wrr_pick(&[5, 3], 63), Some(1));
        assert_eq!(wrr_pick(&[5, 3], 100), Some(1));
        // Equal weights split at 50.
        assert_eq!(wrr_pick(&[1, 1], 50), Some(0));
        assert_eq!(wrr_pick(&[1, 1], 51), Some(1));
        // A single entry always wins; empty/zero totals never do.
        assert_eq!(wrr_pick(&[7], 100), Some(0));
        assert_eq!(wrr_pick(&[], 1), None);
        assert_eq!(wrr_pick(&[0], 1), None);
        assert_eq!(wrr_pick(&[1], 0), None);
        assert_eq!(wrr_pick(&[1], 101), None);
    }

    #[test]
    fn wrr_parsing_skips_disabled_and_malformed_entries() {
        let data = r#"{"ipv4Addresses":[
            {"address":"192.0.2.1","weight":5,"enabled":false},
            {"address":"bogus","weight":5},
            {"address":"192.0.2.3"},
            {"address":"192.0.2.4","weight":0},
            {"address":"192.0.2.5","weight":2},
            {"address":"2001:db8::1","weight":9}
        ]}"#;
        assert_eq!(
            wrr_addresses(data, "ipv4Addresses", false),
            vec![(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)), 2)]
        );
        assert_eq!(
            wrr_addresses(data, "ipv6Addresses", true).len(),
            0,
            "missing property yields no entries"
        );
        assert!(wrr_addresses("junk", "ipv4Addresses", false).is_empty());
    }

    #[test]
    fn rebinding_protection_filters_private_answers_unless_exempt() {
        let mut app = RebindingProtectionApp::default();
        app.initialize("").expect("defaults");
        let info = request_info("rebind.example.com.", RecordType::A);
        let mut response = AppResponse {
            rcode: ResponseCode::NoError,
            authoritative: false,
            answers: vec![
                rr::a(
                    Name::from_ascii("rebind.example.com.").unwrap(),
                    60,
                    Ipv4Addr::new(192, 168, 1, 5),
                ),
                rr::a(
                    Name::from_ascii("rebind.example.com.").unwrap(),
                    60,
                    Ipv4Addr::new(203, 0, 113, 9),
                ),
                rr::txt(
                    Name::from_ascii("rebind.example.com.").unwrap(),
                    60,
                    "kept".to_owned(),
                ),
            ],
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        assert_eq!(app.post_process(&info, &mut response), PostAction::Continue);
        // The private A record is stripped; public A and TXT stay.
        assert_eq!(response.answers.len(), 2);
        assert!(
            matches!(response.answers[0].data, RData::A(ip) if ip.0 == Ipv4Addr::new(203, 0, 113, 9))
        );

        // Private domains keep their private answers (parent-domain walk).
        let mut response = AppResponse {
            rcode: ResponseCode::NoError,
            authoritative: false,
            answers: vec![rr::a(
                Name::from_ascii("host.home.arpa.").unwrap(),
                60,
                Ipv4Addr::new(192, 168, 1, 5),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        app.post_process(&info, &mut response);
        assert_eq!(response.answers.len(), 1);

        // Authoritative responses are never filtered.
        response.authoritative = true;
        response.answers = vec![rr::a(
            Name::from_ascii("rebind.example.com.").unwrap(),
            60,
            Ipv4Addr::new(192, 168, 1, 5),
        )];
        app.post_process(&info, &mut response);
        assert_eq!(response.answers.len(), 1);
    }

    #[test]
    fn rebinding_protection_honours_bypass_networks_and_disable_flag() {
        let mut app = RebindingProtectionApp::default();
        app.initialize(r#"{"bypassNetworks":["198.51.100.0/24"]}"#)
            .expect("config");
        let mut info = request_info("rebind.example.com.", RecordType::A);
        info.peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let mut response = AppResponse {
            rcode: ResponseCode::NoError,
            authoritative: false,
            answers: vec![rr::a(
                Name::from_ascii("rebind.example.com.").unwrap(),
                60,
                Ipv4Addr::new(10, 0, 0, 9),
            )],
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        app.post_process(&info, &mut response);
        assert_eq!(response.answers.len(), 1, "bypass client is exempt");

        let mut disabled = RebindingProtectionApp::default();
        disabled
            .initialize(r#"{"enableProtection":false}"#)
            .expect("config");
        info.peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        disabled.post_process(&info, &mut response);
        assert_eq!(
            response.answers.len(),
            1,
            "disabled protection never filters"
        );
    }

    #[test]
    fn nxdomain_override_maps_sets_and_rewrites_nxdomain() {
        let mut app = NxDomainOverrideApp::default();
        app.initialize(
            r#"{
                "defaultTtl": 120,
                "domainSetMap": {"*": ["all"], "*.example.com": ["wild"], "exact.example.org": ["one"]},
                "sets": [
                    {"name": "all", "addresses": ["192.0.2.1"]},
                    {"name": "wild", "addresses": ["192.0.2.2", "2001:db8::2"]},
                    {"name": "one", "addresses": ["192.0.2.3"]}
                ]
            }"#,
        )
        .expect("config");

        let nx = |_name: &str| AppResponse {
            rcode: ResponseCode::NXDomain,
            authoritative: false,
            answers: Vec::new(),
            authorities: vec![rr::ns(
                Name::from_ascii("example.com.").unwrap(),
                60,
                Name::from_ascii("ns1.example.com.").unwrap(),
            )],
            additionals: Vec::new(),
        };

        // *.example.com wildcard mapping wins over "*".
        let info = request_info("deep.sub.example.com.", RecordType::A);
        let mut response = nx("deep.sub.example.com.");
        app.post_process(&info, &mut response);
        assert_eq!(response.rcode, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert!(
            matches!(response.answers[0].data, RData::A(ip) if ip.0 == Ipv4Addr::new(192, 0, 2, 2))
        );
        assert_eq!(response.answers[0].ttl, 120);
        assert!(response.authorities.is_empty(), "override drops authority");

        // AAAA picks the IPv6 member of the same set.
        let info = request_info("deep.sub.example.com.", RecordType::AAAA);
        let mut response = nx("deep.sub.example.com.");
        app.post_process(&info, &mut response);
        assert_eq!(response.answers.len(), 1);
        assert!(matches!(response.answers[0].data, RData::AAAA(_)));

        // Exact mapping and the "*" fallback.
        let info = request_info("exact.example.org.", RecordType::A);
        let mut response = nx("exact.example.org.");
        app.post_process(&info, &mut response);
        assert!(
            matches!(response.answers[0].data, RData::A(ip) if ip.0 == Ipv4Addr::new(192, 0, 2, 3))
        );
        let info = request_info("other.test.", RecordType::A);
        let mut response = nx("other.test.");
        app.post_process(&info, &mut response);
        assert!(
            matches!(response.answers[0].data, RData::A(ip) if ip.0 == Ipv4Addr::new(192, 0, 2, 1))
        );

        // Non-A qtypes become NOERROR with sections kept.
        let info = request_info("deep.sub.example.com.", RecordType::TXT);
        let mut response = nx("deep.sub.example.com.");
        app.post_process(&info, &mut response);
        assert_eq!(response.rcode, ResponseCode::NoError);
        assert!(response.answers.is_empty());
        assert_eq!(response.authorities.len(), 1);

        // DO set: never overridden.
        let mut info = request_info("deep.sub.example.com.", RecordType::A);
        info.dnssec_ok = true;
        let mut response = nx("deep.sub.example.com.");
        app.post_process(&info, &mut response);
        assert_eq!(response.rcode, ResponseCode::NXDomain);
    }

    #[test]
    fn nx_domain_blocks_configured_names_with_synthetic_soa() {
        let mut app = NxDomainApp::default();
        app.set_server_domain("dns-server");
        app.initialize(
            r#"{"enableBlocking":true,"allowTxtBlockingReport":true,"blocked":["mask.icloud.com","ads.example"]}"#,
        )
        .expect("config");
        assert_eq!(app.preference(), 20);

        // Subdomain of a blocked name: NXDOMAIN with SOA owned by the
        // blocked domain's parent.
        let info = request_info("sub.mask.icloud.com.", RecordType::A);
        let response = app.authoritative(&info).expect("blocked");
        assert_eq!(response.rcode, ResponseCode::NXDomain);
        assert!(!response.authoritative);
        assert_eq!(response.authorities.len(), 1);
        let soa = &response.authorities[0];
        assert_eq!(soa.name.to_string(), "icloud.com.");
        assert_eq!(soa.ttl, 60);
        match &soa.data {
            RData::SOA(soa) => {
                assert_eq!(soa.mname.to_string(), "dns-server.");
                assert_eq!(soa.rname.to_string(), "hostmaster.dns-server.");
                assert_eq!(soa.serial, 1);
                assert_eq!(soa.refresh, 14400);
                assert_eq!(soa.retry, 3600);
                assert_eq!(soa.expire, 604_800);
                assert_eq!(soa.minimum, 60);
            }
            other => panic!("unexpected authority {other:?}"),
        }

        // TXT report names the matched blocked domain.
        let info = request_info("mask.icloud.com.", RecordType::TXT);
        let response = app.authoritative(&info).expect("blocked");
        assert_eq!(response.rcode, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        match &response.answers[0].data {
            RData::TXT(txt) => {
                let text: String = txt
                    .txt_data
                    .iter()
                    .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                    .collect();
                assert_eq!(text, "source=nx-domain-app; domain=mask.icloud.com");
            }
            other => panic!("unexpected answer {other:?}"),
        }

        // Unblocked names abstain; missing required config fails init.
        let info = request_info("open.example.org.", RecordType::A);
        assert!(app.authoritative(&info).is_none());
        let mut bad = NxDomainApp::default();
        assert!(bad.initialize(r#"{"blocked":[]}"#).is_err());
    }

    #[test]
    fn drop_requests_network_rules_follow_upstream_order() {
        let mut app = DropRequestsApp::default();
        app.initialize(
            r#"{
                "enableBlocking": true,
                "allowedNetworks": ["203.0.113.0/24"],
                "blockedNetworks": ["203.0.113.0/24", "198.51.100.0/24"],
                "blockedQuestions": [{"name": "example.com"}]
            }"#,
        )
        .expect("config");

        // Allowed network wins over the overlapping blocked network and the
        // blocked question.
        let mut info = request_info("example.com.", RecordType::A);
        info.peer = "203.0.113.9".parse().unwrap();
        assert_eq!(app.request_controller(&info), ControllerAction::Allow);

        // Blocked network drops even when the question is not blocked.
        let mut info = request_info("open.example.org.", RecordType::A);
        info.peer = "198.51.100.7".parse().unwrap();
        assert_eq!(
            app.request_controller(&info),
            ControllerAction::DropSilently
        );

        // Other networks fall through to the question rules.
        let mut info = request_info("example.com.", RecordType::A);
        info.peer = "192.0.2.1".parse().unwrap();
        assert_eq!(
            app.request_controller(&info),
            ControllerAction::DropSilently
        );
        let mut info = request_info("open.example.org.", RecordType::A);
        info.peer = "192.0.2.1".parse().unwrap();
        assert_eq!(app.request_controller(&info), ControllerAction::Allow);

        // Disabled means allow regardless of the rules.
        let mut disabled = DropRequestsApp::default();
        disabled
            .initialize(r#"{"enableBlocking": false, "blockedNetworks": ["0.0.0.0/0"]}"#)
            .expect("config");
        assert_eq!(disabled.request_controller(&info), ControllerAction::Allow);
    }

    #[test]
    fn drop_requests_question_matching_handles_names_zones_and_types() {
        let mut app = DropRequestsApp::default();
        app.initialize(
            r#"{
                "enableBlocking": true,
                "blockedQuestions": [
                    {"name": "exact.example", "type": "A"},
                    {"name": "zone.example", "blockZone": true},
                    {"name": "", "blockZone": true, "type": "TXT"}
                ]
            }"#,
        )
        .expect("config");

        // Exact name + type.
        assert_eq!(
            app.request_controller(&request_info("exact.example.", RecordType::A)),
            ControllerAction::DropSilently
        );
        assert_eq!(
            app.request_controller(&request_info("exact.example.", RecordType::AAAA)),
            ControllerAction::Allow
        );
        // Exact name does not cover subdomains.
        assert_eq!(
            app.request_controller(&request_info("sub.exact.example.", RecordType::A)),
            ControllerAction::Allow
        );
        // blockZone covers the name (case-insensitive) and subdomains.
        assert_eq!(
            app.request_controller(&request_info("ZONE.example.", RecordType::MX)),
            ControllerAction::DropSilently
        );
        assert_eq!(
            app.request_controller(&request_info("deep.sub.zone.example.", RecordType::A)),
            ControllerAction::DropSilently
        );
        assert_eq!(
            app.request_controller(&request_info("notzone.example.", RecordType::A)),
            ControllerAction::Allow
        );
        // Empty blockZone name + type TXT drops TXT queries for any name only.
        assert_eq!(
            app.request_controller(&request_info("anything.test.", RecordType::TXT)),
            ControllerAction::DropSilently
        );
        assert_eq!(
            app.request_controller(&request_info("anything.test.", RecordType::A)),
            ControllerAction::Allow
        );

        // A type-only entry filters by qtype: ANY matches only ANY queries,
        // and a missing type matches every qtype.
        let mut typed = DropRequestsApp::default();
        typed
            .initialize(
                r#"{
                    "enableBlocking": true,
                    "blockedQuestions": [
                        {"type": "ANY"},
                        {"name": "alltypes.example"}
                    ]
                }"#,
            )
            .expect("config");
        assert_eq!(
            typed.request_controller(&request_info("whatever.test.", RecordType::ANY)),
            ControllerAction::DropSilently
        );
        assert_eq!(
            typed.request_controller(&request_info("whatever.test.", RecordType::A)),
            ControllerAction::Allow
        );
        assert_eq!(
            typed.request_controller(&request_info("alltypes.example.", RecordType::AAAA)),
            ControllerAction::DropSilently
        );
        assert_eq!(
            typed.request_controller(&request_info("alltypes.example.", RecordType::MX)),
            ControllerAction::DropSilently
        );
    }

    #[test]
    fn drop_requests_validation_and_local_endpoint_fail_closed() {
        let mut bad = DropRequestsApp::default();
        assert!(
            bad.initialize(r#"{"blockedQuestions": []}"#).is_err(),
            "enableBlocking is required"
        );
        assert!(
            bad.initialize(r#"{"enableBlocking": true, "blockedQuestions": [{"type": "NOPE"}]}"#)
                .is_err()
        );
        assert!(
            bad.initialize(r#"{"enableBlocking": true, "blockedNetworks": ["not-a-net"]}"#)
                .is_err()
        );
        assert!(
            bad.initialize(r#"{"enableBlocking": true, "allowedLocalEndPoints": ["bad host!"]}"#)
                .is_err()
        );

        let mut app = DropRequestsApp::default();
        app.initialize(
            r#"{
                "enableBlocking": true,
                "allowedNetworks": ["192.0.2.0/24"],
                "allowedLocalEndPoints": ["127.0.0.1:853", "[::1]:443", "dns.example.com", "192.0.2.10"]
            }"#,
        )
        .expect("config");
        // Local endpoint metadata is unavailable: requests outside the
        // allowed networks fail closed.
        let mut info = request_info("example.com.", RecordType::A);
        info.peer = "198.51.100.1".parse().unwrap();
        assert_eq!(
            app.request_controller(&info),
            ControllerAction::DropSilently
        );
        info.peer = "192.0.2.1".parse().unwrap();
        assert_eq!(app.request_controller(&info), ControllerAction::Allow);
    }

    fn request_info(value: &str, qtype: RecordType) -> RequestInfo {
        let mut message = Message::query();
        message.add_query(Query::query(Name::from_ascii(value).unwrap(), qtype));
        let view = RequestView::new(&message).unwrap();
        RequestInfo::from_request(&view, IpAddr::from(Ipv4Addr::LOCALHOST), Transport::Udp)
    }

    fn registry_sorted() -> AppRegistry {
        AppRegistry::new(vec![
            Arc::new(TestApp {
                name: "late",
                preference: 200,
            }),
            Arc::new(TestApp {
                name: "early",
                preference: 50,
            }),
            Arc::new(TestApp {
                name: "zzz",
                preference: 100,
            }),
            Arc::new(TestApp {
                name: "aaa",
                preference: 100,
            }),
        ])
    }

    #[test]
    fn registry_sorts_by_preference_then_name() {
        let registry = registry_sorted();
        let snapshot = registry.snapshot();
        let names: Vec<_> = snapshot.apps().iter().map(|app| app.name()).collect();
        assert_eq!(names, ["early", "aaa", "zzz", "late"]);
        assert_eq!(registry.len(), 4);
        assert!(!registry.is_empty());
        assert!(AppRegistry::empty().is_empty());
    }

    #[test]
    fn from_config_skips_unknown_apps_with_a_warning() {
        let config = AppsConfig {
            enabled: vec!["does-not-exist".into()],
            ..AppsConfig::default()
        };
        let (registry, warnings) = AppRegistry::from_config(&config, "dns-server");
        assert!(registry.is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("does-not-exist"));
    }

    #[test]
    fn from_config_skips_apps_that_fail_to_initialize() {
        let mut config = AppsConfig {
            enabled: vec!["synthesizer".into()],
            ..AppsConfig::default()
        };
        config
            .configs
            .insert("synthesizer".into(), "not json".into());
        let (registry, warnings) = AppRegistry::from_config(&config, "dns-server");
        assert!(registry.is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("synthesizer"));
    }

    #[test]
    fn from_config_builds_enabled_apps() {
        let mut config = AppsConfig {
            enabled: vec!["synthesizer".into(), "query-logger".into()],
            ..AppsConfig::default()
        };
        config.configs.insert(
            "synthesizer".into(),
            r#"{"suffix":"synth.example.com","a":"192.0.2.1"}"#.into(),
        );
        config
            .configs
            .insert("query-logger".into(), r#"{"path":"q.log"}"#.into());
        let (registry, warnings) = AppRegistry::from_config(&config, "dns-server");
        assert!(warnings.is_empty());
        // Same default preference: ordered by name.
        let snapshot = registry.snapshot();
        let names: Vec<_> = snapshot.apps().iter().map(|app| app.name()).collect();
        assert_eq!(names, ["query-logger", "synthesizer"]);
    }

    #[test]
    fn synthesizer_validates_its_config() {
        let mut app = SynthesizerApp::default();
        assert!(app.initialize("not json").is_err());
        assert!(app.initialize(r#"{"a":"192.0.2.1"}"#).is_err());
        assert!(
            app.initialize(r#"{"suffix":"synth.example.com","a":"nope"}"#)
                .is_err()
        );
        assert!(
            app.initialize(r#"{"suffix":"synth.example.com","aaaa":"nope"}"#)
                .is_err()
        );
        assert!(app.initialize(r#"{"suffix":"synth.example.com"}"#).is_ok());
    }

    #[test]
    fn synthesizer_answers_matching_names() {
        let mut app = SynthesizerApp::default();
        app.initialize(
            r#"{"suffix":"synth.example.com","a":"192.0.2.7","aaaa":"2001:db8::7","ttl":30}"#,
        )
        .unwrap();

        let answer = app
            .authoritative(&request_info("host.synth.example.com.", RecordType::A))
            .expect("matching name");
        assert!(answer.authoritative);
        assert_eq!(answer.rcode, ResponseCode::NoError);
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(answer.answers[0].ttl, 30);

        // The suffix itself matches too.
        let answer = app
            .authoritative(&request_info("synth.example.com.", RecordType::AAAA))
            .unwrap();
        assert_eq!(answer.answers.len(), 1);

        // Other types are an authoritative empty NOERROR (NODATA).
        let answer = app
            .authoritative(&request_info("host.synth.example.com.", RecordType::TXT))
            .unwrap();
        assert!(answer.authoritative);
        assert!(answer.answers.is_empty());

        // Non-matching names fall through.
        assert!(
            app.authoritative(&request_info("other.example.com.", RecordType::A))
                .is_none()
        );
    }

    #[test]
    fn synthesizer_returns_nodata_when_only_aaaa_is_configured() {
        let mut app = SynthesizerApp::default();
        app.initialize(r#"{"suffix":"synth.example.com","aaaa":"2001:db8::1"}"#)
            .unwrap();
        let answer = app
            .authoritative(&request_info("host.synth.example.com.", RecordType::A))
            .expect("matching name");
        assert!(answer.answers.is_empty());
    }

    #[test]
    fn refuse_list_matches_names_and_subdomains() {
        let mut app = RefuseListApp::default();
        app.initialize(r#"{"names":["blocked.example.com"]}"#)
            .unwrap();
        assert_eq!(
            app.request_controller(&request_info("blocked.example.com.", RecordType::A)),
            ControllerAction::Refuse
        );
        assert_eq!(
            app.request_controller(&request_info("sub.blocked.example.com.", RecordType::A)),
            ControllerAction::Refuse
        );
        assert_eq!(
            app.request_controller(&request_info("allowed.example.com.", RecordType::A)),
            ControllerAction::Allow
        );
        assert!(app.initialize(r#"{"names":["not a name"]}"#).is_err());
    }

    #[test]
    fn query_logger_appends_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queries.log");
        let mut app = QueryLoggerApp::default();
        app.initialize(&format!(r#"{{"path":{:?}}}"#, path.display().to_string()))
            .unwrap();

        let request = request_info("www.example.com.", RecordType::A);
        let response = AppResponse {
            rcode: ResponseCode::NoError,
            authoritative: false,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        app.log_query(&request, &response);
        app.log_query(&request, &response);

        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("127.0.0.1 www.example.com. A NoError"));
    }

    #[test]
    fn panic_isolation_returns_hook_defaults() {
        let app = PanicApp;
        let request = request_info("example.com.", RecordType::A);
        assert_eq!(call_controller(&app, &request), ControllerAction::Allow);
        assert!(call_authoritative(&app, &request).is_none());
        assert_eq!(call_blocking(&app, &request), None);
    }
}
