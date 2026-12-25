//! Dynamic DNS app loading from `apps.folder`.
//!
//! Each app lives in `<apps.folder>/<Folder>/` with an `app.toml` manifest:
//!
//! ```toml
//! library = "my_app"            # file name inside this folder
//! name = "My App"               # display name
//! preference = 100
//! description = "..."           # optional
//! version = "1.0"               # optional
//! sha256 = "..."                # optional library integrity check
//! config = "..."                # optional inline config
//! ```
//!
//! The configuration string passed to the plugin is, in order of precedence:
//! `[apps].configs["<Folder>"]` from the server configuration, a
//! `dnsApp.config` file in the app folder, the manifest's `config` field, or
//! empty.
//!
//! Loading is best effort: a broken app is logged and skipped, never fatal.
//! Loaded libraries are kept for the whole process lifetime (they are never
//! unloaded), so plugin code and static data stay valid across reloads.

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use libloading::Library;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::{config::AppsConfig, control::ServerControl};

use super::{DnsApp, abi};

/// Manifest file inside an app folder.
pub const MANIFEST_FILE: &str = "app.toml";
/// Per-app configuration file (upstream compatibility).
pub const CONFIG_FILE: &str = "dnsApp.config";

const MAX_FOLDER_NAME: usize = 128;
const MAX_ARCHIVE_ENTRIES: usize = 256;
const MAX_ARCHIVE_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_ARCHIVE_TOTAL_SIZE: u64 = 128 * 1024 * 1024;

/// `app.toml` contents. Unknown fields are ignored for forward compatibility.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AppManifest {
    /// Library file name, resolved inside the app folder.
    #[serde(default)]
    pub library: String,
    /// Display name (defaults to the folder name).
    #[serde(default)]
    pub name: Option<String>,
    /// Hook ordering, lower runs first.
    #[serde(default)]
    pub preference: Option<u32>,
    /// Inline configuration string.
    #[serde(default)]
    pub config: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// Expected SHA-256 (hex) of the library file.
    #[serde(default)]
    pub sha256: Option<String>,
}

/// One app folder found on disk.
#[derive(Debug, Clone)]
pub struct InstalledApp {
    /// Folder name (the app's management identifier).
    pub folder: String,
    pub directory: PathBuf,
    pub manifest: AppManifest,
}

// ---- Library lifetime -----------------------------------------------------

fn libraries() -> &'static Mutex<Vec<Library>> {
    static LIBRARIES: OnceLock<Mutex<Vec<Library>>> = OnceLock::new();
    LIBRARIES.get_or_init(|| Mutex::new(Vec::new()))
}

/// Keep `library` loaded for the rest of the process. Libraries are never
/// unloaded: plugin function pointers and static data may be referenced by
/// app instances that outlive a reload.
fn retain_library(library: Library) -> Result<(), String> {
    libraries()
        .lock()
        .map(|mut libraries| libraries.push(library))
        .map_err(|_| "app library store is poisoned".to_string())
}

// ---- Folder and manifest handling -----------------------------------------

/// Validate an app folder name (a single path component).
pub fn validate_folder_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("app name must not be empty".into());
    }
    if name.len() > MAX_FOLDER_NAME {
        return Err(format!(
            "app name is too long ({} bytes, maximum {MAX_FOLDER_NAME})",
            name.len()
        ));
    }
    if name == "." || name == ".." || name.starts_with('.') {
        return Err(format!("invalid app name {name:?}"));
    }
    if name.contains(['/', '\\', ':', '\0']) {
        return Err(format!("app name {name:?} must be a single path component"));
    }
    if name.chars().any(|ch| ch.is_control()) {
        return Err("app name must not contain control characters".into());
    }
    if is_windows_reserved(name) {
        return Err(format!("app name {name:?} is a reserved device name"));
    }
    Ok(name)
}

/// Windows device names that must never be used as file or folder names.
fn is_windows_reserved(name: &str) -> bool {
    let stem = name
        .split_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(name)
        .trim_end_matches([' ', '.'])
        .to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|digit| digit.len() == 1 && matches!(digit.as_bytes()[0], b'1'..=b'9'))
}

/// Canonical directory of one installed app, guaranteed to be inside
/// `apps.folder`.
pub fn app_directory(config: &AppsConfig, folder: &str) -> Result<PathBuf, String> {
    let folder = validate_folder_name(folder)?;
    let root = fs::canonicalize(&config.folder).map_err(|error| {
        format!(
            "cannot access apps folder {}: {error}",
            config.folder.display()
        )
    })?;
    let path = root.join(folder);
    let canonical = fs::canonicalize(&path)
        .map_err(|error| format!("cannot access app folder {}: {error}", path.display()))?;
    if !canonical.starts_with(&root) || canonical == root {
        return Err(format!(
            "app folder {} escapes the apps directory",
            path.display()
        ));
    }
    if !canonical.is_dir() {
        return Err(format!("app folder {} is not a directory", path.display()));
    }
    Ok(canonical)
}

/// Scan `apps.folder` for installed apps. A missing folder is not an error.
pub fn scan_installed(config: &AppsConfig) -> (Vec<InstalledApp>, Vec<String>) {
    let mut warnings = Vec::new();
    let entries = match fs::read_dir(&config.folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return (Vec::new(), warnings);
        }
        Err(error) => {
            warnings.push(format!(
                "cannot read apps folder {}: {error}",
                config.folder.display()
            ));
            return (Vec::new(), warnings);
        }
    };
    let mut installed = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                warnings.push(format!("cannot read apps folder entry: {error}"));
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                warnings.push(format!(
                    "cannot stat apps folder entry {}: {error}",
                    entry.path().display()
                ));
                continue;
            }
        };
        if !file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        let Some(folder) = path.file_name().and_then(|name| name.to_str()) else {
            warnings.push(format!(
                "app folder {} has a non-UTF-8 name",
                path.display()
            ));
            continue;
        };
        if folder.starts_with('.') {
            // Staging directories of an in-progress install.
            continue;
        }
        if let Err(error) = validate_folder_name(folder) {
            warnings.push(format!("app folder {folder:?}: {error}"));
            continue;
        }
        let manifest_path = path.join(MANIFEST_FILE);
        let manifest_text = match fs::read_to_string(&manifest_path) {
            Ok(text) => text,
            Err(error) => {
                warnings.push(format!(
                    "app folder {folder:?}: cannot read {}: {error}",
                    manifest_path.display()
                ));
                continue;
            }
        };
        match toml::from_str::<AppManifest>(&manifest_text) {
            Ok(manifest) => {
                if manifest.library.trim().is_empty() {
                    warnings.push(format!("app folder {folder:?}: app.toml has no library"));
                    continue;
                }
                installed.push(InstalledApp {
                    folder: folder.to_owned(),
                    directory: path,
                    manifest,
                });
            }
            Err(error) => warnings.push(format!(
                "app folder {folder:?}: invalid {}: {error}",
                manifest_path.display()
            )),
        }
    }
    installed.sort_by(|a, b| a.folder.cmp(&b.folder));
    (installed, warnings)
}

/// Effective configuration string for an installed app.
pub fn effective_config(config: &AppsConfig, app: &InstalledApp) -> String {
    if let Some(value) = config.configs.get(&app.folder) {
        return value.clone();
    }
    if let Ok(value) = fs::read_to_string(app.directory.join(CONFIG_FILE)) {
        return value;
    }
    app.manifest.config.clone().unwrap_or_default()
}

/// Read the effective configuration of an installed app by folder name.
pub fn read_config(config: &AppsConfig, folder: &str) -> Result<String, String> {
    let directory = app_directory(config, folder)?;
    let manifest_path = directory.join(MANIFEST_FILE);
    let manifest: AppManifest = fs::read_to_string(&manifest_path)
        .map_err(|error| format!("cannot read {}: {error}", manifest_path.display()))
        .and_then(|text| {
            toml::from_str(&text)
                .map_err(|error| format!("invalid {}: {error}", manifest_path.display()))
        })?;
    let app = InstalledApp {
        folder: folder.to_owned(),
        directory,
        manifest,
    };
    Ok(effective_config(config, &app))
}

/// Write `dnsApp.config` for one app. Takes effect on the next reload.
pub fn write_config(config: &AppsConfig, folder: &str, value: &str) -> Result<(), String> {
    let directory = app_directory(config, folder)?;
    let path = directory.join(CONFIG_FILE);
    fs::write(&path, value).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

// ---- Library loading ------------------------------------------------------

/// Candidate file names for a manifest `library` value: the exact name first,
/// then the platform's shared-library naming conventions.
fn library_candidates(library: &str) -> Vec<String> {
    let mut candidates = vec![library.to_owned()];
    if cfg!(windows) {
        candidates.push(format!("{library}.dll"));
    } else if cfg!(target_os = "macos") {
        candidates.push(format!("{library}.dylib"));
        candidates.push(format!("lib{library}.dylib"));
    } else {
        candidates.push(format!("{library}.so"));
        candidates.push(format!("lib{library}.so"));
    }
    candidates
}

/// Resolve a manifest library name inside `directory`, rejecting anything
/// that escapes it (separators, `..`, absolute paths, symlinks pointing out).
fn resolve_library(directory: &Path, library: &str) -> Result<PathBuf, String> {
    let library = library.trim();
    if library.is_empty() {
        return Err("library name is empty".into());
    }
    if library.contains(['/', '\\', ':', '\0']) || library == "." || library == ".." {
        return Err(format!(
            "library {library:?} must be a plain file name inside the app folder"
        ));
    }
    let root = fs::canonicalize(directory)
        .map_err(|error| format!("cannot access app folder {}: {error}", directory.display()))?;
    for candidate in library_candidates(library) {
        let path = root.join(&candidate);
        let Ok(canonical) = fs::canonicalize(&path) else {
            continue;
        };
        if !canonical.starts_with(&root) {
            return Err(format!(
                "library {} resolves outside the app folder",
                path.display()
            ));
        }
        if canonical.is_file() {
            return Ok(canonical);
        }
    }
    Err(format!(
        "library {library:?} not found in {}",
        root.display()
    ))
}

fn verify_sha256(path: &Path, expected: &str) -> Result<(), String> {
    let bytes =
        fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual.eq_ignore_ascii_case(expected.trim()) {
        Ok(())
    } else {
        Err(format!(
            "sha256 mismatch for {}: manifest says {expected}, file is {actual}",
            path.display()
        ))
    }
}

/// Load one installed app into initialized instances.
fn load_app(config: &AppsConfig, installed: &InstalledApp) -> Result<Vec<Arc<dyn DnsApp>>, String> {
    let directory = fs::canonicalize(&installed.directory).map_err(|error| {
        format!(
            "cannot access app folder {}: {error}",
            installed.directory.display()
        )
    })?;
    let library_path = resolve_library(&directory, &installed.manifest.library)?;
    if let Some(expected) = &installed.manifest.sha256 {
        verify_sha256(&library_path, expected)?;
    }

    // Native code from the apps folder is trusted; the path was canonicalized
    // and confined to that folder above. All pointer handling stays inside
    // the ABI module.
    let loaded = abi::load_plugin(&library_path).map_err(|error| {
        format!(
            "cannot load app library {}: {error}",
            library_path.display()
        )
    })?;
    let descriptors = loaded.descriptors;

    retain_library(loaded.library)?;

    let config_text = effective_config(config, installed);
    let preference = installed.manifest.preference.unwrap_or(100);
    let mut apps: Vec<Arc<dyn DnsApp>> = Vec::new();
    for descriptor in descriptors {
        match abi::AbiApp::instantiate(&descriptor, &config_text, preference, &installed.folder) {
            Ok(app) => apps.push(Arc::new(app)),
            Err(error) => warn!(
                folder = %installed.folder,
                app = %descriptor.name,
                %error,
                "app instance failed to initialize"
            ),
        }
    }
    Ok(apps)
}

/// Load every installed app, appending warnings for the ones that failed.
pub fn load_dynamic_apps(
    config: &AppsConfig,
    apps: &mut Vec<Arc<dyn DnsApp>>,
    warnings: &mut Vec<String>,
) {
    let (installed, scan_warnings) = scan_installed(config);
    warnings.extend(scan_warnings);
    for installed_app in installed {
        match load_app(config, &installed_app) {
            Ok(loaded) => {
                for candidate in loaded {
                    // Duplicate only when the same app name claims an
                    // overlapping APP class path (or claims none at all):
                    // two libraries may share a display name as long as
                    // their handlers are disjoint.
                    let candidate_paths = candidate.app_class_paths();
                    let duplicate = apps.iter().any(|existing| {
                        existing.name() == candidate.name()
                            && (candidate_paths.is_empty()
                                || existing
                                    .app_class_paths()
                                    .iter()
                                    .any(|path| candidate_paths.contains(path)))
                    });
                    if duplicate {
                        let warning = format!(
                            "app {:?} from folder {:?} is already loaded; skipping",
                            candidate.name(),
                            installed_app.folder
                        );
                        warn!(%warning, "app skipped");
                        warnings.push(warning);
                    } else {
                        info!(
                            folder = %installed_app.folder,
                            app = %candidate.name(),
                            "dynamic DNS app loaded"
                        );
                        apps.push(candidate);
                    }
                }
            }
            Err(error) => {
                warn!(folder = %installed_app.folder, %error, "dynamic DNS app skipped");
                warnings.push(format!("app folder {:?}: {error}", installed_app.folder));
            }
        }
    }
}

/// Rebuild the whole app registry from configuration and the apps folder and
/// swap it in atomically. In-flight queries keep their previous snapshot.
pub fn reload(control: &ServerControl) -> (usize, Vec<String>) {
    let (apps, warnings) =
        super::build_apps(&control.config().apps, &control.config().server.domain);
    let count = apps.len();
    control.apps().replace(apps);
    (count, warnings)
}

// ---- Install / uninstall --------------------------------------------------

/// Delete an installed app folder. Returns whether it existed.
pub fn uninstall(config: &AppsConfig, folder: &str) -> Result<bool, String> {
    let folder = validate_folder_name(folder)?;
    let root = fs::canonicalize(&config.folder).map_err(|error| {
        format!(
            "cannot access apps folder {}: {error}",
            config.folder.display()
        )
    })?;
    if !root.join(folder).exists() {
        return Ok(false);
    }
    let directory = app_directory(config, folder)?;
    fs::remove_dir_all(&directory)
        .map_err(|error| format!("cannot remove {}: {error}", directory.display()))?;
    Ok(true)
}

/// Remove the staging directory unless the install succeeded.
struct Staging {
    path: PathBuf,
    keep: bool,
}

impl Drop for Staging {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Install a zip archive into `apps.folder`.
///
/// The archive may have a single top-level directory (it is stripped) and must
/// contain `app.toml` at its root. Every entry is validated: no absolute
/// paths, `..`, separators inside components, drive letters or Windows device
/// names, and the uncompressed size is capped. Returns the installed folder
/// name; the caller reloads the registry afterwards.
pub fn install_zip(config: &AppsConfig, bytes: &[u8], overwrite: bool) -> Result<String, String> {
    fs::create_dir_all(&config.folder).map_err(|error| {
        format!(
            "cannot create apps folder {}: {error}",
            config.folder.display()
        )
    })?;
    let root = fs::canonicalize(&config.folder).map_err(|error| {
        format!(
            "cannot access apps folder {}: {error}",
            config.folder.display()
        )
    })?;

    let entries = read_zip_directory(bytes)?;
    if entries.is_empty() {
        return Err("zip archive contains no files".into());
    }
    if entries.len() > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "zip archive has {} entries, maximum is {MAX_ARCHIVE_ENTRIES}",
            entries.len()
        ));
    }
    let total: u64 = entries.iter().map(|entry| entry.uncompressed_size).sum();
    if total > MAX_ARCHIVE_TOTAL_SIZE {
        return Err(format!(
            "zip archive expands to {total} bytes, maximum is {MAX_ARCHIVE_TOTAL_SIZE}"
        ));
    }

    // Strip a single common top-level directory, as produced by packaging
    // `AppName/...`.
    let mut common: Option<&str> = None;
    let mut strip = true;
    for entry in &entries {
        if entry.components.len() < 2 {
            strip = false;
            break;
        }
        match common {
            None => common = Some(&entry.components[0]),
            Some(existing) if existing == entry.components[0] => {}
            _ => {
                strip = false;
                break;
            }
        }
    }
    let prefix = if strip { common } else { None };

    let staging_path = root.join(format!(
        ".install-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir(&staging_path).map_err(|error| {
        format!(
            "cannot create staging directory {}: {error}",
            staging_path.display()
        )
    })?;
    let mut staging = Staging {
        path: staging_path.clone(),
        keep: false,
    };

    let mut has_manifest = false;
    for entry in &entries {
        let components = match prefix {
            Some(prefix) if entry.components.first().map(String::as_str) == Some(prefix) => {
                &entry.components[1..]
            }
            _ => &entry.components[..],
        };
        if components.is_empty() {
            continue;
        }
        let mut relative = PathBuf::new();
        for component in components {
            relative.push(component);
        }
        let target = staging_path.join(&relative);
        // Defense in depth: the joined path must stay in the staging dir.
        if !target.starts_with(&staging_path) {
            return Err(format!("zip entry {:?} escapes the app folder", entry.name));
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
        }
        let data = extract_entry(bytes, entry)?;
        fs::write(&target, &data)
            .map_err(|error| format!("cannot write {}: {error}", target.display()))?;
        if relative == Path::new(MANIFEST_FILE) {
            has_manifest = true;
        }
    }
    if !has_manifest {
        return Err(format!("zip archive has no {MANIFEST_FILE} at its root"));
    }

    let manifest_text = fs::read_to_string(staging_path.join(MANIFEST_FILE))
        .map_err(|error| format!("cannot read extracted {MANIFEST_FILE}: {error}"))?;
    let manifest: AppManifest = toml::from_str(&manifest_text)
        .map_err(|error| format!("invalid extracted {MANIFEST_FILE}: {error}"))?;
    if manifest.library.trim().is_empty() {
        return Err(format!("extracted {MANIFEST_FILE} has no library"));
    }

    let folder = match prefix {
        Some(prefix) => prefix.to_owned(),
        None => sanitize_folder_name(manifest.name.as_deref().unwrap_or("app")),
    };
    validate_folder_name(&folder)?;
    let target = root.join(&folder);
    if target.exists() {
        if !overwrite {
            return Err(format!(
                "app folder {folder:?} already exists; set overwrite to replace it"
            ));
        }
        let canonical = fs::canonicalize(&target)
            .map_err(|error| format!("cannot access {}: {error}", target.display()))?;
        if !canonical.starts_with(&root) || canonical == root {
            return Err(format!(
                "app folder {} escapes the apps directory",
                target.display()
            ));
        }
        fs::remove_dir_all(&canonical)
            .map_err(|error| format!("cannot remove {}: {error}", canonical.display()))?;
    }
    fs::rename(&staging_path, &target).map_err(|error| {
        format!(
            "cannot move {} to {}: {error}",
            staging_path.display(),
            target.display()
        )
    })?;
    staging.keep = true;
    Ok(folder)
}

/// Make a safe folder name out of a display name.
fn sanitize_folder_name(name: &str) -> String {
    let mut out: String = name
        .trim()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    out = out.trim_matches(['-', '.']).to_owned();
    if out.is_empty() {
        out.push_str("app");
    }
    out.truncate(MAX_FOLDER_NAME);
    out
}

// ---- Minimal zip reader ---------------------------------------------------
//
// Only what an app package needs: central-directory driven, entries stored or
// deflated, with every size and path validated before anything is written.
// Zip64, encryption and multi-disk archives are rejected.

const EOCD_SIGNATURE: u32 = 0x0605_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const LOCAL_SIGNATURE: u32 = 0x0403_4b50;

struct ZipEntry {
    name: String,
    components: Vec<String>,
    method: u16,
    compressed_size: u64,
    uncompressed_size: u64,
    data_offset: usize,
}

fn le_u16(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| "truncated zip metadata".to_string())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "truncated zip metadata".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_zip_directory(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    // The end-of-central-directory record sits in the last 22 + comment bytes.
    let search_start = bytes.len().saturating_sub(22 + 65535);
    let mut eocd = None;
    for offset in (search_start..=bytes.len().saturating_sub(22)).rev() {
        if le_u32(bytes, offset).ok() == Some(EOCD_SIGNATURE) {
            let comment_length = usize::from(le_u16(bytes, offset + 20)?);
            if offset + 22 + comment_length == bytes.len() {
                eocd = Some(offset);
                break;
            }
        }
    }
    let eocd = eocd.ok_or_else(|| "not a zip archive (no end record)".to_string())?;
    if le_u16(bytes, eocd + 4)? != 0 || le_u16(bytes, eocd + 6)? != 0 {
        return Err("multi-disk zip archives are not supported".into());
    }
    let count = usize::from(le_u16(bytes, eocd + 10)?);
    if count > MAX_ARCHIVE_ENTRIES {
        return Err(format!(
            "zip archive has {count} entries, maximum is {MAX_ARCHIVE_ENTRIES}"
        ));
    }
    let directory_size =
        usize::try_from(le_u32(bytes, eocd + 12)?).map_err(|_| "zip directory size overflow")?;
    let directory_offset =
        usize::try_from(le_u32(bytes, eocd + 16)?).map_err(|_| "zip directory offset overflow")?;
    if directory_offset
        .checked_add(directory_size)
        .is_none_or(|end| end > eocd)
    {
        return Err("zip central directory is out of bounds".into());
    }

    let mut entries = Vec::new();
    let mut position = directory_offset;
    for _ in 0..count {
        if le_u32(bytes, position)? != CENTRAL_SIGNATURE {
            return Err("corrupt zip central directory".into());
        }
        let flags = le_u16(bytes, position + 8)?;
        let method = le_u16(bytes, position + 10)?;
        let compressed_size = u64::from(le_u32(bytes, position + 20)?);
        let uncompressed_size = u64::from(le_u32(bytes, position + 24)?);
        let name_length = usize::from(le_u16(bytes, position + 28)?);
        let extra_length = usize::from(le_u16(bytes, position + 30)?);
        let comment_length = usize::from(le_u16(bytes, position + 32)?);
        let local_offset = usize::try_from(le_u32(bytes, position + 42)?)
            .map_err(|_| "zip local header offset overflow")?;
        let name_bytes = bytes
            .get(position + 46..position + 46 + name_length)
            .ok_or_else(|| "truncated zip entry name".to_string())?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "zip entry name is not UTF-8".to_string())?
            .to_owned();
        position += 46 + name_length + extra_length + comment_length;

        if name.ends_with('/') {
            continue; // directory entry
        }
        if flags & 0x1 != 0 {
            return Err(format!("zip entry {name:?} is encrypted"));
        }
        if !matches!(method, 0 | 8) {
            return Err(format!(
                "zip entry {name:?} uses unsupported compression method {method}"
            ));
        }
        if compressed_size == 0xffff_ffff || uncompressed_size == 0xffff_ffff {
            return Err("zip64 archives are not supported".into());
        }
        if uncompressed_size > MAX_ARCHIVE_FILE_SIZE {
            return Err(format!(
                "zip entry {name:?} is too large ({uncompressed_size} bytes)"
            ));
        }
        if le_u32(bytes, local_offset)? != LOCAL_SIGNATURE {
            return Err(format!("zip entry {name:?} has an invalid local header"));
        }
        let local_name = usize::from(le_u16(bytes, local_offset + 26)?);
        let local_extra = usize::from(le_u16(bytes, local_offset + 28)?);
        let data_offset = local_offset
            .checked_add(30)
            .and_then(|offset| offset.checked_add(local_name))
            .and_then(|offset| offset.checked_add(local_extra))
            .ok_or_else(|| "zip entry offset overflow".to_string())?;
        let compressed_size_usize =
            usize::try_from(compressed_size).map_err(|_| "zip entry size overflow")?;
        if data_offset
            .checked_add(compressed_size_usize)
            .is_none_or(|end| end > bytes.len())
        {
            return Err(format!("zip entry {name:?} is truncated"));
        }
        let components = validate_archive_path(&name)?;
        entries.push(ZipEntry {
            name,
            components,
            method,
            compressed_size,
            uncompressed_size,
            data_offset,
        });
    }
    Ok(entries)
}

fn validate_archive_path(name: &str) -> Result<Vec<String>, String> {
    if name.starts_with('/') || name.contains('\\') {
        return Err(format!("zip entry {name:?} has an unsafe path"));
    }
    let mut components = Vec::new();
    for part in name.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(format!("zip entry {name:?} has an unsafe path component"));
        }
        if part.contains([':', '\0']) || is_windows_reserved(part) {
            return Err(format!("zip entry {name:?} has an unsafe path component"));
        }
        if part.ends_with(' ') || part.ends_with('.') {
            return Err(format!(
                "zip entry {name:?} has a component Windows would rewrite"
            ));
        }
        components.push(part.to_owned());
    }
    if components.is_empty() {
        return Err(format!("zip entry {name:?} has an empty path"));
    }
    Ok(components)
}

fn extract_entry(bytes: &[u8], entry: &ZipEntry) -> Result<Vec<u8>, String> {
    let length = usize::try_from(entry.compressed_size)
        .map_err(|_| "zip entry size overflow".to_string())?;
    let compressed = bytes
        .get(entry.data_offset..entry.data_offset + length)
        .ok_or_else(|| format!("zip entry {:?} is truncated", entry.name))?;
    let limit = usize::try_from(entry.uncompressed_size)
        .map_err(|_| "zip entry size overflow".to_string())?;
    let data = match entry.method {
        0 => {
            if entry.compressed_size != entry.uncompressed_size {
                return Err(format!(
                    "zip entry {:?} has inconsistent stored sizes",
                    entry.name
                ));
            }
            compressed.to_vec()
        }
        8 => {
            let mut decoder = flate2::read::DeflateDecoder::new(compressed);
            let mut out = Vec::with_capacity(limit);
            // Read one byte past the declared size to detect a lying header.
            let read = decoder
                .by_ref()
                .take(limit as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|error| format!("cannot inflate zip entry {:?}: {error}", entry.name))?;
            if read != limit {
                return Err(format!(
                    "zip entry {:?} inflates to {read} bytes, header says {limit}",
                    entry.name
                ));
            }
            out
        }
        method => {
            return Err(format!(
                "zip entry {:?} uses unsupported compression method {method}",
                entry.name
            ));
        }
    };
    if data.len() != limit {
        return Err(format!(
            "zip entry {:?} has {} bytes, header says {limit}",
            entry.name,
            data.len()
        ));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_names_are_validated() {
        assert!(validate_folder_name("Wild IP").is_ok());
        assert!(validate_folder_name("app-1.2").is_ok());
        for bad in [
            "", ".", "..", ".hidden", "a/b", "a\\b", "C:", "CON", "nul.txt", "a\0b",
        ] {
            assert!(validate_folder_name(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn sanitizes_display_names() {
        assert_eq!(sanitize_folder_name("Wild IP"), "Wild-IP");
        assert_eq!(sanitize_folder_name("../evil"), "evil");
        assert_eq!(sanitize_folder_name(""), "app");
    }

    #[test]
    fn library_candidates_are_plain_names() {
        let candidates = library_candidates("my_app");
        assert_eq!(candidates[0], "my_app");
        assert!(
            candidates
                .iter()
                .all(|candidate| !candidate.contains(['/', '\\']))
        );
    }

    #[test]
    fn archive_paths_are_validated() {
        assert_eq!(
            validate_archive_path("App/lib/x.dll").unwrap(),
            ["App", "lib", "x.dll"]
        );
        for bad in [
            "/abs", "a/../b", "a\\b", "a//b", "C:/x", "a/CON", "a/x.", "a/x ",
        ] {
            assert!(validate_archive_path(bad).is_err(), "accepted {bad:?}");
        }
    }

    /// Build a zip archive in memory (stored or deflated entries).
    fn build_zip(files: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
        let mut local = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let offset = local.len() as u32;
            let payload = if deflate {
                use flate2::{Compression, write::DeflateEncoder};
                use std::io::Write as _;
                let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(data).unwrap();
                encoder.finish().unwrap()
            } else {
                data.to_vec()
            };
            let method: u16 = if deflate { 8 } else { 0 };
            // Local header.
            local.extend_from_slice(&LOCAL_SIGNATURE.to_le_bytes());
            local.extend_from_slice(&20u16.to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(&method.to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(&0u32.to_le_bytes());
            local.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            local.extend_from_slice(&(data.len() as u32).to_le_bytes());
            local.extend_from_slice(&(name.len() as u16).to_le_bytes());
            local.extend_from_slice(&0u16.to_le_bytes());
            local.extend_from_slice(name.as_bytes());
            local.extend_from_slice(&payload);
            // Central directory entry.
            central.extend_from_slice(&CENTRAL_SIGNATURE.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let mut zip = local;
        let directory_offset = zip.len() as u32;
        let directory_size = central.len() as u32;
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&EOCD_SIGNATURE.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&(files.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(files.len() as u16).to_le_bytes());
        zip.extend_from_slice(&directory_size.to_le_bytes());
        zip.extend_from_slice(&directory_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip
    }

    fn apps_config(dir: &Path) -> AppsConfig {
        AppsConfig {
            folder: dir.join("apps"),
            ..AppsConfig::default()
        }
    }

    #[test]
    fn installs_stored_and_deflated_archives() {
        for deflate in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let config = apps_config(dir.path());
            let manifest = b"library = \"libtest\"\nname = \"Test App\"\n";
            let zip = build_zip(
                &[
                    ("Test App/app.toml", manifest),
                    ("Test App/libtest.dll", b"not a real library"),
                ],
                deflate,
            );
            let folder = install_zip(&config, &zip, false).unwrap();
            assert_eq!(folder, "Test App");
            let installed = config.folder.join("Test App");
            assert_eq!(fs::read(installed.join("app.toml")).unwrap(), manifest);
            assert_eq!(
                fs::read(installed.join("libtest.dll")).unwrap(),
                b"not a real library"
            );
            // Reinstall without overwrite is refused.
            assert!(install_zip(&config, &zip, false).is_err());
            // With overwrite it replaces the folder.
            assert_eq!(install_zip(&config, &zip, true).unwrap(), "Test App");
        }
    }

    #[test]
    fn install_rejects_unsafe_archives() {
        let dir = tempfile::tempdir().unwrap();
        let config = apps_config(dir.path());
        // Traversal entry.
        let zip = build_zip(
            &[("app.toml", b"library = \"x\"\n"), ("../escape", b"x")],
            false,
        );
        assert!(install_zip(&config, &zip, false).is_err());
        // No manifest.
        let zip = build_zip(&[("dir/lib.dll", b"x")], false);
        assert!(install_zip(&config, &zip, false).is_err());
        // Not a zip at all.
        assert!(install_zip(&config, b"garbage", false).is_err());
        // Nothing was left behind.
        let leftovers: Vec<_> = fs::read_dir(&config.folder)
            .map(|entries| entries.filter_map(Result::ok).collect())
            .unwrap_or_default();
        assert!(leftovers.is_empty(), "staging directories leaked");
    }

    #[test]
    fn uninstall_removes_the_app_folder() {
        let dir = tempfile::tempdir().unwrap();
        let config = apps_config(dir.path());
        fs::create_dir_all(config.folder.join("App")).unwrap();
        fs::write(
            config.folder.join("App").join(MANIFEST_FILE),
            "library = \"x\"\n",
        )
        .unwrap();
        assert!(uninstall(&config, "App").unwrap());
        assert!(!config.folder.join("App").exists());
        assert!(!uninstall(&config, "App").unwrap());
        assert!(uninstall(&config, "..").is_err());
    }

    #[test]
    fn config_precedence_is_documented() {
        let dir = tempfile::tempdir().unwrap();
        let config = apps_config(dir.path());
        let directory = config.folder.join("App");
        fs::create_dir_all(&directory).unwrap();
        let app = InstalledApp {
            folder: "App".into(),
            directory,
            manifest: AppManifest {
                library: "x".into(),
                config: Some("manifest".into()),
                ..AppManifest::default()
            },
        };
        assert_eq!(effective_config(&config, &app), "manifest");
        fs::write(app.directory.join(CONFIG_FILE), "file").unwrap();
        assert_eq!(effective_config(&config, &app), "file");
        let mut with_override = config.clone();
        with_override.configs.insert("App".into(), "server".into());
        assert_eq!(effective_config(&with_override, &app), "server");
    }
}
