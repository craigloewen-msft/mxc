// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Named WSLc containers: a one-shot run whose `WslcConfig::name` is set reuses
//! the container of that name, or creates and keeps it.
//!
//! The WSLC SDK cannot enumerate containers, so MXC keeps one record per name
//! under `%LOCALAPPDATA%\Microsoft\MXC\wslc\named-containers\records`. A record
//! holds the [`NamedSpec`] the container was created with; a later run must ask
//! for exactly the same spec, because mounts, networking, ports and GPU are
//! fixed when a container is created and silently reusing a container with a
//! broader spec would grant access the request did not ask for.

use std::ffi::CString;
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::mxc_common::logger::{Logger, Mode};
use crate::mxc_common::mxc_error::MxcError;
use crate::mxc_common::string_util::{to_wide, CoTaskMemPWSTR};
use crate::wslc_common::container_steps::{sdk_error, SESSION_BOOT_TIMEOUT_MS};
use crate::wslc_common::egress_gateway;
use crate::wslc_common::policy_mapping::VolumeMount;
use crate::wslc_common::sdk_init;
use crate::wslc_common::wslc_bindings::*;

const RECORD_VERSION: u32 = 1;

/// Init process of a named container. Traps `SIGTERM` so a stop returns at
/// once: a shell running as PID 1 otherwise ignores it and every stop would
/// wait out its full grace period.
pub(crate) const KEEPALIVE_SCRIPT: &str =
    "trap 'exit 0' TERM INT; while true; do sleep 86400 & wait $!; done";

pub(crate) use crate::configs::wslc::validate_container_name as validate_name;

fn root_dir() -> Result<PathBuf, String> {
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .ok_or("could not locate named WSLc containers: LOCALAPPDATA is not set")?;
    Ok(PathBuf::from(local_app_data)
        .join("Microsoft")
        .join("MXC")
        .join("wslc")
        .join("named-containers"))
}

fn records_dir() -> Result<PathBuf, String> {
    Ok(root_dir()?.join("records"))
}

fn record_path(name: &str) -> Result<PathBuf, String> {
    Ok(records_dir()?.join(format!("{name}.json")))
}

/// The image store a named container uses when the request names none: one
/// store per container, so different named containers can run at once (a
/// store admits a single live session) and removing one frees its disk.
pub(crate) fn default_store(name: &str) -> Result<String, String> {
    Ok(root_dir()?
        .join("stores")
        .join(name)
        .to_string_lossy()
        .into_owned())
}

/// Whether `store` is the per-container store [`default_store`] gives `name`.
pub(crate) fn is_default_store(name: &str, store: &str) -> bool {
    default_store(name).is_ok_and(|default| same_path(&default, store))
}

fn same_path(a: &str, b: &str) -> bool {
    normalize_path(a) == normalize_path(b)
}

fn normalize_path(path: &str) -> String {
    path.replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// A folder mounted into a named container.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedContainerMount {
    /// The Windows folder.
    pub windows_path: String,
    /// Where it appears in the container.
    pub container_path: String,
    /// Whether the container sees it read-only.
    pub read_only: bool,
}

type NamedMount = NamedContainerMount;

/// Everything fixed at container creation that a reuse must match exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NamedSpec {
    pub image: String,
    pub storage_path: String,
    /// `"none"` (isolated) or `"bridged"`.
    pub network: String,
    pub gpu: bool,
    pub port_mappings: Vec<(u16, u16)>,
    pub mounts: Vec<NamedMount>,
}

impl NamedSpec {
    pub(crate) fn new(
        image: &str,
        storage_path: &str,
        network: &str,
        gpu: bool,
        port_mappings: &[(u16, u16)],
        mounts: &[VolumeMount],
    ) -> Self {
        let mut mounts: Vec<NamedMount> = mounts
            .iter()
            .map(|m| NamedMount {
                windows_path: m.windows_path.clone(),
                container_path: m.container_path.clone(),
                read_only: m.read_only,
            })
            .collect();
        mounts.sort();
        let mut port_mappings = port_mappings.to_vec();
        port_mappings.sort();
        Self {
            image: image.to_string(),
            storage_path: storage_path.to_string(),
            network: network.to_string(),
            gpu,
            port_mappings,
            mounts,
        }
    }

    /// The differences from `recorded`, one line each; empty when they match.
    /// Paths compare case-insensitively, as Windows does.
    pub(crate) fn differences_from(&self, recorded: &NamedSpec) -> Vec<String> {
        let mut out = Vec::new();
        if self.image != recorded.image {
            out.push(format!(
                "image: container has {}, request asks for {}",
                recorded.image, self.image
            ));
        }
        if !same_path(&self.storage_path, &recorded.storage_path) {
            out.push(format!(
                "image store: container lives in {}, request uses {}",
                recorded.storage_path, self.storage_path
            ));
        }
        if self.network != recorded.network {
            out.push(format!(
                "network: container has {}, request asks for {}",
                recorded.network, self.network
            ));
        }
        if self.gpu != recorded.gpu {
            out.push(format!(
                "gpu: container has {}, request asks for {}",
                recorded.gpu, self.gpu
            ));
        }
        if self.port_mappings != recorded.port_mappings {
            out.push(format!(
                "port mappings: container has {:?}, request asks for {:?}",
                recorded.port_mappings, self.port_mappings
            ));
        }
        let key = |m: &NamedMount| (normalize_path(&m.windows_path), m.read_only);
        let describe = |m: &NamedMount| {
            format!(
                "{} -> {} ({})",
                m.windows_path,
                m.container_path,
                if m.read_only {
                    "read-only"
                } else {
                    "read-write"
                }
            )
        };
        for m in &self.mounts {
            if !recorded.mounts.iter().any(|r| key(r) == key(m)) {
                out.push(format!("mount not in container: {}", describe(m)));
            }
        }
        for m in &recorded.mounts {
            if !self.mounts.iter().any(|r| key(r) == key(m)) {
                out.push(format!("mount not in request: {}", describe(m)));
            }
        }
        out
    }
}

/// One named container, as recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NamedRecord {
    pub version: u32,
    pub name: String,
    pub spec: NamedSpec,
    /// Seconds since the Unix epoch.
    pub created_at: u64,
    pub last_used_at: u64,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl NamedRecord {
    pub(crate) fn new(name: &str, spec: NamedSpec) -> Self {
        let now = now_secs();
        Self {
            version: RECORD_VERSION,
            name: name.to_string(),
            spec,
            created_at: now,
            last_used_at: now,
        }
    }

    pub(crate) fn touch(&mut self) {
        self.last_used_at = now_secs();
    }
}

/// The record for `name`, or `None` if there is none.
pub(crate) fn read_record(name: &str) -> Result<Option<NamedRecord>, String> {
    read_record_at(&record_path(name)?)
}

fn read_record_at(path: &Path) -> Result<Option<NamedRecord>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    let record: NamedRecord = serde_json::from_str(&text).map_err(|e| {
        format!(
            "{} is not a valid named-container record ({e}); delete it to forget the container",
            path.display()
        )
    })?;
    if record.version != RECORD_VERSION {
        return Err(format!(
            "{} has record version {}, but this MXC understands only version {RECORD_VERSION}",
            path.display(),
            record.version
        ));
    }
    Ok(Some(record))
}

/// Write `record` atomically.
pub(crate) fn write_record(record: &NamedRecord) -> Result<(), String> {
    write_record_in(&records_dir()?, record)
}

fn write_record_in(dir: &Path, record: &NamedRecord) -> Result<(), String> {
    let path = dir.join(format!("{}.json", record.name));
    let failed = |e: &dyn std::fmt::Display| format!("could not write {}: {e}", path.display());
    std::fs::create_dir_all(dir).map_err(|e| failed(&e))?;
    let mut file = tempfile::NamedTempFile::new_in(dir).map_err(|e| failed(&e))?;
    serde_json::to_writer_pretty(&mut file, record).map_err(|e| failed(&e))?;
    file.persist(&path).map_err(|e| failed(&e.error))?;
    Ok(())
}

/// Delete the record for `name`; a missing record is not an error.
pub(crate) fn delete_record(name: &str) -> Result<(), String> {
    let path = record_path(name)?;
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("could not delete {}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Every recorded named container, sorted by name.
pub(crate) fn list_records() -> Result<Vec<NamedRecord>, String> {
    list_records_in(&records_dir()?)
}

fn list_records_in(dir: &Path) -> Result<Vec<NamedRecord>, String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("could not list {}: {e}", dir.display())),
    };
    let mut records = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|e| format!("could not list {}: {e}", dir.display()))?
            .path();
        let is_record = path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| validate_name(stem).is_ok())
            && path.extension().is_some_and(|ext| ext == "json");
        if !is_record {
            continue;
        }
        if let Some(record) = read_record_at(&path)? {
            records.push(record);
        }
    }
    records.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(records)
}

/// A persistent named WSLc container (see `WslcConfig::name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedContainer {
    /// The container's name.
    pub name: String,
    /// The image it was created from.
    pub image: String,
    /// The image store it lives in.
    pub storage_path: String,
    /// `"none"` (isolated) or `"bridged"`.
    pub network: String,
    /// Whether it has GPU passthrough.
    pub gpu: bool,
    /// Host → container TCP port forwards, as `(windows_port, container_port)`.
    pub port_mappings: Vec<(u16, u16)>,
    /// The Windows folders mounted into it.
    pub mounts: Vec<NamedContainerMount>,
    /// When it was created.
    pub created_at: SystemTime,
    /// When a run in it last ended (or started, if none has ended yet).
    pub last_used_at: SystemTime,
}

impl From<NamedRecord> for NamedContainer {
    fn from(record: NamedRecord) -> Self {
        let at = |secs| UNIX_EPOCH + Duration::from_secs(secs);
        Self {
            name: record.name,
            image: record.spec.image,
            storage_path: record.spec.storage_path,
            network: record.spec.network,
            gpu: record.spec.gpu,
            port_mappings: record.spec.port_mappings,
            mounts: record.spec.mounts,
            created_at: at(record.created_at),
            last_used_at: at(record.last_used_at),
        }
    }
}

/// Every named WSLc container of the current Windows user, sorted by name.
///
/// Reads MXC's records only, so it is fast, boots no VM, and works while a
/// container is running.
pub fn list_named_containers() -> Result<Vec<NamedContainer>, crate::Error> {
    let records = list_records().map_err(MxcError::backend_error)?;
    Ok(records.into_iter().map(NamedContainer::from).collect())
}

/// Delete the named WSLc container `name`, its record, and (when it uses the
/// default per-container store) its image store.
///
/// Briefly boots a WSLc session on the container's store, so it fails while
/// the container is running.
pub fn remove_named_container(name: &str) -> Result<(), crate::Error> {
    validate_name(name).map_err(MxcError::malformed_request)?;
    let record = read_record(name)
        .map_err(MxcError::backend_error)?
        .ok_or_else(|| MxcError::not_provisioned(format!("no named WSLc container {name:?}")))?;
    let store = record.spec.storage_path;
    if Path::new(&store).exists() {
        let mut logger = Logger::new(Mode::Buffer);
        // SAFETY: called once per removal on this thread; the SDK handle and
        // every guard below stay alive for the whole call.
        unsafe { delete_container(name, &store, &mut logger) }.map_err(MxcError::backend_error)?;
    }
    delete_record(name).map_err(MxcError::backend_error)?;
    if is_default_store(name, &store) {
        remove_store_dir(Path::new(&store));
    }
    Ok(())
}

/// Delete the container `name` from `store`; a missing container is fine.
///
/// # Safety
/// Must run on a thread that may join the COM MTA.
unsafe fn delete_container(name: &str, store: &str, logger: &mut Logger) -> Result<(), String> {
    let sdk = sdk_init::init_and_load_sdk(logger).map_err(|r| r.error_message)?;
    let session = open_session(sdk, name, store)?;
    let c_name = CString::new(name).map_err(|e| e.to_string())?;
    let Some(container) = egress_gateway::open_container(sdk, session.as_raw(), &c_name)? else {
        let _ = writeln!(logger, "[WSLC] Named container {name} was already gone");
        return Ok(());
    };
    let mut err_msg = CoTaskMemPWSTR::null();
    let hr = sdk.WslcDeleteContainer(
        container.as_raw(),
        WslcDeleteContainerFlags::WSLC_DELETE_CONTAINER_FLAG_FORCE,
        err_msg.as_mut_ptr(),
    );
    if hr != S_OK {
        return Err(format!(
            "could not delete WSLc container {name}: {} (HRESULT 0x{:08X})",
            err_msg.to_string_lossy(),
            hr as u32
        ));
    }
    Ok(())
}

/// A session named `name` on `store`, for maintenance work.
///
/// # Safety
/// `sdk` must hold live function pointers and COM must be initialised here.
unsafe fn open_session(
    sdk: &'static WslcSdk,
    name: &str,
    store: &str,
) -> Result<WslcSessionGuard, String> {
    // Both buffers must outlive `WslcCreateSession`: the settings point into them.
    let name_wide = to_wide(name);
    let store_wide = to_wide(store);
    let mut settings = std::mem::zeroed::<WslcSessionSettings>();
    let hr = sdk.WslcInitSessionSettings(name_wide.as_ptr(), store_wide.as_ptr(), &mut settings);
    if hr != S_OK {
        return Err(sdk_error("WslcInitSessionSettings failed", hr, "").error_message);
    }
    let hr = sdk.WslcSetSessionSettingsTimeout(&mut settings, SESSION_BOOT_TIMEOUT_MS);
    if hr != S_OK {
        return Err(sdk_error("WslcSetSessionSettingsTimeout failed", hr, "").error_message);
    }
    let mut session: WslcSession = std::ptr::null_mut();
    let mut err_msg = CoTaskMemPWSTR::null();
    let hr = sdk.WslcCreateSession(&mut settings, &mut session, err_msg.as_mut_ptr());
    if hr != S_OK {
        return Err(format!(
            "could not open WSLc session {name} on {store} (is the container running?): {} \
             (HRESULT 0x{:08X})",
            err_msg.to_string_lossy(),
            hr as u32
        ));
    }
    Ok(WslcSessionGuard::from_raw(
        session,
        sdk.terminate_session_fn(),
        sdk.release_session_fn(),
    ))
}

/// Best effort: the VM may hold the store's disk for a moment after its
/// session ends, and a leftover folder only costs disk space.
fn remove_store_dir(store: &Path) {
    for _ in 0..10 {
        match std::fs::remove_dir_all(store) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(win: &str, ctr: &str, ro: bool) -> VolumeMount {
        VolumeMount {
            windows_path: win.to_string(),
            container_path: ctr.to_string(),
            read_only: ro,
        }
    }

    fn spec(mounts: &[VolumeMount]) -> NamedSpec {
        NamedSpec::new("img:1", r"C:\store", "bridged", false, &[], mounts)
    }

    #[test]
    fn identical_specs_match_regardless_of_order_and_path_case() {
        let a = spec(&[
            mount(r"C:\a", "/mnt/c/a", false),
            mount(r"D:\b", "/mnt/d/b", true),
        ]);
        let b = spec(&[
            mount(r"d:\B", "/mnt/d/B", true),
            mount(r"c:\A", "/mnt/c/A", false),
        ]);
        assert!(a.differences_from(&b).is_empty());
    }

    #[test]
    fn differences_name_each_mismatch() {
        let recorded = spec(&[mount(r"C:\a", "/mnt/c/a", false)]);
        let mut wanted = spec(&[
            mount(r"C:\a", "/mnt/c/a", true),
            mount(r"C:\new", "/mnt/c/new", false),
        ]);
        wanted.image = "img:2".to_string();
        wanted.gpu = true;
        let diff = wanted.differences_from(&recorded);
        assert!(diff.iter().any(|d| d.starts_with("image:")));
        assert!(diff.iter().any(|d| d.starts_with("gpu:")));
        assert!(diff
            .iter()
            .any(|d| d.contains(r"C:\new") && d.starts_with("mount not in container")));
        // Same folder with different access is a mismatch both ways.
        assert!(diff
            .iter()
            .any(|d| d.contains(r"C:\a") && d.starts_with("mount not in container")));
        assert!(diff
            .iter()
            .any(|d| d.contains(r"C:\a") && d.starts_with("mount not in request")));
    }

    #[test]
    fn store_paths_compare_like_windows_paths() {
        let mut a = spec(&[]);
        a.storage_path = r"C:\Store\".to_string();
        assert!(a.differences_from(&spec(&[])).is_empty());
    }

    #[test]
    fn records_round_trip_and_list_sorted() {
        let dir = tempfile::tempdir().unwrap();
        let b = NamedRecord::new("bravo", spec(&[mount(r"C:\a", "/mnt/c/a", false)]));
        let a = NamedRecord::new("alpha", spec(&[]));
        write_record_in(dir.path(), &b).unwrap();
        write_record_in(dir.path(), &a).unwrap();
        std::fs::write(dir.path().join("Not-A-Name.json"), "{}").unwrap();
        std::fs::write(dir.path().join("notes.txt"), "x").unwrap();

        let listed = list_records_in(dir.path()).unwrap();
        assert_eq!(listed, vec![a.clone(), b]);
        assert_eq!(
            read_record_at(&dir.path().join("alpha.json")).unwrap(),
            Some(a)
        );
        assert_eq!(
            read_record_at(&dir.path().join("missing.json")).unwrap(),
            None
        );
    }

    #[test]
    fn a_missing_records_dir_lists_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(list_records_in(&dir.path().join("absent"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_corrupt_record_is_reported_with_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dev.json");
        std::fs::write(&path, "not json").unwrap();
        let err = read_record_at(&path).unwrap_err();
        assert!(
            err.contains("dev.json") && err.contains("delete it"),
            "{err}"
        );
    }

    #[test]
    fn the_default_store_is_per_container() {
        let dev = default_store("dev").unwrap();
        assert!(dev.ends_with(r"named-containers\stores\dev"), "{dev}");
        assert!(is_default_store("dev", &dev.to_uppercase()));
        assert!(!is_default_store("other", &dev));
    }
}
