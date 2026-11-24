// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! WSL Container configuration types.

/// WSL Container settings carried by [`crate::v1::Containment::Wslc`].
///
/// [`Default`] matches the native backend's defaults: the `alpine:latest`
/// image, host-determined CPU/memory, no GPU, and the default store.
///
/// # Network policy
///
/// WSLC accepts the v1 directional network posture. Create-and-run execution
/// enforces egress rules and mixed directional defaults through the built-in
/// proxy. Container lifecycle operations support only all-deny isolation or
/// all-allow bridged networking, and reject any other posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslcConfig {
    /// Container image reference (e.g. `"alpine:latest"`, `"python:3.12"`).
    /// Pulled from its registry when the store misses, unless `image_tar_path`
    /// supplies it or the request's egress default is deny, which refuses the pull.
    pub image: String,
    /// Path to a local tar (a `docker save` archive or a rootfs) imported as
    /// the image.
    ///
    /// The image store is consulted **first**: if `image` is already cached the
    /// tar is skipped entirely, so supplying an updated tar under a name that
    /// is already present runs the stale cached content. Use a new `image` name
    /// (or clear the store) to pick up changed tar contents.
    pub image_tar_path: Option<String>,
    /// vCPUs for the session. `None` lets the host decide.
    pub cpu_count: Option<u32>,
    /// Memory for the session, in MB. `None` lets the host decide.
    pub memory_mb: Option<u64>,
    /// Enable GPU passthrough.
    pub gpu: bool,
    /// Override the WSLC session image-store path. `None` uses the SDK default.
    pub storage_path: Option<String>,
    /// Host → container TCP port forwards, as `(windows_port, container_port)`.
    /// Only TCP is supported (the WSLC runtime returns `E_NOTIMPL` for UDP).
    pub port_mappings: Vec<(u16, u16)>,
    /// NFSv3 exports to mount in the container for this run, e.g. folders a
    /// WSL distro serves on its loopback with a userspace NFS server.
    ///
    /// Each export is mounted in the container's mount namespace after the
    /// container starts and before the command runs, through the `wslc.exe` CLI
    /// attached to this request's session (it must be installed). The image
    /// needs `mkdir` and `mount`. The server must be reachable from the WSLc
    /// session VM: a WSL distro's `127.0.0.1` is, through WSL localhost
    /// forwarding.
    ///
    /// A `working_directory` can't be inside one, since the command starts with
    /// the container; `cd` there in the command instead.
    pub nfs_mounts: Vec<NfsMount>,
}

/// An NFSv3 export for [`WslcConfig::nfs_mounts`], mounted with the options
/// `vers=3,proto=tcp,nolock,soft` and the server's port for both NFS and MOUNT.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NfsMount {
    /// The server's IP address, as seen from the WSLc session VM (e.g. `127.0.0.1`).
    pub address: String,
    /// The server's port, used for both the NFS and MOUNT protocols.
    pub port: u16,
    /// The exported path on the server (e.g. `/home/me/proj`).
    pub export: String,
    /// The absolute path to mount it at in the container.
    pub container_path: String,
    /// Mount it read-only.
    pub read_only: bool,
}

impl Default for WslcConfig {
    fn default() -> Self {
        Self {
            image: "alpine:latest".to_string(),
            image_tar_path: None,
            cpu_count: None,
            memory_mb: None,
            gpu: false,
            storage_path: None,
            port_mappings: Vec::new(),
            nfs_mounts: Vec::new(),
        }
    }
}
