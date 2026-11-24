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
    /// Run in a persistent, named container instead of a throwaway one.
    ///
    /// If a container with this name exists it is started (if stopped) and the
    /// command runs inside it, so files and installed packages from earlier runs
    /// are still there. Otherwise it is created and kept. Either way it is
    /// stopped, not deleted, when the command ends. List and remove named
    /// containers with `mxc_sdk::v1::wslc`.
    ///
    /// The name is 1-63 characters from `[a-z0-9_.-]`, starting with a letter or
    /// digit, and is unique per Windows user. A container keeps the image,
    /// mounts, network mode, port mappings, GPU setting and store it was created
    /// with; a request that differs in any of them fails and names the
    /// difference. With no `storage_path`, each named container gets its own
    /// store under `%LOCALAPPDATA%\Microsoft\MXC\wslc\named-containers`.
    ///
    /// A named container runs one command at a time, and cannot use proxied
    /// (rule-based) egress.
    pub name: Option<String>,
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
            name: None,
        }
    }
}

const MAX_CONTAINER_NAME_LEN: usize = 63;

/// Check a [`WslcConfig::name`]: 1-63 of `[a-z0-9_.-]`, starting with a letter
/// or digit. The name doubles as the WSLc session name and a file name.
pub(crate) fn validate_container_name(name: &str) -> Result<(), String> {
    let valid = name.len() <= MAX_CONTAINER_NAME_LEN
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        });
    if valid {
        Ok(())
    } else {
        Err(format!(
            "invalid WSLc container name {name:?}: use 1-{MAX_CONTAINER_NAME_LEN} characters \
             from [a-z0-9_.-], starting with a letter or digit"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::validate_container_name;

    #[test]
    fn container_names_follow_the_documented_rules() {
        for ok in ["a", "dev", "my-box_1.2", "0abc", &"a".repeat(63)] {
            assert!(validate_container_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "Dev",
            "-dev",
            ".dev",
            "a b",
            "a/b",
            r"a\b",
            "é",
            &"a".repeat(64),
        ] {
            assert!(validate_container_name(bad).is_err(), "{bad}");
        }
    }
}
