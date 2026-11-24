// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! NFS mounts for [`WslcConfig::nfs_mounts`](crate::configs::wslc::WslcConfig::nfs_mounts).
//!
//! The WSLC SDK can't run commands in a session's VM, so the mounts are made by
//! the `wslc.exe` CLI attached to the request's session (`wslc --session NAME
//! system session run`), which runs as root in the VM. There, the script finds
//! the started container's init PID and enters its mount namespace with
//! `nsenter -m` to make each mount point and mount the export. Checks of what is
//! already mounted read `/proc/PID/mounts` from the VM's side, because inside
//! the namespace `/proc/self` belongs to the container's PID namespace.
//!
//! A throwaway container's command is its init process, which starts with the
//! container; [`wait_for_mounts`] prefixes it with a wait for the mounts.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::configs::wslc::NfsMount;

/// How long the mount step may take, including waiting for the servers.
const MOUNT_TIMEOUT: Duration = Duration::from_secs(90);
/// How long a throwaway container's command waits for its mounts, in tenths of a second.
const WAIT_TENTHS: u32 = 900;

/// `s` quoted for a POSIX shell.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `path` as `/proc/*/mounts` writes it (space, tab, newline and backslash octal-escaped).
fn mounts_escape(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for c in path.chars() {
        match c {
            ' ' => out.push_str(r"\040"),
            '\t' => out.push_str(r"\011"),
            '\n' => out.push_str(r"\012"),
            '\\' => out.push_str(r"\134"),
            c => out.push(c),
        }
    }
    out
}

fn target(mount: &NfsMount) -> &str {
    match mount.container_path.trim_end_matches('/') {
        "" => "/",
        path => path,
    }
}

fn options(mount: &NfsMount) -> String {
    let port = mount.port;
    format!(
        "{}vers=3,addr={},port={port},mountport={port},mountvers=3,mountproto=tcp,proto=tcp,nolock,soft,timeo=600,retrans=3",
        if mount.read_only { "ro," } else { "" },
        mount.address,
    )
}

/// Shell code that waits until every mount in `mounts` is in place in this
/// container, run before a throwaway container's command.
pub(crate) fn wait_for_mounts(mounts: &[NfsMount]) -> String {
    let mut script = String::new();
    for mount in mounts {
        let needle = sh_quote(&format!(" {} nfs ", mounts_escape(target(mount))));
        script += &format!(
            "__mxc_i=0; while ! grep -qF -- {needle} /proc/self/mounts; do \
             __mxc_i=$((__mxc_i+1)); if [ \"$__mxc_i\" -ge {WAIT_TENTHS} ]; then \
             echo {msg} >&2; exit 125; fi; sleep 0.1; done; ",
            msg = sh_quote(&format!("mxc: NFS mount {} did not appear", target(mount))),
        );
    }
    script + "unset __mxc_i; "
}

/// The script run as root in the session VM that mounts `mounts` in container `container_id`.
fn mount_script(container_id: &str, mounts: &[NfsMount]) -> String {
    let mut script = format!(
        "set -e; PID=$(docker inspect -f '{{{{.State.Pid}}}}' {id}); \
         if [ -z \"$PID\" ] || [ \"$PID\" = 0 ]; then echo 'the container is not running' >&2; exit 1; fi; ",
        id = sh_quote(container_id),
    );
    for mount in mounts {
        let target = target(mount);
        let server = format!("{}/{}", mount.address, mount.port);
        script += &format!(
            "T={t}; M={m}; \
             i=0; until timeout 1 sh -c {probe} 2>/dev/null; do i=$((i+1)); \
             if [ $i -ge 40 ]; then echo {unreachable} >&2; exit 1; fi; sleep 0.25; done; \
             if grep -F -- \" $M nfs \" /proc/$PID/mounts | grep -qF -- {port_opt}; then :; else \
             if grep -qF -- \" $M nfs \" /proc/$PID/mounts; then nsenter -t \"$PID\" -m umount -l \"$T\"; fi; \
             nsenter -t \"$PID\" -m mkdir -p \"$T\"; \
             nsenter -t \"$PID\" -m mount -i -t nfs -o {opts} {source} \"$T\"; fi; ",
            t = sh_quote(target),
            m = sh_quote(&mounts_escape(target)),
            probe = sh_quote(&format!("exec 3<>/dev/tcp/{server}")),
            unreachable = sh_quote(&format!(
                "cannot reach the NFS server at {}:{} from the WSLc session",
                mount.address, mount.port
            )),
            port_opt = sh_quote(&format!(",port={},", mount.port)),
            opts = sh_quote(&options(mount)),
            source = sh_quote(&format!(":{}", mount.export)),
        );
    }
    script
}

/// The `wslc.exe` CLI: on `PATH`, else in WSL's install folder.
fn wslc_exe() -> PathBuf {
    if let Some(found) = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join("wslc.exe"))
            .find(|exe| exe.is_file())
    }) {
        return found;
    }
    let program_files =
        std::env::var_os("ProgramFiles").map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
    program_files.join(r"WSL\wslc.exe")
}

/// Mounts `mounts` in the started container `container_id` of session `session`.
pub(crate) fn mount(session: &str, container_id: &str, mounts: &[NfsMount]) -> Result<(), String> {
    let exe = wslc_exe();
    let mut child = Command::new(&exe)
        .args(["--session", session, "system", "session", "run", "sh", "-c"])
        .arg(mount_script(container_id, mounts))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run {}: {e}", exe.display()))?;
    let mut stderr = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(stderr) = stderr.as_mut() {
            let _ = stderr.read_to_string(&mut text);
        }
        text
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() < MOUNT_TIMEOUT => std::thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("mounting NFS exports timed out after {}s", MOUNT_TIMEOUT.as_secs()));
            }
            Err(e) => return Err(format!("waiting for {}: {e}", exe.display())),
        }
    };
    let stderr = reader.join().unwrap_or_default();
    if status.success() {
        Ok(())
    } else {
        Err(format!("mounting NFS exports failed ({status}): {}", stderr.trim()))
    }
}

/// A one-line description of `mounts` for the log.
pub(crate) fn describe(mounts: &[NfsMount]) -> String {
    mounts
        .iter()
        .map(|m| {
            format!(
                "{}:{}:{} at {}{}",
                m.address,
                m.port,
                m.export,
                target(m),
                if m.read_only { " (read-only)" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}
