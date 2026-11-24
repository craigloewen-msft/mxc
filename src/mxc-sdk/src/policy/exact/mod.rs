// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use std::num::NonZeroU16;

use crate::mxc_common::config_parser::{load_one_shot_request_from_contract, ExactOneShotContract};
use crate::mxc_common::logger::{Logger, Mode};
use crate::mxc_common::mxc_error::MxcError;

use crate::configs::{LxcConfig, ProcessContainerConfig, SeatbeltConfig};

use super::{ContainerPolicy, Containment, PreparedContainerRequest};

macro_rules! optional {
    ($module:ident, $value:expr) => {
        match $value {
            Some(value) => $module::OptionalField::present(value),
            None => $module::OptionalField::default(),
        }
    };
}

mod v1_0;

struct PreparedInput<'a> {
    policy: &'a ContainerPolicy,
    containment: &'a Containment,
    script: &'a str,
    container_id: String,
}

fn error(message: impl Into<String>) -> MxcError {
    MxcError::malformed_request(message)
}

fn non_empty_port(value: u16, field: &str) -> Result<NonZeroU16, MxcError> {
    NonZeroU16::new(value).ok_or_else(|| error(format!("{field} must be non-zero")))
}

fn selected_process_container(containment: &Containment) -> Option<ProcessContainerConfig> {
    match containment {
        Containment::ProcessContainer(process_container) => Some(process_container.clone()),
        _ => None,
    }
}

fn selected_seatbelt(containment: &Containment) -> Option<SeatbeltConfig> {
    match containment {
        Containment::Seatbelt(seatbelt) => Some(seatbelt.clone()),
        _ => None,
    }
}

fn selected_lxc(containment: &Containment) -> Option<LxcConfig> {
    match containment {
        Containment::Lxc(lxc) => Some(lxc.clone()),
        _ => None,
    }
}

fn container_id(container_name: Option<&str>) -> String {
    container_name
        .map(str::to_string)
        .unwrap_or_else(crate::mxc_common::id::mint_random_token)
}

/// The name of the persistent WSLc container `containment` asks for, if any.
fn wslc_container_name(containment: &Containment) -> Option<&str> {
    match containment {
        Containment::Wslc(wslc) => wslc.name.as_deref(),
        _ => None,
    }
}

/// The request's container id: a named WSLc container is addressed by its
/// name, which a separately supplied `container_name` must not contradict.
fn resolve_container_id(
    containment: &Containment,
    container_name: Option<&str>,
) -> Result<String, MxcError> {
    let Some(name) = wslc_container_name(containment) else {
        return Ok(container_id(container_name));
    };
    crate::configs::wslc::validate_container_name(name).map_err(error)?;
    match container_name {
        Some(other) if other != name => Err(error(format!(
            "container name {other:?} conflicts with the WSLc container name {name:?}; \
             set only WslcConfig::name"
        ))),
        _ => Ok(name.to_string()),
    }
}

pub(super) fn build_request(
    policy: &ContainerPolicy,
    containment: &Containment,
    script: &str,
    container_name: Option<&str>,
) -> Result<PreparedContainerRequest, crate::Error> {
    if script.is_empty() {
        return Err(error("script parameter is required").into());
    }
    let prepared = PreparedInput {
        policy,
        containment,
        script,
        container_id: resolve_container_id(containment, container_name)?,
    };
    let contract = ExactOneShotContract::V1_0(Box::new(v1_0::build(&prepared)?));
    let mut logger = Logger::new(Mode::Buffer);
    let mut inner =
        load_one_shot_request_from_contract(contract, &mut logger).map_err(|error| {
            MxcError::malformed_request(format!("failed to build request: {error}"))
        })?;
    inner.requested_sandbox_kind = Some(containment.telemetry_kind());
    // NFS mounts are an SDK-only setting with no policy contract field.
    if let Containment::Wslc(wslc) = containment {
        if !wslc.nfs_mounts.is_empty() {
            for mount in &wslc.nfs_mounts {
                validate_nfs_mount(mount)?;
            }
            inner.wslc.get_or_insert_with(Default::default).nfs_mounts = wslc.nfs_mounts.clone();
        }
    }
    Ok(PreparedContainerRequest { inner })
}

/// Rejects an [`NfsMount`](crate::configs::wslc::NfsMount) that can't be mounted as given.
fn validate_nfs_mount(mount: &crate::configs::wslc::NfsMount) -> Result<(), MxcError> {
    let path_ok = |p: &str| p.starts_with('/') && !p.chars().any(|c| c.is_control());
    if mount.address.is_empty()
        || !mount.address.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-'))
    {
        return Err(error(format!("NFS mount address {:?} is not an IP address or host name", mount.address)));
    }
    if mount.port == 0 {
        return Err(error("NFS mount port must be non-zero"));
    }
    if !path_ok(&mount.export) {
        return Err(error(format!("NFS export {:?} must be an absolute path", mount.export)));
    }
    if !path_ok(&mount.container_path) || mount.container_path.trim_end_matches('/').is_empty() {
        return Err(error(format!(
            "NFS mount container path {:?} must be an absolute path other than /",
            mount.container_path
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::configs::ProcessContainerNetwork;
    use crate::policy::{
        NetworkAction, NetworkEgressPolicy, NetworkIngressPolicy, NetworkPolicy,
        NetworkRuntimeConfig,
    };

    use super::*;

    fn process_container_with_proxy_peer(peer: &str) -> Containment {
        Containment::ProcessContainer(ProcessContainerConfig {
            network: Some(ProcessContainerNetwork {
                allowed_proxy_peer: Some(peer.to_string()),
            }),
            ..Default::default()
        })
    }

    #[test]
    fn microvm_zero_memory_json_fails_during_normalization() {
        use crate::mxc_common::{config_parser::ParseError, error::WxcError};

        let json = r#"{
            "version":"1.1.0-alpha",
            "containment":"microvm",
            "process":{"commandLine":"echo hello"},
            "microvm":{"image":"docker.io/library/python:3.12-alpine","provision":{"memoryMib":0}}
        }"#;
        let error = crate::mxc_common::config_parser::load_mxc_request_from_json(
            json,
            &mut Logger::new(Mode::Buffer),
        )
        .unwrap_err();
        let ParseError::OneShot(WxcError::ConfigParse(message)) = error else {
            panic!("expected malformed one-shot memory settings, got {error:?}");
        };
        assert_eq!(
            message,
            "microvm.provision.memoryMib must be greater than zero"
        );
    }

    fn assert_blank_proxy_peer_uses_shared_validation(peer: &str) {
        let policy = ContainerPolicy::default();
        let containment = process_container_with_proxy_peer(peer);
        let prepared = PreparedInput {
            policy: &policy,
            containment: &containment,
            script: "echo hello",
            container_id: "proxy-validation".to_string(),
        };
        let contract = ExactOneShotContract::V1_0(Box::new(v1_0::build(&prepared).unwrap()));
        let mut logger = Logger::new(Mode::Buffer);
        let shared_error = load_one_shot_request_from_contract(contract, &mut logger).unwrap_err();
        assert!(shared_error
            .to_string()
            .contains("processContainer.network.allowedProxyPeer must not be blank"));

        let error = build_request(&policy, &containment, "echo hello", None).unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::MalformedRequest);
        assert_eq!(
            error.message,
            format!("failed to build request: {shared_error}")
        );
    }

    #[test]
    fn rejects_empty_allowed_proxy_peer() {
        assert_blank_proxy_peer_uses_shared_validation("");
    }

    #[test]
    fn rejects_whitespace_only_allowed_proxy_peer() {
        assert_blank_proxy_peer_uses_shared_validation(" \t\r\n");
    }

    #[test]
    fn preserves_nonempty_allowed_proxy_peer() {
        let policy = ContainerPolicy {
            network: Some(NetworkPolicy {
                egress: Some(NetworkEgressPolicy {
                    default: Some(NetworkAction::Deny),
                    ..Default::default()
                }),
                ingress: Some(NetworkIngressPolicy {
                    default: Some(NetworkAction::Allow),
                    host_loopback: Some(NetworkAction::Deny),
                }),
                runtime_config: Some(NetworkRuntimeConfig {
                    network_proxy: Some("http://127.0.0.1:8080".to_string()),
                }),
            }),
            ..Default::default()
        };
        let request = build_request(
            &policy,
            &process_container_with_proxy_peer(" Contoso.Proxy_123 "),
            "echo hello",
            None,
        )
        .unwrap();

        assert_eq!(
            request.inner.policy.allowed_proxy_peer.as_deref(),
            Some(" Contoso.Proxy_123 ")
        );
    }

    fn wslc_named(name: Option<&str>) -> Containment {
        Containment::Wslc(crate::configs::WslcConfig {
            name: name.map(str::to_string),
            ..Default::default()
        })
    }

    #[test]
    fn a_named_wslc_container_is_addressed_by_name_and_kept() {
        let policy = ContainerPolicy::default();
        let request = build_request(&policy, &wslc_named(Some("dev")), "true", None).unwrap();
        assert_eq!(request.inner.container_id, "dev");
        assert!(!request.inner.lifecycle.destroy_on_exit);

        // Repeating the same name as container_name is not a conflict.
        let request =
            build_request(&policy, &wslc_named(Some("dev")), "true", Some("dev")).unwrap();
        assert_eq!(request.inner.container_id, "dev");
    }

    #[test]
    fn an_unnamed_wslc_container_is_still_destroyed() {
        let policy = ContainerPolicy::default();
        let request = build_request(&policy, &wslc_named(None), "true", None).unwrap();
        assert!(request.inner.lifecycle.destroy_on_exit);
        assert_ne!(request.inner.container_id, "");
    }

    #[test]
    fn a_named_wslc_container_rejects_a_bad_or_conflicting_name() {
        let policy = ContainerPolicy::default();
        let error = build_request(&policy, &wslc_named(Some("Dev")), "true", None).unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::MalformedRequest);
        assert!(
            error.message.contains("invalid WSLc container name"),
            "{}",
            error.message
        );

        let error =
            build_request(&policy, &wslc_named(Some("dev")), "true", Some("other")).unwrap_err();
        assert_eq!(error.code, crate::ErrorCode::MalformedRequest);
        assert!(error.message.contains("conflicts"), "{}", error.message);
    }
}
