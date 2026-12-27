//! Private macOS host-directory probe execution and deterministic retry backoff computation for [`super`].

#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::Ordering;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, MAX_RETRY_BACKOFF_MILLIS, PrincipalPermissionScope,
};

use crate::error::{MacosDirectorySourceKind, MacosPlatformPathsError};

use super::interface::{
    MACOS_COMPACT_SLUG_FNV_OFFSET_BASIS, MACOS_COMPACT_SLUG_FNV_PRIME, MacosHostDirectoryProbe,
};
use super::layout::MacosBaseDirectories;

#[cfg(target_os = "macos")]
fn normalize_macos_env_dir(raw: &str) -> Option<String> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw == "/"
        || raw
            .as_bytes()
            .iter()
            .any(|&byte| byte == 0_u8 || byte < 0x20_u8 || byte == 0x7F_u8)
    {
        return None;
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let has_bad_segment = trimmed.strip_prefix('/').is_none_or(|rest| {
        rest.split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    });
    if has_bad_segment {
        return None;
    }
    Some(trimmed.to_owned())
}

#[cfg(target_os = "macos")]
fn live_macos_base_directories(
    permission_scope: PrincipalPermissionScope,
    requested_architecture: HostArchitectureIdentifier,
) -> Result<MacosBaseDirectories, MacosPlatformPathsError> {
    #[cfg(target_arch = "x86_64")]
    let host_arch = HostArchitectureIdentifier::X86_64;
    #[cfg(target_arch = "aarch64")]
    let host_arch = HostArchitectureIdentifier::Aarch64;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    return Err(MacosPlatformPathsError::UnsupportedHostArchitecture {
        architecture: requested_architecture,
    });

    if host_arch != requested_architecture {
        return Err(MacosPlatformPathsError::UnsupportedHostArchitecture {
            architecture: requested_architecture,
        });
    }

    match permission_scope {
        PrincipalPermissionScope::HolderUserExclusive => {
            let home_dir = std::env::var("HOME")
                .ok()
                .and_then(|raw| normalize_macos_env_dir(&raw))
                .ok_or(MacosPlatformPathsError::MissingMacosBaseDirectory {
                    source: MacosDirectorySourceKind::HomeEnvironment,
                    permission_scope,
                })?;
            let tmp_dir = std::env::var("TMPDIR")
                .ok()
                .and_then(|raw| normalize_macos_env_dir(&raw));
            Ok(MacosBaseDirectories {
                home_dir,
                tmp_dir,
                #[cfg(any(test, feature = "test-support"))]
                oversized_root: None,
                #[cfg(any(test, feature = "test-support"))]
                coinciding_roots: false,
            })
        }
        PrincipalPermissionScope::ServicePrincipalExclusive => Ok(MacosBaseDirectories {
            home_dir: "/Library".to_owned(),
            tmp_dir: Some("/private/tmp".to_owned()),
            #[cfg(any(test, feature = "test-support"))]
            oversized_root: None,
            #[cfg(any(test, feature = "test-support"))]
            coinciding_roots: false,
        }),
    }
}

#[cfg(not(target_os = "macos"))]
const fn live_macos_base_directories(
    _permission_scope: PrincipalPermissionScope,
    _requested_architecture: HostArchitectureIdentifier,
) -> Result<MacosBaseDirectories, MacosPlatformPathsError> {
    Err(MacosPlatformPathsError::UnsupportedHostOperatingSystem)
}

pub(super) const fn deadline_source_for_probe(
    probe: &MacosHostDirectoryProbe,
    permission_scope: PrincipalPermissionScope,
) -> MacosDirectorySourceKind {
    match probe {
        MacosHostDirectoryProbe::Live => match permission_scope {
            PrincipalPermissionScope::HolderUserExclusive => {
                MacosDirectorySourceKind::HomeEnvironment
            }
            PrincipalPermissionScope::ServicePrincipalExclusive => {
                MacosDirectorySourceKind::ServicePrincipalRootDirectory
            }
        },
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::PendingForever { source }
        | MacosHostDirectoryProbe::MissingBaseDir { source }
        | MacosHostDirectoryProbe::TransientCountdown { source, .. } => *source,
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::DeterministicHealthy { .. }
        | MacosHostDirectoryProbe::StaticError(_)
        | MacosHostDirectoryProbe::NonExclusiveScope { .. }
        | MacosHostDirectoryProbe::OversizedRoot { .. }
        | MacosHostDirectoryProbe::CoincidingBaseDirs => MacosDirectorySourceKind::HomeEnvironment,
    }
}

pub(super) async fn probe_macos_base_directories(
    probe: &MacosHostDirectoryProbe,
    permission_scope: PrincipalPermissionScope,
    requested_architecture: HostArchitectureIdentifier,
) -> Result<MacosBaseDirectories, MacosPlatformPathsError> {
    match probe {
        MacosHostDirectoryProbe::Live => {
            live_macos_base_directories(permission_scope, requested_architecture)
        }
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::DeterministicHealthy { home_dir, tmp_dir } => {
            Ok(MacosBaseDirectories {
                home_dir: home_dir.clone(),
                tmp_dir: tmp_dir.clone(),
                oversized_root: None,
                coinciding_roots: false,
            })
        }
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::StaticError(error) => Err(error.clone()),
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::NonExclusiveScope { store_root } => {
            Err(MacosPlatformPathsError::NonExclusivePermissionScope {
                store_root: *store_root,
                permission_scope,
            })
        }
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::MissingBaseDir { source } => {
            Err(MacosPlatformPathsError::MissingMacosBaseDirectory {
                source: *source,
                permission_scope,
            })
        }
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::OversizedRoot { store_root } => Ok(MacosBaseDirectories {
            home_dir: "/Users/ct-holder".to_owned(),
            tmp_dir: None,
            oversized_root: Some(*store_root),
            coinciding_roots: false,
        }),
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::CoincidingBaseDirs => Ok(MacosBaseDirectories {
            home_dir: "/Users/ct-holder".to_owned(),
            tmp_dir: None,
            oversized_root: None,
            coinciding_roots: true,
        }),
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::PendingForever { .. } => {
            std::future::pending::<Result<MacosBaseDirectories, MacosPlatformPathsError>>().await
        }
        #[cfg(any(test, feature = "test-support"))]
        MacosHostDirectoryProbe::TransientCountdown {
            source,
            failure_class,
            remaining_failures,
            home_dir,
            tmp_dir,
        } => {
            let mut current = remaining_failures.load(Ordering::Acquire);
            while current > 0 {
                match remaining_failures.compare_exchange_weak(
                    current,
                    current.saturating_sub(1),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        return Err(MacosPlatformPathsError::TransientOsDiscoveryFailure {
                            source: *source,
                            failure_class: *failure_class,
                            attempts_made: 1,
                        });
                    }
                    Err(observed) => {
                        current = observed;
                    }
                }
            }
            Ok(MacosBaseDirectories {
                home_dir: home_dir.clone(),
                tmp_dir: tmp_dir.clone(),
                oversized_root: None,
                coinciding_roots: false,
            })
        }
    }
}

pub(super) fn compute_retry_backoff_millis(
    base_backoff_millis: u64,
    retry_index: u8,
    execution_key: &ExecutionStageIdempotencyKey,
) -> u64 {
    let shift = u32::from(retry_index.min(6));
    let factor = 1_u64.checked_shl(shift).unwrap_or(64);
    let exponential = base_backoff_millis.saturating_mul(factor);

    let mut hash = MACOS_COMPACT_SLUG_FNV_OFFSET_BASIS;
    for &byte in execution_key.correlation_id() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(MACOS_COMPACT_SLUG_FNV_PRIME);
    }
    hash ^= u64::from(retry_index);
    hash = hash.wrapping_mul(MACOS_COMPACT_SLUG_FNV_PRIME);

    let jitter_window = (base_backoff_millis / 2).max(1);
    let jitter = hash.checked_rem(jitter_window).unwrap_or(0);
    exponential
        .saturating_add(jitter)
        .min(MAX_RETRY_BACKOFF_MILLIS)
}
