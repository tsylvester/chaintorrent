//! Private Linux XDG/FHS path resolution, compact `13`-byte FNV-1a fallback, and six-root non-coincidence validation for [`super`].

use std::collections::BTreeMap;
use std::fmt::Write;

use platform_paths_port::declaration::{PrincipalPermissionScope, StoreRootKind};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, PrincipalIdView};

use crate::error::{LinuxEnvironmentVariable, LinuxPlatformPathsError};
use crate::settings::LinuxPlatformPathsSettings;

#[cfg(any(test, feature = "test-support"))]
use super::interface::LinuxTestHostFault;
use super::interface::{
    LINUX_COMPACT_SLUG_FNV_OFFSET_BASIS, LINUX_COMPACT_SLUG_FNV_PRIME, LinuxEnvironmentBackend,
};

fn has_ascii_control_or_nul(value: &str) -> bool {
    value.bytes().any(|byte| byte < 0x20_u8 || byte == 0x7F_u8)
}

fn is_canonical_non_root_posix_path(path: &str) -> bool {
    if !path.starts_with('/') || path == "/" || path.ends_with('/') {
        return false;
    }
    if path.contains('\\') || has_ascii_control_or_nul(path) {
        return false;
    }
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    !rest
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

fn read_env_var(
    backend: &LinuxEnvironmentBackend,
    variable: LinuxEnvironmentVariable,
    store_root: StoreRootKind,
) -> Result<Option<String>, LinuxPlatformPathsError> {
    let raw_string = match backend {
        LinuxEnvironmentBackend::HostOs => {
            let Some(os_value) = std::env::var_os(variable.env_var_name()) else {
                return Ok(None);
            };
            match os_value.into_string() {
                Ok(text) => text,
                Err(_) => {
                    return Err(
                        LinuxPlatformPathsError::InvalidEnvironmentVariableEncoding {
                            variable,
                            store_root,
                        },
                    );
                }
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        LinuxEnvironmentBackend::TestEnv(state) => {
            let Some(raw_bytes) = state.variables.get(&variable) else {
                return Ok(None);
            };
            match std::str::from_utf8(raw_bytes) {
                Ok(text) => text.to_owned(),
                Err(_) => {
                    return Err(
                        LinuxPlatformPathsError::InvalidEnvironmentVariableEncoding {
                            variable,
                            store_root,
                        },
                    );
                }
            }
        }
    };
    if raw_string.is_empty() {
        return Ok(None);
    }
    if has_ascii_control_or_nul(&raw_string) {
        return Err(
            LinuxPlatformPathsError::InvalidEnvironmentVariableEncoding {
                variable,
                store_root,
            },
        );
    }
    Ok(Some(raw_string))
}

fn validate_posix_base_dir(
    raw_dir: &str,
    store_root: StoreRootKind,
    max_path_bytes: u16,
) -> Result<String, LinuxPlatformPathsError> {
    if !is_canonical_non_root_posix_path(raw_dir) {
        return Err(LinuxPlatformPathsError::RelativeOrNonCanonicalPath { store_root });
    }
    if raw_dir.len() > usize::from(max_path_bytes) {
        return Err(LinuxPlatformPathsError::PathExceedsByteLimit {
            store_root,
            actual_bytes: raw_dir.len(),
            max_allowed_bytes: max_path_bytes,
        });
    }
    Ok(raw_dir.to_owned())
}

fn encode_principal_slug(principal: &PrincipalIdView) -> String {
    let (prefix, bytes): (&str, &[u8]) = match principal {
        PrincipalIdView::EvmBytes20(view) => ("evm20_", &view.bytes),
        PrincipalIdView::ProtocolBytes64(view) => ("pq64_", &view.bytes),
    };
    let capacity = prefix
        .len()
        .saturating_add(bytes.len().saturating_mul(2_usize));
    let mut slug = String::with_capacity(capacity);
    slug.push_str(prefix);
    for &byte in bytes {
        let _ = write!(slug, "{byte:02x}");
    }
    slug
}

fn compact_principal_tag(principal: &PrincipalIdView) -> String {
    let (form, bytes): (PrincipalIdFormDescriptor, &[u8]) = match principal {
        PrincipalIdView::EvmBytes20(view) => (PrincipalIdFormDescriptor::EvmBytes20, &view.bytes),
        PrincipalIdView::ProtocolBytes64(view) => {
            (PrincipalIdFormDescriptor::ProtocolBytes64, &view.bytes)
        }
    };
    let mut hash = LINUX_COMPACT_SLUG_FNV_OFFSET_BASIS;
    hash ^= u64::from(form.wire_code());
    hash = hash.wrapping_mul(LINUX_COMPACT_SLUG_FNV_PRIME);
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(LINUX_COMPACT_SLUG_FNV_PRIME);
    }
    let folded_u64 = (hash ^ (hash >> 32_u32)) & 0xFFFF_FFFF_u64;
    let folded_u32 = u32::try_from(folded_u64).unwrap_or(0_u32);
    format!("{folded_u32:08x}")
}

fn compact_root_path(
    permission_scope: PrincipalPermissionScope,
    tag: &str,
    root: StoreRootKind,
) -> String {
    let scope_char = match permission_scope {
        PrincipalPermissionScope::HolderUserExclusive => 'u',
        PrincipalPermissionScope::ServicePrincipalExclusive => 's',
    };
    let root_char = match root {
        StoreRootKind::Config => 'c',
        StoreRootKind::PlaintextCas => 'p',
        StoreRootKind::CiphertextStore => 'x',
        StoreRootKind::JobStore => 'j',
        StoreRootKind::LogsAndMetrics => 'l',
        StoreRootKind::Temporary => 't',
    };
    format!("/l{scope_char}{tag}/{root_char}")
}

fn resolve_holder_user_base(
    backend: &LinuxEnvironmentBackend,
    root: StoreRootKind,
    max_path_bytes: u16,
) -> Result<String, LinuxPlatformPathsError> {
    let preferred_vars: &[LinuxEnvironmentVariable] = match root {
        StoreRootKind::Config => &[LinuxEnvironmentVariable::XdgConfigHome],
        StoreRootKind::PlaintextCas | StoreRootKind::CiphertextStore => {
            &[LinuxEnvironmentVariable::XdgDataHome]
        }
        StoreRootKind::JobStore | StoreRootKind::LogsAndMetrics => {
            &[LinuxEnvironmentVariable::XdgStateHome]
        }
        StoreRootKind::Temporary => &[
            LinuxEnvironmentVariable::XdgRuntimeDir,
            LinuxEnvironmentVariable::Tmpdir,
            LinuxEnvironmentVariable::XdgCacheHome,
        ],
    };
    for &var in preferred_vars {
        if let Some(raw) = read_env_var(backend, var, root)? {
            return validate_posix_base_dir(&raw, root, max_path_bytes);
        }
    }
    let Some(raw_home) = read_env_var(backend, LinuxEnvironmentVariable::Home, root)? else {
        return Err(
            LinuxPlatformPathsError::MissingRequiredEnvironmentVariable {
                variable: LinuxEnvironmentVariable::Home,
                permission_scope: PrincipalPermissionScope::HolderUserExclusive,
                store_root: root,
            },
        );
    };
    let home = validate_posix_base_dir(&raw_home, root, max_path_bytes)?;
    let fallback_subdir = match root {
        StoreRootKind::Config => ".config",
        StoreRootKind::PlaintextCas | StoreRootKind::CiphertextStore => ".local/share",
        StoreRootKind::JobStore | StoreRootKind::LogsAndMetrics => ".local/state",
        StoreRootKind::Temporary => ".cache",
    };
    Ok(format!("{home}/{fallback_subdir}"))
}

fn full_linux_root_path(
    backend: &LinuxEnvironmentBackend,
    permission_scope: PrincipalPermissionScope,
    slug: &str,
    root: StoreRootKind,
    max_path_bytes: u16,
) -> Result<String, LinuxPlatformPathsError> {
    match permission_scope {
        PrincipalPermissionScope::HolderUserExclusive => {
            let base = resolve_holder_user_base(backend, root, max_path_bytes)?;
            let leaf = match root {
                StoreRootKind::Config => "config",
                StoreRootKind::PlaintextCas => "plaintext-cas",
                StoreRootKind::CiphertextStore => "ciphertext-store",
                StoreRootKind::JobStore => "job-store",
                StoreRootKind::LogsAndMetrics => "logs-and-metrics",
                StoreRootKind::Temporary => "tmp",
            };
            Ok(format!("{base}/chaintorrent/{slug}/{leaf}"))
        }
        PrincipalPermissionScope::ServicePrincipalExclusive => {
            let path = match root {
                StoreRootKind::Config => format!("/etc/chaintorrent/{slug}/config"),
                StoreRootKind::PlaintextCas => {
                    format!("/var/lib/chaintorrent/{slug}/plaintext-cas")
                }
                StoreRootKind::CiphertextStore => {
                    format!("/var/lib/chaintorrent/{slug}/ciphertext-store")
                }
                StoreRootKind::JobStore => format!("/var/lib/chaintorrent/{slug}/job-store"),
                StoreRootKind::LogsAndMetrics => {
                    format!("/var/log/chaintorrent/{slug}/logs-and-metrics")
                }
                StoreRootKind::Temporary => format!("/run/chaintorrent/{slug}/tmp"),
            };
            Ok(path)
        }
    }
}

fn posix_paths_coincide_or_nest(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    if let Some(rest) = right.strip_prefix(left)
        && rest.starts_with('/')
    {
        return true;
    }
    if let Some(rest) = left.strip_prefix(right)
        && rest.starts_with('/')
    {
        return true;
    }
    false
}

pub(super) fn resolve_six_roots(
    backend: &LinuxEnvironmentBackend,
    settings: &LinuxPlatformPathsSettings,
    principal: &PrincipalIdView,
    permission_scope: PrincipalPermissionScope,
    max_path_bytes: u16,
) -> Result<BTreeMap<StoreRootKind, String>, LinuxPlatformPathsError> {
    let max_bytes_usize = usize::from(max_path_bytes);
    let slug = encode_principal_slug(principal);
    let mut resolved: BTreeMap<StoreRootKind, String> = BTreeMap::new();
    let mut non_overridden_needs_compact = false;

    for kind in StoreRootKind::ALL {
        if let Some(override_path) = settings.override_for(kind) {
            let override_bytes = usize::from(override_path.byte_len());
            if override_bytes > max_bytes_usize {
                return Err(LinuxPlatformPathsError::PathExceedsByteLimit {
                    store_root: kind,
                    actual_bytes: override_bytes,
                    max_allowed_bytes: max_path_bytes,
                });
            }
            let _ = resolved.insert(kind, override_path.as_str().to_owned());
        } else {
            let full =
                full_linux_root_path(backend, permission_scope, &slug, kind, max_path_bytes)?;
            if full.len() > max_bytes_usize {
                non_overridden_needs_compact = true;
            }
            let _ = resolved.insert(kind, full);
        }
    }

    if non_overridden_needs_compact {
        let tag = compact_principal_tag(principal);
        for kind in StoreRootKind::ALL {
            if settings.override_for(kind).is_none() {
                let compact = compact_root_path(permission_scope, &tag, kind);
                let _ = resolved.insert(kind, compact);
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    if let LinuxEnvironmentBackend::TestEnv(state) = backend
        && let Some(LinuxTestHostFault::CoincidentStoreRoots {
            first_root,
            second_root,
        }) = state.fault
        && let Some(first_path) = resolved.get(&first_root).cloned()
    {
        let _ = resolved.insert(second_root, first_path);
    }

    for (left_idx, &left_root) in StoreRootKind::ALL.iter().enumerate() {
        let Some(left_path) = resolved.get(&left_root) else {
            continue;
        };
        let next_start = left_idx.saturating_add(1_usize);
        for &right_root in StoreRootKind::ALL.iter().skip(next_start) {
            let Some(right_path) = resolved.get(&right_root) else {
                continue;
            };
            if posix_paths_coincide_or_nest(left_path, right_path) {
                return Err(LinuxPlatformPathsError::CoincidentStoreRoots {
                    first_root: left_root,
                    second_root: right_root,
                });
            }
        }
    }

    Ok(resolved)
}
