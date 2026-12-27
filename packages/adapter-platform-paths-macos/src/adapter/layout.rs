//! Private macOS six-root directory layout assembly, compact principal-slug folding, and non-coincidence validation for [`super`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use platform_paths_port::declaration::{
    PathSyntaxKind, PlatformPathsOutputForms, PrincipalPermissionScope, StoreRootKind,
    StoreRootPathByteLimit,
};
use platform_paths_port::port::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams,
    DiscoveredPlatformPathsReceiptParams, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, PrincipalIdView};

use crate::error::MacosPlatformPathsError;
use crate::settings::MacosPlatformPathsSettings;

use super::interface::{MACOS_COMPACT_SLUG_FNV_OFFSET_BASIS, MACOS_COMPACT_SLUG_FNV_PRIME};

/// Resolved macOS host base directories handed from the host probe into six-root layout assembly.
pub(super) struct MacosBaseDirectories {
    pub(super) home_dir: String,
    pub(super) tmp_dir: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) oversized_root: Option<StoreRootKind>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) coinciding_roots: bool,
}

/// Parameters for assembling all six `ST-02` macOS store-root directory products.
pub(super) struct AssembleMacosStoreRootsParams<'a> {
    pub(super) settings: &'a MacosPlatformPathsSettings,
    pub(super) base_dirs: &'a MacosBaseDirectories,
    pub(super) holder_principal: &'a PrincipalIdView,
    pub(super) holder_principal_form: PrincipalIdFormDescriptor,
    pub(super) permission_scope: PrincipalPermissionScope,
    pub(super) path_byte_limit: StoreRootPathByteLimit,
    pub(super) expected_output_forms: PlatformPathsOutputForms,
}

fn format_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn principal_bytes(principal: &PrincipalIdView) -> &[u8] {
    match principal {
        PrincipalIdView::EvmBytes20(view) => &view.bytes,
        PrincipalIdView::ProtocolBytes64(view) => &view.bytes,
    }
}

fn format_full_principal_slug(
    holder_principal_form: PrincipalIdFormDescriptor,
    principal: &PrincipalIdView,
) -> String {
    let prefix = match holder_principal_form {
        PrincipalIdFormDescriptor::EvmBytes20 => "evm20",
        PrincipalIdFormDescriptor::ProtocolBytes64 => "pq64",
    };
    format!("{prefix}_{}", format_hex_lower(principal_bytes(principal)))
}

fn compact_principal_tag(
    holder_principal_form: PrincipalIdFormDescriptor,
    principal: &PrincipalIdView,
) -> String {
    let mut hash = MACOS_COMPACT_SLUG_FNV_OFFSET_BASIS;
    hash ^= u64::from(holder_principal_form.wire_code());
    hash = hash.wrapping_mul(MACOS_COMPACT_SLUG_FNV_PRIME);
    for &byte in principal_bytes(principal) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(MACOS_COMPACT_SLUG_FNV_PRIME);
    }
    let folded = (hash >> 32) ^ (hash & 0xFFFF_FFFF_u64);
    let tag_u32 = u32::try_from(folded).unwrap_or(0_u32);
    format!("{tag_u32:08x}")
}

const fn compact_root_code(kind: StoreRootKind) -> char {
    match kind {
        StoreRootKind::Config => 'c',
        StoreRootKind::PlaintextCas => 'p',
        StoreRootKind::CiphertextStore => 'x',
        StoreRootKind::JobStore => 'j',
        StoreRootKind::LogsAndMetrics => 'l',
        StoreRootKind::Temporary => 't',
    }
}

fn full_default_path(
    base_dirs: &MacosBaseDirectories,
    permission_scope: PrincipalPermissionScope,
    slug: &str,
    kind: StoreRootKind,
) -> String {
    match permission_scope {
        PrincipalPermissionScope::HolderUserExclusive => {
            let home = base_dirs.home_dir.as_str();
            match kind {
                StoreRootKind::Config => {
                    format!("{home}/Library/Application Support/ChainTorrent/{slug}/config")
                }
                StoreRootKind::PlaintextCas => {
                    format!("{home}/Library/Application Support/ChainTorrent/{slug}/plaintext-cas")
                }
                StoreRootKind::CiphertextStore => {
                    format!("{home}/Library/Application Support/ChainTorrent/{slug}/ciphertext")
                }
                StoreRootKind::JobStore => {
                    format!("{home}/Library/Application Support/ChainTorrent/{slug}/jobs")
                }
                StoreRootKind::LogsAndMetrics => {
                    format!("{home}/Library/Logs/ChainTorrent/{slug}")
                }
                StoreRootKind::Temporary => match base_dirs.tmp_dir.as_deref() {
                    Some(tmp) => format!("{tmp}/chaintorrent/{slug}/tmp"),
                    None => format!("{home}/Library/Caches/ChainTorrent/{slug}/tmp"),
                },
            }
        }
        PrincipalPermissionScope::ServicePrincipalExclusive => match kind {
            StoreRootKind::Config => {
                format!("/Library/Application Support/ChainTorrent/svc/{slug}/config")
            }
            StoreRootKind::PlaintextCas => {
                format!("/Library/Application Support/ChainTorrent/svc/{slug}/plaintext-cas")
            }
            StoreRootKind::CiphertextStore => {
                format!("/Library/Application Support/ChainTorrent/svc/{slug}/ciphertext")
            }
            StoreRootKind::JobStore => {
                format!("/Library/Application Support/ChainTorrent/svc/{slug}/jobs")
            }
            StoreRootKind::LogsAndMetrics => {
                format!("/Library/Logs/ChainTorrent/svc/{slug}")
            }
            StoreRootKind::Temporary => {
                format!("/private/tmp/chaintorrent/svc/{slug}/tmp")
            }
        },
    }
}

fn compact_default_path(
    permission_scope: PrincipalPermissionScope,
    compact_tag: &str,
    kind: StoreRootKind,
) -> String {
    let scope_char = match permission_scope {
        PrincipalPermissionScope::HolderUserExclusive => 'u',
        PrincipalPermissionScope::ServicePrincipalExclusive => 's',
    };
    let root_char = compact_root_code(kind);
    format!("/m{scope_char}{compact_tag}/{root_char}")
}

fn is_strict_posix_ancestor(ancestor: &str, descendant: &str) -> bool {
    descendant
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

pub(super) fn assemble_six_store_roots(
    params: AssembleMacosStoreRootsParams<'_>,
) -> Result<DiscoveredPlatformPaths, MacosPlatformPathsError> {
    let max_bytes = usize::from(params.path_byte_limit.as_u16());
    let full_slug =
        format_full_principal_slug(params.holder_principal_form, params.holder_principal);
    let full_defaults: BTreeMap<StoreRootKind, String> = StoreRootKind::ALL
        .into_iter()
        .map(|kind| {
            (
                kind,
                full_default_path(params.base_dirs, params.permission_scope, &full_slug, kind),
            )
        })
        .collect();

    let use_compact = StoreRootKind::ALL.into_iter().any(|kind| {
        params.settings.override_for(kind).is_none()
            && full_defaults
                .get(&kind)
                .is_some_and(|path| path.len() > max_bytes)
    });
    let compact_tag = if use_compact {
        compact_principal_tag(params.holder_principal_form, params.holder_principal)
    } else {
        String::new()
    };

    let mut resolved_paths: BTreeMap<StoreRootKind, String> = BTreeMap::new();
    for kind in StoreRootKind::ALL {
        let candidate = if let Some(override_path) = params.settings.override_for(kind) {
            override_path.as_str().to_owned()
        } else if use_compact {
            compact_default_path(params.permission_scope, &compact_tag, kind)
        } else {
            full_defaults.get(&kind).cloned().unwrap_or_else(|| {
                compact_default_path(params.permission_scope, &compact_tag, kind)
            })
        };
        resolved_paths.insert(kind, candidate);
    }

    #[cfg(any(test, feature = "test-support"))]
    {
        if let Some(oversized_root) = params.base_dirs.oversized_root {
            let oversized_path = format!("/{}", "a".repeat(max_bytes.saturating_add(1)));
            resolved_paths.insert(oversized_root, oversized_path);
        }
        if params.base_dirs.coinciding_roots
            && let Some(config_path) = resolved_paths.get(&StoreRootKind::Config).cloned()
        {
            resolved_paths.insert(StoreRootKind::PlaintextCas, config_path);
        }
    }

    for kind in StoreRootKind::ALL {
        if let Some(path) = resolved_paths.get(&kind)
            && path.len() > max_bytes
        {
            return Err(MacosPlatformPathsError::StoreRootPathExceedsLimit {
                store_root: kind,
                actual_bytes: path.len(),
                max_path_bytes: params.path_byte_limit,
            });
        }
    }

    let ordered_roots = StoreRootKind::ALL;
    for (left_idx, &left_root) in ordered_roots.iter().enumerate() {
        let Some(next_idx) = left_idx.checked_add(1) else {
            continue;
        };
        let Some(left_path) = resolved_paths.get(&left_root).map(String::as_str) else {
            continue;
        };
        for &right_root in ordered_roots.get(next_idx..).unwrap_or(&[]) {
            let Some(right_path) = resolved_paths.get(&right_root).map(String::as_str) else {
                continue;
            };
            if left_path == right_path
                || is_strict_posix_ancestor(left_path, right_path)
                || is_strict_posix_ancestor(right_path, left_path)
            {
                return Err(MacosPlatformPathsError::CoincidingStoreRoots {
                    left_root,
                    right_root,
                });
            }
        }
    }

    let mut store_roots = BTreeMap::new();
    for kind in StoreRootKind::ALL {
        let directory_path = resolved_paths.remove(&kind).unwrap_or_default();
        let view = StoreRootDirectoryView {
            store_root_kind: kind,
            holder_principal_form: params.holder_principal_form,
            path_syntax: PathSyntaxKind::PosixAbsolute,
            permission_scope: params.permission_scope,
            path_byte_limit: params.path_byte_limit,
            directory_path,
        };
        let product =
            StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
                form_descriptor: params.expected_output_forms.store_root(kind),
                view,
            })
            .map_err(MacosPlatformPathsError::PortProduct)?;
        store_roots.insert(kind, product);
    }

    let bundle = DiscoveredPlatformPaths::try_new(DiscoveredPlatformPathsConstructorParams {
        output_forms: params.expected_output_forms.clone(),
        store_roots,
    })
    .map_err(MacosPlatformPathsError::PortProduct)?;
    let _decoded = bundle
        .decode_receipt(DiscoveredPlatformPathsReceiptParams {
            expected_output_forms: params.expected_output_forms,
        })
        .map_err(MacosPlatformPathsError::PortProduct)?;
    Ok(bundle)
}
