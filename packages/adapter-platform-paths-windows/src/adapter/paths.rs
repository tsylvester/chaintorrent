//! Windows KnownFolders six-root path resolution, FNV-1a compact slug formatting, canonical syntax and byte-limit checks, ASCII case-folding non-coincidence/non-overlap checks, and `DiscoveredPlatformPaths` assembly.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use platform_paths_port::declaration::{
    PathSyntaxKind, PlatformPathsOutputForms, PlatformPathsPlanParameters,
    PrincipalPermissionScope, StoreRootKind, StoreRootPathByteLimit,
};
use platform_paths_port::port::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams,
    PlatformPathsPortProductError, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, PrincipalIdView};

use crate::error::WindowsPlatformPathsError;
use crate::settings::{
    WindowsOverridePathRejectionReason, WindowsPlatformPathsSettings,
    WindowsPlatformPathsSettingsError, WindowsStoreRootOverridePath,
    WindowsStoreRootOverridePathConstructorParams,
};

use super::interface::{
    WINDOWS_COMPACT_SLUG_FNV_OFFSET_BASIS, WINDOWS_COMPACT_SLUG_FNV_PRIME,
    WINDOWS_PLATFORM_PATHS_APP_DIR_NAME, WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
};

pub(super) struct ResolveSixRootsParams<'a> {
    pub(super) settings: &'a WindowsPlatformPathsSettings,
    pub(super) raw_base_path: String,
    pub(super) holder_principal: &'a PrincipalIdView,
    pub(super) holder_principal_form: PrincipalIdFormDescriptor,
    pub(super) permission_scope: PrincipalPermissionScope,
    pub(super) plan_parameters: PlatformPathsPlanParameters,
    pub(super) expected_output_forms: PlatformPathsOutputForms,
}

pub(super) type ResolveSixRootsReturn = Result<DiscoveredPlatformPaths, WindowsPlatformPathsError>;

const fn full_root_leaf(kind: StoreRootKind) -> &'static str {
    match kind {
        StoreRootKind::Config => "config",
        StoreRootKind::PlaintextCas => "plaintext-cas",
        StoreRootKind::CiphertextStore => "ciphertext-store",
        StoreRootKind::JobStore => "job-store",
        StoreRootKind::LogsAndMetrics => "logs-metrics",
        StoreRootKind::Temporary => "temp",
    }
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

const fn compact_scope_code(scope: PrincipalPermissionScope) -> char {
    match scope {
        PrincipalPermissionScope::HolderUserExclusive => 'u',
        PrincipalPermissionScope::ServicePrincipalExclusive => 's',
    }
}

fn format_full_principal_slug(principal: &PrincipalIdView) -> String {
    let (prefix, bytes): (&str, &[u8]) = match principal {
        PrincipalIdView::EvmBytes20(evm) => ("evm20_", &evm.bytes),
        PrincipalIdView::ProtocolBytes64(pq) => ("pq64_", &pq.bytes),
    };
    let capacity = prefix
        .len()
        .saturating_add(bytes.len().saturating_mul(2_usize));
    let mut slug = String::with_capacity(capacity);
    slug.push_str(prefix);
    for byte in bytes {
        let _ = write!(&mut slug, "{byte:02x}");
    }
    slug
}

fn compute_compact_principal_tag(
    principal_form: PrincipalIdFormDescriptor,
    principal: &PrincipalIdView,
) -> u32 {
    let bytes: &[u8] = match principal {
        PrincipalIdView::EvmBytes20(evm) => &evm.bytes,
        PrincipalIdView::ProtocolBytes64(pq) => &pq.bytes,
    };
    let mut hash: u64 = WINDOWS_COMPACT_SLUG_FNV_OFFSET_BASIS;
    hash ^= u64::from(principal_form.wire_code());
    hash = hash.wrapping_mul(WINDOWS_COMPACT_SLUG_FNV_PRIME);
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(WINDOWS_COMPACT_SLUG_FNV_PRIME);
    }
    let [b0, b1, b2, b3, b4, b5, b6, b7] = hash.to_be_bytes();
    u32::from_be_bytes([b0 ^ b4, b1 ^ b5, b2 ^ b6, b3 ^ b7])
}

fn is_strict_windows_ancestor(ancestor: &str, descendant: &str) -> bool {
    let ancestor_bytes = ancestor.as_bytes();
    let descendant_bytes = descendant.as_bytes();
    descendant_bytes.len() > ancestor_bytes.len()
        && descendant_bytes
            .get(..ancestor_bytes.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(ancestor_bytes))
        && descendant_bytes.get(ancestor_bytes.len()) == Some(&b'\\')
}

fn emit_path_byte_limit_bound_event(
    store_root: StoreRootKind,
    actual_bytes: usize,
    max_path_bytes: u16,
) {
    tracing::warn!(
        target: WINDOWS_PLATFORM_PATHS_TRACING_TARGET,
        setting = "max_path_bytes",
        store_root = store_root.name(),
        actual_bytes = actual_bytes,
        max_path_bytes = max_path_bytes,
        "platform_paths_windows_path_byte_limit_reached",
    );
}

fn validate_raw_base_path(
    raw_base_path: String,
    max_plan_bytes: u16,
) -> Result<WindowsStoreRootOverridePath, WindowsPlatformPathsError> {
    let raw_len = raw_base_path.len();
    WindowsStoreRootOverridePath::try_new(WindowsStoreRootOverridePathConstructorParams {
        store_root: StoreRootKind::Config,
        raw_path: raw_base_path,
        path_byte_limit: StoreRootPathByteLimit::max_limit(),
    })
    .map_err(|err| {
        if let WindowsPlatformPathsSettingsError::InvalidStoreRootOverridePath {
            store_root,
            reason,
        } = err
        {
            match reason {
                WindowsOverridePathRejectionReason::ExceedsPathByteLimit => {
                    emit_path_byte_limit_bound_event(store_root, raw_len, max_plan_bytes);
                    WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
                        store_root,
                        actual_bytes: raw_len,
                        max_allowed_bytes: max_plan_bytes,
                    }
                }
                WindowsOverridePathRejectionReason::EmptyPath
                | WindowsOverridePathRejectionReason::NotWindowsAbsolute
                | WindowsOverridePathRejectionReason::ContainsNulByte
                | WindowsOverridePathRejectionReason::ContainsControlCharacter
                | WindowsOverridePathRejectionReason::ContainsNonCanonicalSegment
                | WindowsOverridePathRejectionReason::RootDirectoryForbidden => {
                    WindowsPlatformPathsError::InvalidWindowsAbsolutePath { store_root }
                }
            }
        } else {
            WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
                store_root: StoreRootKind::Config,
            }
        }
    })
}

fn build_candidate_paths(
    params: &ResolveSixRootsParams<'_>,
    validated_base: &WindowsStoreRootOverridePath,
) -> BTreeMap<StoreRootKind, String> {
    let max_bytes = usize::from(params.plan_parameters.max_path_bytes());
    let full_slug = format_full_principal_slug(params.holder_principal);
    let base_str = validated_base.as_str();

    let mut full_defaults: BTreeMap<StoreRootKind, String> = BTreeMap::new();
    let mut use_compact = false;

    for kind in StoreRootKind::ALL {
        if params.settings.override_for(kind).is_none() {
            let candidate = format!(
                "{base_str}\\{WINDOWS_PLATFORM_PATHS_APP_DIR_NAME}\\{full_slug}\\{}",
                full_root_leaf(kind),
            );
            if candidate.len() > max_bytes {
                use_compact = true;
            }
            full_defaults.insert(kind, candidate);
        }
    }

    let drive_char = base_str
        .chars()
        .next()
        .map_or('C', |ch| ch.to_ascii_uppercase());
    let scope_char = compact_scope_code(params.permission_scope);
    let compact_tag =
        compute_compact_principal_tag(params.holder_principal_form, params.holder_principal);

    let mut resolved: BTreeMap<StoreRootKind, String> = BTreeMap::new();
    for kind in StoreRootKind::ALL {
        let path = if let Some(explicit_override) = params.settings.override_for(kind) {
            explicit_override.as_str().to_owned()
        } else if use_compact {
            format!(
                "{drive_char}:\\w{scope_char}{compact_tag:08x}\\{}",
                compact_root_code(kind),
            )
        } else {
            full_defaults.remove(&kind).unwrap_or_else(|| {
                format!(
                    "{drive_char}:\\w{scope_char}{compact_tag:08x}\\{}",
                    compact_root_code(kind),
                )
            })
        };
        resolved.insert(kind, path);
    }
    resolved
}

fn enforce_pairwise_non_coincidence(
    resolved: &BTreeMap<StoreRootKind, String>,
) -> Result<(), WindowsPlatformPathsError> {
    let entries: Vec<(StoreRootKind, &str)> = resolved
        .iter()
        .map(|(root, path)| (*root, path.as_str()))
        .collect();
    for (idx, (first_root, first_path)) in entries.iter().enumerate() {
        if let Some(next_idx) = idx.checked_add(1) {
            for (second_root, second_path) in entries.get(next_idx..).unwrap_or(&[]) {
                if first_path.eq_ignore_ascii_case(second_path)
                    || is_strict_windows_ancestor(first_path, second_path)
                    || is_strict_windows_ancestor(second_path, first_path)
                {
                    return Err(WindowsPlatformPathsError::CoincidentStoreRoots {
                        first_root: *first_root,
                        second_root: *second_root,
                    });
                }
            }
        }
    }
    Ok(())
}

fn map_product_error(
    error: PlatformPathsPortProductError,
    fallback_root: StoreRootKind,
) -> WindowsPlatformPathsError {
    if let PlatformPathsPortProductError::StoreRootPathExceedsByteLimit {
        store_root_kind,
        actual_bytes,
        max_path_bytes,
    } = error
    {
        return WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
            store_root: store_root_kind,
            actual_bytes,
            max_allowed_bytes: max_path_bytes,
        };
    }
    if let PlatformPathsPortProductError::CoincidingStoreRootDirectories {
        left_root,
        right_root,
    } = error
    {
        return WindowsPlatformPathsError::CoincidentStoreRoots {
            first_root: left_root,
            second_root: right_root,
        };
    }
    if let PlatformPathsPortProductError::InvalidStoreRootPathSyntax {
        store_root_kind, ..
    }
    | PlatformPathsPortProductError::EmptyStoreRootPath { store_root_kind } = error
    {
        return WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
            store_root: store_root_kind,
        };
    }
    WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
        store_root: fallback_root,
    }
}

pub(super) fn resolve_and_encode_six_roots(
    params: ResolveSixRootsParams<'_>,
) -> ResolveSixRootsReturn {
    let max_plan_bytes = params.plan_parameters.max_path_bytes();
    let validated_base = validate_raw_base_path(params.raw_base_path.clone(), max_plan_bytes)?;
    let resolved = build_candidate_paths(&params, &validated_base);

    for kind in StoreRootKind::ALL {
        let Some(path) = resolved.get(&kind) else {
            return Err(WindowsPlatformPathsError::InvalidWindowsAbsolutePath { store_root: kind });
        };
        if path.len() > usize::from(max_plan_bytes) {
            emit_path_byte_limit_bound_event(kind, path.len(), max_plan_bytes);
            return Err(WindowsPlatformPathsError::ResolvedPathExceedsByteLimit {
                store_root: kind,
                actual_bytes: path.len(),
                max_allowed_bytes: max_plan_bytes,
            });
        }
        let _validated_root =
            WindowsStoreRootOverridePath::try_new(WindowsStoreRootOverridePathConstructorParams {
                store_root: kind,
                raw_path: path.clone(),
                path_byte_limit: params.plan_parameters.path_byte_limit(),
            })
            .map_err(|_| WindowsPlatformPathsError::InvalidWindowsAbsolutePath {
                store_root: kind,
            })?;
    }

    enforce_pairwise_non_coincidence(&resolved)?;

    let mut store_roots: BTreeMap<StoreRootKind, StoreRootDirectoryProduct> = BTreeMap::new();
    for kind in StoreRootKind::ALL {
        let directory_path = resolved
            .get(&kind)
            .cloned()
            .ok_or(WindowsPlatformPathsError::InvalidWindowsAbsolutePath { store_root: kind })?;
        let view = StoreRootDirectoryView {
            store_root_kind: kind,
            holder_principal_form: params.holder_principal_form,
            path_syntax: PathSyntaxKind::WindowsAbsolute,
            permission_scope: params.permission_scope,
            path_byte_limit: params.plan_parameters.path_byte_limit(),
            directory_path,
        };
        let product =
            StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
                form_descriptor: view.form_descriptor(),
                view,
            })
            .map_err(|err| map_product_error(err, kind))?;
        store_roots.insert(kind, product);
    }

    DiscoveredPlatformPaths::try_new(DiscoveredPlatformPathsConstructorParams {
        output_forms: params.expected_output_forms,
        store_roots,
    })
    .map_err(|err| map_product_error(err, StoreRootKind::Config))
}
