//! Seeded multi-sample `proptest` form builders and shrinking malformed-encoding generators for [`super`] boundary products.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, arb_principal_id_for_form,
};

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec,
    MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsInputForms,
    PlatformPathsOutputForms, PrincipalPermissionScope, StoreRootFormDescriptor,
    StoreRootFormDescriptorParams, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams, StoreRootSlotSpec, UniformOutputFormsParams,
    ValidatedStoreRootSlotSpecParams,
};

use super::interface::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams, HostTargetProduct,
    HostTargetProductConstructorParams, HostTargetView, PlatformPathsDiscoveryInput,
    StoreRootDirectoryProduct, StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView,
};

const PATH_SEGMENT_ALPHABET: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
const WINDOWS_DRIVE_LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn arb_path_segment(min_len: usize, max_len: usize) -> BoxedStrategy<String> {
    let clamped_max = max_len.max(min_len);
    collection::vec(0_usize..PATH_SEGMENT_ALPHABET.len(), min_len..=clamped_max)
        .prop_map(|indices| {
            let bytes: Vec<u8> = indices
                .into_iter()
                .map(|idx| PATH_SEGMENT_ALPHABET[idx])
                .collect();
            String::from_utf8(bytes).expect("ASCII path segment alphabet forms valid UTF-8")
        })
        .boxed()
}

fn exact_length_path_with_prefix(prefix: &str, separator: char, target_bytes: usize) -> String {
    let mut path = String::with_capacity(target_bytes);
    path.push_str(prefix);
    let mut remaining = target_bytes.saturating_sub(path.len());
    while remaining > 0 {
        if remaining == 1 {
            path.push('x');
            break;
        }
        path.push(separator);
        remaining -= 1;
        let seg_len = remaining.min(32);
        for _ in 0..seg_len {
            path.push('a');
        }
        remaining -= seg_len;
    }
    path
}

fn root_disjoint_tag(kind: StoreRootKind) -> &'static str {
    match kind {
        StoreRootKind::Config => "c",
        StoreRootKind::PlaintextCas => "p",
        StoreRootKind::CiphertextStore => "e",
        StoreRootKind::JobStore => "j",
        StoreRootKind::LogsAndMetrics => "l",
        StoreRootKind::Temporary => "t",
    }
}

fn arb_valid_path_for_syntax(
    path_syntax: PathSyntaxKind,
    max_path_bytes: usize,
    fixed_first_segment: Option<&'static str>,
) -> BoxedStrategy<String> {
    match path_syntax {
        PathSyntaxKind::PosixAbsolute => {
            let first = fixed_first_segment.unwrap_or("r");
            let min_path = format!("/{first}");
            let max_path = exact_length_path_with_prefix(&min_path, '/', max_path_bytes);
            let interior_budget = max_path_bytes.saturating_sub(min_path.len());
            let interior = if interior_budget >= 2 {
                let seg_cap = (interior_budget - 1).min(24);
                (
                    arb_path_segment(1, seg_cap),
                    collection::vec(arb_path_segment(1, 8), 0..=2),
                )
                    .prop_map(move |(seg1, extra)| {
                        let mut out = format!("/{first}/{seg1}");
                        for seg in extra {
                            if out.len() + 1 + seg.len() <= max_path_bytes {
                                out.push('/');
                                out.push_str(&seg);
                            }
                        }
                        out
                    })
                    .boxed()
            } else {
                Just(min_path.clone()).boxed()
            };
            prop_oneof![Just(min_path), Just(max_path), interior].boxed()
        }
        PathSyntaxKind::WindowsAbsolute => {
            let first = fixed_first_segment.unwrap_or("r");
            let min_drive = format!("C:\\{first}");
            let max_drive = exact_length_path_with_prefix(&min_drive, '\\', max_path_bytes);
            let min_unc = format!("\\\\s\\h\\{first}");
            let drive_budget = max_path_bytes.saturating_sub(min_drive.len());
            let drive_interior = if drive_budget >= 2 {
                let seg_cap = (drive_budget - 1).min(24);
                (
                    0_usize..WINDOWS_DRIVE_LETTERS.len(),
                    arb_path_segment(1, seg_cap),
                    collection::vec(arb_path_segment(1, 8), 0..=2),
                )
                    .prop_map(move |(drive_idx, seg1, extra)| {
                        let drive = char::from(WINDOWS_DRIVE_LETTERS[drive_idx]);
                        let mut out = format!("{drive}:\\{first}\\{seg1}");
                        for seg in extra {
                            if out.len() + 1 + seg.len() <= max_path_bytes {
                                out.push('\\');
                                out.push_str(&seg);
                            }
                        }
                        out
                    })
                    .boxed()
            } else {
                Just(min_drive.clone()).boxed()
            };
            let unc_budget = max_path_bytes.saturating_sub(min_unc.len());
            let unc_interior = if unc_budget >= 2 {
                let seg_cap = (unc_budget - 1).min(12);
                arb_path_segment(1, seg_cap)
                    .prop_map(move |seg1| format!("\\\\s\\h\\{first}\\{seg1}"))
                    .boxed()
            } else {
                Just(min_unc.clone()).boxed()
            };
            prop_oneof![
                Just(min_drive),
                Just(max_drive),
                Just(min_unc),
                drive_interior,
                unc_interior,
            ]
            .boxed()
        }
    }
}

fn arb_path_byte_limit() -> BoxedStrategy<StoreRootPathByteLimit> {
    prop_oneof![
        Just(MIN_STORE_ROOT_PATH_BYTES),
        Just(64_u16),
        Just(512_u16),
        Just(MAX_STORE_ROOT_PATH_BYTES),
        MIN_STORE_ROOT_PATH_BYTES..=MAX_STORE_ROOT_PATH_BYTES,
    ]
    .prop_map(|max_path_bytes| {
        StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams { max_path_bytes })
            .expect("generated max_path_bytes lies within declared bounds")
    })
    .boxed()
}

fn all_host_target_forms() -> Vec<HostTargetFormDescriptor> {
    let mut forms = Vec::new();
    for path_syntax in PathSyntaxKind::ALL {
        for architecture in HostArchitectureIdentifier::ALL {
            for permission_scope in PrincipalPermissionScope::ALL {
                let spec = HostTargetSpec {
                    architecture,
                    permission_scope,
                };
                let form = match path_syntax {
                    PathSyntaxKind::PosixAbsolute => HostTargetFormDescriptor::PosixAbsolute(spec),
                    PathSyntaxKind::WindowsAbsolute => {
                        HostTargetFormDescriptor::WindowsAbsolute(spec)
                    }
                };
                forms.push(form);
            }
        }
    }
    forms
}

/// Multi-sample seeded `proptest` form builder for [`HostTargetProduct`] under `form_descriptor`.
pub fn arb_host_target_product_for_form(
    form_descriptor: HostTargetFormDescriptor,
) -> BoxedStrategy<HostTargetProduct> {
    let product = HostTargetProduct::try_new(HostTargetProductConstructorParams {
        form_descriptor,
        view: HostTargetView {
            path_syntax: form_descriptor.path_syntax(),
            architecture: form_descriptor.architecture(),
            permission_scope: form_descriptor.permission_scope(),
        },
    })
    .expect("HostTargetFormDescriptor constructs a valid HostTargetProduct");
    Just(product).boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`HostTargetFormDescriptor`] variant.
pub fn arb_host_target_product() -> BoxedStrategy<HostTargetProduct> {
    let arms: Vec<BoxedStrategy<HostTargetProduct>> = all_host_target_forms()
        .into_iter()
        .map(arb_host_target_product_for_form)
        .collect();
    Union::new(arms).boxed()
}

/// Multi-sample seeded `proptest` form builder for [`StoreRootDirectoryProduct`] under `form_descriptor` and `holder_principal_form`.
pub fn arb_store_root_directory_product_for_form(
    form_descriptor: StoreRootFormDescriptor,
    holder_principal_form: PrincipalIdFormDescriptor,
) -> BoxedStrategy<StoreRootDirectoryProduct> {
    let max_bytes = usize::from(form_descriptor.max_path_bytes());
    arb_valid_path_for_syntax(form_descriptor.path_syntax(), max_bytes, None)
        .prop_map(move |directory_path| {
            StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
                form_descriptor,
                view: StoreRootDirectoryView {
                    store_root_kind: form_descriptor.store_root_kind(),
                    holder_principal_form,
                    path_syntax: form_descriptor.path_syntax(),
                    permission_scope: form_descriptor.permission_scope(),
                    path_byte_limit: form_descriptor.path_byte_limit(),
                    directory_path,
                },
            })
            .expect("generated StoreRootDirectoryView satisfies declared form descriptor and path bounds")
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`StoreRootFormDescriptor`] and [`PrincipalIdFormDescriptor`] combination.
pub fn arb_store_root_directory_product() -> BoxedStrategy<StoreRootDirectoryProduct> {
    (
        0_usize..StoreRootKind::ALL.len(),
        0_usize..PrincipalIdFormDescriptor::ALL.len(),
        0_usize..PathSyntaxKind::ALL.len(),
        0_usize..PrincipalPermissionScope::ALL.len(),
        arb_path_byte_limit(),
    )
        .prop_flat_map(
            |(root_idx, principal_idx, syntax_idx, scope_idx, path_byte_limit)| {
                let form_descriptor =
                    StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
                        store_root_kind: StoreRootKind::ALL[root_idx],
                        spec: StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
                            path_syntax: PathSyntaxKind::ALL[syntax_idx],
                            permission_scope: PrincipalPermissionScope::ALL[scope_idx],
                            path_byte_limit,
                        }),
                    });
                arb_store_root_directory_product_for_form(
                    form_descriptor,
                    PrincipalIdFormDescriptor::ALL[principal_idx],
                )
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder emitting six pairwise non-coincident [`DiscoveredPlatformPaths`] roots conforming to `output_forms`.
pub fn arb_discovered_platform_paths_for_forms(
    output_forms: PlatformPathsOutputForms,
) -> BoxedStrategy<DiscoveredPlatformPaths> {
    let slot_spec = output_forms.slot_spec();
    let max_bytes = usize::from(slot_spec.max_path_bytes());
    let path_syntax = slot_spec.path_syntax();
    let per_root = |kind: StoreRootKind| {
        arb_valid_path_for_syntax(path_syntax, max_bytes, Some(root_disjoint_tag(kind)))
    };
    (
        per_root(StoreRootKind::Config),
        per_root(StoreRootKind::PlaintextCas),
        per_root(StoreRootKind::CiphertextStore),
        per_root(StoreRootKind::JobStore),
        per_root(StoreRootKind::LogsAndMetrics),
        per_root(StoreRootKind::Temporary),
    )
        .prop_map(move |(p0, p1, p2, p3, p4, p5)| {
            let paths = [p0, p1, p2, p3, p4, p5];
            let mut store_roots = BTreeMap::new();
            for (kind, directory_path) in StoreRootKind::ALL.into_iter().zip(paths) {
                let form_descriptor = output_forms.store_root(kind);
                let product = StoreRootDirectoryProduct::try_new(
                    StoreRootDirectoryProductConstructorParams {
                        form_descriptor,
                        view: StoreRootDirectoryView {
                            store_root_kind: kind,
                            holder_principal_form: output_forms.holder_principal(),
                            path_syntax: slot_spec.path_syntax(),
                            permission_scope: slot_spec.permission_scope(),
                            path_byte_limit: slot_spec.path_byte_limit(),
                            directory_path,
                        },
                    },
                )
                .expect("disjoint generated store root encodes validly");
                store_roots.insert(kind, product);
            }
            DiscoveredPlatformPaths::try_new(DiscoveredPlatformPathsConstructorParams {
                output_forms: output_forms.clone(),
                store_roots,
            })
            .expect(
                "disjoint six-root generated bundle satisfies DiscoveredPlatformPaths invariants",
            )
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`PlatformPathsOutputForms`] combination.
pub fn arb_discovered_platform_paths() -> BoxedStrategy<DiscoveredPlatformPaths> {
    (
        0_usize..PrincipalIdFormDescriptor::ALL.len(),
        0_usize..PathSyntaxKind::ALL.len(),
        0_usize..PrincipalPermissionScope::ALL.len(),
        arb_path_byte_limit(),
    )
        .prop_flat_map(|(principal_idx, syntax_idx, scope_idx, path_byte_limit)| {
            let output_forms =
                PlatformPathsOutputForms::from_uniform_slot_spec(UniformOutputFormsParams {
                    holder_principal: PrincipalIdFormDescriptor::ALL[principal_idx],
                    slot_spec: StoreRootSlotSpec::from_validated(
                        ValidatedStoreRootSlotSpecParams {
                            path_syntax: PathSyntaxKind::ALL[syntax_idx],
                            permission_scope: PrincipalPermissionScope::ALL[scope_idx],
                            path_byte_limit,
                        },
                    ),
                });
            arb_discovered_platform_paths_for_forms(output_forms)
        })
        .boxed()
}

/// Multi-sample seeded `proptest` form builder for [`PlatformPathsDiscoveryInput`] conforming to `input_forms`.
pub fn arb_platform_paths_discovery_input_for_forms(
    input_forms: PlatformPathsInputForms,
) -> BoxedStrategy<PlatformPathsDiscoveryInput> {
    (
        arb_principal_id_for_form(input_forms.holder_principal),
        arb_host_target_product_for_form(input_forms.host_target),
    )
        .prop_map(
            |(holder_principal, host_target)| PlatformPathsDiscoveryInput {
                holder_principal,
                host_target,
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder covering every closed [`PlatformPathsInputForms`] combination.
pub fn arb_platform_paths_discovery_input() -> BoxedStrategy<PlatformPathsDiscoveryInput> {
    let mut arms = Vec::new();
    for holder_principal in PrincipalIdFormDescriptor::ALL {
        for host_target in all_host_target_forms() {
            arms.push(arb_platform_paths_discovery_input_for_forms(
                PlatformPathsInputForms {
                    holder_principal,
                    host_target,
                },
            ));
        }
    }
    Union::new(arms).boxed()
}
