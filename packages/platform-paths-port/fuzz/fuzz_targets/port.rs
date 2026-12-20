//! Coverage-guided `libfuzzer-sys` fuzz target for `platform_paths_port::port` untrusted boundary intakes and receipt decoders (`SI-03`, `SI-05`, `ST-02`).
//!
//! Configuration: `-max_len=4105 -runs=100000 -max_total_time=60` (bounded per-input length, maximum run count, and run duration; run by the orchestrate role at configured cadence).

#![no_main]

use std::collections::BTreeMap;
use std::sync::Once;

use libfuzzer_sys::fuzz_target;
use platform_paths_port::declaration::{
    HostTargetFormDescriptor, MAX_STORE_ROOT_PATH_BYTES, MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind,
    PlatformPathsInputForms, PlatformPathsOutputForms, PrincipalPermissionScope,
    StoreRootFormDescriptor, StoreRootFormDescriptorParams, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams, StoreRootSlotSpec, UniformOutputFormsParams,
    ValidatedStoreRootSlotSpecParams,
};
use platform_paths_port::port::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams,
    DiscoveredPlatformPathsReceiptParams, HostTargetProduct, HostTargetProductConstructorParams,
    HostTargetReceiptParams, MAX_STORE_ROOT_V1_ENCODED_BYTES, PlatformPathsDiscoveryInput,
    PlatformPathsDiscoveryInputReceiptParams, PlatformPathsPortDomain,
    PlatformPathsProductEncodingVersion, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView, StoreRootReceiptParams,
    arb_discovered_platform_paths, arb_host_target_product, arb_malformed_host_target_product,
    arb_malformed_store_root_directory_product, arb_platform_paths_discovery_input,
    arb_store_root_directory_product, persisted_platform_paths_product_regressions,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    PrincipalIdFormDescriptor, arb_malformed_principal_id,
};

const MAX_FUZZ_INPUT_BYTES: usize = MAX_STORE_ROOT_V1_ENCODED_BYTES;
const FUZZ_PROPTEST_CASES: u32 = 1;

static REGRESSION_WARMUP: Once = Once::new();

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x5B_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn byte_at(data: &[u8], idx: usize) -> u8 {
    data.get(idx).copied().unwrap_or(0_u8)
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn flip_path_syntax(syntax: PathSyntaxKind) -> PathSyntaxKind {
    match syntax {
        PathSyntaxKind::PosixAbsolute => PathSyntaxKind::WindowsAbsolute,
        PathSyntaxKind::WindowsAbsolute => PathSyntaxKind::PosixAbsolute,
    }
}

fn flip_principal_form(form: PrincipalIdFormDescriptor) -> PrincipalIdFormDescriptor {
    match form {
        PrincipalIdFormDescriptor::EvmBytes20 => PrincipalIdFormDescriptor::ProtocolBytes64,
        PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdFormDescriptor::EvmBytes20,
    }
}

fn flip_host_target_form(form: HostTargetFormDescriptor) -> HostTargetFormDescriptor {
    match form {
        HostTargetFormDescriptor::PosixAbsolute(spec) => {
            HostTargetFormDescriptor::WindowsAbsolute(spec)
        }
        HostTargetFormDescriptor::WindowsAbsolute(spec) => {
            HostTargetFormDescriptor::PosixAbsolute(spec)
        }
    }
}

fn flip_store_root_form(form: StoreRootFormDescriptor) -> StoreRootFormDescriptor {
    StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
        store_root_kind: form.store_root_kind(),
        spec: StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
            path_syntax: flip_path_syntax(form.path_syntax()),
            permission_scope: form.permission_scope(),
            path_byte_limit: form.path_byte_limit(),
        }),
    })
}

fn path_byte_limit_from_bytes(lo: u8, hi: u8) -> StoreRootPathByteLimit {
    let span = MAX_STORE_ROOT_PATH_BYTES
        .saturating_sub(MIN_STORE_ROOT_PATH_BYTES)
        .saturating_add(1);
    let raw = u16::from_le_bytes([lo, hi]);
    let offset = raw.checked_rem(span).unwrap_or(0);
    let max_path_bytes = MIN_STORE_ROOT_PATH_BYTES.saturating_add(offset);
    StoreRootPathByteLimit::try_new(StoreRootPathByteLimitConstructorParams { max_path_bytes })
        .unwrap_or_else(|_| StoreRootPathByteLimit::max_limit())
}

macro_rules! check_closed_wire_codes {
    ($byte:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            match $ty::try_from_wire_code($byte) {
                Ok(variant) => {
                    assert_eq!(variant.wire_code(), $byte);
                    assert_eq!($ty::try_from($byte), Ok(variant));
                }
                Err(_) => {
                    assert!($ty::try_from($byte).is_err());
                }
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            match $ty::try_from_name($text) {
                Ok(variant) => {
                    assert_eq!(variant.name(), $text);
                    assert_eq!($ty::try_from($text), Ok(variant));
                }
                Err(_) => {
                    assert!($ty::try_from($text).is_err());
                }
            }
        )*
    };
}

fn exercise_closed_identifiers(data: &[u8]) {
    for &byte in data.iter().take(32) {
        check_closed_wire_codes!(
            byte,
            [PlatformPathsPortDomain, PlatformPathsProductEncodingVersion]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [PlatformPathsPortDomain, PlatformPathsProductEncodingVersion]
        );
    }
}

fn check_store_root_try_new_for_path(
    store_root_kind: StoreRootKind,
    holder_principal_form: PrincipalIdFormDescriptor,
    permission_scope: PrincipalPermissionScope,
    path_byte_limit: StoreRootPathByteLimit,
    directory_path: &str,
) {
    for path_syntax in PathSyntaxKind::ALL {
        let view = StoreRootDirectoryView {
            store_root_kind,
            holder_principal_form,
            path_syntax,
            permission_scope,
            path_byte_limit,
            directory_path: directory_path.to_owned(),
        };
        let form_descriptor = view.form_descriptor();
        let mismatched_form = flip_store_root_form(form_descriptor);

        assert!(
            StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
                form_descriptor: mismatched_form,
                view: view.clone(),
            })
            .is_err()
        );

        if let Ok(product) =
            StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
                form_descriptor,
                view: view.clone(),
            })
        {
            assert_eq!(product.form_descriptor(), form_descriptor);
            assert_eq!(product.store_root_kind(), store_root_kind);
            assert_eq!(
                product.decode_receipt(StoreRootReceiptParams {
                    accepted_form: form_descriptor,
                    expected_holder_principal_form: holder_principal_form,
                }),
                Ok(view)
            );
            assert!(
                product
                    .decode_receipt(StoreRootReceiptParams {
                        accepted_form: form_descriptor,
                        expected_holder_principal_form: flip_principal_form(holder_principal_form),
                    })
                    .is_err()
            );
            assert!(
                product
                    .decode_receipt(StoreRootReceiptParams {
                        accepted_form: mismatched_form,
                        expected_holder_principal_form: holder_principal_form,
                    })
                    .is_err()
            );
        }
    }
}

fn exercise_arbitrary_store_root_paths(data: &[u8]) {
    let store_root_kind =
        select_from_slice(&StoreRootKind::ALL, byte_at(data, 0), StoreRootKind::Config);
    let holder_principal_form = select_from_slice(
        &PrincipalIdFormDescriptor::ALL,
        byte_at(data, 1),
        PrincipalIdFormDescriptor::EvmBytes20,
    );
    let permission_scope = select_from_slice(
        &PrincipalPermissionScope::ALL,
        byte_at(data, 2),
        PrincipalPermissionScope::HolderUserExclusive,
    );
    let path_byte_limit = path_byte_limit_from_bytes(byte_at(data, 3), byte_at(data, 4));

    if let Ok(full_text) = std::str::from_utf8(data) {
        check_store_root_try_new_for_path(
            store_root_kind,
            holder_principal_form,
            permission_scope,
            path_byte_limit,
            full_text,
        );
    }

    if let Some(tail) = data.get(5..)
        && let Ok(tail_text) = std::str::from_utf8(tail)
    {
        check_store_root_try_new_for_path(
            store_root_kind,
            holder_principal_form,
            permission_scope,
            path_byte_limit,
            tail_text,
        );
    }
}

fn exercise_seeded_host_target(runner: &mut TestRunner) {
    if let Ok(tree) = arb_host_target_product().new_tree(runner) {
        let valid = tree.current();
        let form = valid.form_descriptor();
        let decoded = valid.decode_receipt(HostTargetReceiptParams {
            accepted_form: form,
        });
        assert!(decoded.is_ok());
        if let Ok(view) = decoded {
            assert_eq!(
                HostTargetProduct::try_new(HostTargetProductConstructorParams {
                    form_descriptor: form,
                    view,
                }),
                Ok(valid.clone())
            );
        }
        assert!(
            valid
                .decode_receipt(HostTargetReceiptParams {
                    accepted_form: flip_host_target_form(form),
                })
                .is_err()
        );

        if let Ok(bad_tree) = arb_malformed_host_target_product(form).new_tree(runner) {
            let malformed = bad_tree.current();
            assert!(
                malformed
                    .decode_receipt(HostTargetReceiptParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }
}

fn exercise_seeded_store_root(runner: &mut TestRunner) {
    if let Ok(tree) = arb_store_root_directory_product().new_tree(runner) {
        let valid = tree.current();
        let form = valid.form_descriptor();
        let mut matched_principal: Option<PrincipalIdFormDescriptor> = None;
        let mut valid_decode_count: usize = 0;

        for principal_form in PrincipalIdFormDescriptor::ALL {
            if let Ok(view) = valid.decode_receipt(StoreRootReceiptParams {
                accepted_form: form,
                expected_holder_principal_form: principal_form,
            }) {
                valid_decode_count = valid_decode_count.saturating_add(1);
                matched_principal = Some(principal_form);
                assert_eq!(
                    StoreRootDirectoryProduct::try_new(
                        StoreRootDirectoryProductConstructorParams {
                            form_descriptor: form,
                            view,
                        }
                    ),
                    Ok(valid.clone())
                );
            }
        }
        assert_eq!(valid_decode_count, 1);
        assert!(
            valid
                .decode_receipt(StoreRootReceiptParams {
                    accepted_form: flip_store_root_form(form),
                    expected_holder_principal_form: matched_principal
                        .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
                })
                .is_err()
        );

        if let Some(principal_form) = matched_principal
            && let Ok(bad_tree) =
                arb_malformed_store_root_directory_product(form, principal_form).new_tree(runner)
        {
            let malformed = bad_tree.current();
            assert!(
                malformed
                    .decode_receipt(StoreRootReceiptParams {
                        accepted_form: form,
                        expected_holder_principal_form: principal_form,
                    })
                    .is_err()
            );
        }
    }
}

fn exercise_seeded_discovered_paths(runner: &mut TestRunner) {
    if let Ok(tree) = arb_discovered_platform_paths().new_tree(runner) {
        let valid = tree.current();
        let output_forms = valid.output_forms().clone();
        let decoded = valid.decode_receipt(DiscoveredPlatformPathsReceiptParams {
            expected_output_forms: output_forms.clone(),
        });
        assert!(decoded.is_ok());
        if let Ok(view) = decoded {
            assert_eq!(view.output_forms(), &output_forms);
            assert_eq!(view.store_roots().len(), StoreRootKind::ALL.len());
        }

        let mismatched_forms =
            PlatformPathsOutputForms::from_uniform_slot_spec(UniformOutputFormsParams {
                holder_principal: flip_principal_form(output_forms.holder_principal()),
                slot_spec: output_forms.slot_spec(),
            });
        assert!(
            valid
                .decode_receipt(DiscoveredPlatformPathsReceiptParams {
                    expected_output_forms: mismatched_forms,
                })
                .is_err()
        );

        let config_form = output_forms.store_root(StoreRootKind::Config);
        if let Ok(bad_root_tree) =
            arb_malformed_store_root_directory_product(config_form, output_forms.holder_principal())
                .new_tree(runner)
        {
            let mut corrupted_roots: BTreeMap<StoreRootKind, StoreRootDirectoryProduct> =
                valid.store_roots().clone();
            corrupted_roots.insert(StoreRootKind::Config, bad_root_tree.current());
            assert!(
                DiscoveredPlatformPaths::try_new(DiscoveredPlatformPathsConstructorParams {
                    output_forms,
                    store_roots: corrupted_roots,
                })
                .is_err()
            );
        }
    }
}

fn exercise_seeded_discovery_input(runner: &mut TestRunner) {
    if let Ok(tree) = arb_platform_paths_discovery_input().new_tree(runner) {
        let valid = tree.current();
        let accepted_forms = valid.input_forms();
        let decoded =
            valid.decode_receipt(PlatformPathsDiscoveryInputReceiptParams { accepted_forms });
        assert!(decoded.is_ok());
        if let Ok(view) = decoded {
            assert_eq!(
                view.host_target.form_descriptor(),
                accepted_forms.host_target
            );
        }

        assert!(
            valid
                .decode_receipt(PlatformPathsDiscoveryInputReceiptParams {
                    accepted_forms: PlatformPathsInputForms {
                        holder_principal: flip_principal_form(accepted_forms.holder_principal),
                        host_target: accepted_forms.host_target,
                    },
                })
                .is_err()
        );
        assert!(
            valid
                .decode_receipt(PlatformPathsDiscoveryInputReceiptParams {
                    accepted_forms: PlatformPathsInputForms {
                        holder_principal: accepted_forms.holder_principal,
                        host_target: flip_host_target_form(accepted_forms.host_target),
                    },
                })
                .is_err()
        );

        if let Ok(bad_host_tree) =
            arb_malformed_host_target_product(accepted_forms.host_target).new_tree(runner)
        {
            let bad_input = PlatformPathsDiscoveryInput {
                holder_principal: valid.holder_principal.clone(),
                host_target: bad_host_tree.current(),
            };
            assert!(
                bad_input
                    .decode_receipt(PlatformPathsDiscoveryInputReceiptParams { accepted_forms })
                    .is_err()
            );
        }

        if let Ok(bad_principal_tree) =
            arb_malformed_principal_id(accepted_forms.holder_principal).new_tree(runner)
        {
            let bad_input = PlatformPathsDiscoveryInput {
                holder_principal: bad_principal_tree.current(),
                host_target: valid.host_target.clone(),
            };
            assert!(
                bad_input
                    .decode_receipt(PlatformPathsDiscoveryInputReceiptParams { accepted_forms })
                    .is_err()
            );
        }
    }
}

fn exercise_seeded_receipt_decoders(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: FUZZ_PROPTEST_CASES,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );
    exercise_seeded_host_target(&mut runner);
    exercise_seeded_store_root(&mut runner);
    exercise_seeded_discovered_paths(&mut runner);
    exercise_seeded_discovery_input(&mut runner);
}

fuzz_target!(|data: &[u8]| {
    REGRESSION_WARMUP.call_once(|| {
        for case in persisted_platform_paths_product_regressions() {
            assert!(case.verify().is_ok());
        }
    });

    let bounded = data.get(..MAX_FUZZ_INPUT_BYTES).unwrap_or(data);
    exercise_closed_identifiers(bounded);
    exercise_arbitrary_store_root_paths(bounded);
    let seed = derive_seed_32(bounded);
    exercise_seeded_receipt_decoders(&seed);
});
