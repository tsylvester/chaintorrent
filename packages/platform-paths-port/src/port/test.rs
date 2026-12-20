//! Unit tests covering closed-set ordering, identifier spellings/wire codes/admissions, and `HostTargetView` / `HostTargetProduct` encode, decode, and proptest conformance in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_evm_bytes20_principal_view,
    build_principal_id,
};

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec, HostTargetSpecOverrides,
    MAX_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsDeclarationDomain,
    PlatformPathsDeclarationError, PlatformPathsIdentifier,
    PlatformPathsOutputFormsConstructorParamsOverrides,
    PlatformPathsPlanParametersConstructorParamsOverrides, PrincipalPermissionScope, StoreRootKind,
    build_host_target_spec, build_platform_paths_output_forms,
    build_platform_paths_plan_parameters,
};

use super::mock_malformed::raw_host_target_product;
use super::{
    DiscoveredPlatformPathsConstructorParamsOverrides, HOST_TARGET_V1_ENCODED_BYTES,
    HostTargetProduct, HostTargetProductConstructorParamsOverrides,
    HostTargetReceiptParamsOverrides, HostTargetViewOverrides, MAX_STORE_ROOT_V1_ENCODED_BYTES,
    PlatformPathsDiscoveryInputOverrides, PlatformPathsInvocationEnvelope, PlatformPathsPortDomain,
    PlatformPathsPortParamsOverrides, PlatformPathsPortPayloadOverrides,
    PlatformPathsPortProductError, PlatformPathsProductEncodingVersion,
    ProductErrorToFamilyErrorParamsOverrides, STORE_ROOT_V1_HEADER_BYTES,
    StoreRootDirectoryProductConstructorParamsOverrides, StoreRootDirectoryViewOverrides,
    arb_host_target_product, arb_malformed_host_target_product, build_discovered_platform_paths,
    build_host_target_product, build_host_target_product_constructor_params,
    build_host_target_receipt_params, build_host_target_view, build_platform_paths_discovery_input,
    build_platform_paths_port_params, build_platform_paths_port_payload,
    build_product_error_to_family_error_params, build_store_root_directory_product,
    build_store_root_directory_view, persisted_platform_paths_product_regressions,
};

const TEST_SEED: [u8; 32] = [0x43_u8; 32];

fn assert_wire_coded_order<T>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    assert_eq!(wire_fn(all[0]), 1_u8, "{label}: wire codes start at 1_u8");
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "{label}: ALL must strictly ascend");
        assert!(
            wire_fn(pair[0]) < wire_fn(pair[1]),
            "{label}: wire codes must strictly ascend"
        );
    }
    for &member in all {
        assert!(
            seen_names.insert(name_fn(member)),
            "{label}: duplicate name"
        );
    }
    let set: BTreeSet<T> = all.iter().copied().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: SI-03, SI-05, ST-02, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE
/// Contract: closed-set port identifiers rank in strictly ascending ALL and wire_code order with distinct snake-case names, and boundary structs/envelope order deterministically by field declaration order.
/// Arrange: ALL arrays for PlatformPathsPortDomain and PlatformPathsProductEncodingVersion alongside distinct ordered pairs of boundary structs and envelopes.
/// Act: compare adjacent ALL pairs, BTreeSet iteration orders, canonical names/wire codes, and cross-field struct orderings.
/// Assert: ALL and BTreeSet match identically, spellings and wire codes equal declared constants, MAX_STORE_ROOT_V1_ENCODED_BYTES matches header + MAX_STORE_ROOT_PATH_BYTES, and lower-ordered boundary records sort strictly before higher-ordered ones.
#[test]
fn closed_set_identifiers_and_boundary_products_follow_canonical_order_and_spellings() {
    // Arrange
    let low_host_view = build_host_target_view(HostTargetViewOverrides {
        path_syntax: Some(PathSyntaxKind::PosixAbsolute),
        architecture: Some(HostArchitectureIdentifier::X86_64),
        permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
    });
    let high_host_view = build_host_target_view(HostTargetViewOverrides {
        path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
        architecture: Some(HostArchitectureIdentifier::Aarch64),
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
    });
    let low_host = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        view: Some(low_host_view),
        ..Default::default()
    });
    let high_host = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        view: Some(high_host_view),
        ..Default::default()
    });
    let low_root_view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
        store_root_kind: Some(StoreRootKind::Config),
        ..Default::default()
    });
    let high_root_view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
        store_root_kind: Some(StoreRootKind::Temporary),
        ..Default::default()
    });
    let low_root =
        build_store_root_directory_product(StoreRootDirectoryProductConstructorParamsOverrides {
            view: Some(low_root_view.clone()),
            ..Default::default()
        });
    let high_root =
        build_store_root_directory_product(StoreRootDirectoryProductConstructorParamsOverrides {
            view: Some(high_root_view.clone()),
            ..Default::default()
        });
    let low_bundle = build_discovered_platform_paths(Default::default());
    let high_bundle =
        build_discovered_platform_paths(DiscoveredPlatformPathsConstructorParamsOverrides {
            output_forms: Some(build_platform_paths_output_forms(
                PlatformPathsOutputFormsConstructorParamsOverrides {
                    holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let low_input = build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
        holder_principal: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
            view: Some(PrincipalIdView::EvmBytes20(
                build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                    bytes: Some([0x11_u8; 20]),
                }),
            )),
            ..Default::default()
        })),
        host_target: Some(low_host.clone()),
    });
    let high_input = build_platform_paths_discovery_input(PlatformPathsDiscoveryInputOverrides {
        holder_principal: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
            view: Some(PrincipalIdView::EvmBytes20(
                build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                    bytes: Some([0x22_u8; 20]),
                }),
            )),
            ..Default::default()
        })),
        host_target: Some(high_host.clone()),
    });
    let low_env = PlatformPathsInvocationEnvelope::Fresh(low_input.clone());
    let high_env = PlatformPathsInvocationEnvelope::Fresh(high_input.clone());
    let low_params = build_platform_paths_port_params(PlatformPathsPortParamsOverrides {
        plan_parameters: Some(build_platform_paths_plan_parameters(
            PlatformPathsPlanParametersConstructorParamsOverrides {
                target_path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                ..Default::default()
            },
        )),
    });
    let high_params = build_platform_paths_port_params(PlatformPathsPortParamsOverrides {
        plan_parameters: Some(build_platform_paths_plan_parameters(
            PlatformPathsPlanParametersConstructorParamsOverrides {
                target_path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                ..Default::default()
            },
        )),
    });
    let low_payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
        execution_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                ..Default::default()
            },
        )),
        envelope: Some(low_env.clone()),
    });
    let high_payload = build_platform_paths_port_payload(PlatformPathsPortPayloadOverrides {
        execution_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                ..Default::default()
            },
        )),
        envelope: Some(high_env.clone()),
    });
    let low_err_params =
        build_product_error_to_family_error_params(ProductErrorToFamilyErrorParamsOverrides {
            member: Some(Some(PlatformPathsIdentifier::Linux)),
            ..Default::default()
        });
    let high_err_params =
        build_product_error_to_family_error_params(ProductErrorToFamilyErrorParamsOverrides {
            member: Some(Some(PlatformPathsIdentifier::Windows)),
            ..Default::default()
        });

    // Act
    assert_wire_coded_order(
        "PlatformPathsPortDomain",
        &PlatformPathsPortDomain::ALL,
        PlatformPathsPortDomain::name,
        PlatformPathsPortDomain::wire_code,
    );
    assert_wire_coded_order(
        "PlatformPathsProductEncodingVersion",
        &PlatformPathsProductEncodingVersion::ALL,
        PlatformPathsProductEncodingVersion::name,
        PlatformPathsProductEncodingVersion::wire_code,
    );

    // Assert
    assert_eq!(
        MAX_STORE_ROOT_V1_ENCODED_BYTES,
        STORE_ROOT_V1_HEADER_BYTES.saturating_add(usize::from(MAX_STORE_ROOT_PATH_BYTES))
    );
    assert_eq!(PlatformPathsPortDomain::PortDomain.name(), "port_domain");
    assert_eq!(
        PlatformPathsPortDomain::ProductEncodingVersion.name(),
        "product_encoding_version"
    );
    assert_eq!(PlatformPathsPortDomain::PortDomain.wire_code(), 1_u8);
    assert_eq!(
        PlatformPathsPortDomain::ProductEncodingVersion.wire_code(),
        2_u8
    );
    assert_eq!(PlatformPathsProductEncodingVersion::V1.name(), "v1");
    assert_eq!(PlatformPathsProductEncodingVersion::V1.wire_code(), 1_u8);
    assert!(low_host_view < high_host_view);
    assert!(low_host < high_host);
    assert!(low_root_view < high_root_view);
    assert!(low_root < high_root);
    assert!(low_bundle < high_bundle);
    assert!(low_input < high_input);
    assert!(low_env < high_env);
    assert!(low_params < high_params);
    assert!(low_payload < high_payload);
    assert!(low_err_params < high_err_params);
} // closed_set_identifiers_and_boundary_products_follow_canonical_order_and_spellings

/// Covers: SI-03, BRANCH-ADMIT-NAME-VALID, BRANCH-ADMIT-NAME-UNRECOGNIZED, BRANCH-ADMIT-WIRE-CODE-VALID, BRANCH-ADMIT-WIRE-CODE-OUT-OF-RANGE
/// Contract: try_from_name / TryFrom<&str> and try_from_wire_code / TryFrom<u8> admit every canonical variant and refuse unknown text and zero/out-of-range wire codes under the owning PlatformPathsPortDomain.
/// Arrange: all valid variants plus unrecognized strings and out-of-range wire codes (0_u8, 3_u8, 2_u8, u8::MAX).
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> on both closed port identifiers.
/// Assert: valid spellings and wire codes round-trip to Ok(member); unrecognized text returns UnrecognizedIdentifierName and zero/out-of-range bytes return OutOfRangeWireCode with exact domain and wire_code.
#[test]
fn port_identifier_boundary_admissions_round_trip_valid_and_refuse_invalid() {
    // Arrange
    let bad_names = ["", " ", "V1", "port-domain", "unknown"];

    // Act
    let domain_round_trips: Vec<_> = PlatformPathsPortDomain::ALL
        .into_iter()
        .map(|domain| {
            (
                domain,
                PlatformPathsPortDomain::try_from_name(domain.name()),
                PlatformPathsPortDomain::try_from(domain.name()),
                PlatformPathsPortDomain::try_from_wire_code(domain.wire_code()),
                PlatformPathsPortDomain::try_from(domain.wire_code()),
            )
        })
        .collect();
    let version_round_trips: Vec<_> = PlatformPathsProductEncodingVersion::ALL
        .into_iter()
        .map(|version| {
            (
                version,
                PlatformPathsProductEncodingVersion::try_from_name(version.name()),
                PlatformPathsProductEncodingVersion::try_from(version.name()),
                PlatformPathsProductEncodingVersion::try_from_wire_code(version.wire_code()),
                PlatformPathsProductEncodingVersion::try_from(version.wire_code()),
            )
        })
        .collect();
    let bad_domain_names: Vec<_> = bad_names
        .iter()
        .map(|name| PlatformPathsPortDomain::try_from_name(name))
        .collect();
    let bad_version_names: Vec<_> = bad_names
        .iter()
        .map(|name| PlatformPathsProductEncodingVersion::try_from_name(name))
        .collect();
    let bad_domain_codes: Vec<_> = [0_u8, 3_u8, u8::MAX]
        .into_iter()
        .map(|code| (code, PlatformPathsPortDomain::try_from_wire_code(code)))
        .collect();
    let bad_version_codes: Vec<_> = [0_u8, 2_u8, u8::MAX]
        .into_iter()
        .map(|code| {
            (
                code,
                PlatformPathsProductEncodingVersion::try_from_wire_code(code),
            )
        })
        .collect();

    // Assert
    for (domain, by_name, try_name, by_code, try_code) in domain_round_trips {
        assert_eq!(by_name, Ok(domain));
        assert_eq!(try_name, Ok(domain));
        assert_eq!(by_code, Ok(domain));
        assert_eq!(try_code, Ok(domain));
    }
    for (version, by_name, try_name, by_code, try_code) in version_round_trips {
        assert_eq!(by_name, Ok(version));
        assert_eq!(try_name, Ok(version));
        assert_eq!(by_code, Ok(version));
        assert_eq!(try_code, Ok(version));
    }
    for outcome in bad_domain_names {
        assert_eq!(
            outcome,
            Err(PlatformPathsPortProductError::UnrecognizedIdentifierName {
                domain: PlatformPathsPortDomain::PortDomain,
            })
        );
    }
    for outcome in bad_version_names {
        assert_eq!(
            outcome,
            Err(PlatformPathsPortProductError::UnrecognizedIdentifierName {
                domain: PlatformPathsPortDomain::ProductEncodingVersion,
            })
        );
    }
    for (bad_code, outcome) in bad_domain_codes {
        assert_eq!(
            outcome,
            Err(PlatformPathsPortProductError::OutOfRangeWireCode {
                domain: PlatformPathsPortDomain::PortDomain,
                wire_code: bad_code,
            })
        );
    }
    for (bad_code, outcome) in bad_version_codes {
        assert_eq!(
            outcome,
            Err(PlatformPathsPortProductError::OutOfRangeWireCode {
                domain: PlatformPathsPortDomain::ProductEncodingVersion,
                wire_code: bad_code,
            })
        );
    }
} // port_identifier_boundary_admissions_round_trip_valid_and_refuse_invalid

/// Covers: SI-03, SI-05, BRANCH-HOST-TARGET-VIEW-PROJECTION, BRANCH-HOST-TARGET-ENCODE-FORM-MISMATCH, BRANCH-HOST-TARGET-ENCODE-VALID, BRANCH-HOST-TARGET-DECODE-VALID
/// Contract: HostTargetView projects exact HostTargetSpec and HostTargetFormDescriptor; HostTargetProduct::try_new refuses mismatched descriptors and encodes matching views that round-trip via decode_receipt.
/// Arrange: POSIX and Windows HostTargetView instances plus a mismatched form descriptor pair.
/// Act: project spec() and form_descriptor(), call try_new on mismatched and matching parameters, and decode_receipt on the valid products.
/// Assert: mismatched try_new returns HostTargetFormMismatch; valid try_new preserves form_descriptor() and decode_receipt returns the exact original HostTargetView.
#[test]
fn host_target_view_projection_encode_and_valid_receipt_round_trip()
-> Result<(), PlatformPathsPortProductError> {
    // Arrange
    let posix_view = build_host_target_view(HostTargetViewOverrides {
        path_syntax: Some(PathSyntaxKind::PosixAbsolute),
        architecture: Some(HostArchitectureIdentifier::X86_64),
        permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
    });
    let windows_view = build_host_target_view(HostTargetViewOverrides {
        path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
        architecture: Some(HostArchitectureIdentifier::Aarch64),
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
    });
    let expected_windows_form = HostTargetFormDescriptor::WindowsAbsolute(build_host_target_spec(
        HostTargetSpecOverrides {
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        },
    ));

    // Act
    let mismatch = HostTargetProduct::try_new(build_host_target_product_constructor_params(
        HostTargetProductConstructorParamsOverrides {
            form_descriptor: Some(expected_windows_form),
            view: Some(posix_view),
        },
    ));
    let posix_product = HostTargetProduct::try_new(build_host_target_product_constructor_params(
        HostTargetProductConstructorParamsOverrides {
            view: Some(posix_view),
            ..Default::default()
        },
    ))?;
    let windows_product = HostTargetProduct::try_new(
        build_host_target_product_constructor_params(HostTargetProductConstructorParamsOverrides {
            form_descriptor: Some(expected_windows_form),
            view: Some(windows_view),
        }),
    )?;
    let decoded_posix = posix_product.decode_receipt(build_host_target_receipt_params(
        HostTargetReceiptParamsOverrides {
            accepted_form: Some(posix_view.form_descriptor()),
        },
    ))?;
    let decoded_windows = windows_product.decode_receipt(build_host_target_receipt_params(
        HostTargetReceiptParamsOverrides {
            accepted_form: Some(expected_windows_form),
        },
    ))?;

    // Assert
    assert_eq!(
        posix_view.spec(),
        HostTargetSpec {
            architecture: HostArchitectureIdentifier::X86_64,
            permission_scope: PrincipalPermissionScope::HolderUserExclusive,
        }
    );
    assert_eq!(windows_view.form_descriptor(), expected_windows_form);
    assert_eq!(
        mismatch,
        Err(PlatformPathsPortProductError::HostTargetFormMismatch {
            expected_form: expected_windows_form,
            actual_form: posix_view.form_descriptor(),
        })
    );
    assert_eq!(
        posix_product.form_descriptor(),
        posix_view.form_descriptor()
    );
    assert_eq!(windows_product.form_descriptor(), expected_windows_form);
    assert_eq!(decoded_posix, posix_view);
    assert_eq!(decoded_windows, windows_view);
    Ok(())
} // host_target_view_projection_encode_and_valid_receipt_round_trip

/// Covers: SI-03, SI-05, BRANCH-HOST-TARGET-DECODE-FORM-MISMATCH, BRANCH-HOST-TARGET-DECODE-EMPTY-ENCODING, BRANCH-HOST-TARGET-DECODE-UNSUPPORTED-VERSION, BRANCH-HOST-TARGET-DECODE-INVALID-LENGTH, BRANCH-HOST-TARGET-DECODE-INVALID-WIRE-CODE, BRANCH-HOST-TARGET-DECODE-DESCRIPTOR-MISMATCH
/// Contract: HostTargetProduct::decode_receipt fails closed on outer form mismatch, empty encoding, unsupported version byte, wrong V1 length, invalid inner declaration wire code, and encoded descriptor mismatch.
/// Arrange: HostTargetProduct fixtures covering every malformed framing class alongside an outer descriptor mismatch.
/// Act: invoke decode_receipt on each fixture.
/// Assert: every malformed case returns the exact expected PlatformPathsPortProductError variant and payload fields.
#[test]
fn host_target_decode_receipt_refuses_every_malformed_class() {
    // Arrange
    let accepted = build_host_target_view(Default::default()).form_descriptor();
    let other_form = HostTargetFormDescriptor::WindowsAbsolute(build_host_target_spec(
        HostTargetSpecOverrides {
            architecture: Some(HostArchitectureIdentifier::Aarch64),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        },
    ));
    let valid_other = build_host_target_product(HostTargetProductConstructorParamsOverrides {
        form_descriptor: Some(other_form),
        view: None,
    });
    let v1 = PlatformPathsProductEncodingVersion::V1.wire_code();
    let empty = raw_host_target_product(accepted, Vec::new());
    let bad_ver = raw_host_target_product(accepted, vec![9_u8, 1_u8, 1_u8, 1_u8]);
    let short = raw_host_target_product(accepted, vec![v1, 1_u8, 1_u8]);
    let trailing = raw_host_target_product(accepted, vec![v1, 1_u8, 1_u8, 1_u8, 0_u8]);
    let bad_syntax = raw_host_target_product(accepted, vec![v1, 0_u8, 1_u8, 1_u8]);
    let bad_arch = raw_host_target_product(accepted, vec![v1, 1_u8, 9_u8, 1_u8]);
    let bad_scope = raw_host_target_product(accepted, vec![v1, 1_u8, 1_u8, 9_u8]);
    let corrupt_desc = raw_host_target_product(
        accepted,
        vec![
            v1,
            PathSyntaxKind::WindowsAbsolute.wire_code(),
            HostArchitectureIdentifier::Aarch64.wire_code(),
            PrincipalPermissionScope::ServicePrincipalExclusive.wire_code(),
        ],
    );
    let receipt = build_host_target_receipt_params(HostTargetReceiptParamsOverrides {
        accepted_form: Some(accepted),
    });

    // Act
    let r_outer = valid_other.decode_receipt(receipt);
    let r_empty = empty.decode_receipt(receipt);
    let r_ver = bad_ver.decode_receipt(receipt);
    let r_short = short.decode_receipt(receipt);
    let r_trailing = trailing.decode_receipt(receipt);
    let r_syntax = bad_syntax.decode_receipt(receipt);
    let r_arch = bad_arch.decode_receipt(receipt);
    let r_scope = bad_scope.decode_receipt(receipt);
    let r_corrupt = corrupt_desc.decode_receipt(receipt);

    // Assert
    assert_eq!(
        r_outer,
        Err(PlatformPathsPortProductError::HostTargetFormMismatch {
            expected_form: accepted,
            actual_form: other_form,
        })
    );
    assert_eq!(
        r_empty,
        Err(PlatformPathsPortProductError::EmptyProductEncoding)
    );
    assert_eq!(
        r_ver,
        Err(PlatformPathsPortProductError::UnsupportedProductEncodingVersion { wire_code: 9_u8 })
    );
    assert_eq!(
        r_short,
        Err(
            PlatformPathsPortProductError::InvalidHostTargetEncodingLength {
                actual_bytes: 3,
                expected_bytes: HOST_TARGET_V1_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        r_trailing,
        Err(
            PlatformPathsPortProductError::InvalidHostTargetEncodingLength {
                actual_bytes: 5,
                expected_bytes: HOST_TARGET_V1_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        r_syntax,
        Err(PlatformPathsPortProductError::Declaration(
            PlatformPathsDeclarationError::UnknownWireCode {
                domain: PlatformPathsDeclarationDomain::PathSyntax,
                wire_code: 0_u8,
            }
        ))
    );
    assert_eq!(
        r_arch,
        Err(PlatformPathsPortProductError::Declaration(
            PlatformPathsDeclarationError::UnknownWireCode {
                domain: PlatformPathsDeclarationDomain::HostArchitecture,
                wire_code: 9_u8,
            }
        ))
    );
    assert_eq!(
        r_scope,
        Err(PlatformPathsPortProductError::Declaration(
            PlatformPathsDeclarationError::UnknownWireCode {
                domain: PlatformPathsDeclarationDomain::PrincipalPermissionScope,
                wire_code: 9_u8,
            }
        ))
    );
    assert_eq!(
        r_corrupt,
        Err(
            PlatformPathsPortProductError::EncodedHostTargetDescriptorMismatch {
                expected_form: accepted,
                decoded_form: other_form,
            }
        )
    );
} // host_target_decode_receipt_refuses_every_malformed_class

/// Covers: SI-03, SI-05, BRANCH-HOST-TARGET-ENCODE-VALID, BRANCH-HOST-TARGET-DECODE-VALID, BRANCH-HOST-TARGET-DECODE-EMPTY-ENCODING, BRANCH-HOST-TARGET-DECODE-UNSUPPORTED-VERSION, BRANCH-HOST-TARGET-DECODE-INVALID-LENGTH, BRANCH-HOST-TARGET-DECODE-INVALID-WIRE-CODE, BRANCH-HOST-TARGET-DECODE-DESCRIPTOR-MISMATCH
/// Contract: persisted product regressions replay cleanly before seeded proptest generation; every arb_host_target_product sample passes decode_receipt and deterministic re-encoding while every arb_malformed_host_target_product sample is refused.
/// Arrange: persisted_platform_paths_product_regressions and a deterministic seeded TestRunner over arb_host_target_product and arb_malformed_host_target_product.
/// Act: replay every persisted regression case, then run bounded seeded proptest verification across valid and malformed host-target generators.
/// Assert: all persisted regressions return Ok(()), all valid generated samples round-trip identically, and all malformed generated samples return Err.
#[test]
fn persisted_regressions_and_seeded_host_target_proptest_conform()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let regressions = persisted_platform_paths_product_regressions();
    let config = Config {
        cases: 24,
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &TEST_SEED));
    let accepted = HostTargetFormDescriptor::PosixAbsolute(build_host_target_spec(
        HostTargetSpecOverrides::default(),
    ));

    // Act
    let regression_outcomes: Vec<_> = regressions.iter().map(|case| case.verify()).collect();
    let valid_run = runner.run(&arb_host_target_product(), |product| {
        let form = product.form_descriptor();
        let view = product
            .decode_receipt(build_host_target_receipt_params(
                HostTargetReceiptParamsOverrides {
                    accepted_form: Some(form),
                },
            ))
            .map_err(|err| proptest::test_runner::TestCaseError::fail(err.to_string()))?;
        let reencoded = HostTargetProduct::try_new(build_host_target_product_constructor_params(
            HostTargetProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: Some(view),
            },
        ))
        .map_err(|err| proptest::test_runner::TestCaseError::fail(err.to_string()))?;
        assert_eq!(reencoded, product);
        Ok(())
    });
    let malformed_run = runner.run(&arb_malformed_host_target_product(accepted), |malformed| {
        let decoded = malformed.decode_receipt(build_host_target_receipt_params(
            HostTargetReceiptParamsOverrides {
                accepted_form: Some(accepted),
            },
        ));
        assert!(decoded.is_err());
        Ok(())
    });

    // Assert
    assert!(!regression_outcomes.is_empty());
    for outcome in regression_outcomes {
        outcome?;
    }
    valid_run.map_err(|err| format!("valid host target proptest failed: {err}"))?;
    malformed_run.map_err(|err| format!("malformed host target proptest failed: {err}"))?;
    Ok(())
} // persisted_regressions_and_seeded_host_target_proptest_conform
