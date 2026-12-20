//! Unit tests for `WrappingKeySlotId`, `DistinctWrappingKeySlotPair`, `CredentialStoreHolderScope`, and `CredentialStoreOutputSlotForms` in [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalViewOverrides, build_evm_bytes20_principal_view, build_principal_id,
    build_protocol_bytes64_principal_view,
};

use super::{
    AdmittedOutputFormsParamsOverrides, CredentialStoreDeclarationError,
    CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParamsOverrides,
    CredentialStoreInputSlot, CredentialStoreOperationKind, CredentialStoreOutputSlotForms,
    DistinctWrappingKeySlotPair, DistinctWrappingKeySlotPairParamsOverrides,
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
    WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
    WrappingKeySlotIdConstructorParamsOverrides, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, WrappingKeyWidthProvenance, build_admitted_output_forms_params,
    build_credential_store_holder_scope_constructor_params,
    build_distinct_wrapping_key_slot_pair_params, build_wrapping_key_slot_id,
    build_wrapping_key_slot_id_constructor_params,
};

/// Covers: IW-04, BRANCH-SLOT-ID-ZERO-REFUSED, BRANCH-SLOT-ID-VALID
/// Contract: WrappingKeySlotId::try_new refuses all-zero 64-byte arrays with ZeroWrappingKeySlotId and admits nonzero arrays exposing exact as_bytes().
/// Arrange: an all-zero 64-byte array and a 64-byte array with only the final byte set to 1.
/// Act: invoke WrappingKeySlotId::try_new on both arrays.
/// Assert: all-zero returns Err(ZeroWrappingKeySlotId) and nonzero returns Ok whose as_bytes() equals the input array.
#[test]
fn wrapping_key_slot_id_refuses_zero_and_admits_nonzero() {
    // Arrange
    let zero_params = build_wrapping_key_slot_id_constructor_params(
        WrappingKeySlotIdConstructorParamsOverrides {
            bytes: Some([0_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
        },
    );
    let mut nonzero_bytes = [0_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH];
    nonzero_bytes[WRAPPING_KEY_SLOT_ID_BYTE_LENGTH - 1] = 1_u8;
    let valid_params = build_wrapping_key_slot_id_constructor_params(
        WrappingKeySlotIdConstructorParamsOverrides {
            bytes: Some(nonzero_bytes),
        },
    );

    // Act
    let zero_result = WrappingKeySlotId::try_new(zero_params);
    let valid_result = WrappingKeySlotId::try_new(valid_params);

    // Assert
    assert_eq!(
        zero_result,
        Err(CredentialStoreDeclarationError::ZeroWrappingKeySlotId)
    );
    let slot = valid_result.expect("nonzero 64-byte slot id must succeed");
    assert_eq!(slot.as_bytes(), &nonzero_bytes);
} // wrapping_key_slot_id_refuses_zero_and_admits_nonzero

/// Covers: IW-04, BRANCH-DISTINCT-SLOT-PAIR-COINCIDENT-REFUSED, BRANCH-DISTINCT-SLOT-PAIR-VALID
/// Contract: DistinctWrappingKeySlotPair::try_new refuses coincident slots with CoincidentTransitionSlotIds and admits distinct slots exposing origin_slot_id() and target_slot_id().
/// Arrange: two distinct WrappingKeySlotId values slot_a and slot_b.
/// Act: invoke DistinctWrappingKeySlotPair::try_new on (slot_a, slot_a) and on (slot_a, slot_b).
/// Assert: coincident pair returns Err(CoincidentTransitionSlotIds { slot_id: slot_a }) and distinct pair returns Ok with matching accessors.
#[test]
fn distinct_wrapping_key_slot_pair_refuses_coincident_and_admits_distinct() {
    // Arrange
    let slot_a = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x10_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let slot_b = build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
        bytes: Some([0x20_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    });
    let coincident_params =
        build_distinct_wrapping_key_slot_pair_params(DistinctWrappingKeySlotPairParamsOverrides {
            origin_slot_id: Some(slot_a),
            target_slot_id: Some(slot_a),
        });
    let distinct_params =
        build_distinct_wrapping_key_slot_pair_params(DistinctWrappingKeySlotPairParamsOverrides {
            origin_slot_id: Some(slot_a),
            target_slot_id: Some(slot_b),
        });

    // Act
    let coincident = DistinctWrappingKeySlotPair::try_new(coincident_params);
    let distinct = DistinctWrappingKeySlotPair::try_new(distinct_params);

    // Assert
    assert_eq!(
        coincident,
        Err(CredentialStoreDeclarationError::CoincidentTransitionSlotIds { slot_id: slot_a })
    );
    let pair = distinct.expect("distinct slot pair must succeed");
    assert_eq!(pair.origin_slot_id(), slot_a);
    assert_eq!(pair.target_slot_id(), slot_b);
} // distinct_wrapping_key_slot_pair_refuses_coincident_and_admits_distinct

/// Covers: IW-04, BRANCH-HOLDER-SCOPE-EMPTY-NAMESPACE, BRANCH-HOLDER-SCOPE-NAMESPACE-EXCEEDS-MAXIMUM
/// Contract: CredentialStoreHolderScope::try_new refuses empty namespaces and namespaces exceeding MAX_KEYSTORE_NAMESPACE_LABEL_BYTES (128).
/// Arrange: constructor params with empty namespace "" and with a 129-byte visible-ASCII namespace.
/// Act: invoke CredentialStoreHolderScope::try_new on both parameter bundles.
/// Assert: empty returns Err(EmptyKeystoreNamespace) and 129-byte returns Err(KeystoreNamespaceExceedsMaximum { actual_byte_length: 129, max_byte_length: 128 }).
#[test]
fn holder_scope_refuses_empty_and_oversized_namespaces() {
    // Arrange
    let empty_params = build_credential_store_holder_scope_constructor_params(
        CredentialStoreHolderScopeConstructorParamsOverrides {
            keystore_namespace: Some(String::new()),
            ..Default::default()
        },
    );
    let oversized_len = MAX_KEYSTORE_NAMESPACE_LABEL_BYTES + 1;
    let oversized_params = build_credential_store_holder_scope_constructor_params(
        CredentialStoreHolderScopeConstructorParamsOverrides {
            keystore_namespace: Some("a".repeat(oversized_len)),
            ..Default::default()
        },
    );

    // Act
    let empty_outcome = CredentialStoreHolderScope::try_new(empty_params);
    let oversized_outcome = CredentialStoreHolderScope::try_new(oversized_params);

    // Assert
    assert_eq!(
        empty_outcome,
        Err(CredentialStoreDeclarationError::EmptyKeystoreNamespace)
    );
    assert_eq!(
        oversized_outcome,
        Err(
            CredentialStoreDeclarationError::KeystoreNamespaceExceedsMaximum {
                actual_byte_length: oversized_len,
                max_byte_length: MAX_KEYSTORE_NAMESPACE_LABEL_BYTES,
            }
        )
    );
} // holder_scope_refuses_empty_and_oversized_namespaces

/// Covers: IW-04, BRANCH-HOLDER-SCOPE-INVALID-NAMESPACE-BYTE
/// Contract: CredentialStoreHolderScope::try_new rejects whitespace, control, DEL, and non-ASCII bytes at the earliest offending byte offset.
/// Arrange: valid-length namespaces containing space (0x20) at offset 3, newline (0x0A) at offset 0, DEL (0x7F) at offset 2, and UTF-8 lead byte 0xC3 at offset 1 ahead of a second invalid byte.
/// Act: invoke CredentialStoreHolderScope::try_new on each malformed namespace.
/// Assert: each returns Err(InvalidKeystoreNamespaceByte { byte_offset, offending_byte }) matching the earliest invalid byte.
#[test]
fn holder_scope_refuses_invalid_namespace_bytes_at_earliest_offset() {
    // Arrange
    let cases = [
        ("abc def".to_owned(), 3_usize, 0x20_u8),
        ("\nabc".to_owned(), 0_usize, 0x0A_u8),
        ("ab\x7Fcd".to_owned(), 2_usize, 0x7F_u8),
        ("a\u{00E9} ".to_owned(), 1_usize, 0xC3_u8),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(namespace, expected_offset, expected_byte)| {
            let params = build_credential_store_holder_scope_constructor_params(
                CredentialStoreHolderScopeConstructorParamsOverrides {
                    keystore_namespace: Some(namespace),
                    ..Default::default()
                },
            );
            (
                expected_offset,
                expected_byte,
                CredentialStoreHolderScope::try_new(params),
            )
        })
        .collect();

    // Assert
    for (byte_offset, offending_byte, outcome) in outcomes {
        assert_eq!(
            outcome,
            Err(
                CredentialStoreDeclarationError::InvalidKeystoreNamespaceByte {
                    byte_offset,
                    offending_byte,
                }
            )
        );
    }
} // holder_scope_refuses_invalid_namespace_bytes_at_earliest_offset

/// Covers: IW-04, BRANCH-HOLDER-SCOPE-EMPTY-PRINCIPALS, BRANCH-HOLDER-SCOPE-PRINCIPALS-EXCEED-MAXIMUM
/// Contract: CredentialStoreHolderScope::try_new refuses empty authorized_principals and allowlists exceeding MAX_HOLDER_SCOPE_PRINCIPALS (64).
/// Arrange: constructor params with 0 principals and with 65 distinct PrincipalId values.
/// Act: invoke CredentialStoreHolderScope::try_new on both parameter bundles.
/// Assert: 0 returns Err(EmptyAuthorizedPrincipals) and 65 returns Err(AuthorizedPrincipalsExceedMaximum { actual_count: 65, max_count: 64 }).
#[test]
fn holder_scope_refuses_empty_and_oversized_principal_allowlists() {
    // Arrange
    let empty_params = build_credential_store_holder_scope_constructor_params(
        CredentialStoreHolderScopeConstructorParamsOverrides {
            authorized_principals: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let oversized_count = MAX_HOLDER_SCOPE_PRINCIPALS + 1;
    let oversized_set: BTreeSet<PrincipalId> = (1_u8..=u8::try_from(oversized_count)
        .expect("65 fits in u8"))
        .map(|seed| {
            let mut bytes = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            bytes[0] = seed;
            bytes[1] = 0xA5;
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some(bytes),
                    }),
                )),
            })
        })
        .collect();
    let oversized_params = build_credential_store_holder_scope_constructor_params(
        CredentialStoreHolderScopeConstructorParamsOverrides {
            authorized_principals: Some(oversized_set),
            ..Default::default()
        },
    );

    // Act
    let empty_outcome = CredentialStoreHolderScope::try_new(empty_params);
    let oversized_outcome = CredentialStoreHolderScope::try_new(oversized_params);

    // Assert
    assert_eq!(
        empty_outcome,
        Err(CredentialStoreDeclarationError::EmptyAuthorizedPrincipals)
    );
    assert_eq!(
        oversized_outcome,
        Err(
            CredentialStoreDeclarationError::AuthorizedPrincipalsExceedMaximum {
                actual_count: oversized_count,
                max_count: MAX_HOLDER_SCOPE_PRINCIPALS,
            }
        )
    );
} // holder_scope_refuses_empty_and_oversized_principal_allowlists

/// Covers: IW-04, BRANCH-HOLDER-SCOPE-VALID, BRANCH-HOLDER-SCOPE-MEMBERSHIP-AND-FORM-QUERY
/// Contract: CredentialStoreHolderScope::try_new admits boundary-valid visible-ASCII namespaces (1..=128 bytes) and allowlists (1..=64 principals), and answers contains_principal and admits_principal_form accurately.
/// Arrange: one minimal scope (1-byte namespace "!", 1 EvmBytes20 principal) and one maximal scope (128-byte namespace including 0x21 and 0x7E, 64 principals including one ProtocolBytes64 principal).
/// Act: construct both scopes and query keystore_namespace, authorized_principals, contains_principal, and admits_principal_form.
/// Assert: both scopes succeed with exact accessors, membership returns true only for included principals, and form admission matches present PrincipalIdFormDescriptor values.
#[test]
fn holder_scope_admits_boundary_limits_and_queries_membership_and_forms() {
    // Arrange
    let p_evm = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x01_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let p_absent = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x99_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let p_proto = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                bytes: Some([0x02_u8; BYTES64_IDENTIFIER_BYTES]),
            }),
        )),
    });
    let min_params = build_credential_store_holder_scope_constructor_params(
        CredentialStoreHolderScopeConstructorParamsOverrides {
            keystore_namespace: Some("!".to_owned()),
            authorized_principals: Some(BTreeSet::from([p_evm.clone()])),
        },
    );
    let mut max_principals: BTreeSet<PrincipalId> = (1_u8..=63_u8)
        .map(|seed| {
            let mut bytes = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            bytes[0] = seed;
            bytes[1] = 0xA5;
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some(bytes),
                    }),
                )),
            })
        })
        .collect();
    max_principals.insert(p_proto.clone());
    let max_namespace = format!("!{}~", "k".repeat(MAX_KEYSTORE_NAMESPACE_LABEL_BYTES - 2));
    let max_params = build_credential_store_holder_scope_constructor_params(
        CredentialStoreHolderScopeConstructorParamsOverrides {
            keystore_namespace: Some(max_namespace.clone()),
            authorized_principals: Some(max_principals.clone()),
        },
    );

    // Act
    let min_scope =
        CredentialStoreHolderScope::try_new(min_params).expect("min boundary scope must succeed");
    let max_scope =
        CredentialStoreHolderScope::try_new(max_params).expect("max boundary scope must succeed");
    let min_contains_evm = min_scope.contains_principal(&p_evm);
    let min_contains_absent = min_scope.contains_principal(&p_absent);
    let min_admits_evm = min_scope.admits_principal_form(PrincipalIdFormDescriptor::EvmBytes20);
    let min_admits_proto =
        min_scope.admits_principal_form(PrincipalIdFormDescriptor::ProtocolBytes64);
    let max_contains_proto = max_scope.contains_principal(&p_proto);
    let max_admits_evm = max_scope.admits_principal_form(PrincipalIdFormDescriptor::EvmBytes20);
    let max_admits_proto =
        max_scope.admits_principal_form(PrincipalIdFormDescriptor::ProtocolBytes64);

    // Assert
    assert_eq!(min_scope.keystore_namespace(), "!");
    assert_eq!(min_scope.authorized_principals().len(), 1);
    assert!(min_contains_evm);
    assert!(!min_contains_absent);
    assert!(min_admits_evm);
    assert!(!min_admits_proto);

    assert_eq!(max_scope.keystore_namespace(), max_namespace);
    assert_eq!(max_scope.authorized_principals(), &max_principals);
    assert!(max_contains_proto);
    assert!(max_admits_evm);
    assert!(max_admits_proto);
} // holder_scope_admits_boundary_limits_and_queries_membership_and_forms

/// Covers: IW-04, CR-07, BRANCH-OUTPUT-FORMS-FROM-SINGLE-USE-INPUT, BRANCH-OUTPUT-FORMS-FROM-LOAD-PLAN-PARAMS, BRANCH-OUTPUT-FORMS-FROM-LIFECYCLE-TRANSITION
/// Contract: CredentialStoreOutputSlotForms::from_admitted_stage derives exact provenance, resulting lifecycle state, loaded secret form, and custody mode for every operation kind.
/// Arrange: AdmittedOutputFormsParams across all six CredentialStoreOperationKind variants with ProtocolBytes64 principal form and Bits512 width.
/// Act: compute CredentialStoreOutputSlotForms::from_admitted_stage for each operation kind.
/// Assert: Store/Rotate inherit width from SingleUseWrappingKey with Provisional PublicMultiUse; Load fixes width from plan with Active Some(WrappingKey) EncryptedMultiUse; Finalize/Compensate/Retire fix width from plan with None and PublicMultiUse.
#[test]
fn output_slot_forms_derive_exact_provenance_state_and_custody_for_all_operations() {
    // Arrange
    let principal_form = PrincipalIdFormDescriptor::ProtocolBytes64;
    let width = WrappingKeyWidthClass::Bits512;
    let cases = [
        (
            CredentialStoreOperationKind::StoreWrappingKey,
            WrappingKeyWidthProvenance::InheritedFromInputSlot(
                CredentialStoreInputSlot::SingleUseWrappingKey,
            ),
            WrappingKeySlotLifecycleState::Provisional,
            None,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        (
            CredentialStoreOperationKind::RotateWrappingKey,
            WrappingKeyWidthProvenance::InheritedFromInputSlot(
                CredentialStoreInputSlot::SingleUseWrappingKey,
            ),
            WrappingKeySlotLifecycleState::Provisional,
            None,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        (
            CredentialStoreOperationKind::LoadWrappingKey,
            WrappingKeyWidthProvenance::FixedByStagePlanParams,
            WrappingKeySlotLifecycleState::Active,
            Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: 64,
            }),
            OutputSlotCustodyMode::EncryptedMultiUse,
        ),
        (
            CredentialStoreOperationKind::FinalizeWrappingKey,
            WrappingKeyWidthProvenance::FixedByStagePlanParams,
            WrappingKeySlotLifecycleState::Active,
            None,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        (
            CredentialStoreOperationKind::CompensateWrappingKey,
            WrappingKeyWidthProvenance::FixedByStagePlanParams,
            WrappingKeySlotLifecycleState::CompensatedRemoved,
            None,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
        (
            CredentialStoreOperationKind::RetireWrappingKey,
            WrappingKeyWidthProvenance::FixedByStagePlanParams,
            WrappingKeySlotLifecycleState::Retired,
            None,
            OutputSlotCustodyMode::PublicMultiUse,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(op, expected_prov, expected_state, expected_secret, expected_custody)| {
                let forms = CredentialStoreOutputSlotForms::from_admitted_stage(
                    build_admitted_output_forms_params(AdmittedOutputFormsParamsOverrides {
                        holder_principal_form: Some(principal_form),
                        operation_kind: Some(op),
                        wrapping_key_width: Some(width),
                    }),
                );
                (
                    forms,
                    expected_prov,
                    expected_state,
                    expected_secret,
                    expected_custody,
                )
            },
        )
        .collect();

    // Assert
    for (forms, expected_prov, expected_state, expected_secret, expected_custody) in results {
        assert_eq!(forms.holder_principal_form, principal_form);
        assert_eq!(
            forms.holder_principal_inherited_from,
            CredentialStoreInputSlot::HolderPrincipal
        );
        assert_eq!(forms.wrapping_key_width, width);
        assert_eq!(forms.wrapping_key_width_provenance, expected_prov);
        assert_eq!(forms.resulting_slot_state, expected_state);
        assert_eq!(forms.loaded_wrapping_key_secret_form, expected_secret);
        assert_eq!(forms.outcome_custody_mode, expected_custody);
    }
} // output_slot_forms_derive_exact_provenance_state_and_custody_for_all_operations
