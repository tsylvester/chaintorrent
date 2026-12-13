//! Unit tests for closed domain/action/proof-class identifiers, `signature_byte_bounds_for_scheme`, `IntentNonce`, `VoucherNonce`, and closed bounded form descriptors.

#![allow(clippy::expect_used)]

use std::collections::HashSet;

use canonical_codec::field_frame::{
    ByteLengthBounds, ByteLengthBoundsOverrides, FieldDescriptor, build_byte_length_bounds,
};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use crate::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::{
    BaseDualSignedClaimVoucherViewOverrides, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    ClaimVoucherView, ED25519_SIGNATURE_BYTES, EvmSignedIntentViewOverrides, IntentActionKind,
    IntentAndVoucherDomain, IntentAndVoucherFormsError, IntentNonce,
    IntentNonceConstructorParamsOverrides, MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES,
    MAX_CLASSICAL_SIGNATURE_BYTES, MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES,
    MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES, MAX_ECDSA_P256_SIGNATURE_BYTES,
    MAX_ECDSA_P384_SIGNATURE_BYTES, MAX_EVM_SIGNED_INTENT_ENCODED_BYTES,
    MAX_INTENT_CALL_PAYLOAD_BYTES, MAX_PQ_SIGNED_INTENT_ENCODED_BYTES,
    MAX_SECP256K1_SIGNATURE_BYTES, MAX_SIGNATURE_BYTES, MIN_CLASSICAL_SIGNATURE_BYTES,
    MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES, MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
    MIN_ECDSA_P256_SIGNATURE_BYTES, MIN_ECDSA_P384_SIGNATURE_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
    MIN_SECP256K1_SIGNATURE_BYTES, MIN_SIGNATURE_BYTES, ML_DSA_65_SIGNATURE_BYTES,
    PQ_CLAIM_VOUCHER_ENCODED_BYTES, PqClaimVoucherViewOverrides, PqSignedIntentViewOverrides,
    SignatureByteBoundsForSchemeFn, SignedIntentFormDescriptor, SignedIntentView, VoucherNonce,
    VoucherNonceConstructorParamsOverrides, build_base_dual_signed_claim_voucher_view,
    build_evm_signed_intent_view, build_intent_nonce, build_intent_nonce_constructor_params,
    build_pq_claim_voucher_view, build_pq_signed_intent_view, build_voucher_nonce,
    build_voucher_nonce_constructor_params, mock_signature_byte_bounds_for_scheme,
    signature_byte_bounds_for_scheme,
};

/// Covers: LC-13, PC-03, XA-01, BRANCH-IDENTIFIER-SPELLING-CODE-AND-POLICY
/// Contract: IntentAndVoucherDomain, IntentActionKind, and ClaimProofClassIdentifier map every closed variant to distinct lowercase snake-case spellings, distinct nonzero u8 wire codes, LC-13 control-branch flags, and PC-03 strength ranks.
/// Arrange: ALL slices of IntentAndVoucherDomain (5), IntentActionKind (26), and ClaimProofClassIdentifier (2).
/// Act: collect spellings, wire codes, requires_control_branch variants, and strength_rank values across all three closed sets.
/// Assert: domain has 5 distinct names/codes (1..=5), action has 26 distinct names/codes (1..=26) with exact 5 control-branch actions, and Provenance rank (2) strictly exceeds MaintainerOauth rank (1).
#[test]
fn closed_identifiers_expose_distinct_spellings_wire_codes_control_policy_and_strength_ranks() {
    // Arrange
    let domains = IntentAndVoucherDomain::ALL;
    let actions = IntentActionKind::ALL;
    let proof_classes = ClaimProofClassIdentifier::ALL;

    // Act
    let domain_names: HashSet<&'static str> = domains
        .into_iter()
        .map(IntentAndVoucherDomain::name)
        .collect();
    let domain_codes: Vec<u8> = domains
        .into_iter()
        .map(IntentAndVoucherDomain::wire_code)
        .collect();
    let action_names: HashSet<&'static str> =
        actions.into_iter().map(IntentActionKind::name).collect();
    let action_codes: Vec<u8> = actions
        .into_iter()
        .map(IntentActionKind::wire_code)
        .collect();
    let control_actions: Vec<IntentActionKind> = actions
        .into_iter()
        .filter(|action| action.requires_control_branch())
        .collect();
    let proof_pairs: Vec<(&'static str, u8, u8)> = proof_classes
        .into_iter()
        .map(|cls| (cls.name(), cls.wire_code(), cls.strength_rank()))
        .collect();

    // Assert
    assert_eq!(domain_names.len(), 5);
    assert_eq!(domain_codes, vec![1, 2, 3, 4, 5]);
    assert_eq!(action_names.len(), 26);
    assert_eq!(action_codes, (1_u8..=26_u8).collect::<Vec<u8>>());
    assert_eq!(
        control_actions,
        vec![
            IntentActionKind::BindHandshakeKey,
            IntentActionKind::RotatePqKeyCommitment,
            IntentActionKind::AdmitDevice,
            IntentActionKind::RescopeDevice,
            IntentActionKind::RevokeDevice,
        ]
    );
    assert_eq!(
        proof_pairs,
        vec![("provenance", 1_u8, 2_u8), ("maintainer_oauth", 2_u8, 1_u8)]
    );
} // closed_identifiers_expose_distinct_spellings_wire_codes_control_policy_and_strength_ranks

/// Covers: LC-13, PC-03, XA-01, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-U8-WIRE-CODE-ADMIT-KNOWN, BRANCH-U8-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every closed variant of IntentAndVoucherDomain, IntentActionKind, and ClaimProofClassIdentifier and fail closed with UnknownIdentifierName or UnknownU8WireCode on unknown spellings or zero/out-of-range codes.
/// Arrange: ALL variants of all three closed identifiers plus unrecognized spellings and 0_u8 / out-of-range wire codes.
/// Act: admit every known variant by spelling and wire code, then attempt admission on unrecognized names and wire codes.
/// Assert: every known variant round-trips identically, and unknown inputs return exact domain-tagged UnknownIdentifierName and UnknownU8WireCode errors.
#[test]
fn closed_identifier_boundary_admissions_round_trip_known_values_and_refuse_unknowns() {
    // Arrange
    let bad_domain_name = "unknown_domain";
    let bad_action_name = "mint_unbounded";
    let bad_proof_name = "self_asserted";

    // Act
    let bad_domain_by_name = IntentAndVoucherDomain::try_from_name(bad_domain_name);
    let bad_action_by_name = IntentActionKind::try_from(bad_action_name);
    let bad_proof_by_name = ClaimProofClassIdentifier::try_from_name(bad_proof_name);
    let bad_domain_by_code = IntentAndVoucherDomain::try_from_wire_code(0);
    let bad_action_by_code = IntentActionKind::try_from(27_u8);
    let bad_proof_by_code = ClaimProofClassIdentifier::try_from_wire_code(3);

    // Assert
    for variant in IntentAndVoucherDomain::ALL {
        assert_eq!(
            IntentAndVoucherDomain::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            IntentAndVoucherDomain::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in IntentActionKind::ALL {
        assert_eq!(IntentActionKind::try_from_name(variant.name()), Ok(variant));
        assert_eq!(
            IntentActionKind::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in ClaimProofClassIdentifier::ALL {
        assert_eq!(
            ClaimProofClassIdentifier::try_from(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            ClaimProofClassIdentifier::try_from(variant.wire_code()),
            Ok(variant)
        );
    }
    assert_eq!(
        bad_domain_by_name,
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::Domain,
            unrecognized_name: String::from("unknown_domain"),
        })
    );
    assert_eq!(
        bad_action_by_name,
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::IntentAction,
            unrecognized_name: String::from("mint_unbounded"),
        })
    );
    assert_eq!(
        bad_proof_by_name,
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::ClaimProofClass,
            unrecognized_name: String::from("self_asserted"),
        })
    );
    assert_eq!(
        bad_domain_by_code,
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        bad_action_by_code,
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::IntentAction,
            wire_code: 27,
        })
    );
    assert_eq!(
        bad_proof_by_code,
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::ClaimProofClass,
            wire_code: 3,
        })
    );
} // closed_identifier_boundary_admissions_round_trip_known_values_and_refuse_unknowns

/// Covers: X33, XA-01, BRANCH-SIGNATURE-BYTE-BOUNDS-BY-SCHEME
/// Contract: signature_byte_bounds_for_scheme and mock_signature_byte_bounds_for_scheme satisfy SignatureByteBoundsForSchemeFn and map every SignatureSchemeId variant to its exact declared ByteLengthBounds (with built defaults on the mock).
/// Arrange: SignatureByteBoundsForSchemeFn bindings for production and mock functions plus all eight SignatureSchemeId variants paired with expected ByteLengthBounds constants.
/// Act: evaluate signature_byte_bounds_for_scheme on each SignatureSchemeId variant and invoke mock_signature_byte_bounds_for_scheme.
/// Assert: every scheme's returned ByteLengthBounds matches its exact min_bytes..=max_bytes specification and mock_signature_byte_bounds_for_scheme returns 64..=64 defaults.
#[test]
fn signature_byte_bounds_for_scheme_maps_all_eight_schemes_to_declared_widths() {
    // Arrange
    let prod_fn: SignatureByteBoundsForSchemeFn = signature_byte_bounds_for_scheme;
    let mock_fn: SignatureByteBoundsForSchemeFn = mock_signature_byte_bounds_for_scheme;
    let expected = [
        (
            SignatureSchemeId::MlDsa87,
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(ML_DSA_87_SIGNATURE_BYTES),
                max_bytes: Some(ML_DSA_87_SIGNATURE_BYTES),
            }),
        ),
        (
            SignatureSchemeId::MlDsa65,
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(ML_DSA_65_SIGNATURE_BYTES),
                max_bytes: Some(ML_DSA_65_SIGNATURE_BYTES),
            }),
        ),
        (
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES),
                max_bytes: Some(MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES),
            }),
        ),
        (
            SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512,
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES),
                max_bytes: Some(MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES),
            }),
        ),
        (
            SignatureSchemeId::Ed25519,
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(ED25519_SIGNATURE_BYTES),
                max_bytes: Some(ED25519_SIGNATURE_BYTES),
            }),
        ),
        (
            SignatureSchemeId::Secp256k1,
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(MIN_SECP256K1_SIGNATURE_BYTES),
                max_bytes: Some(MAX_SECP256K1_SIGNATURE_BYTES),
            }),
        ),
        (
            SignatureSchemeId::EcdsaP256,
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(MIN_ECDSA_P256_SIGNATURE_BYTES),
                max_bytes: Some(MAX_ECDSA_P256_SIGNATURE_BYTES),
            }),
        ),
        (
            SignatureSchemeId::EcdsaP384,
            build_byte_length_bounds(ByteLengthBoundsOverrides {
                min_bytes: Some(MIN_ECDSA_P384_SIGNATURE_BYTES),
                max_bytes: Some(MAX_ECDSA_P384_SIGNATURE_BYTES),
            }),
        ),
    ];

    // Act
    let actual: Vec<(SignatureSchemeId, ByteLengthBounds)> = SignatureSchemeId::ALL
        .into_iter()
        .map(|scheme| (scheme, prod_fn(scheme)))
        .collect();
    let mocked_bounds = mock_fn(SignatureSchemeId::MlDsa87);

    // Assert
    assert_eq!(actual, expected);
    assert_eq!(
        mocked_bounds,
        build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(ED25519_SIGNATURE_BYTES),
            max_bytes: Some(ED25519_SIGNATURE_BYTES),
        })
    );
} // signature_byte_bounds_for_scheme_maps_all_eight_schemes_to_declared_widths

/// Covers: LC-13, PC-03, X33, XA-01, BRANCH-INTENT-NONCE-INVALID-REPLAY-MODE, BRANCH-INTENT-NONCE-VALID, BRANCH-INTENT-NONCE-CHECKED-NEXT-OVERFLOW, BRANCH-INTENT-NONCE-CHECKED-NEXT-SUCCESS, BRANCH-VOUCHER-NONCE-INVALID-REPLAY-MODE, BRANCH-VOUCHER-NONCE-ZERO-REFUSAL, BRANCH-VOUCHER-NONCE-VALID
/// Contract: IntentNonce::try_new requires IntentCounter, checked_next advances monotonically or refuses u64::MAX wraparound, and VoucherNonce::try_new requires VoucherIdentifier and nonce >= 1.
/// Arrange: valid and invalid IntentNonceConstructorParams (counter 0, u64::MAX, VoucherIdentifier mode) and VoucherNonceConstructorParams (nonce 0, nonce 9, RotationCounter mode).
/// Act: invoke IntentNonce::try_new, IntentNonce::checked_next, and VoucherNonce::try_new.
/// Assert: mode mismatches and zero voucher nonce return exact typed errors, IntentNonce(0) advances to 1, IntentNonce(u64::MAX) returns IntentNonceOverflow, and VoucherNonce(9) preserves nonce and mode.
#[test]
fn explicit_intent_and_voucher_nonces_enforce_replay_modes_monotonicity_and_nonzero_voucher_bounds()
{
    // Arrange
    let bad_intent_mode =
        build_intent_nonce_constructor_params(IntentNonceConstructorParamsOverrides {
            replay_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
            counter: Some(5),
        });
    let zero_intent = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        replay_mode: None,
        counter: Some(0),
    });
    let max_intent = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        replay_mode: None,
        counter: Some(u64::MAX),
    });
    let bad_voucher_mode =
        build_voucher_nonce_constructor_params(VoucherNonceConstructorParamsOverrides {
            replay_mode: Some(ReplayKeyingModeIdentifier::RotationCounter),
            nonce: Some(5),
        });
    let zero_voucher =
        build_voucher_nonce_constructor_params(VoucherNonceConstructorParamsOverrides {
            replay_mode: None,
            nonce: Some(0),
        });
    let valid_voucher = build_voucher_nonce(VoucherNonceConstructorParamsOverrides {
        replay_mode: None,
        nonce: Some(9),
    });

    // Act
    let bad_intent_outcome = IntentNonce::try_new(bad_intent_mode);
    let next_zero = zero_intent.checked_next();
    let overflow_outcome = max_intent.checked_next();
    let bad_voucher_outcome = VoucherNonce::try_new(bad_voucher_mode);
    let zero_voucher_outcome = VoucherNonce::try_new(zero_voucher);

    // Assert
    assert_eq!(
        bad_intent_outcome,
        Err(IntentAndVoucherFormsError::InvalidIntentReplayKeyingMode {
            actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        })
    );
    assert_eq!(zero_intent.counter(), 0);
    assert_eq!(
        zero_intent.replay_mode(),
        ReplayKeyingModeIdentifier::IntentCounter
    );
    assert_eq!(next_zero.map(IntentNonce::counter), Ok(1));
    assert_eq!(
        overflow_outcome,
        Err(IntentAndVoucherFormsError::IntentNonceOverflow)
    );
    assert_eq!(
        bad_voucher_outcome,
        Err(IntentAndVoucherFormsError::InvalidVoucherReplayKeyingMode {
            actual_mode: ReplayKeyingModeIdentifier::RotationCounter,
        })
    );
    assert_eq!(
        zero_voucher_outcome,
        Err(IntentAndVoucherFormsError::ZeroVoucherNonce)
    );
    assert_eq!(valid_voucher.nonce(), 9);
    assert_eq!(
        valid_voucher.replay_mode(),
        ReplayKeyingModeIdentifier::VoucherIdentifier
    );
} // explicit_intent_and_voucher_nonces_enforce_replay_modes_monotonicity_and_nonzero_voucher_bounds

/// Covers: LC-13, PC-03, X33, XA-01, BRANCH-FORM-DESCRIPTOR-SPELLING-CODE-AND-PROJECTION, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN, BRANCH-FORM-DESCRIPTOR-SCHEMA
/// Contract: SignedIntentFormDescriptor and ClaimVoucherFormDescriptor expose exact spellings, wire codes, principal_form projections, boundary admissions, validated FieldFrameSchemas, and view nonce/verifier projections.
/// Arrange: ALL variants of SignedIntentFormDescriptor and ClaimVoucherFormDescriptor plus built SignedIntentView (counters 17 and 29) and ClaimVoucherView (nonces 19 and 31, verifier_key_ids 0xA1 and 0xB2) variants.
/// Act: inspect name, wire_code, principal_form, try_from_name, try_from_wire_code, schema, and view projections (form_descriptor, intent_nonce, voucher_nonce, verifier_key_id).
/// Assert: descriptors match exact (name, wire_code) pairs, round-trip known spellings/codes, refuse unknowns with domain-tagged errors, project EvmBytes20 vs ProtocolBytes64, emit exact 12/11/18/14-field schemas with declared byte ceilings and dynamic bounds, and project exact overridden view nonces and whole 64-byte verifier key IDs.
#[test]
fn form_descriptors_and_views_project_principals_nonces_admissions_and_exact_evm_abi_schemas() {
    // Arrange
    let evm_intent_view =
        SignedIntentView::EvmEip712(build_evm_signed_intent_view(EvmSignedIntentViewOverrides {
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(17),
            })),
            ..EvmSignedIntentViewOverrides::default()
        }));
    let pq_intent_view = SignedIntentView::PqNativeMlDsa87(build_pq_signed_intent_view(
        PqSignedIntentViewOverrides {
            intent_nonce: Some(build_intent_nonce(IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(29),
            })),
            ..PqSignedIntentViewOverrides::default()
        },
    ));
    let dual_voucher_view = ClaimVoucherView::BaseDualSigned(
        build_base_dual_signed_claim_voucher_view(BaseDualSignedClaimVoucherViewOverrides {
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: None,
                    nonce: Some(19),
                },
            )),
            verifier_key_id: Some([0xA1_u8; BYTES64_IDENTIFIER_BYTES]),
            ..BaseDualSignedClaimVoucherViewOverrides::default()
        }),
    );
    let pq_voucher_view =
        ClaimVoucherView::PqPureMlDsa87(build_pq_claim_voucher_view(PqClaimVoucherViewOverrides {
            voucher_nonce: Some(build_voucher_nonce(
                VoucherNonceConstructorParamsOverrides {
                    replay_mode: None,
                    nonce: Some(31),
                },
            )),
            verifier_key_id: Some([0xB2_u8; BYTES64_IDENTIFIER_BYTES]),
            ..PqClaimVoucherViewOverrides::default()
        }));

    // Act
    let intent_pairs = SignedIntentFormDescriptor::ALL.map(|f| (f.name(), f.wire_code()));
    let voucher_pairs = ClaimVoucherFormDescriptor::ALL.map(|f| (f.name(), f.wire_code()));
    let evm_schema = SignedIntentFormDescriptor::EvmEip712
        .schema()
        .expect("evm intent schema");
    let pq_intent_schema = SignedIntentFormDescriptor::PqNativeMlDsa87
        .schema()
        .expect("pq intent schema");
    let dual_schema = ClaimVoucherFormDescriptor::BaseDualSigned
        .schema()
        .expect("dual voucher schema");
    let pq_voucher_schema = ClaimVoucherFormDescriptor::PqPureMlDsa87
        .schema()
        .expect("pq voucher schema");

    // Assert
    assert_eq!(
        intent_pairs,
        [
            ("signed_intent_evm_eip712", 1_u8),
            ("signed_intent_pq_native_ml_dsa_87", 2_u8),
        ]
    );
    assert_eq!(
        voucher_pairs,
        [
            ("claim_voucher_base_dual_signed", 1_u8),
            ("claim_voucher_pq_pure_ml_dsa_87", 2_u8),
        ]
    );
    assert_eq!(
        SignedIntentFormDescriptor::EvmEip712.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        SignedIntentFormDescriptor::PqNativeMlDsa87.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::BaseDualSigned.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::PqPureMlDsa87.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    for form in SignedIntentFormDescriptor::ALL {
        assert_eq!(SignedIntentFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            SignedIntentFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    for form in ClaimVoucherFormDescriptor::ALL {
        assert_eq!(ClaimVoucherFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            ClaimVoucherFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
    }
    assert_eq!(
        SignedIntentFormDescriptor::try_from_name("bogus"),
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::SignedIntentForm,
            unrecognized_name: String::from("bogus"),
        })
    );
    assert_eq!(
        SignedIntentFormDescriptor::try_from_wire_code(9),
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::SignedIntentForm,
            wire_code: 9,
        })
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::try_from_name("bogus"),
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::ClaimVoucherForm,
            unrecognized_name: String::from("bogus"),
        })
    );
    assert_eq!(
        ClaimVoucherFormDescriptor::try_from_wire_code(0),
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::ClaimVoucherForm,
            wire_code: 0,
        })
    );
    assert_eq!(evm_schema.field_count(), 12);
    assert_eq!(
        evm_schema.max_encoded_bytes(),
        MAX_EVM_SIGNED_INTENT_ENCODED_BYTES
    );
    assert_eq!(
        evm_schema.descriptors()[8],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_INTENT_CALL_PAYLOAD_BYTES),
            max_bytes: Some(MAX_INTENT_CALL_PAYLOAD_BYTES),
        }))
    );
    assert_eq!(
        evm_schema.descriptors()[11],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_SIGNATURE_BYTES),
            max_bytes: Some(MAX_SIGNATURE_BYTES),
        }))
    );
    assert_eq!(pq_intent_schema.field_count(), 11);
    assert_eq!(
        pq_intent_schema.max_encoded_bytes(),
        MAX_PQ_SIGNED_INTENT_ENCODED_BYTES
    );
    assert_eq!(dual_schema.field_count(), 18);
    assert_eq!(
        dual_schema.max_encoded_bytes(),
        MAX_BASE_DUAL_CLAIM_VOUCHER_ENCODED_BYTES
    );
    assert_eq!(
        dual_schema.descriptors()[17],
        FieldDescriptor::Bytes(build_byte_length_bounds(ByteLengthBoundsOverrides {
            min_bytes: Some(MIN_CLASSICAL_SIGNATURE_BYTES),
            max_bytes: Some(MAX_CLASSICAL_SIGNATURE_BYTES),
        }))
    );
    assert_eq!(pq_voucher_schema.field_count(), 14);
    assert_eq!(
        pq_voucher_schema.max_encoded_bytes(),
        PQ_CLAIM_VOUCHER_ENCODED_BYTES
    );
    assert_eq!(
        SignedIntentView::form_descriptor(&evm_intent_view),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        SignedIntentView::form_descriptor(&pq_intent_view),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(evm_intent_view.intent_nonce().counter(), 17);
    assert_eq!(pq_intent_view.intent_nonce().counter(), 29);
    assert_eq!(
        ClaimVoucherView::form_descriptor(&dual_voucher_view),
        ClaimVoucherFormDescriptor::BaseDualSigned
    );
    assert_eq!(
        ClaimVoucherView::form_descriptor(&pq_voucher_view),
        ClaimVoucherFormDescriptor::PqPureMlDsa87
    );
    assert_eq!(dual_voucher_view.voucher_nonce().nonce(), 19);
    assert_eq!(pq_voucher_view.voucher_nonce().nonce(), 31);
    assert_eq!(
        dual_voucher_view.verifier_key_id(),
        [0xA1_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_eq!(
        pq_voucher_view.verifier_key_id(),
        [0xB2_u8; BYTES64_IDENTIFIER_BYTES]
    );
} // form_descriptors_and_views_project_principals_nonces_admissions_and_exact_evm_abi_schemas
