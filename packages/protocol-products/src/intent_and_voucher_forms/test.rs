//! Unit tests for closed domain/encoding-version/namespace/action/proof-class identifiers, `signature_byte_bounds_for_scheme`, `IntentNonce`, and `VoucherNonce`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use canonical_codec::field_frame::{
    ByteLengthBounds, ByteLengthBoundsOverrides, build_byte_length_bounds,
};

use crate::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::{
    CHAIN_PQ_SIGN_INTENT_WALLET_METHOD, Caip2ChainNamespace, ClaimProofClassIdentifier,
    ClaimVoucherFormDescriptor, ED25519_SIGNATURE_BYTES, IntentActionKind, IntentAndVoucherDomain,
    IntentAndVoucherEncodingVersion, IntentAndVoucherFormsError, IntentNonce,
    IntentNonceConstructorParamsOverrides, IntentVoucherConformanceCheck,
    MAX_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES, MAX_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
    MAX_ECDSA_P256_SIGNATURE_BYTES, MAX_ECDSA_P384_SIGNATURE_BYTES, MAX_SECP256K1_SIGNATURE_BYTES,
    MIN_COMPOSITE_MLDSA65_P384_SIGNATURE_BYTES, MIN_COMPOSITE_MLDSA87_P384_SIGNATURE_BYTES,
    MIN_ECDSA_P256_SIGNATURE_BYTES, MIN_ECDSA_P384_SIGNATURE_BYTES, MIN_SECP256K1_SIGNATURE_BYTES,
    ML_DSA_65_SIGNATURE_BYTES, SignatureByteBoundsForSchemeFn, SignedIntentFormDescriptor,
    VoucherNonce, VoucherNonceConstructorParamsOverrides, build_intent_nonce,
    build_intent_nonce_constructor_params, build_voucher_nonce,
    build_voucher_nonce_constructor_params, mock_signature_byte_bounds_for_scheme,
    signature_byte_bounds_for_scheme,
};

/// Covers: BS32@v3, LC-13@v2, PC-03@v2, XA-01@v3, BRANCH-IDENTIFIER-SPELLING-CODE-AND-POLICY@v2
/// Contract: IntentAndVoucherDomain, IntentAndVoucherEncodingVersion, Caip2ChainNamespace, IntentActionKind, and ClaimProofClassIdentifier map every closed variant to distinct lowercase snake-case spellings, distinct nonzero u8 wire codes, LC-13@v2 control-branch flags, and PC-03@v2 strength ranks.
/// Arrange: ALL slices of IntentAndVoucherDomain (7), IntentAndVoucherEncodingVersion (1), Caip2ChainNamespace (2), IntentActionKind (26), and ClaimProofClassIdentifier (2).
/// Act: collect spellings, wire codes, requires_control_branch variants, and strength_rank values across all five closed sets.
/// Assert: domain has 7 distinct names/codes (1..=7), encoding version maps V1 to ("v1", 1), CAIP-2 namespaces map to ("eip155", 1) and ("chainpq", 2) with CHAIN_PQ_SIGN_INTENT_WALLET_METHOD == "ct_signIntent", action has 26 distinct names/codes (1..=26) with exact 5 control-branch actions, and Provenance rank (2) strictly exceeds MaintainerOauth rank (1).
#[test]
fn closed_identifiers_expose_distinct_spellings_wire_codes_control_policy_and_strength_ranks() {
    // Arrange
    let domains = IntentAndVoucherDomain::ALL;
    let encoding_versions = IntentAndVoucherEncodingVersion::ALL;
    let namespaces = Caip2ChainNamespace::ALL;
    let actions = IntentActionKind::ALL;
    let proof_classes = ClaimProofClassIdentifier::ALL;

    // Act
    let domain_names: BTreeSet<&'static str> = domains
        .into_iter()
        .map(IntentAndVoucherDomain::name)
        .collect();
    let domain_codes: Vec<u8> = domains
        .into_iter()
        .map(IntentAndVoucherDomain::wire_code)
        .collect();
    let version_pairs = encoding_versions.map(|v| (v.name(), v.wire_code()));
    let namespace_pairs = namespaces.map(|ns| (ns.name(), ns.wire_code()));
    let action_names: BTreeSet<&'static str> =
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
    assert_eq!(domain_names.len(), 7);
    assert_eq!(domain_codes, vec![1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(version_pairs, [("v1", 1_u8)]);
    assert_eq!(namespace_pairs, [("eip155", 1_u8), ("chainpq", 2_u8)]);
    assert_eq!(CHAIN_PQ_SIGN_INTENT_WALLET_METHOD, "ct_signIntent");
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

/// Covers: BS32@v3, LC-13@v2, PC-03@v2, XA-01@v3, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-U8-WIRE-CODE-ADMIT-KNOWN@v2, BRANCH-U8-WIRE-CODE-REFUSE-UNKNOWN@v2
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every closed variant of IntentAndVoucherDomain, IntentAndVoucherEncodingVersion, Caip2ChainNamespace, IntentActionKind, and ClaimProofClassIdentifier and fail closed with UnknownIdentifierName or UnknownU8WireCode on unknown spellings or zero/out-of-range codes.
/// Arrange: ALL variants of all five closed identifiers plus unrecognized spellings and 0_u8 / out-of-range wire codes.
/// Act: admit every known variant by spelling and wire code, then attempt admission on unrecognized names and wire codes.
/// Assert: every known variant round-trips identically, and unknown inputs return exact domain-tagged UnknownIdentifierName and UnknownU8WireCode errors.
#[test]
fn closed_identifier_boundary_admissions_round_trip_known_values_and_refuse_unknowns() {
    // Arrange
    let bad_domain_name = "unknown_domain";
    let bad_version_name = "v2";
    let bad_ns_name = "solana";
    let bad_action_name = "mint_unbounded";
    let bad_proof_name = "self_asserted";

    // Act
    let bad_domain_by_name = IntentAndVoucherDomain::try_from_name(bad_domain_name);
    let bad_version_by_name = IntentAndVoucherEncodingVersion::try_from(bad_version_name);
    let bad_ns_by_name = Caip2ChainNamespace::try_from_name(bad_ns_name);
    let bad_action_by_name = IntentActionKind::try_from(bad_action_name);
    let bad_proof_by_name = ClaimProofClassIdentifier::try_from_name(bad_proof_name);
    let bad_domain_by_code = IntentAndVoucherDomain::try_from_wire_code(0);
    let bad_version_by_code = IntentAndVoucherEncodingVersion::try_from(2_u8);
    let bad_ns_by_code = Caip2ChainNamespace::try_from(0_u8);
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
    for variant in IntentAndVoucherEncodingVersion::ALL {
        assert_eq!(
            IntentAndVoucherEncodingVersion::try_from_name(variant.name()),
            Ok(variant)
        );
        assert_eq!(
            IntentAndVoucherEncodingVersion::try_from_wire_code(variant.wire_code()),
            Ok(variant)
        );
    }
    for variant in Caip2ChainNamespace::ALL {
        assert_eq!(Caip2ChainNamespace::try_from(variant.name()), Ok(variant));
        assert_eq!(
            Caip2ChainNamespace::try_from_wire_code(variant.wire_code()),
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
        bad_version_by_name,
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::EncodingVersion,
            unrecognized_name: String::from("v2"),
        })
    );
    assert_eq!(
        bad_ns_by_name,
        Err(IntentAndVoucherFormsError::UnknownIdentifierName {
            domain: IntentAndVoucherDomain::Caip2ChainNamespace,
            unrecognized_name: String::from("solana"),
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
        bad_version_by_code,
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::EncodingVersion,
            wire_code: 2,
        })
    );
    assert_eq!(
        bad_ns_by_code,
        Err(IntentAndVoucherFormsError::UnknownU8WireCode {
            domain: IntentAndVoucherDomain::Caip2ChainNamespace,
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

/// Covers: X33@v2, XA-01@v3, BRANCH-SIGNATURE-BYTE-BOUNDS-BY-SCHEME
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

/// Covers: LC-13@v2, PC-03@v2, X33@v2, XA-01@v3, BRANCH-INTENT-NONCE-INVALID-REPLAY-MODE, BRANCH-INTENT-NONCE-VALID, BRANCH-INTENT-NONCE-CHECKED-NEXT-OVERFLOW@v2, BRANCH-INTENT-NONCE-CHECKED-NEXT-SUCCESS@v2, BRANCH-VOUCHER-NONCE-INVALID-REPLAY-MODE, BRANCH-VOUCHER-NONCE-ZERO-REFUSAL, BRANCH-VOUCHER-NONCE-VALID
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

/// Covers: BS32@v3, LC-13@v2, PC-03@v2, XA-01@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed identifier, form descriptor, and conformance check in intent_and_voucher_forms derives total Ord matching its ALL slice and ascending wire_code order.
/// Arrange: ALL slices of all five identifiers, both form descriptors, and IntentVoucherConformanceCheck.
/// Act: collect reversed ALL slices across all eight closed sets into BTreeSet.
/// Assert: every adjacent pair satisfies w[0] < w[1] and wire_code(w[0]) < wire_code(w[1]) and every BTreeSet reproduces ALL.
#[test]
fn closed_sets_satisfy_canonical_ord_and_btreeset_ordering() {
    fn collect_reversed_set<T: Copy + Ord>(all: &[T]) -> Vec<T> {
        let set: BTreeSet<T> = all.iter().rev().copied().collect();
        set.into_iter().collect()
    }

    fn assert_coded_ord<T: Copy + Ord + std::fmt::Debug>(
        all: &[T],
        from_set: &[T],
        code: fn(T) -> u8,
    ) {
        assert!(
            all.windows(2)
                .all(|w| w[0] < w[1] && code(w[0]) < code(w[1]))
        );
        assert_eq!(from_set, all);
    }

    // Arrange
    let domains = IntentAndVoucherDomain::ALL;
    let encoding_versions = IntentAndVoucherEncodingVersion::ALL;
    let namespaces = Caip2ChainNamespace::ALL;
    let actions = IntentActionKind::ALL;
    let proof_classes = ClaimProofClassIdentifier::ALL;
    let intent_forms = SignedIntentFormDescriptor::ALL;
    let voucher_forms = ClaimVoucherFormDescriptor::ALL;
    let conformance_checks = IntentVoucherConformanceCheck::ALL;

    // Act
    let domain_set = collect_reversed_set(&domains);
    let encoding_version_set = collect_reversed_set(&encoding_versions);
    let namespace_set = collect_reversed_set(&namespaces);
    let action_set = collect_reversed_set(&actions);
    let proof_class_set = collect_reversed_set(&proof_classes);
    let intent_form_set = collect_reversed_set(&intent_forms);
    let voucher_form_set = collect_reversed_set(&voucher_forms);
    let check_set = collect_reversed_set(&conformance_checks);

    // Assert
    assert_coded_ord(&domains, &domain_set, IntentAndVoucherDomain::wire_code);
    assert_coded_ord(
        &encoding_versions,
        &encoding_version_set,
        IntentAndVoucherEncodingVersion::wire_code,
    );
    assert_coded_ord(&namespaces, &namespace_set, Caip2ChainNamespace::wire_code);
    assert_coded_ord(&actions, &action_set, IntentActionKind::wire_code);
    assert_coded_ord(
        &proof_classes,
        &proof_class_set,
        ClaimProofClassIdentifier::wire_code,
    );
    assert_coded_ord(
        &intent_forms,
        &intent_form_set,
        SignedIntentFormDescriptor::wire_code,
    );
    assert_coded_ord(
        &voucher_forms,
        &voucher_form_set,
        ClaimVoucherFormDescriptor::wire_code,
    );
    assert!(conformance_checks.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(check_set, conformance_checks);
} // closed_sets_satisfy_canonical_ord_and_btreeset_ordering
