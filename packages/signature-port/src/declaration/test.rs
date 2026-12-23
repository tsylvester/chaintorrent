//! Unit tests proving closed-set `Ord` and `ALL` invariants, identifier boundary spellings and `u8` wire codes, `SignatureByteWidthBounds`, and scheme collaborator/isolation/discrete-key-width classifications.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::{
    IntentNonceConstructorParamsOverrides, VoucherNonceConstructorParamsOverrides,
    build_intent_nonce, build_voucher_nonce,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::{
    DigitalSignatureFormDescriptor, SignatureByteWidthBoundsConstructorParamsOverrides,
    SignatureCollaboratorSet, SignatureContextPolicy, SignatureDeclarationConformanceCheck,
    SignatureDeclarationDomain, SignatureDeclarationError, SignatureEffectProfile,
    SignatureEncodingVersion, SignatureIdentifier, SignatureInheritedProperty, SignatureInputSlot,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclarationParamsOverrides,
    SignatureMessageFormDescriptor, SignatureOperationKind,
    SignatureOutputFormInheritanceOverrides, SignatureReplayBinding, SignatureReplayBindingKind,
    SignatureSlotInheritanceOverrides, SignatureSlotRelation,
    SignatureStagePlanParamsInputOverrides, SignatureVerificationFormDescriptor,
    SigningKeyFormDescriptor, VerifyingKeyFormDescriptor, build_signature_byte_width_bounds,
    build_signature_member_declaration, build_signature_output_form_inheritance,
    build_signature_slot_inheritance, build_signature_stage_plan_params,
};

fn assert_parameterless_closed_set<T: Copy + Ord + std::fmt::Debug>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    code_fn: Option<fn(T) -> u8>,
) {
    assert!(!all.is_empty(), "{label}::ALL must be non-empty");
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}::ALL must ascend strictly under Ord"
        );
        if let Some(code_of) = code_fn {
            assert!(
                code_of(pair[0]) < code_of(pair[1]),
                "{label}::ALL must ascend strictly by wire_code"
            );
        }
    }
    for &item in all {
        assert!(
            seen_names.insert(name_fn(item)),
            "{label}::name must be distinct across ALL"
        );
        if let Some(code_of) = code_fn {
            assert_ne!(code_of(item), 0_u8, "{label}::wire_code must reserve 0_u8");
        }
    }
    let collected: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(
        ordered.as_slice(),
        all,
        "{label} BTreeSet order must match ALL"
    );
}

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: every closed-set enum, form descriptor, replay union, bounds struct, inheritance struct, plan-params struct, member declaration, and conformance-check enum orders deterministically in declaration and ascending wire_code order.
/// Arrange: ALL slices for all 19 parameterless closed enums and differing instances for all 6 parameterized ordered types.
/// Act: evaluate Ord, wire_code monotonicity, BTreeSet collection from reversed slices, and field-level ordering comparisons.
/// Assert: every ALL slice is non-empty with distinct spellings and nonzero wire_code ascending strictly under Ord and wire_code, BTreeSet reproduces ALL, and parameterized values order by variant then declared fields.
#[test]
fn closed_sets_and_ordered_records_ascend_deterministically() {
    // Arrange
    let bounds_low =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(1),
            max_bytes: Some(64),
        });
    let bounds_high_max =
        build_signature_byte_width_bounds(SignatureByteWidthBoundsConstructorParamsOverrides {
            min_bytes: Some(1),
            max_bytes: Some(128),
        });
    let replay_variants = [
        SignatureReplayBinding::LayerScopedNoCounter,
        SignatureReplayBinding::ExplicitIntentCounter(build_intent_nonce(
            IntentNonceConstructorParamsOverrides {
                replay_mode: None,
                counter: Some(1),
            },
        )),
        SignatureReplayBinding::ExplicitVoucherIdentifier(build_voucher_nonce(
            VoucherNonceConstructorParamsOverrides {
                replay_mode: None,
                nonce: Some(1),
            },
        )),
        SignatureReplayBinding::ExplicitRotationCounter(1),
    ];
    let slot_inh_a = build_signature_slot_inheritance(SignatureSlotInheritanceOverrides {
        property: Some(SignatureInheritedProperty::SchemeId),
        source_slot: Some(SignatureInputSlot::SigningKey),
    });
    let slot_inh_b = build_signature_slot_inheritance(SignatureSlotInheritanceOverrides {
        property: Some(SignatureInheritedProperty::SchemeId),
        source_slot: Some(SignatureInputSlot::VerifyingKey),
    });
    let out_inh_sign =
        build_signature_output_form_inheritance(SignatureOutputFormInheritanceOverrides {
            operation: Some(SignatureOperationKind::Sign),
            inherited_fields: None,
        });
    let out_inh_verify =
        build_signature_output_form_inheritance(SignatureOutputFormInheritanceOverrides {
            operation: Some(SignatureOperationKind::Verify),
            inherited_fields: None,
        });
    let stage_sign = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Sign),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let stage_verify = build_signature_stage_plan_params(SignatureStagePlanParamsInputOverrides {
        operation: Some(SignatureOperationKind::Verify),
        ..SignatureStagePlanParamsInputOverrides::default()
    });
    let decl_mldsa87 =
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            scheme_id: Some(SignatureSchemeId::MlDsa87),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });
    let decl_ed25519 =
        build_signature_member_declaration(SignatureMemberDeclarationParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Ed25519),
            scheme_id: Some(SignatureSchemeId::Ed25519),
            ..SignatureMemberDeclarationParamsOverrides::default()
        });

    // Act
    assert_parameterless_closed_set(
        "SignatureDeclarationDomain",
        &SignatureDeclarationDomain::ALL,
        SignatureDeclarationDomain::name,
        Some(SignatureDeclarationDomain::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureEncodingVersion",
        &SignatureEncodingVersion::ALL,
        SignatureEncodingVersion::name,
        Some(SignatureEncodingVersion::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureIdentifier",
        &SignatureIdentifier::ALL,
        SignatureIdentifier::name,
        Some(SignatureIdentifier::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureCollaboratorSet",
        &SignatureCollaboratorSet::ALL,
        SignatureCollaboratorSet::name,
        Some(SignatureCollaboratorSet::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureKeyUsageIsolation",
        &SignatureKeyUsageIsolation::ALL,
        SignatureKeyUsageIsolation::name,
        Some(SignatureKeyUsageIsolation::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureOperationKind",
        &SignatureOperationKind::ALL,
        SignatureOperationKind::name,
        Some(SignatureOperationKind::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureInputSlot",
        &SignatureInputSlot::ALL,
        SignatureInputSlot::name,
        Some(SignatureInputSlot::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureLayerRole",
        &SignatureLayerRole::ALL,
        SignatureLayerRole::name,
        Some(SignatureLayerRole::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureContextPolicy",
        &SignatureContextPolicy::ALL,
        SignatureContextPolicy::name,
        Some(SignatureContextPolicy::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureReplayBindingKind",
        &SignatureReplayBindingKind::ALL,
        SignatureReplayBindingKind::name,
        Some(SignatureReplayBindingKind::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureEffectProfile",
        &SignatureEffectProfile::ALL,
        SignatureEffectProfile::name,
        Some(SignatureEffectProfile::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureSlotRelation",
        &SignatureSlotRelation::ALL,
        SignatureSlotRelation::name,
        Some(SignatureSlotRelation::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureInheritedProperty",
        &SignatureInheritedProperty::ALL,
        SignatureInheritedProperty::name,
        Some(SignatureInheritedProperty::wire_code),
    );
    assert_parameterless_closed_set(
        "SigningKeyFormDescriptor",
        &SigningKeyFormDescriptor::ALL,
        SigningKeyFormDescriptor::name,
        Some(SigningKeyFormDescriptor::wire_code),
    );
    assert_parameterless_closed_set(
        "VerifyingKeyFormDescriptor",
        &VerifyingKeyFormDescriptor::ALL,
        VerifyingKeyFormDescriptor::name,
        Some(VerifyingKeyFormDescriptor::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureMessageFormDescriptor",
        &SignatureMessageFormDescriptor::ALL,
        SignatureMessageFormDescriptor::name,
        Some(SignatureMessageFormDescriptor::wire_code),
    );
    assert_parameterless_closed_set(
        "DigitalSignatureFormDescriptor",
        &DigitalSignatureFormDescriptor::ALL,
        DigitalSignatureFormDescriptor::name,
        Some(DigitalSignatureFormDescriptor::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureVerificationFormDescriptor",
        &SignatureVerificationFormDescriptor::ALL,
        SignatureVerificationFormDescriptor::name,
        Some(SignatureVerificationFormDescriptor::wire_code),
    );
    assert_parameterless_closed_set(
        "SignatureDeclarationConformanceCheck",
        &SignatureDeclarationConformanceCheck::ALL,
        SignatureDeclarationConformanceCheck::name,
        None,
    );

    // Assert
    for pair in replay_variants.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert!(
        SignatureReplayBinding::ExplicitRotationCounter(1)
            < SignatureReplayBinding::ExplicitRotationCounter(2)
    );
    assert!(bounds_low < bounds_high_max);
    assert!(slot_inh_a < slot_inh_b);
    assert!(out_inh_sign < out_inh_verify);
    assert!(stage_sign < stage_verify);
    assert!(decl_mldsa87 < decl_ed25519);
} // closed_sets_and_ordered_records_ascend_deterministically

/// Covers: CR-03@v4, LC08, S40, X33@v2, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-U8-WIRE-CODE, BRANCH-U8-WIRE-CODE-ADMIT-KNOWN, BRANCH-U8-WIRE-CODE-REFUSE-UNKNOWN
/// Contract: all thirteen closed identifier enums round-trip exact snake-case spellings and nonzero u8 wire codes via try_from_name/try_from_wire_code and TryFrom, and fail closed on 0_u8, out-of-range codes, and unrecognized spellings.
/// Arrange: ALL slices and exact expected spellings for SignatureIdentifier plus out-of-domain spellings ("composite_mldsa44_p256", "signature_bytes_nullifier", "ecdsa_recover_public_key") and wire codes 0_u8 and 250_u8.
/// Act: round-trip every variant of all thirteen identifier enums by name and u8 wire code and submit unknown names and wire codes.
/// Assert: SignatureIdentifier variants match their exact expected spellings and 1..=8 wire codes, every known variant across all thirteen domains admits to itself, and every unknown name or wire code returns UnknownIdentifierName or UnknownU8WireCode with the exact SignatureDeclarationDomain.
#[test]
fn identifiers_round_trip_spellings_and_nonzero_wire_codes_and_refuse_unknowns() {
    // Arrange
    let expected_member_spellings = [
        (SignatureIdentifier::MlDsa87, "ml_dsa_87", 1_u8),
        (SignatureIdentifier::MlDsa65, "ml_dsa_65", 2_u8),
        (
            SignatureIdentifier::CompositeMlDsa87P384,
            "composite_mldsa87_p384",
            3_u8,
        ),
        (
            SignatureIdentifier::CompositeMlDsa65P384,
            "composite_mldsa65_p384",
            4_u8,
        ),
        (SignatureIdentifier::Ed25519, "ed25519", 5_u8),
        (SignatureIdentifier::Secp256k1, "secp256k1", 6_u8),
        (SignatureIdentifier::P256, "p256", 7_u8),
        (SignatureIdentifier::P384, "p384", 8_u8),
    ];

    macro_rules! verify_identifier_domain {
        ($ty:ty, $domain:expr) => {
            for &variant in <$ty>::ALL.iter() {
                let spelling = variant.name();
                let code = variant.wire_code();
                assert_eq!(<$ty>::try_from_name(spelling), Ok(variant));
                assert_eq!(<$ty>::try_from(spelling), Ok(variant));
                assert_eq!(<$ty>::try_from_wire_code(code), Ok(variant));
                assert_eq!(<$ty>::try_from(code), Ok(variant));
            }
            assert_eq!(
                <$ty>::try_from_wire_code(0_u8),
                Err(SignatureDeclarationError::UnknownU8WireCode {
                    domain: $domain,
                    wire_code: 0_u8,
                })
            );
            assert_eq!(
                <$ty>::try_from_wire_code(250_u8),
                Err(SignatureDeclarationError::UnknownU8WireCode {
                    domain: $domain,
                    wire_code: 250_u8,
                })
            );
            assert_eq!(
                <$ty>::try_from_name("unrecognized_boundary_token"),
                Err(SignatureDeclarationError::UnknownIdentifierName {
                    domain: $domain,
                    unrecognized_name: "unrecognized_boundary_token".to_owned(),
                })
            );
        };
    }

    // Act
    let disallowed_256_hybrid = SignatureIdentifier::try_from_name("composite_mldsa44_p256");
    let disallowed_nullifier =
        SignatureReplayBindingKind::try_from_name("signature_bytes_nullifier");
    let disallowed_recovery = SignatureOperationKind::try_from_name("ecdsa_recover_public_key");

    // Assert
    for (variant, expected_name, expected_code) in expected_member_spellings {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
    }
    verify_identifier_domain!(
        SignatureDeclarationDomain,
        SignatureDeclarationDomain::Domain
    );
    verify_identifier_domain!(
        SignatureEncodingVersion,
        SignatureDeclarationDomain::EncodingVersion
    );
    verify_identifier_domain!(
        SignatureIdentifier,
        SignatureDeclarationDomain::MemberIdentifier
    );
    verify_identifier_domain!(
        SignatureCollaboratorSet,
        SignatureDeclarationDomain::CollaboratorSet
    );
    verify_identifier_domain!(
        SignatureKeyUsageIsolation,
        SignatureDeclarationDomain::KeyUsageIsolation
    );
    verify_identifier_domain!(
        SignatureOperationKind,
        SignatureDeclarationDomain::OperationKind
    );
    verify_identifier_domain!(SignatureInputSlot, SignatureDeclarationDomain::InputSlot);
    verify_identifier_domain!(SignatureLayerRole, SignatureDeclarationDomain::LayerRole);
    verify_identifier_domain!(
        SignatureContextPolicy,
        SignatureDeclarationDomain::ContextPolicy
    );
    verify_identifier_domain!(
        SignatureReplayBindingKind,
        SignatureDeclarationDomain::ReplayBindingKind
    );
    verify_identifier_domain!(
        SignatureEffectProfile,
        SignatureDeclarationDomain::EffectProfile
    );
    verify_identifier_domain!(
        SignatureSlotRelation,
        SignatureDeclarationDomain::SlotRelation
    );
    verify_identifier_domain!(
        SignatureInheritedProperty,
        SignatureDeclarationDomain::InheritedProperty
    );

    assert_eq!(
        disallowed_256_hybrid,
        Err(SignatureDeclarationError::UnknownIdentifierName {
            domain: SignatureDeclarationDomain::MemberIdentifier,
            unrecognized_name: "composite_mldsa44_p256".to_owned(),
        })
    );
    assert_eq!(
        disallowed_nullifier,
        Err(SignatureDeclarationError::UnknownIdentifierName {
            domain: SignatureDeclarationDomain::ReplayBindingKind,
            unrecognized_name: "signature_bytes_nullifier".to_owned(),
        })
    );
    assert_eq!(
        disallowed_recovery,
        Err(SignatureDeclarationError::UnknownIdentifierName {
            domain: SignatureDeclarationDomain::OperationKind,
            unrecognized_name: "ecdsa_recover_public_key".to_owned(),
        })
    );
} // identifiers_round_trip_spellings_and_nonzero_wire_codes_and_refuse_unknowns
