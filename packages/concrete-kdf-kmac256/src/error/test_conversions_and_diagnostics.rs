//! Unit tests for `Kmac256Error` declaration conversions, `kdf-port` opaque packaging and reference downcasting, and outer equality.

use crate::declaration::{
    KMAC256_MAX_CONTEXT_BYTES, KMAC256_MAX_CUSTOMIZATION_BYTES, KMAC256_MAX_KEY_BYTES,
    KMAC256_MAX_OUTPUT_BITS, KMAC256_MAX_OUTPUT_BYTES, KMAC256_MIN_KEY_BYTES,
    KMAC256_MIN_OUTPUT_BYTES, Kmac256DeclarationError,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES, KdfContextKind,
    KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfKeyInputKind,
    KdfOutputKind, KdfOutputWidthDescriptor,
};
use kdf_port::error::{
    KdfCauseKind, KdfError, KdfErrorCause, KdfPreEffectDisposition,
    KdfPreEffectMemberErrorParamsOverrides, KdfPreEffectProtocolRefusalParamsOverrides,
    KdfRefusalDetail, KdfUnconsumedInputsOverrides, KdfUnselectedIdentifierErrorParamsOverrides,
    SyntheticKdfMemberError, SyntheticKdfMemberErrorOverrides,
    build_kdf_pre_effect_member_error_params, build_kdf_pre_effect_protocol_refusal_params,
    build_kdf_unconsumed_inputs, build_kdf_unselected_identifier_error_params,
    build_synthetic_kdf_member_error,
};

use super::Kmac256Error;

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-FROM-DECLARATION-ERRORS
/// Contract: From<Kmac256DeclarationError> wraps Kmac256DeclarationError unchanged in Kmac256Error::Declaration, and From<KdfDeclarationError> wraps KdfDeclarationError unchanged in Kmac256Error::Declaration(Kmac256DeclarationError::PortDeclaration(_)).
/// Arrange: a direct MemberMismatch Kmac256DeclarationError and an OutputWidthBelowMinimum KdfDeclarationError.
/// Act: convert both declaration refusals into Kmac256Error via From::from.
/// Assert: both conversions preserve every underlying declaration-refusal field intact inside Kmac256Error::Declaration.
#[test]
fn kmac256_error_converts_concrete_and_port_declaration_errors_intact() {
    // Arrange
    let concrete_decl = Kmac256DeclarationError::MemberMismatch {
        expected_member: KdfIdentifier::Kmac256,
        actual_member: KdfIdentifier::Blake3Keyed,
    };
    let port_decl = KdfDeclarationError::OutputWidthBelowMinimum {
        actual_bytes: 16_usize,
        min_bytes: KMAC256_MIN_OUTPUT_BYTES,
    };

    // Act
    let converted_concrete = Kmac256Error::from(concrete_decl.clone());
    let converted_port = Kmac256Error::from(port_decl.clone());

    // Assert
    assert_eq!(converted_concrete, Kmac256Error::Declaration(concrete_decl));
    assert_eq!(
        converted_port,
        Kmac256Error::Declaration(Kmac256DeclarationError::PortDeclaration(port_decl))
    );
} // kmac256_error_converts_concrete_and_port_declaration_errors_intact

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-INTO-OPAQUE-KDF-MEMBER-AND-CAUSE, BRANCH-KMAC256-ERROR-DOWNCAST-FROM-KDF-ERROR-HIT
/// Contract: into_opaque_member_error and into_kdf_error_cause box Kmac256Error with unique ownership into OpaqueKdfMemberError and KdfErrorCause::OpaqueMemberSource, and downcast_from_kdf_error and downcast_from_cause recover &Kmac256Error (with nested inner source) while KdfError preserves unconsumed single-use inputs by move.
/// Arrange: an InputDecode Kmac256Error wrapping SyntheticKdfMemberError (detail_code 777), a KeyLengthOutOfBounds Kmac256Error for cause packaging, and matching built KdfUnconsumedInputs fixtures for outer KdfError single-use recovery assertion.
/// Act: package the first error via into_opaque_member_error into KdfError::pre_effect_member_source, package the second via into_kdf_error_cause, downcast both by reference, and extract unconsumed single-use inputs by value.
/// Assert: outer KdfError equals expected whole KdfError, downcast_from_kdf_error recovers the exact InputDecode error and its nested SyntheticKdfMemberError, packaged_cause.kind() equals KdfCauseKind::OpaqueMemberSource, downcast_from_cause recovers the exact KeyLengthOutOfBounds error, and extracted KdfUnconsumedInputs equal the expected built inputs in constant time.
#[test]
fn kmac256_error_packages_uniquely_owned_opaque_member_error_and_kdf_error_cause_preserving_single_use_recovery()
 {
    // Arrange
    let nested_source = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        detail_code: Some(777_u16),
        ..Default::default()
    });
    let member_err = Kmac256Error::InputDecode {
        slot: KdfInputSlot::PrimaryKey,
        source: Box::new(nested_source.clone()),
    };
    let expected_member_err = Kmac256Error::InputDecode {
        slot: KdfInputSlot::PrimaryKey,
        source: Box::new(build_synthetic_kdf_member_error(
            SyntheticKdfMemberErrorOverrides {
                detail_code: Some(888_u16),
                ..Default::default()
            },
        )),
    };
    let cause_err = Kmac256Error::KeyLengthOutOfBounds {
        slot: KdfInputSlot::SecondaryKey,
        key_kind: KdfKeyInputKind::SingleUseSecret,
        actual_bytes: 8_usize,
        min_bytes: KMAC256_MIN_KEY_BYTES,
        max_bytes: KMAC256_MAX_KEY_BYTES,
    };
    let expected_cause_err = Kmac256Error::KeyLengthOutOfBounds {
        slot: KdfInputSlot::SecondaryKey,
        key_kind: KdfKeyInputKind::SingleUseSecret,
        actual_bytes: 8_usize,
        min_bytes: KMAC256_MIN_KEY_BYTES,
        max_bytes: KMAC256_MAX_KEY_BYTES,
    };
    let actual_inputs = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());
    let outer_inputs = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());
    let expected_unconsumed = build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides::default());
    let expected_outer_kdf_err = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            disposition: Some(KdfPreEffectDisposition::ValueRefusal),
            member: Some(KdfIdentifier::Kmac256),
            domain_profile: Some(Some(KdfDomainProfile::PublisherPieceGroupKey)),
            stage_key: Some(None),
            unconsumed_inputs: Some(outer_inputs),
            ..Default::default()
        }),
    );

    // Act
    let outer_kdf_err = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            disposition: Some(member_err.pre_effect_disposition()),
            member: Some(member_err.member()),
            domain_profile: Some(Some(KdfDomainProfile::PublisherPieceGroupKey)),
            stage_key: Some(None),
            source: Some(member_err.into_opaque_member_error()),
            unconsumed_inputs: Some(actual_inputs),
        }),
    );
    let packaged_cause = cause_err.into_kdf_error_cause();
    let cause_recovered = Kmac256Error::downcast_from_cause(&packaged_cause);

    // Assert
    assert_eq!(outer_kdf_err, expected_outer_kdf_err);
    let recovered_member = Kmac256Error::downcast_from_kdf_error(&outer_kdf_err);
    assert_eq!(recovered_member, Some(&expected_member_err));
    assert_eq!(
        recovered_member.and_then(Kmac256Error::downcast_inner_source::<SyntheticKdfMemberError>),
        Some(&nested_source)
    );
    assert_eq!(packaged_cause.kind(), KdfCauseKind::OpaqueMemberSource);
    assert_eq!(cause_recovered, Some(&expected_cause_err));
    let recovered_inputs = outer_kdf_err.into_unconsumed_inputs();
    assert_eq!(recovered_inputs, expected_unconsumed);
} // kmac256_error_packages_uniquely_owned_opaque_member_error_and_kdf_error_cause_preserving_single_use_recovery

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-DOWNCAST-FROM-KDF-ERROR-MISS
/// Contract: downcast_from_kdf_error returns None when error.member() is None or Some(KdfIdentifier::Blake3Keyed), when cause is FamilyRefusal, or when OpaqueMemberSource wraps a non-Kmac256Error type, and downcast_from_cause returns None on FamilyRefusal or foreign OpaqueMemberSource.
/// Arrange: an unselected-identifier KdfError (member == None), a Blake3Keyed KdfError carrying a boxed Kmac256Error, a Kmac256 protocol-refusal KdfError (FamilyRefusal), a Kmac256 KdfError carrying SyntheticKdfMemberError, plus FamilyRefusal and foreign OpaqueMemberSource KdfErrorCause values.
/// Act: invoke downcast_from_kdf_error across all four KdfError cases and downcast_from_cause across both non-matching KdfErrorCause cases.
/// Assert: every mismatched member, family refusal, and foreign member-error downcast returns None.
#[test]
fn kmac256_error_downcast_from_kdf_error_and_cause_refuses_mismatched_members_family_refusals_and_foreign_sources()
 {
    // Arrange
    let member_none_err =
        KdfError::unselected_identifier(build_kdf_unselected_identifier_error_params(
            KdfUnselectedIdentifierErrorParamsOverrides::default(),
        ));
    let blake3_member_with_kmac_box = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            member: Some(KdfIdentifier::Blake3Keyed),
            source: Some(
                Kmac256Error::EmptyCustomization {
                    domain_profile: KdfDomainProfile::CustomDerivationLabel,
                }
                .into_opaque_member_error(),
            ),
            ..Default::default()
        }),
    );
    let kmac_family_refusal_err = KdfError::pre_effect_protocol_refusal(
        build_kdf_pre_effect_protocol_refusal_params(KdfPreEffectProtocolRefusalParamsOverrides {
            member: Some(Some(KdfIdentifier::Kmac256)),
            ..Default::default()
        }),
    );
    let kmac_foreign_opaque_err = KdfError::pre_effect_member_source(
        build_kdf_pre_effect_member_error_params(KdfPreEffectMemberErrorParamsOverrides {
            member: Some(KdfIdentifier::Kmac256),
            source: Some(Box::new(build_synthetic_kdf_member_error(
                SyntheticKdfMemberErrorOverrides::default(),
            ))),
            ..Default::default()
        }),
    );
    let family_cause = KdfErrorCause::FamilyRefusal(KdfRefusalDetail::LiveLeaseConflict);
    let foreign_cause = KdfErrorCause::OpaqueMemberSource(Box::new(
        build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides::default()),
    ));

    // Act
    let miss_none_member = Kmac256Error::downcast_from_kdf_error(&member_none_err);
    let miss_blake3_member = Kmac256Error::downcast_from_kdf_error(&blake3_member_with_kmac_box);
    let miss_family_refusal = Kmac256Error::downcast_from_kdf_error(&kmac_family_refusal_err);
    let miss_foreign_opaque = Kmac256Error::downcast_from_kdf_error(&kmac_foreign_opaque_err);
    let miss_cause_family = Kmac256Error::downcast_from_cause(&family_cause);
    let miss_cause_foreign = Kmac256Error::downcast_from_cause(&foreign_cause);

    // Assert
    assert_eq!(miss_none_member, None);
    assert_eq!(miss_blake3_member, None);
    assert_eq!(miss_family_refusal, None);
    assert_eq!(miss_foreign_opaque, None);
    assert_eq!(miss_cause_family, None);
    assert_eq!(miss_cause_foreign, None);
} // kmac256_error_downcast_from_kdf_error_and_cause_refuses_mismatched_members_family_refusals_and_foreign_sources

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-OUTER-EQUALITY
/// Contract: PartialEq::eq on Kmac256Error compares all owned identifiers, KdfOutputWidthDescriptor values, usize bounds, and Kmac256DeclarationError payloads across all seventeen variants, ignores opaque boxed sources when non-opaque fields match on InputDecode/TranscriptFraming/OutputEncode, and returns false on field differences or distinct variant discriminants.
/// Arrange: seventeen equal (lhs, rhs) variant pairs (using distinct boxed inner sources on the three opaque variants) alongside field-perturbed unequal pairs and cross-variant pairs.
/// Act: evaluate PartialEq::eq across all equal pairs, field-perturbed pairs, and cross-variant pairs.
/// Assert: all seventeen matching pairs compare equal (true), while every field-perturbed pair and every cross-variant pair compares unequal (false).
#[test]
fn kmac256_error_outer_equality_compares_all_non_opaque_fields_and_ignores_opaque_source_identity()
{
    // Arrange
    let equal_pairs = [
        (
            Kmac256Error::EmptyCustomization {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            Kmac256Error::EmptyCustomization {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
        ),
        (
            Kmac256Error::CustomizationExceedsMaximum {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
                actual_bytes: 300_usize,
                max_bytes: KMAC256_MAX_CUSTOMIZATION_BYTES,
            },
            Kmac256Error::CustomizationExceedsMaximum {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
                actual_bytes: 300_usize,
                max_bytes: KMAC256_MAX_CUSTOMIZATION_BYTES,
            },
        ),
        (
            Kmac256Error::NonCanonicalCustomizationAscii {
                domain_profile: KdfDomainProfile::CustomDualPrfLabel,
            },
            Kmac256Error::NonCanonicalCustomizationAscii {
                domain_profile: KdfDomainProfile::CustomDualPrfLabel,
            },
        ),
        (
            Kmac256Error::CustomizationPolicyMismatch {
                domain_profile: KdfDomainProfile::PublisherRoot,
            },
            Kmac256Error::CustomizationPolicyMismatch {
                domain_profile: KdfDomainProfile::PublisherRoot,
            },
        ),
        (
            Kmac256Error::ReservedCustomizationLabel {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            Kmac256Error::ReservedCustomizationLabel {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
        ),
        (
            Kmac256Error::OutputWidthBelowMinimum {
                actual_bytes: 16_usize,
                min_bytes: KMAC256_MIN_OUTPUT_BYTES,
            },
            Kmac256Error::OutputWidthBelowMinimum {
                actual_bytes: 16_usize,
                min_bytes: KMAC256_MIN_OUTPUT_BYTES,
            },
        ),
        (
            Kmac256Error::OutputWidthExceedsMaximum {
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_OUTPUT_BYTES,
            },
            Kmac256Error::OutputWidthExceedsMaximum {
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_OUTPUT_BYTES,
            },
        ),
        (
            Kmac256Error::OutputBitLengthOverflow {
                requested_bytes: usize::MAX,
                max_bits: KMAC256_MAX_OUTPUT_BITS,
            },
            Kmac256Error::OutputBitLengthOverflow {
                requested_bytes: usize::MAX,
                max_bits: KMAC256_MAX_OUTPUT_BITS,
            },
        ),
        (
            Kmac256Error::OutputWidthFormMismatch {
                domain_profile: KdfDomainProfile::AssetSeed,
                requested_width: KdfOutputWidthDescriptor::Bits256,
                output_kind: KdfOutputKind::MultiUseSecret,
                declared_form_bytes: KDF_OUTPUT_512_BYTES,
            },
            Kmac256Error::OutputWidthFormMismatch {
                domain_profile: KdfDomainProfile::AssetSeed,
                requested_width: KdfOutputWidthDescriptor::Bits256,
                output_kind: KdfOutputKind::MultiUseSecret,
                declared_form_bytes: KDF_OUTPUT_512_BYTES,
            },
        ),
        (
            Kmac256Error::KeyLengthOutOfBounds {
                slot: KdfInputSlot::PrimaryKey,
                key_kind: KdfKeyInputKind::MultiUseSecret,
                actual_bytes: 8_usize,
                min_bytes: KMAC256_MIN_KEY_BYTES,
                max_bytes: KMAC256_MAX_KEY_BYTES,
            },
            Kmac256Error::KeyLengthOutOfBounds {
                slot: KdfInputSlot::PrimaryKey,
                key_kind: KdfKeyInputKind::MultiUseSecret,
                actual_bytes: 8_usize,
                min_bytes: KMAC256_MIN_KEY_BYTES,
                max_bytes: KMAC256_MAX_KEY_BYTES,
            },
        ),
        (
            Kmac256Error::KeyLengthFormMismatch {
                slot: KdfInputSlot::SecondaryKey,
                key_kind: KdfKeyInputKind::SingleUseEncapsulatedKey,
                declared_form_bytes: KDF_OUTPUT_384_BYTES,
                actual_bytes: KDF_OUTPUT_256_BYTES,
            },
            Kmac256Error::KeyLengthFormMismatch {
                slot: KdfInputSlot::SecondaryKey,
                key_kind: KdfKeyInputKind::SingleUseEncapsulatedKey,
                declared_form_bytes: KDF_OUTPUT_384_BYTES,
                actual_bytes: KDF_OUTPUT_256_BYTES,
            },
        ),
        (
            Kmac256Error::EmptyRequiredContext {
                domain_profile: KdfDomainProfile::PairingKemHedgeSeed,
                context_kind: KdfContextKind::PairwiseSessionTranscript,
            },
            Kmac256Error::EmptyRequiredContext {
                domain_profile: KdfDomainProfile::PairingKemHedgeSeed,
                context_kind: KdfContextKind::PairwiseSessionTranscript,
            },
        ),
        (
            Kmac256Error::ContextLengthExceedsMaximum {
                context_kind: KdfContextKind::BoundedPublicTranscript,
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_CONTEXT_BYTES,
            },
            Kmac256Error::ContextLengthExceedsMaximum {
                context_kind: KdfContextKind::BoundedPublicTranscript,
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_CONTEXT_BYTES,
            },
        ),
        (
            Kmac256Error::InputDecode {
                slot: KdfInputSlot::PrimaryKey,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
            Kmac256Error::InputDecode {
                slot: KdfInputSlot::PrimaryKey,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides {
                        detail_code: Some(901_u16),
                        ..Default::default()
                    },
                )),
            },
        ),
        (
            Kmac256Error::TranscriptFraming {
                domain_profile: KdfDomainProfile::AlternativeDDualKem,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
            Kmac256Error::TranscriptFraming {
                domain_profile: KdfDomainProfile::AlternativeDDualKem,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides {
                        detail_code: Some(902_u16),
                        ..Default::default()
                    },
                )),
            },
        ),
        (
            Kmac256Error::OutputEncode {
                output_kind: KdfOutputKind::SingleUseSecret,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
            Kmac256Error::OutputEncode {
                output_kind: KdfOutputKind::SingleUseSecret,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides {
                        detail_code: Some(903_u16),
                        ..Default::default()
                    },
                )),
            },
        ),
        (
            Kmac256Error::Declaration(Kmac256DeclarationError::MissingSecondaryKeySlot {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            }),
            Kmac256Error::Declaration(Kmac256DeclarationError::MissingSecondaryKeySlot {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            }),
        ),
    ];

    let unequal_pairs = [
        (
            Kmac256Error::InputDecode {
                slot: KdfInputSlot::PrimaryKey,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
            Kmac256Error::InputDecode {
                slot: KdfInputSlot::SecondaryKey,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
        ),
        (
            Kmac256Error::TranscriptFraming {
                domain_profile: KdfDomainProfile::AlternativeDDualKem,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
            Kmac256Error::TranscriptFraming {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
        ),
        (
            Kmac256Error::OutputEncode {
                output_kind: KdfOutputKind::SingleUseSecret,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
            Kmac256Error::OutputEncode {
                output_kind: KdfOutputKind::MultiUseSecret,
                source: Box::new(KdfDeclarationError::EmptyCustomDomainLabel),
            },
        ),
        (
            Kmac256Error::OutputWidthFormMismatch {
                domain_profile: KdfDomainProfile::AssetSeed,
                requested_width: KdfOutputWidthDescriptor::Bits256,
                output_kind: KdfOutputKind::MultiUseSecret,
                declared_form_bytes: KDF_OUTPUT_512_BYTES,
            },
            Kmac256Error::OutputWidthFormMismatch {
                domain_profile: KdfDomainProfile::AssetSeed,
                requested_width: KdfOutputWidthDescriptor::Bits384,
                output_kind: KdfOutputKind::MultiUseSecret,
                declared_form_bytes: KDF_OUTPUT_512_BYTES,
            },
        ),
        (
            Kmac256Error::Declaration(Kmac256DeclarationError::MissingSecondaryKeySlot {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            }),
            Kmac256Error::Declaration(Kmac256DeclarationError::MissingSecondaryKeySlot {
                domain_profile: KdfDomainProfile::AlternativeDDualKem,
            }),
        ),
        (
            Kmac256Error::EmptyCustomization {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            Kmac256Error::NonCanonicalCustomizationAscii {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
        ),
    ];

    // Act
    let equal_results: Vec<_> = equal_pairs
        .iter()
        .map(|(lhs, rhs)| (lhs.kind(), lhs == rhs))
        .collect();
    let unequal_results: Vec<_> = unequal_pairs
        .iter()
        .map(|(lhs, rhs)| (lhs.kind(), rhs.kind(), lhs == rhs))
        .collect();

    // Assert
    assert_eq!(equal_results.len(), 17_usize);
    for (kind, is_equal) in equal_results {
        assert!(is_equal, "expected outer equality on {kind:?}");
    }
    for (lhs_kind, rhs_kind, is_equal) in unequal_results {
        assert!(
            !is_equal,
            "expected inequality between {lhs_kind:?} and {rhs_kind:?}"
        );
    }
} // kmac256_error_outer_equality_compares_all_non_opaque_fields_and_ignores_opaque_source_identity
