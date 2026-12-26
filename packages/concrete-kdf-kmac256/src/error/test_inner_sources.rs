//! Unit tests for `Kmac256Error` `opaque_inner_source` and `downcast_inner_source` reference recovery and non-opaque variant absence.

use crate::declaration::{
    KMAC256_MAX_CONTEXT_BYTES, KMAC256_MAX_CUSTOMIZATION_BYTES, KMAC256_MAX_KEY_BYTES,
    KMAC256_MAX_OUTPUT_BITS, KMAC256_MAX_OUTPUT_BYTES, KMAC256_MIN_KEY_BYTES,
    KMAC256_MIN_OUTPUT_BYTES, Kmac256DeclarationError,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_512_BYTES, KdfContextKind, KdfDeclarationError,
    KdfDomainProfile, KdfInputSlot, KdfKeyInputKind, KdfOutputKind, KdfOutputWidthDescriptor,
};
use kdf_port::error::{
    SyntheticKdfMemberError, SyntheticKdfMemberErrorOverrides, build_synthetic_kdf_member_error,
};

use super::{Kmac256Error, Kmac256IdentifierAdmissionError};

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-INNER-SOURCE-DOWNCAST-HIT
/// Contract: opaque_inner_source(&self) returns Some(source_ref) and downcast_inner_source::<E>() returns Some(&E) across InputDecode, TranscriptFraming, and OutputEncode when E matches the boxed dynamic error type.
/// Arrange: three distinct SyntheticKdfMemberError payloads (detail_code 201, 202, 203) wrapped inside InputDecode, TranscriptFraming, and OutputEncode.
/// Act: query opaque_inner_source() and downcast_inner_source::<SyntheticKdfMemberError>() on all three opaque variants.
/// Assert: opaque_inner_source() is Some with matching Display text and downcast_inner_source::<SyntheticKdfMemberError>() recovers the exact inner SyntheticKdfMemberError values by reference.
#[test]
fn kmac256_error_recovers_matching_opaque_inner_sources_by_reference_across_decode_framing_and_encode_variants()
 {
    // Arrange
    let inner_decode = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        detail_code: Some(201_u16),
        ..Default::default()
    });
    let inner_framing = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        detail_code: Some(202_u16),
        ..Default::default()
    });
    let inner_encode = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        detail_code: Some(203_u16),
        ..Default::default()
    });

    let decode_err = Kmac256Error::InputDecode {
        slot: KdfInputSlot::PrimaryKey,
        source: Box::new(inner_decode.clone()),
    };
    let framing_err = Kmac256Error::TranscriptFraming {
        domain_profile: KdfDomainProfile::AlternativeDDualKem,
        source: Box::new(inner_framing.clone()),
    };
    let encode_err = Kmac256Error::OutputEncode {
        output_kind: KdfOutputKind::SingleUseEncapsulatedKey,
        source: Box::new(inner_encode.clone()),
    };

    // Act
    let decode_opaque = decode_err.opaque_inner_source().map(ToString::to_string);
    let framing_opaque = framing_err.opaque_inner_source().map(ToString::to_string);
    let encode_opaque = encode_err.opaque_inner_source().map(ToString::to_string);
    let decode_downcast = decode_err.downcast_inner_source::<SyntheticKdfMemberError>();
    let framing_downcast = framing_err.downcast_inner_source::<SyntheticKdfMemberError>();
    let encode_downcast = encode_err.downcast_inner_source::<SyntheticKdfMemberError>();

    // Assert
    assert_eq!(decode_opaque, Some(inner_decode.to_string()));
    assert_eq!(framing_opaque, Some(inner_framing.to_string()));
    assert_eq!(encode_opaque, Some(inner_encode.to_string()));
    assert_eq!(decode_downcast, Some(&inner_decode));
    assert_eq!(framing_downcast, Some(&inner_framing));
    assert_eq!(encode_downcast, Some(&inner_encode));
} // kmac256_error_recovers_matching_opaque_inner_sources_by_reference_across_decode_framing_and_encode_variants

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-INNER-SOURCE-DOWNCAST-MISS-OR-ABSENT
/// Contract: downcast_inner_source::<E>() returns None when E differs from the dynamic error type inside InputDecode, TranscriptFraming, or OutputEncode without altering the boxed source, and both opaque_inner_source and downcast_inner_source::<E>() return None across all fourteen non-opaque Kmac256Error variants.
/// Arrange: InputDecode, TranscriptFraming, and OutputEncode wrapping SyntheticKdfMemberError alongside all fourteen non-opaque Kmac256Error variants (including Declaration).
/// Act: attempt mismatched downcast_inner_source::<Kmac256IdentifierAdmissionError>() on the three opaque variants (followed by a matching SyntheticKdfMemberError downcast check) and query opaque_inner_source() and downcast_inner_source::<KdfDeclarationError>() on all fourteen non-opaque variants.
/// Assert: mismatched downcasts return None while preserving the boxed SyntheticKdfMemberError, and all fourteen non-opaque variants return None for both opaque_inner_source() and downcast_inner_source().
#[test]
fn kmac256_error_returns_none_for_mismatched_inner_source_type_and_all_fourteen_non_opaque_variants()
 {
    // Arrange
    let expected_synthetic = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        detail_code: Some(404_u16),
        ..Default::default()
    });
    let opaque_variants = [
        Kmac256Error::InputDecode {
            slot: KdfInputSlot::PrimaryKey,
            source: Box::new(expected_synthetic.clone()),
        },
        Kmac256Error::TranscriptFraming {
            domain_profile: KdfDomainProfile::Q17gHybridKem,
            source: Box::new(expected_synthetic.clone()),
        },
        Kmac256Error::OutputEncode {
            output_kind: KdfOutputKind::MultiUseSecret,
            source: Box::new(expected_synthetic.clone()),
        },
    ];
    let non_opaque_variants = [
        Kmac256Error::EmptyCustomization {
            domain_profile: KdfDomainProfile::CustomDerivationLabel,
        },
        Kmac256Error::CustomizationExceedsMaximum {
            domain_profile: KdfDomainProfile::CustomDerivationLabel,
            actual_bytes: 300_usize,
            max_bytes: KMAC256_MAX_CUSTOMIZATION_BYTES,
        },
        Kmac256Error::NonCanonicalCustomizationAscii {
            domain_profile: KdfDomainProfile::CustomDerivationLabel,
        },
        Kmac256Error::CustomizationPolicyMismatch {
            domain_profile: KdfDomainProfile::PublisherRoot,
        },
        Kmac256Error::ReservedCustomizationLabel {
            domain_profile: KdfDomainProfile::CustomDerivationLabel,
        },
        Kmac256Error::OutputWidthBelowMinimum {
            actual_bytes: 16_usize,
            min_bytes: KMAC256_MIN_OUTPUT_BYTES,
        },
        Kmac256Error::OutputWidthExceedsMaximum {
            actual_bytes: 300_000_usize,
            max_bytes: KMAC256_MAX_OUTPUT_BYTES,
        },
        Kmac256Error::OutputBitLengthOverflow {
            requested_bytes: usize::MAX,
            max_bits: KMAC256_MAX_OUTPUT_BITS,
        },
        Kmac256Error::OutputWidthFormMismatch {
            domain_profile: KdfDomainProfile::AssetSeed,
            requested_width: KdfOutputWidthDescriptor::Bits256,
            output_kind: KdfOutputKind::MultiUseSecret,
            declared_form_bytes: KDF_OUTPUT_512_BYTES,
        },
        Kmac256Error::KeyLengthOutOfBounds {
            slot: KdfInputSlot::PrimaryKey,
            key_kind: KdfKeyInputKind::MultiUseSecret,
            actual_bytes: 8_usize,
            min_bytes: KMAC256_MIN_KEY_BYTES,
            max_bytes: KMAC256_MAX_KEY_BYTES,
        },
        Kmac256Error::KeyLengthFormMismatch {
            slot: KdfInputSlot::PrimaryKey,
            key_kind: KdfKeyInputKind::MultiUseSecret,
            declared_form_bytes: KDF_OUTPUT_512_BYTES,
            actual_bytes: KDF_OUTPUT_256_BYTES,
        },
        Kmac256Error::EmptyRequiredContext {
            domain_profile: KdfDomainProfile::PairingKemHedgeSeed,
            context_kind: KdfContextKind::PairwiseSessionTranscript,
        },
        Kmac256Error::ContextLengthExceedsMaximum {
            context_kind: KdfContextKind::BoundedPublicTranscript,
            actual_bytes: 300_000_usize,
            max_bytes: KMAC256_MAX_CONTEXT_BYTES,
        },
        Kmac256Error::Declaration(Kmac256DeclarationError::PortDeclaration(
            KdfDeclarationError::EmptyCustomDomainLabel,
        )),
    ];

    // Act
    let opaque_checks: Vec<_> = opaque_variants
        .iter()
        .map(|err| {
            (
                err.downcast_inner_source::<Kmac256IdentifierAdmissionError>(),
                err.downcast_inner_source::<SyntheticKdfMemberError>(),
            )
        })
        .collect();
    let non_opaque_checks: Vec<_> = non_opaque_variants
        .iter()
        .map(|err| {
            (
                err.kind(),
                err.opaque_inner_source().is_none(),
                err.downcast_inner_source::<KdfDeclarationError>(),
            )
        })
        .collect();

    // Assert
    for (miss, preserved) in opaque_checks {
        assert_eq!(miss, None);
        assert_eq!(preserved, Some(&expected_synthetic));
    }
    assert_eq!(non_opaque_checks.len(), 14_usize);
    for (kind, opaque_is_none, downcast_result) in non_opaque_checks {
        assert!(
            opaque_is_none,
            "expected None opaque_inner_source on {kind:?}"
        );
        assert_eq!(downcast_result, None, "expected None downcast on {kind:?}");
    }
} // kmac256_error_returns_none_for_mismatched_inner_source_type_and_all_fourteen_non_opaque_variants
