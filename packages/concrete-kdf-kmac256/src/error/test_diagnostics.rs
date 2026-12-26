//! Unit tests for `Kmac256Error` secret-free `Display` rendering, `Error::source` delegation, and `Send + Sync + 'static` thread safety.

use std::error::Error;

use crate::declaration::{
    KMAC256_MAX_CONTEXT_BYTES, KMAC256_MAX_CUSTOMIZATION_BYTES, KMAC256_MAX_KEY_BYTES,
    KMAC256_MAX_OUTPUT_BITS, KMAC256_MAX_OUTPUT_BYTES, KMAC256_MIN_KEY_BYTES,
    KMAC256_MIN_OUTPUT_BYTES, Kmac256DeclarationError,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES, KdfContextKind,
    KdfDomainProfile, KdfInputSlot, KdfKeyInputKind, KdfOutputKind, KdfOutputWidthDescriptor,
};
use kdf_port::error::{
    SyntheticKdfMemberError, SyntheticKdfMemberErrorOverrides, build_synthetic_kdf_member_error,
};

use super::{Kmac256Error, Kmac256RefusalKind};

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-DISPLAY-SECRET-FREE
/// Contract: Display on all seventeen Kmac256Error variants formats deterministic secret-free diagnostic messages strictly from canonical <Identifier>::name() spellings, non-secret byte/bit counts, or inner Display output without Debug PascalCase identifier text.
/// Arrange: all seventeen Kmac256Error variants paired with their expected canonical snake-case identifier and numeric substrings.
/// Act: format each of the seventeen variants through std::fmt::Display.
/// Assert: every formatted message is non-empty, contains every expected canonical snake-case identifier and numeric substring, and omits Debug PascalCase identifier text.
#[test]
fn kmac256_error_display_renders_canonical_secret_free_diagnostics_across_all_seventeen_variants() {
    // Arrange
    let cases: [(Kmac256Error, &[&str]); 17] = [
        (
            Kmac256Error::EmptyCustomization {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            &["custom_derivation_label"],
        ),
        (
            Kmac256Error::CustomizationExceedsMaximum {
                domain_profile: KdfDomainProfile::CustomDualPrfLabel,
                actual_bytes: 300_usize,
                max_bytes: KMAC256_MAX_CUSTOMIZATION_BYTES,
            },
            &["custom_dual_prf_label", "300", "256"],
        ),
        (
            Kmac256Error::NonCanonicalCustomizationAscii {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            &["custom_derivation_label"],
        ),
        (
            Kmac256Error::CustomizationPolicyMismatch {
                domain_profile: KdfDomainProfile::PublisherRoot,
            },
            &["publisher_root"],
        ),
        (
            Kmac256Error::ReservedCustomizationLabel {
                domain_profile: KdfDomainProfile::CustomDualPrfLabel,
            },
            &["custom_dual_prf_label"],
        ),
        (
            Kmac256Error::OutputWidthBelowMinimum {
                actual_bytes: 16_usize,
                min_bytes: KMAC256_MIN_OUTPUT_BYTES,
            },
            &["16", "32"],
        ),
        (
            Kmac256Error::OutputWidthExceedsMaximum {
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_OUTPUT_BYTES,
            },
            &["300000", "262144"],
        ),
        (
            Kmac256Error::OutputBitLengthOverflow {
                requested_bytes: 400_000_usize,
                max_bits: KMAC256_MAX_OUTPUT_BITS,
            },
            &["400000", "2097152"],
        ),
        (
            Kmac256Error::OutputWidthFormMismatch {
                domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
                requested_width: KdfOutputWidthDescriptor::Bits512,
                output_kind: KdfOutputKind::MultiUsePieceGroupKey,
                declared_form_bytes: KDF_OUTPUT_256_BYTES,
            },
            &[
                "publisher_piece_group_key",
                "output_bits_512",
                "64",
                "512",
                "output_multi_use_piece_group_key",
                "32",
            ],
        ),
        (
            Kmac256Error::KeyLengthOutOfBounds {
                slot: KdfInputSlot::PrimaryKey,
                key_kind: KdfKeyInputKind::MultiUseSecret,
                actual_bytes: 8_usize,
                min_bytes: KMAC256_MIN_KEY_BYTES,
                max_bytes: KMAC256_MAX_KEY_BYTES,
            },
            &["primary_key", "multi_use_secret", "8", "16", "1024"],
        ),
        (
            Kmac256Error::KeyLengthFormMismatch {
                slot: KdfInputSlot::SecondaryKey,
                key_kind: KdfKeyInputKind::SingleUseEncapsulatedKey,
                declared_form_bytes: KDF_OUTPUT_384_BYTES,
                actual_bytes: KDF_OUTPUT_256_BYTES,
            },
            &["secondary_key", "single_use_encapsulated_key", "48", "32"],
        ),
        (
            Kmac256Error::EmptyRequiredContext {
                domain_profile: KdfDomainProfile::PairingKemHedgeSeed,
                context_kind: KdfContextKind::PairwiseSessionTranscript,
            },
            &["pairing_kem_hedge_seed", "pairwise_session_transcript"],
        ),
        (
            Kmac256Error::ContextLengthExceedsMaximum {
                context_kind: KdfContextKind::BoundedPublicTranscript,
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_CONTEXT_BYTES,
            },
            &["bounded_public_transcript", "300000", "262144"],
        ),
        (
            Kmac256Error::InputDecode {
                slot: KdfInputSlot::PrimaryKey,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides {
                        detail_code: Some(501_u16),
                        ..Default::default()
                    },
                )),
            },
            &["primary_key", "501"],
        ),
        (
            Kmac256Error::TranscriptFraming {
                domain_profile: KdfDomainProfile::AlternativeDDualKem,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides {
                        detail_code: Some(502_u16),
                        ..Default::default()
                    },
                )),
            },
            &["alternative_d_dual_kem", "502"],
        ),
        (
            Kmac256Error::OutputEncode {
                output_kind: KdfOutputKind::SingleUsePieceGroupKey,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides {
                        detail_code: Some(503_u16),
                        ..Default::default()
                    },
                )),
            },
            &["output_single_use_piece_group_key", "503"],
        ),
        (
            Kmac256Error::Declaration(Kmac256DeclarationError::MissingSecondaryKeySlot {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            }),
            &["q17g_hybrid_kem"],
        ),
    ];

    // Act
    let rendered: Vec<_> = cases
        .iter()
        .map(|(err, expected_tokens)| (err.kind(), err.to_string(), *expected_tokens))
        .collect();

    // Assert
    assert_eq!(rendered.len(), 17_usize);
    for (kind, text, expected_tokens) in rendered {
        assert!(!text.is_empty(), "empty Display on {kind:?}");
        for token in expected_tokens {
            assert!(
                text.contains(token),
                "missing token {token:?} in Display of {kind:?}: {text:?}"
            );
        }
        for forbidden_debug in [
            "CustomDerivationLabel",
            "CustomDualPrfLabel",
            "PublisherPieceGroupKey",
            "MultiUsePieceGroupKey",
            "SingleUseEncapsulatedKey",
            "PairwiseSessionTranscript",
            "AlternativeDDualKem",
            "Q17gHybridKem",
        ] {
            assert!(
                !text.contains(forbidden_debug),
                "leaked Debug identifier {forbidden_debug:?} in {text:?}"
            );
        }
    }
} // kmac256_error_display_renders_canonical_secret_free_diagnostics_across_all_seventeen_variants

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-SOURCE-DELEGATE, BRANCH-KMAC256-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source returns Some referencing the underlying source on InputDecode, TranscriptFraming, OutputEncode, and Declaration, returns None across all thirteen direct Kmac256Error variants, and Kmac256Error satisfies Send + Sync + 'static.
/// Arrange: InputDecode, TranscriptFraming, and OutputEncode wrapping SyntheticKdfMemberError, Declaration wrapping Kmac256DeclarationError, all thirteen direct Kmac256Error variants, and a Send + Sync + 'static trait witness.
/// Act: query Error::source (with reference downcasting on delegating variants) across all seventeen variants.
/// Assert: all four delegating variants return Some downcasting to their exact carried errors, all thirteen direct variants return None, and Kmac256Error satisfies Send + Sync + 'static.
#[test]
fn kmac256_error_source_delegates_on_opaque_and_declaration_variants_and_returns_none_on_thirteen_direct_variants()
 {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<Kmac256Error>();
    let inner_synthetic = build_synthetic_kdf_member_error(SyntheticKdfMemberErrorOverrides {
        detail_code: Some(612_u16),
        ..Default::default()
    });
    let inner_decl = Kmac256DeclarationError::MissingSecondaryKeySlot {
        domain_profile: KdfDomainProfile::Q17gHybridKem,
    };
    let opaque_delegating = [
        Kmac256Error::InputDecode {
            slot: KdfInputSlot::PrimaryKey,
            source: Box::new(inner_synthetic.clone()),
        },
        Kmac256Error::TranscriptFraming {
            domain_profile: KdfDomainProfile::AlternativeDDualKem,
            source: Box::new(inner_synthetic.clone()),
        },
        Kmac256Error::OutputEncode {
            output_kind: KdfOutputKind::SingleUseSecret,
            source: Box::new(inner_synthetic.clone()),
        },
    ];
    let decl_delegating = Kmac256Error::Declaration(inner_decl.clone());
    let direct_thirteen = [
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
    ];

    // Act
    let opaque_sources: Vec<_> = opaque_delegating
        .iter()
        .map(|err| {
            err.source()
                .and_then(|src| src.downcast_ref::<SyntheticKdfMemberError>())
        })
        .collect();
    let decl_source = decl_delegating
        .source()
        .and_then(|src| src.downcast_ref::<Kmac256DeclarationError>());
    let direct_absences: Vec<_> = direct_thirteen
        .iter()
        .map(|err| (err.kind(), err.source().is_none()))
        .collect();

    // Assert
    for recovered in opaque_sources {
        assert_eq!(recovered, Some(&inner_synthetic));
    }
    assert_eq!(decl_source, Some(&inner_decl));
    assert_eq!(direct_absences.len(), 13_usize);
    for (kind, is_none) in direct_absences {
        assert!(
            is_none,
            "expected None Error::source on direct variant {kind:?}"
        );
        assert_ne!(kind, Kmac256RefusalKind::Declaration);
    }
} // kmac256_error_source_delegates_on_opaque_and_declaration_variants_and_returns_none_on_thirteen_direct_variants
