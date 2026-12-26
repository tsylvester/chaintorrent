//! Unit tests for `Kmac256Error` seventeen-variant `kind`, `member`, `pre_effect_disposition`, `disposition`, `domain_profile`, `affected_slot`, and `declaration_error` projections.

use crate::declaration::{
    KMAC256_DECLARATION_MEMBER, KMAC256_MAX_CONTEXT_BYTES, KMAC256_MAX_CUSTOMIZATION_BYTES,
    KMAC256_MAX_KEY_BYTES, KMAC256_MAX_OUTPUT_BITS, KMAC256_MAX_OUTPUT_BYTES,
    KMAC256_MIN_KEY_BYTES, KMAC256_MIN_OUTPUT_BYTES, Kmac256DeclarationError,
    Kmac256StaticDeclaration, Kmac256StaticDeclarationAdmittedParamsOverrides,
    build_kmac256_static_declaration_admitted_params,
};
use kdf_port::declaration::{
    KDF_OUTPUT_256_BYTES, KDF_OUTPUT_384_BYTES, KDF_OUTPUT_512_BYTES, KdfContextKind,
    KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfInputSlot, KdfKeyInputKind,
    KdfOperationMode, KdfOutputKind, KdfOutputWidthDescriptor, KdfSlotFormsOverrides,
    build_kdf_slot_forms,
};
use kdf_port::error::{
    KdfDisposition, KdfPreEffectDisposition, SyntheticKdfMemberErrorOverrides,
    build_synthetic_kdf_member_error,
};

use super::{Kmac256Error, Kmac256RefusalKind};

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-KIND-MEMBER-AND-DISPOSITION
/// Contract: every one of the seventeen Kmac256Error variants maps bijectively via kind(&self) to its matching Kmac256RefusalKind variant and fixes member(&self) to KdfIdentifier::Kmac256, pre_effect_disposition(&self) to KdfPreEffectDisposition::ValueRefusal, and disposition(&self) to KdfDisposition::ValueRefusal.
/// Arrange: all seventeen Kmac256Error variants paired in declaration order with their independent expected Kmac256RefusalKind values.
/// Act: evaluate kind(), member(), pre_effect_disposition(), and disposition() on every variant.
/// Assert: projected Kmac256RefusalKind sequence equals Kmac256RefusalKind::ALL and every variant reports KMAC256_DECLARATION_MEMBER (KdfIdentifier::Kmac256), KdfPreEffectDisposition::ValueRefusal, and KdfDisposition::ValueRefusal.
#[test]
fn kmac256_error_maps_all_seventeen_variants_bijectively_to_kind_kmac256_member_and_value_refusal_disposition()
 {
    // Arrange
    let cases = [
        (
            Kmac256Error::EmptyCustomization {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            Kmac256RefusalKind::EmptyCustomization,
        ),
        (
            Kmac256Error::CustomizationExceedsMaximum {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
                actual_bytes: 300_usize,
                max_bytes: KMAC256_MAX_CUSTOMIZATION_BYTES,
            },
            Kmac256RefusalKind::CustomizationExceedsMaximum,
        ),
        (
            Kmac256Error::NonCanonicalCustomizationAscii {
                domain_profile: KdfDomainProfile::CustomDualPrfLabel,
            },
            Kmac256RefusalKind::NonCanonicalCustomizationAscii,
        ),
        (
            Kmac256Error::CustomizationPolicyMismatch {
                domain_profile: KdfDomainProfile::PublisherRoot,
            },
            Kmac256RefusalKind::CustomizationPolicyMismatch,
        ),
        (
            Kmac256Error::ReservedCustomizationLabel {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            Kmac256RefusalKind::ReservedCustomizationLabel,
        ),
        (
            Kmac256Error::OutputWidthBelowMinimum {
                actual_bytes: 16_usize,
                min_bytes: KMAC256_MIN_OUTPUT_BYTES,
            },
            Kmac256RefusalKind::OutputWidthBelowMinimum,
        ),
        (
            Kmac256Error::OutputWidthExceedsMaximum {
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_OUTPUT_BYTES,
            },
            Kmac256RefusalKind::OutputWidthExceedsMaximum,
        ),
        (
            Kmac256Error::OutputBitLengthOverflow {
                requested_bytes: usize::MAX,
                max_bits: KMAC256_MAX_OUTPUT_BITS,
            },
            Kmac256RefusalKind::OutputBitLengthOverflow,
        ),
        (
            Kmac256Error::OutputWidthFormMismatch {
                domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
                requested_width: KdfOutputWidthDescriptor::Bits512,
                output_kind: KdfOutputKind::MultiUsePieceGroupKey,
                declared_form_bytes: KDF_OUTPUT_256_BYTES,
            },
            Kmac256RefusalKind::OutputWidthFormMismatch,
        ),
        (
            Kmac256Error::KeyLengthOutOfBounds {
                slot: KdfInputSlot::PrimaryKey,
                key_kind: KdfKeyInputKind::MultiUseSecret,
                actual_bytes: 8_usize,
                min_bytes: KMAC256_MIN_KEY_BYTES,
                max_bytes: KMAC256_MAX_KEY_BYTES,
            },
            Kmac256RefusalKind::KeyLengthOutOfBounds,
        ),
        (
            Kmac256Error::KeyLengthFormMismatch {
                slot: KdfInputSlot::SecondaryKey,
                key_kind: KdfKeyInputKind::SingleUseEncapsulatedKey,
                declared_form_bytes: KDF_OUTPUT_384_BYTES,
                actual_bytes: KDF_OUTPUT_256_BYTES,
            },
            Kmac256RefusalKind::KeyLengthFormMismatch,
        ),
        (
            Kmac256Error::EmptyRequiredContext {
                domain_profile: KdfDomainProfile::PairingKemHedgeSeed,
                context_kind: KdfContextKind::PairwiseSessionTranscript,
            },
            Kmac256RefusalKind::EmptyRequiredContext,
        ),
        (
            Kmac256Error::ContextLengthExceedsMaximum {
                context_kind: KdfContextKind::BoundedPublicTranscript,
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_CONTEXT_BYTES,
            },
            Kmac256RefusalKind::ContextLengthExceedsMaximum,
        ),
        (
            Kmac256Error::InputDecode {
                slot: KdfInputSlot::PrimaryKey,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides::default(),
                )),
            },
            Kmac256RefusalKind::InputDecode,
        ),
        (
            Kmac256Error::TranscriptFraming {
                domain_profile: KdfDomainProfile::AlternativeDDualKem,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides::default(),
                )),
            },
            Kmac256RefusalKind::TranscriptFraming,
        ),
        (
            Kmac256Error::OutputEncode {
                output_kind: KdfOutputKind::SingleUseSecret,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides::default(),
                )),
            },
            Kmac256RefusalKind::OutputEncode,
        ),
        (
            Kmac256Error::Declaration(Kmac256DeclarationError::MissingSecondaryKeySlot {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            }),
            Kmac256RefusalKind::Declaration,
        ),
    ];

    // Act
    let observations: Vec<_> = cases
        .iter()
        .map(|(error, expected_kind)| {
            (
                error.kind(),
                *expected_kind,
                error.member(),
                error.pre_effect_disposition(),
                error.disposition(),
            )
        })
        .collect();
    let observed_kinds: Vec<_> = observations.iter().map(|(kind, ..)| *kind).collect();

    // Assert
    assert_eq!(
        observed_kinds.as_slice(),
        Kmac256RefusalKind::ALL.as_slice()
    );
    for (actual_kind, expected_kind, member, pre_effect, disposition) in observations {
        assert_eq!(actual_kind, expected_kind);
        assert_eq!(member, KMAC256_DECLARATION_MEMBER);
        assert_eq!(member, KdfIdentifier::Kmac256);
        assert_eq!(pre_effect, KdfPreEffectDisposition::ValueRefusal);
        assert_eq!(disposition, KdfDisposition::ValueRefusal);
    }
} // kmac256_error_maps_all_seventeen_variants_bijectively_to_kind_kmac256_member_and_value_refusal_disposition

/// Covers: CR-05@v2, BRANCH-KMAC256-ERROR-DOMAIN-PROFILE-AND-SLOT-PROJECTIONS
/// Contract: domain_profile(&self), affected_slot(&self), and declaration_error(&self) project deterministic metadata across all sixteen non-declaration Kmac256Error variants and every Kmac256DeclarationError and KdfDeclarationError arm inside Kmac256Error::Declaration.
/// Arrange: table of all sixteen non-declaration Kmac256Error variants and table of seventeen Declaration(Kmac256DeclarationError) variants covering all twelve direct declaration variants, all four profile-bearing KdfDeclarationError variants, and a non-profile KdfDeclarationError variant.
/// Act: evaluate domain_profile(), affected_slot(), and declaration_error() on every arranged error.
/// Assert: non-declaration errors return declaration_error() == None and exact expected domain_profile/affected_slot options, while Declaration errors return declaration_error() == Some(&inner) and exact expected domain_profile/affected_slot options.
#[test]
fn kmac256_error_projects_domain_profile_affected_slot_and_declaration_error_across_direct_and_declaration_variants()
 {
    // Arrange
    let non_declaration_cases = [
        (
            "empty_customization",
            Kmac256Error::EmptyCustomization {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            Some(KdfDomainProfile::CustomDerivationLabel),
            None,
        ),
        (
            "customization_exceeds_maximum",
            Kmac256Error::CustomizationExceedsMaximum {
                domain_profile: KdfDomainProfile::CustomDualPrfLabel,
                actual_bytes: 300_usize,
                max_bytes: KMAC256_MAX_CUSTOMIZATION_BYTES,
            },
            Some(KdfDomainProfile::CustomDualPrfLabel),
            None,
        ),
        (
            "non_canonical_customization_ascii",
            Kmac256Error::NonCanonicalCustomizationAscii {
                domain_profile: KdfDomainProfile::CustomDerivationLabel,
            },
            Some(KdfDomainProfile::CustomDerivationLabel),
            None,
        ),
        (
            "customization_policy_mismatch",
            Kmac256Error::CustomizationPolicyMismatch {
                domain_profile: KdfDomainProfile::PublisherRoot,
            },
            Some(KdfDomainProfile::PublisherRoot),
            None,
        ),
        (
            "reserved_customization_label",
            Kmac256Error::ReservedCustomizationLabel {
                domain_profile: KdfDomainProfile::CustomDualPrfLabel,
            },
            Some(KdfDomainProfile::CustomDualPrfLabel),
            None,
        ),
        (
            "output_width_below_minimum",
            Kmac256Error::OutputWidthBelowMinimum {
                actual_bytes: 16_usize,
                min_bytes: KMAC256_MIN_OUTPUT_BYTES,
            },
            None,
            None,
        ),
        (
            "output_width_exceeds_maximum",
            Kmac256Error::OutputWidthExceedsMaximum {
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_OUTPUT_BYTES,
            },
            None,
            None,
        ),
        (
            "output_bit_length_overflow",
            Kmac256Error::OutputBitLengthOverflow {
                requested_bytes: usize::MAX,
                max_bits: KMAC256_MAX_OUTPUT_BITS,
            },
            None,
            None,
        ),
        (
            "output_width_form_mismatch",
            Kmac256Error::OutputWidthFormMismatch {
                domain_profile: KdfDomainProfile::AssetSeed,
                requested_width: KdfOutputWidthDescriptor::Bits256,
                output_kind: KdfOutputKind::MultiUseSecret,
                declared_form_bytes: KDF_OUTPUT_512_BYTES,
            },
            Some(KdfDomainProfile::AssetSeed),
            None,
        ),
        (
            "key_length_out_of_bounds",
            Kmac256Error::KeyLengthOutOfBounds {
                slot: KdfInputSlot::PrimaryKey,
                key_kind: KdfKeyInputKind::MultiUseSecret,
                actual_bytes: 8_usize,
                min_bytes: KMAC256_MIN_KEY_BYTES,
                max_bytes: KMAC256_MAX_KEY_BYTES,
            },
            None,
            Some(KdfInputSlot::PrimaryKey),
        ),
        (
            "key_length_form_mismatch",
            Kmac256Error::KeyLengthFormMismatch {
                slot: KdfInputSlot::SecondaryKey,
                key_kind: KdfKeyInputKind::SingleUseSecret,
                declared_form_bytes: KDF_OUTPUT_384_BYTES,
                actual_bytes: KDF_OUTPUT_256_BYTES,
            },
            None,
            Some(KdfInputSlot::SecondaryKey),
        ),
        (
            "empty_required_context",
            Kmac256Error::EmptyRequiredContext {
                domain_profile: KdfDomainProfile::Q17gEnvelopeWrapKey,
                context_kind: KdfContextKind::PairwiseSessionTranscript,
            },
            Some(KdfDomainProfile::Q17gEnvelopeWrapKey),
            Some(KdfInputSlot::DerivationContext),
        ),
        (
            "context_length_exceeds_maximum",
            Kmac256Error::ContextLengthExceedsMaximum {
                context_kind: KdfContextKind::BoundedPublicTranscript,
                actual_bytes: 300_000_usize,
                max_bytes: KMAC256_MAX_CONTEXT_BYTES,
            },
            None,
            Some(KdfInputSlot::DerivationContext),
        ),
        (
            "input_decode",
            Kmac256Error::InputDecode {
                slot: KdfInputSlot::SecondaryKey,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides::default(),
                )),
            },
            None,
            Some(KdfInputSlot::SecondaryKey),
        ),
        (
            "transcript_framing",
            Kmac256Error::TranscriptFraming {
                domain_profile: KdfDomainProfile::AlternativeDDualKem,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides::default(),
                )),
            },
            Some(KdfDomainProfile::AlternativeDDualKem),
            None,
        ),
        (
            "output_encode",
            Kmac256Error::OutputEncode {
                output_kind: KdfOutputKind::SingleUsePieceGroupKey,
                source: Box::new(build_synthetic_kdf_member_error(
                    SyntheticKdfMemberErrorOverrides::default(),
                )),
            },
            None,
            None,
        ),
    ];

    let admitted_params = build_kmac256_static_declaration_admitted_params(
        Kmac256StaticDeclarationAdmittedParamsOverrides::default(),
    );
    let static_decl = Kmac256StaticDeclaration::from_admitted_settings(admitted_params);
    let layouts: Vec<_> = static_decl.admitted_counter_layouts().into_iter().collect();
    let credentials: Vec<_> = static_decl
        .admitted_credential_forms()
        .into_iter()
        .collect();
    let scopes: Vec<_> = static_decl.admitted_identity_scopes().into_iter().collect();
    let sample_slot_forms = build_kdf_slot_forms(KdfSlotFormsOverrides::default());

    let declaration_cases = [
        (
            "decl_member_mismatch",
            Kmac256DeclarationError::MemberMismatch {
                expected_member: KdfIdentifier::Kmac256,
                actual_member: KdfIdentifier::Blake3Keyed,
            },
            None,
            None,
        ),
        (
            "decl_suite_mismatch",
            Kmac256DeclarationError::SuiteIdentifierMismatch {
                expected_suite_kdf: KdfIdentifier::Kmac256.to_suite_kdf_identifier(),
                actual_suite_kdf: KdfIdentifier::Blake3Keyed.to_suite_kdf_identifier(),
            },
            None,
            None,
        ),
        (
            "decl_wrap_suite_mismatch",
            Kmac256DeclarationError::WrapSuiteMismatch {
                expected_wrap_suite: KdfIdentifier::Kmac256.to_sidecar_wrap_suite(),
                actual_wrap_suite: KdfIdentifier::Blake3Keyed.to_sidecar_wrap_suite(),
            },
            None,
            None,
        ),
        (
            "decl_unexpected_secondary_key",
            Kmac256DeclarationError::UnexpectedSecondaryKeySlot {
                domain_profile: KdfDomainProfile::PublisherRoot,
                secondary_key_form: sample_slot_forms.primary_key,
            },
            Some(KdfDomainProfile::PublisherRoot),
            Some(KdfInputSlot::SecondaryKey),
        ),
        (
            "decl_missing_secondary_key",
            Kmac256DeclarationError::MissingSecondaryKeySlot {
                domain_profile: KdfDomainProfile::Q17gHybridKem,
            },
            Some(KdfDomainProfile::Q17gHybridKem),
            Some(KdfInputSlot::SecondaryKey),
        ),
        (
            "decl_context_kind_mismatch",
            Kmac256DeclarationError::ContextKindMismatch {
                domain_profile: KdfDomainProfile::SidecarWrappingMask,
                expected_context_kind: KdfContextKind::SidecarParameterSetGroup,
                actual_context_kind: KdfContextKind::BoundedPublicTranscript,
            },
            Some(KdfDomainProfile::SidecarWrappingMask),
            Some(KdfInputSlot::DerivationContext),
        ),
        (
            "decl_counter_layout_mismatch",
            Kmac256DeclarationError::CounterLayoutMismatch {
                context_layout: layouts[0],
                output_layout: layouts[1],
            },
            None,
            Some(KdfInputSlot::DerivationContext),
        ),
        (
            "decl_sidecar_credential_mismatch",
            Kmac256DeclarationError::SidecarCredentialFormMismatch {
                primary_key_credential_form: Some(credentials[0]),
                context_credential_form: credentials[1],
            },
            None,
            Some(KdfInputSlot::PrimaryKey),
        ),
        (
            "decl_lattice_fo_seed_width_mismatch",
            Kmac256DeclarationError::LatticeFoSeedWidthMismatch {
                expected_bytes: KDF_OUTPUT_512_BYTES,
                actual_bytes: KDF_OUTPUT_256_BYTES,
            },
            None,
            Some(KdfInputSlot::PrimaryKey),
        ),
        (
            "decl_dual_kem_half_form_mismatch",
            Kmac256DeclarationError::DualKemHalfFormMismatch {
                primary_credential_form: None,
                secondary_credential_form: Some(credentials[2]),
            },
            None,
            None,
        ),
        (
            "decl_q17g_half_width_mismatch",
            Kmac256DeclarationError::Q17gHybridHalfWidthMismatch {
                primary_bytes: KDF_OUTPUT_384_BYTES,
                secondary_bytes: KDF_OUTPUT_256_BYTES,
            },
            None,
            None,
        ),
        (
            "decl_inherited_scope_mismatch",
            Kmac256DeclarationError::InheritedIdentityScopeMismatch {
                primary_scope: Some(scopes[0]),
                output_scope: scopes[1],
            },
            None,
            Some(KdfInputSlot::PrimaryKey),
        ),
        (
            "port_decl_mode_profile_mismatch",
            Kmac256DeclarationError::PortDeclaration(
                KdfDeclarationError::OperationModeProfileMismatch {
                    operation_mode: KdfOperationMode::DualPrfCombine,
                    domain_profile: KdfDomainProfile::PublisherRoot,
                },
            ),
            Some(KdfDomainProfile::PublisherRoot),
            None,
        ),
        (
            "port_decl_customization_policy_mismatch",
            Kmac256DeclarationError::PortDeclaration(
                KdfDeclarationError::CustomizationPolicyProfileMismatch {
                    domain_profile: KdfDomainProfile::HolderCustodySubkey,
                },
            ),
            Some(KdfDomainProfile::HolderCustodySubkey),
            None,
        ),
        (
            "port_decl_profile_output_form_incompatible",
            Kmac256DeclarationError::PortDeclaration(
                KdfDeclarationError::ProfileOutputFormIncompatible {
                    domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                    output_kind: KdfOutputKind::MultiUsePieceGroupKey,
                    output_bytes: KDF_OUTPUT_256_BYTES,
                },
            ),
            Some(KdfDomainProfile::KemEncapsulatedKey),
            None,
        ),
        (
            "port_decl_unsupported_member_domain_profile",
            Kmac256DeclarationError::PortDeclaration(
                KdfDeclarationError::UnsupportedMemberDomainProfile {
                    member: KdfIdentifier::Blake3Keyed,
                    domain_profile: KdfDomainProfile::EnvelopeStreamMask,
                },
            ),
            Some(KdfDomainProfile::EnvelopeStreamMask),
            None,
        ),
        (
            "port_decl_non_profile_variant",
            Kmac256DeclarationError::PortDeclaration(KdfDeclarationError::EmptyCustomDomainLabel),
            None,
            None,
        ),
    ];

    // Act
    let non_decl_results: Vec<_> = non_declaration_cases
        .iter()
        .map(|(label, err, expected_profile, expected_slot)| {
            (
                *label,
                err.domain_profile(),
                *expected_profile,
                err.affected_slot(),
                *expected_slot,
                err.declaration_error(),
            )
        })
        .collect();
    let decl_results: Vec<_> = declaration_cases
        .into_iter()
        .map(|(label, inner, expected_profile, expected_slot)| {
            let err = Kmac256Error::Declaration(inner.clone());
            (
                label,
                err.domain_profile(),
                expected_profile,
                err.affected_slot(),
                expected_slot,
                err.declaration_error().cloned(),
                inner,
            )
        })
        .collect();

    // Assert
    for (label, actual_profile, expected_profile, actual_slot, expected_slot, decl_err) in
        non_decl_results
    {
        assert_eq!(actual_profile, expected_profile, "{label} domain_profile");
        assert_eq!(actual_slot, expected_slot, "{label} affected_slot");
        assert_eq!(decl_err, None, "{label} declaration_error");
    }
    for (
        label,
        actual_profile,
        expected_profile,
        actual_slot,
        expected_slot,
        actual_decl_err,
        expected_decl_err,
    ) in decl_results
    {
        assert_eq!(actual_profile, expected_profile, "{label} domain_profile");
        assert_eq!(actual_slot, expected_slot, "{label} affected_slot");
        assert_eq!(
            actual_decl_err,
            Some(expected_decl_err),
            "{label} declaration_error"
        );
    }
} // kmac256_error_projects_domain_profile_affected_slot_and_declaration_error_across_direct_and_declaration_variants
