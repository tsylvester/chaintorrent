//! Unit tests for `KdfDeclarationError` secret-free `std::fmt::Display` formatting and `std::error::Error::source`.

use std::error::Error;

use protocol_products::capsule_and_key_forms::{CapsuleFormDescriptor, SidecarWrapSuiteIdentifier};
use protocol_products::credential_forms::CredentialForm;

use super::{
    KdfCrashRepetition, KdfDeclarationDomain, KdfDeclarationError, KdfDomainProfile,
    KdfFinalityDeclaration, KdfIdentifier, KdfKeyInputKind, KdfOperationMode, KdfOutputKind,
};

/// Covers: CR-05, CR-11, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE
/// Contract: every KdfDeclarationError variant formats a non-empty secret-free Display diagnostic from typed identifier name() spellings and byte bounds alone, and Error::source returns None.
/// Arrange: all twenty-eight KdfDeclarationError variants populated with sentinel string payloads to verify zero raw string leakage in Display output.
/// Act: format each variant via std::fmt::Display and query std::error::Error::source.
/// Assert: every formatted message is non-empty, omits sentinel raw strings ("SENTINEL_SECRET"), and returns None from Error::source.
#[test]
fn declaration_error_display_is_secret_free_and_has_no_inner_source() {
    // Arrange
    let sentinel = "ct.SENTINEL_SECRET_PAYLOAD";
    let variants = [
        KdfDeclarationError::UnknownIdentifierName {
            domain: KdfDeclarationDomain::Member,
            unrecognized_name: sentinel.to_owned(),
        },
        KdfDeclarationError::UnknownWireCode {
            domain: KdfDeclarationDomain::DomainProfile,
            wire_code: 0,
        },
        KdfDeclarationError::EmptyCustomDomainLabel,
        KdfDeclarationError::CustomDomainLabelExceedsMaximum {
            actual_bytes: 300,
            max_bytes: 256,
        },
        KdfDeclarationError::InvalidCustomDomainLabelAscii,
        KdfDeclarationError::ReservedProtocolDomainLabel {
            attempted_label: sentinel.to_owned(),
        },
        KdfDeclarationError::OutputWidthBelowMinimum {
            actual_bytes: 16,
            min_bytes: 32,
        },
        KdfDeclarationError::OutputWidthExceedsMaximum {
            actual_bytes: 300_000,
            max_bytes: 262_144,
        },
        KdfDeclarationError::OutputBitLengthOverflow {
            actual_bytes: usize::MAX,
        },
        KdfDeclarationError::PublicSingleUseKeyMaterialForbidden {
            slot_kind: KdfKeyInputKind::SingleUseSecret,
        },
        KdfDeclarationError::KeyLengthOutOfBounds {
            actual_bytes: 8,
            min_bytes: 16,
            max_bytes: 1_024,
        },
        KdfDeclarationError::InvalidDualKemCapsuleForm {
            actual_form: CapsuleFormDescriptor::C12MpCat5Asset,
        },
        KdfDeclarationError::IncompatibleSidecarWrapSuite {
            credential_form: CredentialForm::C12MpCat5Asset,
            wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        },
        KdfDeclarationError::PublicSingleUseOutputForbidden,
        KdfDeclarationError::DecryptedCredentialOutputForbidden,
        KdfDeclarationError::OutputFormByteLengthOutOfBounds {
            actual_bytes: 16,
            min_bytes: 32,
            max_bytes: 262_144,
        },
        KdfDeclarationError::OperationModeProfileMismatch {
            operation_mode: KdfOperationMode::DualPrfCombine,
            domain_profile: KdfDomainProfile::PublisherRoot,
        },
        KdfDeclarationError::CustomizationPolicyProfileMismatch {
            domain_profile: KdfDomainProfile::PublisherRoot,
        },
        KdfDeclarationError::OutputWidthFormLengthMismatch {
            declared_width_bytes: 32,
            output_form_bytes: 64,
        },
        KdfDeclarationError::ProfileOutputFormIncompatible {
            domain_profile: KdfDomainProfile::PublisherPieceGroupKey,
            output_kind: KdfOutputKind::MultiUseSecret,
            output_bytes: 32,
        },
        KdfDeclarationError::EmptyDeclarationCapabilitySet {
            domain: KdfDeclarationDomain::OperationMode,
        },
        KdfDeclarationError::UnsupportedMemberOperationMode {
            member: KdfIdentifier::Blake3Keyed,
            operation_mode: KdfOperationMode::DualPrfCombine,
        },
        KdfDeclarationError::SecondaryKeySetInconsistentWithMode {
            member: KdfIdentifier::Kmac256,
        },
        KdfDeclarationError::UnsupportedMemberDomainProfile {
            member: KdfIdentifier::Blake3Keyed,
            domain_profile: KdfDomainProfile::KemEncapsulatedKey,
        },
        KdfDeclarationError::InvalidDeclarationByteBounds {
            min_bytes: 64,
            max_bytes: 32,
            ceiling_bytes: 1_024,
        },
        KdfDeclarationError::IrreversibleEffectForbiddenOnKdfPort {
            finality: KdfFinalityDeclaration::Terminal,
        },
        KdfDeclarationError::InvalidCrashRepetitionForPureKdf {
            crash_repetition: KdfCrashRepetition::KeyedIdempotentCustody,
        },
        KdfDeclarationError::InvalidPostAdmissionRefusalFlags {
            can_raise_post_admission_refusal: false,
            post_effect_refusal_possible: true,
        },
    ];

    // Act
    let rendered_and_sources: Vec<(String, bool)> = variants
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    for (rendered, source_is_none) in rendered_and_sources {
        assert!(!rendered.is_empty());
        assert!(
            !rendered.contains("SENTINEL_SECRET"),
            "Display leaked untrusted string payload: {rendered}"
        );
        assert!(source_is_none);
    }
} // declaration_error_display_is_secret_free_and_has_no_inner_source
