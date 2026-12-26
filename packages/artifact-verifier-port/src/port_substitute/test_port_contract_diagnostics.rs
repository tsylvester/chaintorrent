//! Unit tests for `Display` and `std::error::Error::source` across [`ArtifactVerifierPortContractError`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::call::{
    ArtifactVerifierConsumerContractError, ArtifactVerifierInputDecodeFailure,
    ArtifactVerifierProducerContractError,
};
use crate::declaration::{
    ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier, ArtifactVerifierOutputOverrides,
    build_artifact_verifier_output,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRefusalDetail,
    build_artifact_verifier_error,
};

use super::{ArtifactVerifierPortContractCaseGroup, ArtifactVerifierPortContractError};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PORT-CONTRACT-ERROR-DISPLAY-AND-SOURCE-DELEGATE
/// Contract: Display formats secret-free context and Error::source exposes Some(err) across all six delegating variants of ArtifactVerifierPortContractError.
/// Arrange: ConsumerObligation, HistoricalKeyProducerObligation, HistoricalFixtureDecode, RefusalCaseWrongError, ReplayAcceptedCaseFailed, and ReplayOutputConformanceViolation.
/// Act: format Display and call Error::source on each delegating error.
/// Assert: Display is non-empty secret-free text and Error::source returns Some for all six variants.
#[test]
fn port_contract_error_delegating_variants_format_display_and_return_some_source() {
    // Arrange
    let variants = [
        ArtifactVerifierPortContractError::ConsumerObligation(
            ArtifactVerifierConsumerContractError::CounterOverflow,
        ),
        ArtifactVerifierPortContractError::HistoricalKeyProducerObligation(
            ArtifactVerifierProducerContractError::EmptyCaseList,
        ),
        ArtifactVerifierPortContractError::HistoricalFixtureDecode {
            case_index: 0,
            detail: ArtifactVerifierInputDecodeFailure::SignedBundle(
                ArtifactVerifierDeclarationError::EmptyProductEncoding,
            ),
        },
        ArtifactVerifierPortContractError::RefusalCaseWrongError {
            group: ArtifactVerifierPortContractCaseGroup::ForgedOrTamperedArtifact,
            case_index: 1,
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
        },
        ArtifactVerifierPortContractError::ReplayAcceptedCaseFailed {
            case_index: 0,
            is_replay_call: true,
            error: build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
                disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                    ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
        },
        ArtifactVerifierPortContractError::ReplayOutputConformanceViolation {
            case_index: 0,
            is_replay_call: false,
            violation: ArtifactVerifierProducerContractError::CaseCounterOverflow,
        },
    ];

    // Act & Assert
    for err in &variants {
        assert!(!err.to_string().is_empty());
        assert!(err.source().is_some());
    }
} // port_contract_error_delegating_variants_format_display_and_return_some_source

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PORT-CONTRACT-ERROR-DISPLAY-AND-SOURCE-LOCAL
/// Contract: Display renders canonical .name() spellings and SingleUseFormDescriptor metadata alone and Error::source returns None across all ten local variants of ArtifactVerifierPortContractError.
/// Arrange: all ten local variants of ArtifactVerifierPortContractError.
/// Act: format Display and inspect Error::source on every local variant.
/// Assert: Display renders canonical identifier/group/form metadata without secrets and Error::source returns None.
#[test]
fn port_contract_error_local_variants_format_canonical_names_and_return_none_source() {
    // Arrange
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"DIAG_FORM_ONLY01".to_vec()),
            },
        ))),
    })
    .form_descriptor();
    let variants = [
        ArtifactVerifierPortContractError::UnregisteredOperationalVerifier {
            verifier: ArtifactVerifierIdentifier::Sigstore,
        },
        ArtifactVerifierPortContractError::UnregisteredPreEffectVerifier {
            verifier: ArtifactVerifierIdentifier::Authenticode,
        },
        ArtifactVerifierPortContractError::EmptyCaseGroup {
            group: ArtifactVerifierPortContractCaseGroup::HistoricalRotatedKey,
        },
        ArtifactVerifierPortContractError::HistoricalFixtureNotRetiredHistorical { case_index: 2 },
        ArtifactVerifierPortContractError::MissingConflictingFingerprintCase { case_index: 0 },
        ArtifactVerifierPortContractError::UnexpectedConflictingFingerprintCase { case_index: 1 },
        ArtifactVerifierPortContractError::ReplayKeyMismatchInFixture { case_index: 0 },
        ArtifactVerifierPortContractError::RefusalCaseUnexpectedlySucceeded {
            group: ArtifactVerifierPortContractCaseGroup::RevokedOrExpiredSigner,
            case_index: 0,
            output: build_artifact_verifier_output(ArtifactVerifierOutputOverrides::default()),
        },
        ArtifactVerifierPortContractError::SingleUseRecoveryViolation {
            group: ArtifactVerifierPortContractCaseGroup::OuterEdgePreEffectFailure,
            case_index: 0,
            expected_ticket_form: Some(ticket_form),
            recovered_ticket_form: None,
        },
        ArtifactVerifierPortContractError::CounterOverflow,
    ];

    // Act & Assert
    for err in &variants {
        let text = err.to_string();
        assert!(!text.is_empty());
        assert!(!text.contains("DIAG_FORM_ONLY01"));
        assert!(err.source().is_none());
    }
    assert!(variants[0].to_string().contains("sigstore"));
    assert!(variants[1].to_string().contains("authenticode"));
    assert!(variants[2].to_string().contains("historical_rotated_key"));
    assert!(variants[8].to_string().contains("verification_secret"));
} // port_contract_error_local_variants_format_canonical_names_and_return_none_source
