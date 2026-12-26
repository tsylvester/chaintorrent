//! Unit tests covering secret-free `Display` and `std::error::Error::source` across `ArtifactVerifierInputDecodeFailure`, `ArtifactVerifierProducerContractError`, and `ArtifactVerifierConsumerContractError`.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_public_single_use_wrapper, build_single_use_commit_receipt,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::key_commitment::KeyCommitmentError;

use crate::acceptance::{
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    build_artifact_verifier_composition_refusal,
};
use crate::declaration::{
    ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier, ArtifactVerifierInputSlot,
    ArtifactVerifierOutputFormsOverrides, ArtifactVerifierOutputOverrides,
    VerifiedArtifactAttestationFormDescriptor, build_artifact_verifier_output,
    build_artifact_verifier_output_forms,
};
use crate::error::{
    ArtifactVerifierErrorConstructorParamsOverrides, build_artifact_verifier_error,
};

use super::{
    ArtifactVerifierAttestationViolation, ArtifactVerifierConsumerCaseGroup,
    ArtifactVerifierConsumerContractError, ArtifactVerifierInputDecodeFailure,
    ArtifactVerifierProducerContractError,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE-DELEGATE
/// Contract: every delegating variant of `ArtifactVerifierInputDecodeFailure`, `ArtifactVerifierProducerContractError`, and `ArtifactVerifierConsumerContractError` formats its distinct slot/case/group context alongside its carried error without leaking secret bytes and exposes `Some(source)` from `Error::source`.
/// Arrange: all 6 `ArtifactVerifierInputDecodeFailure` variants, the 4 delegating `ArtifactVerifierProducerContractError` variants, and the 3 delegating `ArtifactVerifierConsumerContractError` variants (carrying a `VerificationSecret` ticket with ASCII marker `"NO_LEAK_DELEGATE"`), each paired with its distinct expected context prefix.
/// Act: format each error via `Display` and inspect `Error::source()`.
/// Assert: every variant returns `Some(source)`, `Display` includes both its distinct context token and the carried error's text, and no output contains `"NO_LEAK_DELEGATE"`.
#[test]
fn delegating_contract_errors_format_secret_free_and_expose_error_source() {
    // Arrange
    let secret_marker = b"NO_LEAK_DELEGATE";
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: secret_marker.len(),
    };
    let input_failures = [
        (
            ArtifactVerifierInputDecodeFailure::SignedBundle(
                ArtifactVerifierDeclarationError::EmptyProductEncoding,
            ),
            "signed_bundle receipt inspection failed",
        ),
        (
            ArtifactVerifierInputDecodeFailure::ProvenanceBundle(
                ArtifactVerifierDeclarationError::ZeroArtifactDigest,
            ),
            "provenance_bundle receipt inspection failed",
        ),
        (
            ArtifactVerifierInputDecodeFailure::CompatibilitySuite(
                DeploymentIdentityError::EmptyProductEncoding,
            ),
            "compatibility_suite receipt inspection failed",
        ),
        (
            ArtifactVerifierInputDecodeFailure::SignerKeyCommitment(
                KeyCommitmentError::EmptyProductEncoding,
            ),
            "signer_key_commitment receipt inspection failed",
        ),
        (
            ArtifactVerifierInputDecodeFailure::RotationAnchor(
                KeyCommitmentError::EmptyProductEncoding,
            ),
            "rotation_anchor receipt inspection failed",
        ),
        (
            ArtifactVerifierInputDecodeFailure::SingleUseTicket(
                SingleUseWrapperError::ZeroDeclaredByteLength,
            ),
            "single_use_ticket receipt inspection failed",
        ),
    ];
    let producer_delegates = [
        (
            ArtifactVerifierProducerContractError::CaseRejectedByAcceptance {
                case_index: 1,
                refusal: build_artifact_verifier_composition_refusal(
                    ArtifactVerifierCompositionRefusalConstructorParamsOverrides::default(),
                ),
            },
            "producer contract accepted case 1 was rejected by pre-call acceptance",
        ),
        (
            ArtifactVerifierProducerContractError::InvalidAcceptedInput {
                case_index: 2,
                detail: ArtifactVerifierInputDecodeFailure::SingleUseTicket(
                    SingleUseWrapperError::ZeroDeclaredByteLength,
                ),
            },
            "producer contract accepted case 2 failed input receipt inspection",
        ),
        (
            ArtifactVerifierProducerContractError::UnexpectedCallFailure {
                case_index: 3,
                error: build_artifact_verifier_error(
                    ArtifactVerifierErrorConstructorParamsOverrides {
                        unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                    secret_form,
                                }),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_marker.to_vec()),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            },
            "producer contract accepted case 3 failed unexpectedly during call",
        ),
        (
            ArtifactVerifierProducerContractError::OutputAttestationDecode {
                case_index: 4,
                source: ArtifactVerifierDeclarationError::EmptyProductEncoding,
            },
            "producer contract case 4 emitted an undecodable verified attestation",
        ),
    ];
    let consumer_delegates = [
        (
            ArtifactVerifierConsumerContractError::ProducerObligation(
                ArtifactVerifierProducerContractError::EmptyCaseList,
            ),
            "consumer contract accepted-case obligation failed",
        ),
        (
            ArtifactVerifierConsumerContractError::UnacceptedFormWrongError {
                case_index: 5,
                expected_slot: Some(ArtifactVerifierInputSlot::SignedBundle),
                error: build_artifact_verifier_error(
                    ArtifactVerifierErrorConstructorParamsOverrides {
                        unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                    secret_form,
                                }),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_marker.to_vec()),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            },
            "consumer contract unaccepted-form case 5 expected refusal for signed_bundle",
        ),
        (
            ArtifactVerifierConsumerContractError::RefusalCaseWrongDisposition {
                group: ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
                case_index: 6,
                error: build_artifact_verifier_error(
                    ArtifactVerifierErrorConstructorParamsOverrides {
                        unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                    secret_form,
                                }),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(secret_form),
                                        secret_bytes: Some(secret_marker.to_vec()),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                ),
            },
            "consumer contract boundary_refusal case 6 returned wrong disposition",
        ),
    ];

    // Act
    let input_results: Vec<_> = input_failures
        .iter()
        .map(|(f, ctx)| (f.to_string(), f.source().map(ToString::to_string), *ctx))
        .collect();
    let producer_results: Vec<_> = producer_delegates
        .iter()
        .map(|(e, ctx)| (e.to_string(), e.source().map(ToString::to_string), *ctx))
        .collect();
    let consumer_results: Vec<_> = consumer_delegates
        .iter()
        .map(|(e, ctx)| (e.to_string(), e.source().map(ToString::to_string), *ctx))
        .collect();

    // Assert
    for (display, source_text, expected_context) in input_results
        .into_iter()
        .chain(producer_results)
        .chain(consumer_results)
    {
        let expected_source = source_text.expect("delegating error exposes Error::source");
        assert!(
            display.contains(expected_context),
            "expected context '{expected_context}' in '{display}'"
        );
        assert!(display.contains(&expected_source));
        assert!(!display.contains("NO_LEAK_DELEGATE"));
    }
} // delegating_contract_errors_format_secret_free_and_expose_error_source

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE-LOCAL
/// Contract: every local (non-delegating) variant of `ArtifactVerifierProducerContractError` and `ArtifactVerifierConsumerContractError` formats canonical `.name()` spellings and `SingleUseFormDescriptor` metadata alone and returns `None` from `Error::source`.
/// Arrange: all 6 local `ArtifactVerifierProducerContractError` variants and all 5 local `ArtifactVerifierConsumerContractError` variants carrying canonical identifiers and form descriptors.
/// Act: format each variant via `Display` and inspect `Error::source()`.
/// Assert: every variant returns `None` from `Error::source()`, includes its canonical snake-case identifier or descriptor metadata, and never leaks raw ticket bytes.
#[test]
fn local_contract_errors_format_canonical_names_and_return_no_source() {
    // Arrange
    let ticket_form = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: b"LOCAL_NONCE_16_B".len(),
        }),
        material: Some(SingleUseMaterial::Public(b"LOCAL_NONCE_16_B".to_vec())),
    })
    .form_descriptor();
    let expected_forms =
        build_artifact_verifier_output_forms(ArtifactVerifierOutputFormsOverrides::default());
    let actual_forms = build_artifact_verifier_output_forms(ArtifactVerifierOutputFormsOverrides {
        attestation_form: Some(VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover),
        ..Default::default()
    });
    let producer_locals: [(ArtifactVerifierProducerContractError, &str); 6] = [
        (
            ArtifactVerifierProducerContractError::EmptyCaseList,
            "empty",
        ),
        (
            ArtifactVerifierProducerContractError::UnregisteredVerifier {
                verifier: ArtifactVerifierIdentifier::AppleNotarization,
            },
            "apple_notarization",
        ),
        (
            ArtifactVerifierProducerContractError::OutputFormMismatch {
                case_index: 0,
                expected_forms,
                actual_forms,
            },
            "atomic_upgrade_cutover",
        ),
        (
            ArtifactVerifierProducerContractError::AttestationViewViolation {
                case_index: 1,
                violation: ArtifactVerifierAttestationViolation::SignerLifecycle,
            },
            "signer_lifecycle",
        ),
        (
            ArtifactVerifierProducerContractError::SingleUseCommitMismatch {
                case_index: 2,
                expected_ticket_form: Some(ticket_form),
                actual_receipt: Some(build_single_use_commit_receipt(
                    SingleUseCommitReceiptOverrides {
                        form_descriptor: Some(ticket_form),
                        commit_mode: Some(SingleUseCommitMode::DurableStoreCustody),
                    },
                )),
            },
            "presence_confirmation_nonce",
        ),
        (
            ArtifactVerifierProducerContractError::CaseCounterOverflow,
            "overflow",
        ),
    ];
    let consumer_locals: [(ArtifactVerifierConsumerContractError, &str); 5] = [
        (
            ArtifactVerifierConsumerContractError::EmptyCaseGroup {
                group: ArtifactVerifierConsumerCaseGroup::MalformedOrInvalidValue,
            },
            "malformed_or_invalid_value",
        ),
        (
            ArtifactVerifierConsumerContractError::UnacceptedFormUnexpectedlySucceeded {
                case_index: 0,
                output: build_artifact_verifier_output(ArtifactVerifierOutputOverrides::default()),
            },
            "fresh_install_activation",
        ),
        (
            ArtifactVerifierConsumerContractError::RefusalCaseUnexpectedlySucceeded {
                group: ArtifactVerifierConsumerCaseGroup::BoundaryRefusal,
                case_index: 1,
                output: build_artifact_verifier_output(ArtifactVerifierOutputOverrides::default()),
            },
            "boundary_refusal",
        ),
        (
            ArtifactVerifierConsumerContractError::SingleUseRecoveryViolation {
                group: ArtifactVerifierConsumerCaseGroup::UnacceptedForm,
                case_index: 2,
                expected_ticket_form: Some(ticket_form),
                recovered_ticket_form: None,
            },
            "unaccepted_form",
        ),
        (
            ArtifactVerifierConsumerContractError::CounterOverflow,
            "overflow",
        ),
    ];

    // Act
    let producer_obs: Vec<_> = producer_locals
        .iter()
        .map(|(err, token)| (err.to_string(), err.source().is_none(), *token))
        .collect();
    let consumer_obs: Vec<_> = consumer_locals
        .iter()
        .map(|(err, token)| (err.to_string(), err.source().is_none(), *token))
        .collect();

    // Assert
    for (display, has_no_source, expected_token) in producer_obs.into_iter().chain(consumer_obs) {
        assert!(
            display.contains(expected_token),
            "expected '{expected_token}' in '{display}'"
        );
        assert!(!display.contains("LOCAL_NONCE_16_B"));
        assert!(has_no_source);
    }
} // local_contract_errors_format_canonical_names_and_return_no_source
