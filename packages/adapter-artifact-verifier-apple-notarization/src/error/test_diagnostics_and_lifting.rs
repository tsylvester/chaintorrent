//! Unit tests for infallible lifting into `ArtifactVerifierError`, opaque reference downcasting, and secret-free `Debug`/`Display`/`std::error::Error::source` diagnostics.

use std::error::Error;

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierDeclarationError, DowngradeComparisonPolicy,
    NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundleFormDescriptor,
    SignerTimestampDecision, SingleUseTicketRequirement,
};
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::APPLE_NOTARIZATION_VERIFIER_IDENTIFIER;

use super::{
    AppleNotarizationErrorAdmissionError, AppleNotarizationErrorDomain,
    AppleNotarizationFailureDetail, AppleNotarizationVerifierError,
    AppleNotarizationVerifierErrorParams, SecurityFrameworkFailureReason,
};

// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-LIFT-TO-FAMILY-ERROR-WITH-TICKET, BRANCH-LIFT-TO-FAMILY-ERROR-WITHOUT-TICKET
// Contract: into_artifact_verifier_error and From<AppleNotarizationVerifierError> lift ValueRefusal and PreEffectFailure infallibly into ArtifactVerifierError with intact reference downcasting and by-value SingleUseWrapper recovery.
// Arrange: one ValueRefusal error carrying a secret-backed SingleUseWrapper and one PreEffectFailure error without a ticket.
// Act: lift the first via into_artifact_verifier_error and the second via ArtifactVerifierError::from, then split/downcast both.
// Assert: both carry verifier == Some(AppleNotarization), exact disposition and recovery_action, intact downcast_member_source_ref::<AppleNotarizationVerifierError>(), and exact ticket recovery.
#[test]
fn lifts_into_artifact_verifier_error_with_and_without_ticket() {
    // Arrange
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let make_ticket = || {
        let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: Some(b"LIFT_SECRET_9876".to_vec()),
        });
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Secret(secret)),
        })
    };
    let with_ticket =
        AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
            detail: AppleNotarizationFailureDetail::ArtifactSha512DigestMismatch,
            unconsumed_single_use_ticket: Some(make_ticket()),
        });
    let host_detail = AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
        reason: SecurityFrameworkFailureReason::TrustEvaluationUnavailable,
        os_status: Some(-25_291),
    };
    let without_ticket = AppleNotarizationVerifierError::without_ticket(host_detail.clone());

    // Act
    let family_with_ticket = with_ticket.into_artifact_verifier_error();
    let split_with_ticket = family_with_ticket.split_unconsumed_single_use_ticket();
    let family_without_ticket = ArtifactVerifierError::from(without_ticket);

    // Assert
    assert_eq!(
        split_with_ticket.error_without_ticket.verifier(),
        Some(APPLE_NOTARIZATION_VERIFIER_IDENTIFIER)
    );
    assert_eq!(
        split_with_ticket.error_without_ticket.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        split_with_ticket.error_without_ticket.recovery_action(),
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    );
    assert_eq!(
        split_with_ticket
            .error_without_ticket
            .downcast_member_source_ref::<AppleNotarizationVerifierError>(),
        Some(&AppleNotarizationVerifierError::without_ticket(
            AppleNotarizationFailureDetail::ArtifactSha512DigestMismatch,
        ))
    );
    assert_eq!(
        split_with_ticket.unconsumed_single_use_ticket,
        Some(make_ticket())
    );

    assert_eq!(
        family_without_ticket.verifier(),
        Some(APPLE_NOTARIZATION_VERIFIER_IDENTIFIER)
    );
    assert_eq!(
        family_without_ticket.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        family_without_ticket.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_eq!(family_without_ticket.unconsumed_single_use_ticket(), None);
    assert_eq!(
        family_without_ticket.downcast_member_source_ref::<AppleNotarizationVerifierError>(),
        Some(&AppleNotarizationVerifierError::without_ticket(host_detail))
    );
}

// Covers: XA-04, S30@v2, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-WITH-INNER
// Contract: BoundaryContract errors render secret-free Debug/Display diagnostics carrying package, verifier, category, disposition, recovery_action, wrapped error text, and ticket form metadata while exposing Some(inner) via Error::source().
// Arrange: all four BoundaryContract details paired with a secret-backed SingleUseWrapper carrying a distinct ASCII secret marker.
// Act: format each error with Debug and Display and inspect Error::source().
// Assert: Debug and Display contain required metadata tokens, omit raw secret bytes and bypass language, and source() returns Some matching the wrapped error's Display text.
#[test]
fn diagnostics_and_source_for_boundary_contract_errors_are_secret_free() {
    // Arrange
    let secret_marker = b"BOUNDARY_SECRET!";
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: secret_marker.len(),
    };
    let make_ticket = || {
        let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: Some(secret_marker.to_vec()),
        });
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(secret)),
        })
    };
    let boundary_details = [
        (
            AppleNotarizationFailureDetail::DeclarationBoundary(
                ArtifactVerifierDeclarationError::EmptyProductEncoding,
            ),
            ArtifactVerifierDeclarationError::EmptyProductEncoding.to_string(),
        ),
        (
            AppleNotarizationFailureDetail::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroCorrelationId,
            ),
            IdempotencyPrimitiveError::ZeroCorrelationId.to_string(),
        ),
        (
            AppleNotarizationFailureDetail::SecretWrapper(SecretWrapperError::EmptyDigestKey),
            SecretWrapperError::EmptyDigestKey.to_string(),
        ),
        (
            AppleNotarizationFailureDetail::SingleUseWrapper(
                SingleUseWrapperError::DigestContextExceedsMaximum {
                    actual_byte_length: 70_000,
                    max_byte_length: 65_536,
                },
            ),
            SingleUseWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: 70_000,
                max_byte_length: 65_536,
            }
            .to_string(),
        ),
    ];

    // Act
    let formatted: Vec<_> = boundary_details
        .into_iter()
        .map(|(detail, expected_source)| {
            let err =
                AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
                    detail,
                    unconsumed_single_use_ticket: Some(make_ticket()),
                });
            let display = format!("{err}");
            let debug = format!("{err:?}");
            let source_text = err.source().map(ToString::to_string);
            (display, debug, source_text, expected_source)
        })
        .collect();

    // Assert
    for (display, debug, source_text, expected_source) in formatted {
        assert!(display.contains("adapter-artifact-verifier-apple-notarization"));
        assert!(display.contains("apple_notarization"));
        assert!(display.contains("boundary_contract"));
        assert!(display.contains("value_refusal"));
        assert!(display.contains("fetch_authentic_compatible_artifact"));
        assert!(display.contains("verification_secret"));
        assert!(!display.contains("BOUNDARY_SECRET!"));
        assert!(!display.to_ascii_lowercase().contains("bypass"));
        assert!(!debug.contains("BOUNDARY_SECRET!"));
        assert!(debug.contains("adapter-artifact-verifier-apple-notarization"));
        assert!(debug.contains("boundary_contract"));
        assert_eq!(source_text, Some(expected_source));
    }
}

// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-LOCAL-AND-ADMISSION
// Contract: Non-BoundaryContract AppleNotarizationVerifierError values (with or without public single-use tickets), AppleNotarizationFailureDetail, and AppleNotarizationErrorAdmissionError render secret-free diagnostics and return None from Error::source().
// Arrange: representative local details spanning ArtifactIntegrity, PlatformCompatibility, SignerLifecycle, NotarizationTrust, and HostSecurityFramework (with and without os_status), a public single-use ticket carrying ASCII marker "RAW_PUBLIC_NONCE", and both AppleNotarizationErrorAdmissionError variants.
// Act: format each value via Display and Debug and inspect Error::source().
// Assert: outputs include closed identifiers and numeric bounds/os_status, omit raw public single-use bytes and bypass language, and return None from Error::source().
#[test]
fn diagnostics_and_source_for_local_and_admission_errors_are_secret_free() {
    // Arrange
    let public_marker = b"RAW_PUBLIC_NONCE";
    let public_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: public_marker.len(),
            }),
            material: Some(SingleUseMaterial::Public(public_marker.to_vec())),
        });
    let floor = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
        major: 2,
        minor: 0,
        patch: 0,
        build_sequence: 5,
    })
    .unwrap_or_else(|err| panic!("valid floor version must build: {err}"));
    let candidate = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
        major: 1,
        minor: 9,
        patch: 0,
        build_sequence: 1,
    })
    .unwrap_or_else(|err| panic!("valid candidate version must build: {err}"));
    let local_details = [
        AppleNotarizationFailureDetail::ArtifactSha512DigestMismatch,
        AppleNotarizationFailureDetail::ArtifactByteLengthExceedsCeiling {
            max_bytes: 100,
            actual_bytes: 200,
        },
        AppleNotarizationFailureDetail::SignatureBundleExceedsCeiling {
            max_bytes: 50,
            actual_bytes: 75,
        },
        AppleNotarizationFailureDetail::NotarizationTicketExceedsCeiling {
            max_bytes: 60,
            actual_bytes: 90,
        },
        AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        AppleNotarizationFailureDetail::ProvenanceBundleDigestMismatch,
        AppleNotarizationFailureDetail::UnsupportedTargetOs {
            target_os: ArtifactTargetOs::Windows,
        },
        AppleNotarizationFailureDetail::UnsupportedTargetArchitecture {
            target_arch: ArtifactTargetArchitecture::Aarch64,
        },
        AppleNotarizationFailureDetail::ArtifactRoleMismatch {
            expected_role: NativeArtifactRole::AtomicUpdatePackage,
            actual_role: NativeArtifactRole::StandaloneExecutable,
        },
        AppleNotarizationFailureDetail::UpdateChannelMismatch {
            expected_channel: ArtifactUpdateChannel::Stable,
            actual_channel: ArtifactUpdateChannel::Candidate,
        },
        AppleNotarizationFailureDetail::ReleaseVersionDowngradeRefused {
            installed_floor: floor,
            candidate_version: candidate,
            policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
        },
        AppleNotarizationFailureDetail::CompatibilitySuiteDigestMismatch,
        AppleNotarizationFailureDetail::UntrustedSignerKey,
        AppleNotarizationFailureDetail::SignerKeyRevoked,
        AppleNotarizationFailureDetail::SignerTimestampRejected {
            decision: SignerTimestampDecision::ZeroSigningTimestamp,
        },
        AppleNotarizationFailureDetail::SignerCommitmentMismatch,
        AppleNotarizationFailureDetail::RotationAnchorPolicyUnsatisfied {
            required_policy: RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
        },
        AppleNotarizationFailureDetail::UnexpectedSignedBundleForm {
            actual_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
        },
        AppleNotarizationFailureDetail::UnexpectedProvenanceForm {
            actual_form: ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
        },
        AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
        AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
        AppleNotarizationFailureDetail::SingleUseTicketPolicyUnsatisfied {
            required_policy: SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
        },
        AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
            reason: SecurityFrameworkFailureReason::NotarizationTicketApiRejected,
            os_status: Some(-67_050),
        },
        AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
            reason: SecurityFrameworkFailureReason::VerificationDeadlineExceeded,
            os_status: None,
        },
    ];
    let admission_errors = [
        AppleNotarizationErrorAdmissionError::UnrecognizedIdentifierName {
            domain: AppleNotarizationErrorDomain::FailureCategory,
            unrecognized_name: "bogus".to_owned(),
        },
        AppleNotarizationErrorAdmissionError::InvalidWireCode {
            domain: AppleNotarizationErrorDomain::SecurityFrameworkFailureReason,
            wire_code: 0_u8,
        },
    ];

    // Act
    let ticketed_err =
        AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
            detail: AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
                reason: SecurityFrameworkFailureReason::CodeSignatureApiRejected,
                os_status: Some(-67_062),
            },
            unconsumed_single_use_ticket: Some(public_ticket),
        });
    let ticketed_display = format!("{ticketed_err}");
    let ticketed_debug = format!("{ticketed_err:?}");
    let ticketed_has_source = ticketed_err.source().is_some();
    let local_outputs: Vec<_> = local_details
        .into_iter()
        .map(|detail| {
            let err = AppleNotarizationVerifierError::without_ticket(detail);
            let display = format!("{err}");
            let debug = format!("{err:?}");
            let has_source = err.source().is_some();
            (
                display,
                debug,
                err.category().name(),
                err.disposition().name(),
                err.recovery_action().name(),
                has_source,
            )
        })
        .collect();
    let admission_outputs: Vec<_> = admission_errors
        .into_iter()
        .map(|admission_err| {
            let display = format!("{admission_err}");
            let has_source = admission_err.source().is_some();
            (display, has_source)
        })
        .collect();

    // Assert
    assert!(ticketed_display.contains("adapter-artifact-verifier-apple-notarization"));
    assert!(ticketed_display.contains("host_security_framework"));
    assert!(ticketed_display.contains("pre_effect_failure"));
    assert!(ticketed_display.contains("verify_configuration_and_retry"));
    assert!(ticketed_display.contains("code_signature_api_rejected"));
    assert!(ticketed_display.contains("-67062"));
    assert!(ticketed_display.contains("presence_confirmation_nonce"));
    assert!(!ticketed_display.contains("RAW_PUBLIC_NONCE"));
    assert!(!ticketed_debug.contains("RAW_PUBLIC_NONCE"));
    assert!(!ticketed_has_source);

    for (display, debug, category_name, disposition_name, recovery_name, has_source) in
        local_outputs
    {
        assert!(display.contains("adapter-artifact-verifier-apple-notarization"));
        assert!(display.contains("apple_notarization"));
        assert!(display.contains(category_name));
        assert!(display.contains(disposition_name));
        assert!(display.contains(recovery_name));
        assert!(!display.to_ascii_lowercase().contains("bypass"));
        assert!(debug.contains("AppleNotarizationVerifierError"));
        assert!(!has_source);
    }

    for (display, has_source) in admission_outputs {
        assert!(display.contains("adapter-artifact-verifier-apple-notarization/error"));
        assert!(!has_source);
    }
}
