//! Unit tests for `AppleNotarizationFailureDetail` classification, `AppleNotarizationVerifierError` construction, inspection, ticket recovery, equality, and `mock.rs` builders.

use artifact_verifier_port::declaration::{
    ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierDeclarationError, DowngradeComparisonPolicy,
    NativeArtifactRole, RotationAnchorRequirement, SignedArtifactBundleFormDescriptor,
    SignerTimestampDecision, SingleUseTicketRequirement,
};
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierRecoveryAction,
    PreEffectArtifactVerifierDisposition,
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

use crate::declaration::{APPLE_NOTARIZATION_TARGET_OS, APPLE_NOTARIZATION_VERIFIER_IDENTIFIER};

use super::{
    AppleNotarizationFailureCategory, AppleNotarizationFailureDetail,
    AppleNotarizationVerifierError, AppleNotarizationVerifierErrorOverrides,
    AppleNotarizationVerifierErrorParams, AppleNotarizationVerifierErrorParamsOverrides,
    AppleNotarizationVerifierErrorTicketSplit, AppleNotarizationVerifierErrorTicketSplitOverrides,
    SecurityFrameworkFailureReason, build_apple_notarization_verifier_error,
    build_apple_notarization_verifier_error_params,
    build_apple_notarization_verifier_error_ticket_split,
};

fn sample_release_version(patch: u32) -> ArtifactReleaseVersion {
    ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
        major: 1,
        minor: 4,
        patch,
        build_sequence: 10,
    })
    .unwrap_or_else(|err| panic!("nonzero sample release version must build: {err}"))
}

// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-DETAIL-INTEGRITY-PLATFORM-LIFECYCLE-TRUST, BRANCH-DETAIL-BOUNDARY-CONTRACT-WITH-SOURCE, BRANCH-DETAIL-SECURITY-FRAMEWORK-BOUNDARY
// Contract: Every AppleNotarizationFailureDetail variant maps to its owning category, disposition, recovery action, and inner_source presence.
// Arrange: all 28 variants of AppleNotarizationFailureDetail partitioned by owning category.
// Act: evaluate category(), pre_effect_disposition(), disposition(), recovery_action(), and inner_source().is_some() on every variant.
// Assert: local variants report ValueRefusal and inner_source() == None, boundary-contract variants report BoundaryContract/ValueRefusal and inner_source() == Some, and SecurityFrameworkBoundary reports HostSecurityFramework/PreEffectFailure and inner_source() == None.
#[test]
fn failure_detail_classifies_all_variants_and_inner_sources() {
    // Arrange
    let integrity_details = [
        AppleNotarizationFailureDetail::ArtifactSha512DigestMismatch,
        AppleNotarizationFailureDetail::ArtifactByteLengthExceedsCeiling {
            max_bytes: 1_024,
            actual_bytes: 2_048,
        },
        AppleNotarizationFailureDetail::SignatureBundleExceedsCeiling {
            max_bytes: 512,
            actual_bytes: 1_024,
        },
        AppleNotarizationFailureDetail::NotarizationTicketExceedsCeiling {
            max_bytes: 512,
            actual_bytes: 768,
        },
        AppleNotarizationFailureDetail::MalformedAppleNotarizedTicket,
        AppleNotarizationFailureDetail::MalformedStapledNotarizationReceipt,
        AppleNotarizationFailureDetail::ProvenanceBundleDigestMismatch,
    ];
    let platform_details = [
        AppleNotarizationFailureDetail::UnsupportedTargetOs {
            target_os: ArtifactTargetOs::Linux,
        },
        AppleNotarizationFailureDetail::UnsupportedTargetArchitecture {
            target_arch: ArtifactTargetArchitecture::X86_64,
        },
        AppleNotarizationFailureDetail::ArtifactRoleMismatch {
            expected_role: NativeArtifactRole::StandaloneExecutable,
            actual_role: NativeArtifactRole::SystemInstaller,
        },
        AppleNotarizationFailureDetail::UpdateChannelMismatch {
            expected_channel: ArtifactUpdateChannel::Stable,
            actual_channel: ArtifactUpdateChannel::Rehearsal,
        },
        AppleNotarizationFailureDetail::ReleaseVersionDowngradeRefused {
            installed_floor: sample_release_version(5),
            candidate_version: sample_release_version(4),
            policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
        },
        AppleNotarizationFailureDetail::CompatibilitySuiteDigestMismatch,
    ];
    let lifecycle_details = [
        AppleNotarizationFailureDetail::UntrustedSignerKey,
        AppleNotarizationFailureDetail::SignerKeyRevoked,
        AppleNotarizationFailureDetail::SignerTimestampRejected {
            decision: SignerTimestampDecision::ExceedsKeyRetirement,
        },
        AppleNotarizationFailureDetail::SignerCommitmentMismatch,
        AppleNotarizationFailureDetail::RotationAnchorPolicyUnsatisfied {
            required_policy: RotationAnchorRequirement::RequireRotationGuardedMlDsa87,
        },
    ];
    let trust_details = [
        AppleNotarizationFailureDetail::UnexpectedSignedBundleForm {
            actual_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
        },
        AppleNotarizationFailureDetail::UnexpectedProvenanceForm {
            actual_form: ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
        },
        AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
        AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
        AppleNotarizationFailureDetail::SingleUseTicketPolicyUnsatisfied {
            required_policy: SingleUseTicketRequirement::RequireVerificationSecret,
        },
    ];
    let boundary_details = [
        AppleNotarizationFailureDetail::DeclarationBoundary(
            ArtifactVerifierDeclarationError::EmptyProductEncoding,
        ),
        AppleNotarizationFailureDetail::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroCorrelationId,
        ),
        AppleNotarizationFailureDetail::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        AppleNotarizationFailureDetail::SingleUseWrapper(
            SingleUseWrapperError::DigestContextExceedsMaximum {
                actual_byte_length: 99_999,
                max_byte_length: 65_536,
            },
        ),
    ];
    let host_detail = AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
        reason: SecurityFrameworkFailureReason::CodeSignatureApiRejected,
        os_status: Some(-67_062),
    };

    // Act
    let local_results: Vec<_> = [
        (
            integrity_details.as_slice(),
            AppleNotarizationFailureCategory::ArtifactIntegrity,
        ),
        (
            platform_details.as_slice(),
            AppleNotarizationFailureCategory::PlatformCompatibility,
        ),
        (
            lifecycle_details.as_slice(),
            AppleNotarizationFailureCategory::SignerLifecycle,
        ),
        (
            trust_details.as_slice(),
            AppleNotarizationFailureCategory::NotarizationTrust,
        ),
    ]
    .into_iter()
    .flat_map(|(group, expected_category)| {
        group.iter().map(move |detail| {
            (
                expected_category,
                detail.category(),
                detail.pre_effect_disposition(),
                detail.disposition(),
                detail.recovery_action(),
                detail.inner_source().is_some(),
            )
        })
    })
    .collect();
    let boundary_results: Vec<_> = boundary_details
        .iter()
        .map(|detail| {
            (
                detail.category(),
                detail.pre_effect_disposition(),
                detail.disposition(),
                detail.recovery_action(),
                detail.inner_source().is_some(),
            )
        })
        .collect();
    let host_result = (
        host_detail.category(),
        host_detail.pre_effect_disposition(),
        host_detail.disposition(),
        host_detail.recovery_action(),
        host_detail.inner_source().is_some(),
    );

    // Assert
    for (expected_category, cat, pre, disp, action, has_source) in local_results {
        assert_eq!(cat, expected_category);
        assert_eq!(pre, PreEffectArtifactVerifierDisposition::ValueRefusal);
        assert_eq!(disp, ArtifactVerifierDisposition::ValueRefusal);
        assert_eq!(
            action,
            ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
        );
        assert!(!has_source);
    }
    for (cat, pre, disp, action, has_source) in boundary_results {
        assert_eq!(cat, AppleNotarizationFailureCategory::BoundaryContract);
        assert_eq!(pre, PreEffectArtifactVerifierDisposition::ValueRefusal);
        assert_eq!(disp, ArtifactVerifierDisposition::ValueRefusal);
        assert_eq!(
            action,
            ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
        );
        assert!(has_source);
    }
    assert_eq!(
        host_result,
        (
            AppleNotarizationFailureCategory::HostSecurityFramework,
            PreEffectArtifactVerifierDisposition::PreEffectFailure,
            ArtifactVerifierDisposition::PreEffectFailure,
            ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry,
            false,
        )
    );
}

// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-ERROR-CONSTRUCT-WITH-TICKET, BRANCH-ERROR-CONSTRUCT-WITHOUT-TICKET
// Contract: from_detail and without_ticket seal detail and optional ticket into private fields and expose consistent verifier, target_os, detail, category, disposition, recovery_action, and ticket form accessors.
// Arrange: one secret-backed SingleUseWrapper with SecurityFrameworkBoundary detail and one ticket-free SignerKeyRevoked detail.
// Act: construct via from_detail (with Some and None) and without_ticket, then read all non-consuming accessors.
// Assert: all accessors match the static Apple Notarization constants, detail classification, and ticket presence/form.
#[test]
fn construct_with_and_without_ticket_exposes_accessors() {
    // Arrange
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 24,
    };
    let expected_ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x3C; 24]),
    });
    let ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected_ticket_form),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let host_detail = AppleNotarizationFailureDetail::SecurityFrameworkBoundary {
        reason: SecurityFrameworkFailureReason::VerificationDeadlineExceeded,
        os_status: None,
    };

    // Act
    let with_ticket =
        AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
            detail: host_detail.clone(),
            unconsumed_single_use_ticket: Some(ticket),
        });
    let from_detail_none =
        AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
            detail: AppleNotarizationFailureDetail::SignerKeyRevoked,
            unconsumed_single_use_ticket: None,
        });
    let without_ticket = AppleNotarizationVerifierError::without_ticket(
        AppleNotarizationFailureDetail::SignerKeyRevoked,
    );

    // Assert
    assert_eq!(
        with_ticket.verifier(),
        APPLE_NOTARIZATION_VERIFIER_IDENTIFIER
    );
    assert_eq!(with_ticket.target_os(), APPLE_NOTARIZATION_TARGET_OS);
    assert_eq!(with_ticket.detail(), &host_detail);
    assert_eq!(
        with_ticket.category(),
        AppleNotarizationFailureCategory::HostSecurityFramework
    );
    assert_eq!(
        with_ticket.pre_effect_disposition(),
        PreEffectArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        with_ticket.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        with_ticket.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert!(with_ticket.unconsumed_single_use_ticket().is_some());
    assert_eq!(
        with_ticket.unconsumed_single_use_ticket_form(),
        Some(expected_ticket_form)
    );

    assert_eq!(from_detail_none, without_ticket);
    assert_eq!(
        without_ticket.verifier(),
        APPLE_NOTARIZATION_VERIFIER_IDENTIFIER
    );
    assert_eq!(without_ticket.target_os(), APPLE_NOTARIZATION_TARGET_OS);
    assert_eq!(
        without_ticket.detail(),
        &AppleNotarizationFailureDetail::SignerKeyRevoked
    );
    assert_eq!(
        without_ticket.category(),
        AppleNotarizationFailureCategory::SignerLifecycle
    );
    assert!(without_ticket.unconsumed_single_use_ticket().is_none());
    assert_eq!(without_ticket.unconsumed_single_use_ticket_form(), None);
}

// Covers: XA-04, S30@v2, BRANCH-EXTRACT-TICKET-PRESENT, BRANCH-EXTRACT-TICKET-ABSENT
// Contract: into_unconsumed_single_use_ticket and split_unconsumed_single_use_ticket move any ticket out by value while preserving detail on error_without_ticket, and return None cleanly when absent.
// Arrange: two errors with identical public presence tickets and two errors with no ticket.
// Act: extract via into_unconsumed_single_use_ticket and split_unconsumed_single_use_ticket across present and absent cases.
// Assert: present cases recover the exact ticket and leave error_without_ticket intact; absent cases return None.
#[test]
fn extract_and_split_unconsumed_single_use_ticket() {
    // Arrange
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let make_ticket = || {
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Public(vec![0x7E; 16])),
        })
    };
    let present_for_into =
        build_apple_notarization_verifier_error(AppleNotarizationVerifierErrorOverrides {
            detail: Some(AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid),
            unconsumed_single_use_ticket: Some(Some(make_ticket())),
        });
    let present_for_split =
        build_apple_notarization_verifier_error(AppleNotarizationVerifierErrorOverrides {
            detail: Some(AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid),
            unconsumed_single_use_ticket: Some(Some(make_ticket())),
        });
    let absent_for_into = AppleNotarizationVerifierError::without_ticket(
        AppleNotarizationFailureDetail::UntrustedSignerKey,
    );
    let absent_for_split = AppleNotarizationVerifierError::without_ticket(
        AppleNotarizationFailureDetail::UntrustedSignerKey,
    );

    // Act
    let recovered_into = present_for_into.into_unconsumed_single_use_ticket();
    let split_present = present_for_split.split_unconsumed_single_use_ticket();
    let absent_into = absent_for_into.into_unconsumed_single_use_ticket();
    let split_absent = absent_for_split.split_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(recovered_into, Some(make_ticket()));
    assert_eq!(
        split_present,
        AppleNotarizationVerifierErrorTicketSplit {
            error_without_ticket: AppleNotarizationVerifierError::without_ticket(
                AppleNotarizationFailureDetail::StapledNotarizationTicketInvalid,
            ),
            unconsumed_single_use_ticket: Some(make_ticket()),
        }
    );
    assert_eq!(absent_into, None);
    assert_eq!(
        split_absent,
        AppleNotarizationVerifierErrorTicketSplit {
            error_without_ticket: AppleNotarizationVerifierError::without_ticket(
                AppleNotarizationFailureDetail::UntrustedSignerKey,
            ),
            unconsumed_single_use_ticket: None,
        }
    );
}

// Covers: XA-04, S30@v2, BRANCH-ERROR-EQUALITY-DETAIL-AND-TICKET
// Contract: AppleNotarizationVerifierError and AppleNotarizationVerifierErrorTicketSplit compare detail by value and compare tickets via SingleUseWrapper constant-time form-and-content equality under test builds.
// Arrange: errors differing by detail, by ticket bytes under identical form descriptors, and by ticket presence, plus default mock builders.
// Act: evaluate PartialEq across equal and unequal pairs and construct default values via mock builders.
// Assert: identical detail + identical ticket bytes compare equal; different detail, different ticket bytes, or present-vs-absent compare unequal.
#[test]
fn error_equality_compares_detail_and_ticket_content() {
    // Arrange
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let make_secret_ticket = |fill: u8| {
        let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: Some(vec![fill; 16]),
        });
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(ticket_form),
            material: Some(SingleUseMaterial::Secret(secret)),
        })
    };
    let left = AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
        detail: AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
        unconsumed_single_use_ticket: Some(make_secret_ticket(0x11)),
    });
    let right_same =
        AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
            detail: AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
            unconsumed_single_use_ticket: Some(make_secret_ticket(0x11)),
        });
    let right_diff_bytes =
        AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
            detail: AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
            unconsumed_single_use_ticket: Some(make_secret_ticket(0x22)),
        });
    let right_diff_detail =
        AppleNotarizationVerifierError::from_detail(AppleNotarizationVerifierErrorParams {
            detail: AppleNotarizationFailureDetail::SignerCommitmentMismatch,
            unconsumed_single_use_ticket: Some(make_secret_ticket(0x11)),
        });
    let right_no_ticket = AppleNotarizationVerifierError::without_ticket(
        AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid,
    );

    // Act
    let default_params = build_apple_notarization_verifier_error_params(
        AppleNotarizationVerifierErrorParamsOverrides::default(),
    );
    let default_split = build_apple_notarization_verifier_error_ticket_split(
        AppleNotarizationVerifierErrorTicketSplitOverrides::default(),
    );

    // Assert
    assert_eq!(left, right_same);
    assert_ne!(left, right_diff_bytes);
    assert_ne!(left, right_diff_detail);
    assert_ne!(left, right_no_ticket);
    assert_eq!(
        default_params.detail,
        AppleNotarizationFailureDetail::DeveloperIdSignatureInvalid
    );
    assert!(default_params.unconsumed_single_use_ticket.is_some());
    assert_eq!(default_split.error_without_ticket, right_no_ticket);
    assert!(default_split.unconsumed_single_use_ticket.is_some());
}
