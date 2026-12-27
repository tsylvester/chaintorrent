//! Unit tests covering closed defect identifiers, `SigstoreVerifierErrorKind` disposition mapping, constructors, inspection, ticket recovery, and `ArtifactVerifierError` lifting for [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierDeclarationError, NativeArtifactRole,
    SignerTimestampDecision, SigningKeyLifecycleState, build_artifact_release_version,
};
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
    PreEffectArtifactVerifierDisposition,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitErrorOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_public_single_use_wrapper, build_single_use_commit_error,
    build_single_use_wrapper,
};

use crate::declaration::SIGSTORE_VERIFIER_IDENTIFIER;

use super::{
    CosignBundleDefect, RekorAttestationDefect, SigstoreVerifierError, SigstoreVerifierErrorKind,
    SigstoreVerifierErrorParamsOverrides, SigstoreVerifierErrorTicketSplit,
    SigstoreVerifierErrorTicketSplitOverrides, build_sigstore_verifier_error,
    build_sigstore_verifier_error_params, build_sigstore_verifier_error_ticket_split,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-04@v2, S30@v2, BRANCH-CLOSED-SET-ORDER, BRANCH-DEFECT-SPELLING-AND-WIRE-CODE
/// Contract: CosignBundleDefect::ALL and RekorAttestationDefect::ALL match BTreeSet order, have strictly ascending nonzero wire codes 1..=5, and map every variant to its canonical snake-case spelling.
/// Arrange: CosignBundleDefect::ALL and RekorAttestationDefect::ALL.
/// Act: collect both ALL arrays into BTreeSet, read wire_code() and name() across every variant, and verify Send + Sync + 'static bounds.
/// Assert: BTreeSet order matches ALL, wire codes equal [1, 2, 3, 4, 5], and spellings match the declared canonical names.
#[test]
fn defect_closed_sets_preserve_canonical_order_spellings_and_wire_codes() {
    // Arrange
    assert_send_sync_static::<SigstoreVerifierErrorKind>();
    assert_send_sync_static::<SigstoreVerifierError>();
    let cosign_all = CosignBundleDefect::ALL;
    let rekor_all = RekorAttestationDefect::ALL;

    // Act
    let cosign_ordered: Vec<CosignBundleDefect> = cosign_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let rekor_ordered: Vec<RekorAttestationDefect> = rekor_all
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let cosign_codes: Vec<u8> = cosign_all
        .into_iter()
        .map(CosignBundleDefect::wire_code)
        .collect();
    let rekor_codes: Vec<u8> = rekor_all
        .into_iter()
        .map(RekorAttestationDefect::wire_code)
        .collect();
    let cosign_names: Vec<&'static str> = cosign_all
        .into_iter()
        .map(CosignBundleDefect::name)
        .collect();
    let rekor_names: Vec<&'static str> = rekor_all
        .into_iter()
        .map(RekorAttestationDefect::name)
        .collect();

    // Assert
    assert_eq!(cosign_ordered, cosign_all);
    assert_eq!(rekor_ordered, rekor_all);
    assert_eq!(cosign_codes, vec![1, 2, 3, 4, 5]);
    assert_eq!(rekor_codes, vec![1, 2, 3, 4, 5]);
    assert_eq!(
        cosign_names,
        vec![
            "empty_payload",
            "invalid_json_structure",
            "missing_signature_field",
            "unsupported_media_type",
            "invalid_certificate_chain",
        ]
    );
    assert_eq!(
        rekor_names,
        vec![
            "empty_log_proof",
            "malformed_checkpoint",
            "invalid_inclusion_path",
            "checkpoint_signature_mismatch",
            "log_index_mismatch",
        ]
    );
} // defect_closed_sets_preserve_canonical_order_spellings_and_wire_codes

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2, BRANCH-KIND-DISPOSITION-VALUE-REFUSAL
/// Contract: every SI-04@v2, IC-02, XA-08@v2, SingleUseTicketPolicyRefused, and PortDeclarationRefusal variant maps to PreEffectArtifactVerifierDisposition::ValueRefusal.
/// Arrange: all 19 ValueRefusal variants of SigstoreVerifierErrorKind.
/// Act: evaluate pre_effect_disposition() on every variant.
/// Assert: every variant returns PreEffectArtifactVerifierDisposition::ValueRefusal.
#[test]
fn value_refusal_kinds_map_to_value_refusal_disposition() {
    // Arrange
    let installed_floor =
        build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(2),
            minor: Some(0),
            patch: Some(0),
            build_sequence: Some(10),
        });
    let candidate_version =
        build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(1),
            minor: Some(9),
            patch: Some(0),
            build_sequence: Some(5),
        });
    let kinds = vec![
        SigstoreVerifierErrorKind::ArtifactSizeCeilingExceeded {
            actual_bytes: 900,
            max_bytes: 512,
        },
        SigstoreVerifierErrorKind::BundleSizeCeilingExceeded {
            actual_bytes: 20_000,
            max_bytes: 16_384,
        },
        SigstoreVerifierErrorKind::ProvenanceSizeCeilingExceeded {
            actual_bytes: 20_000,
            max_bytes: 16_384,
        },
        SigstoreVerifierErrorKind::ArtifactDigestMismatch,
        SigstoreVerifierErrorKind::BundleDigestMismatch,
        SigstoreVerifierErrorKind::CompatibilitySuiteDigestMismatch,
        SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::InvalidJsonStructure,
        },
        SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::InvalidInclusionPath,
        },
        SigstoreVerifierErrorKind::CosignSignatureVerificationFailed,
        SigstoreVerifierErrorKind::UnsupportedTargetOs {
            target_os: ArtifactTargetOs::Windows,
        },
        SigstoreVerifierErrorKind::TargetArchitectureMismatch {
            expected_arch: ArtifactTargetArchitecture::X86_64,
            actual_arch: ArtifactTargetArchitecture::Aarch64,
        },
        SigstoreVerifierErrorKind::ArtifactRoleMismatch {
            expected_role: NativeArtifactRole::StandaloneExecutable,
            actual_role: NativeArtifactRole::SystemInstaller,
        },
        SigstoreVerifierErrorKind::UpdateChannelMismatch {
            expected_channel: ArtifactUpdateChannel::Stable,
            actual_channel: ArtifactUpdateChannel::Rehearsal,
        },
        SigstoreVerifierErrorKind::ReleaseVersionDowngradeRefused {
            installed_floor,
            candidate_version,
        },
        SigstoreVerifierErrorKind::UntrustedSignerCommitment,
        SigstoreVerifierErrorKind::SignerLifecycleRefused {
            lifecycle_state: SigningKeyLifecycleState::Revoked,
            timestamp_decision: SignerTimestampDecision::SignerRevoked,
        },
        SigstoreVerifierErrorKind::RotationAnchorPolicyRefused,
        SigstoreVerifierErrorKind::SingleUseTicketPolicyRefused {
            received_form: None,
        },
        SigstoreVerifierErrorKind::PortDeclarationRefusal(
            ArtifactVerifierDeclarationError::ZeroArtifactDigest,
        ),
    ];

    // Act
    let dispositions: Vec<PreEffectArtifactVerifierDisposition> = kinds
        .iter()
        .map(SigstoreVerifierErrorKind::pre_effect_disposition)
        .collect();

    // Assert
    assert_eq!(dispositions.len(), 19);
    assert!(
        dispositions
            .into_iter()
            .all(|d| d == PreEffectArtifactVerifierDisposition::ValueRefusal)
    );
} // value_refusal_kinds_map_to_value_refusal_disposition

/// Covers: XA-04, S30@v2, BRANCH-KIND-DISPOSITION-PRE-EFFECT-FAILURE
/// Contract: PlanBoundsExceeded, VerificationDeadlineExceeded, SingleUseWrapperFailure, IdempotencyPrimitiveFailure, and SecretWrapperFailure map to PreEffectArtifactVerifierDisposition::PreEffectFailure.
/// Arrange: all 5 PreEffectFailure variants of SigstoreVerifierErrorKind.
/// Act: evaluate pre_effect_disposition() on every variant.
/// Assert: every variant returns PreEffectArtifactVerifierDisposition::PreEffectFailure.
#[test]
fn pre_effect_failure_kinds_map_to_pre_effect_failure_disposition() {
    // Arrange
    let kinds = [
        SigstoreVerifierErrorKind::PlanBoundsExceeded,
        SigstoreVerifierErrorKind::VerificationDeadlineExceeded {
            deadline_millis: 5_000,
        },
        SigstoreVerifierErrorKind::SingleUseWrapperFailure(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        ),
        SigstoreVerifierErrorKind::IdempotencyPrimitiveFailure(
            IdempotencyPrimitiveError::ZeroCorrelationId,
        ),
        SigstoreVerifierErrorKind::SecretWrapperFailure(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::VerificationSecret,
            },
        ),
    ];

    // Act
    let dispositions: Vec<PreEffectArtifactVerifierDisposition> = kinds
        .iter()
        .map(SigstoreVerifierErrorKind::pre_effect_disposition)
        .collect();

    // Assert
    assert_eq!(
        dispositions,
        vec![PreEffectArtifactVerifierDisposition::PreEffectFailure; 5]
    );
} // pre_effect_failure_kinds_map_to_pre_effect_failure_disposition

/// Covers: SI-04@v2, XA-04, S30@v2, BRANCH-FROM-KIND-CONSTRUCT, BRANCH-INSPECT-VALUE-REFUSAL
/// Contract: from_kind seals a ValueRefusal kind and optional ticket; inspection returns SIGSTORE_VERIFIER_IDENTIFIER, ValueRefusal, FetchAuthenticCompatibleArtifact, and the ticket's form descriptor.
/// Arrange: SigstoreVerifierErrorParams with ArtifactDigestMismatch and a VerificationSecret SingleUseWrapper.
/// Act: construct via from_kind and inspect verifier, kind, pre_effect_disposition, disposition, recovery_action, unconsumed_single_use_ticket, and unconsumed_single_use_ticket_form.
/// Assert: every accessor returns the exact expected value-refusal classification and ticket form descriptor.
#[test]
fn from_kind_and_inspection_expose_value_refusal_metadata_and_ticket() {
    // Arrange
    let expected_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    let ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(expected_form),
        material: None,
    });
    let params = build_sigstore_verifier_error_params(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::ArtifactDigestMismatch),
        unconsumed_single_use_ticket: Some(Some(ticket)),
    });

    // Act
    let error = SigstoreVerifierError::from_kind(params);
    let verifier = error.verifier();
    let kind = error.kind().clone();
    let pre_effect = error.pre_effect_disposition();
    let disposition = error.disposition();
    let recovery = error.recovery_action();
    let has_ticket = error.unconsumed_single_use_ticket().is_some();
    let ticket_form = error.unconsumed_single_use_ticket_form();

    // Assert
    assert_eq!(verifier, SIGSTORE_VERIFIER_IDENTIFIER);
    assert_eq!(kind, SigstoreVerifierErrorKind::ArtifactDigestMismatch);
    assert_eq!(
        pre_effect,
        PreEffectArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(disposition, ArtifactVerifierDisposition::ValueRefusal);
    assert_eq!(
        recovery,
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    );
    assert!(has_ticket);
    assert_eq!(ticket_form, Some(expected_form));
} // from_kind_and_inspection_expose_value_refusal_metadata_and_ticket

/// Covers: XA-04, S30@v2, BRANCH-FROM-SINGLE-USE-COMMIT-ERROR, BRANCH-INSPECT-PRE-EFFECT-FAILURE
/// Contract: from_single_use_commit_error wraps error.reason in SingleUseWrapperFailure, moves error.into_unconsumed() into Some(ticket), and classifies as PreEffectFailure / VerifyConfigurationAndRetry.
/// Arrange: a SingleUseCommitError carrying a PublicUnscoped PresenceConfirmationNonce ticket and HolderAssistedGrantRefusedForScope.
/// Act: construct via from_single_use_commit_error and inspect kind, dispositions, recovery_action, and ticket form.
/// Assert: whole-error equality matches the expected SigstoreVerifierError and all PreEffectFailure accessors match.
#[test]
fn from_single_use_commit_error_preserves_reason_and_unconsumed_ticket() {
    // Arrange
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let commit_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(vec![0x7E; 16])),
        });
    let expected_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(vec![0x7E; 16])),
        });
    let commit_error = build_single_use_commit_error(SingleUseCommitErrorOverrides {
        reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        }),
        unconsumed: Some(commit_ticket),
    });
    let expected = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::SingleUseWrapperFailure(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        )),
        unconsumed_single_use_ticket: Some(Some(expected_ticket)),
    });

    // Act
    let actual = SigstoreVerifierError::from_single_use_commit_error(commit_error);
    let verifier = actual.verifier();
    let pre_effect = actual.pre_effect_disposition();
    let disposition = actual.disposition();
    let recovery = actual.recovery_action();
    let ticket_form = actual.unconsumed_single_use_ticket_form();

    // Assert
    assert_eq!(actual, expected);
    assert_eq!(verifier, SIGSTORE_VERIFIER_IDENTIFIER);
    assert_eq!(
        pre_effect,
        PreEffectArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(disposition, ArtifactVerifierDisposition::PreEffectFailure);
    assert_eq!(
        recovery,
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_eq!(ticket_form, Some(public_form));
} // from_single_use_commit_error_preserves_reason_and_unconsumed_ticket

/// Covers: XA-04, S30@v2, BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT, BRANCH-EXTRACT-UNCONSUMED-TICKET-ABSENT
/// Contract: into_unconsumed_single_use_ticket and split_unconsumed_single_use_ticket move out Some(ticket) intact or return None cleanly when absent.
/// Arrange: one error carrying a built SingleUseWrapper and one error carrying None, plus matching expected split values.
/// Act: extract tickets via split_unconsumed_single_use_ticket and into_unconsumed_single_use_ticket on both present and absent cases.
/// Assert: split results equal expected SigstoreVerifierErrorTicketSplit and into_unconsumed_single_use_ticket returns Some(ticket) or None.
#[test]
fn ticket_extraction_handles_present_and_absent_tickets_by_move() {
    // Arrange
    let ticket_a = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let ticket_b = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_ticket =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_split_present =
        build_sigstore_verifier_error_ticket_split(SigstoreVerifierErrorTicketSplitOverrides {
            error_without_ticket: Some(build_sigstore_verifier_error(
                SigstoreVerifierErrorParamsOverrides {
                    kind: Some(SigstoreVerifierErrorKind::UntrustedSignerCommitment),
                    unconsumed_single_use_ticket: Some(None),
                },
            )),
            unconsumed_single_use_ticket: Some(Some(expected_ticket)),
        });
    let expected_split_absent = SigstoreVerifierErrorTicketSplit {
        error_without_ticket: build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
            kind: Some(SigstoreVerifierErrorKind::PlanBoundsExceeded),
            unconsumed_single_use_ticket: Some(None),
        }),
        unconsumed_single_use_ticket: None,
    };
    let with_ticket_for_split =
        build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
            kind: Some(SigstoreVerifierErrorKind::UntrustedSignerCommitment),
            unconsumed_single_use_ticket: Some(Some(ticket_a)),
        });
    let with_ticket_for_into =
        build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
            kind: Some(SigstoreVerifierErrorKind::UntrustedSignerCommitment),
            unconsumed_single_use_ticket: Some(Some(ticket_b)),
        });
    let without_ticket_for_split =
        build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
            kind: Some(SigstoreVerifierErrorKind::PlanBoundsExceeded),
            unconsumed_single_use_ticket: Some(None),
        });
    let without_ticket_for_into =
        build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
            kind: Some(SigstoreVerifierErrorKind::PlanBoundsExceeded),
            unconsumed_single_use_ticket: Some(None),
        });

    // Act
    let split_present = with_ticket_for_split.split_unconsumed_single_use_ticket();
    let moved_present = with_ticket_for_into.into_unconsumed_single_use_ticket();
    let split_absent = without_ticket_for_split.split_unconsumed_single_use_ticket();
    let moved_absent = without_ticket_for_into.into_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(split_present, expected_split_present);
    assert_eq!(
        moved_present,
        Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default()
        ))
    );
    assert_eq!(split_absent, expected_split_absent);
    assert_eq!(moved_absent, None);
} // ticket_extraction_handles_present_and_absent_tickets_by_move

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-LIFT-VALUE-REFUSAL-WITH-OR-WITHOUT-TICKET
/// Contract: into_artifact_verifier_error and From lift ValueRefusal errors into ArtifactVerifierError preserving opaque member-source downcasting and moved ticket recovery.
/// Arrange: a ValueRefusal SigstoreVerifierError with a SingleUseWrapper and one without a ticket.
/// Act: lift both via into_artifact_verifier_error and From::from, downcast member source, and extract tickets.
/// Assert: both lift with ValueRefusal, SIGSTORE_VERIFIER_IDENTIFIER, FetchAuthenticCompatibleArtifact, exact downcast &SigstoreVerifierError, and exact moved Option<SingleUseWrapper>.
#[test]
fn lift_value_refusal_preserves_downcast_and_ticket_recovery() {
    // Arrange
    let ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_ticket =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_inner_with = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::RotationAnchorPolicyRefused),
        unconsumed_single_use_ticket: Some(None),
    });
    let expected_inner_without =
        build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
            kind: Some(SigstoreVerifierErrorKind::BundleDigestMismatch),
            unconsumed_single_use_ticket: Some(None),
        });
    let with_ticket = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::RotationAnchorPolicyRefused),
        unconsumed_single_use_ticket: Some(Some(ticket)),
    });
    let without_ticket = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::BundleDigestMismatch),
        unconsumed_single_use_ticket: Some(None),
    });

    // Act
    let lifted_with: ArtifactVerifierError = with_ticket.into();
    let split_with = lifted_with.split_unconsumed_single_use_ticket();
    let downcast_with = split_with
        .error_without_ticket
        .downcast_member_source_ref::<SigstoreVerifierError>();
    let wrong_downcast = split_with
        .error_without_ticket
        .downcast_member_source_ref::<SecretWrapperError>();

    let lifted_without = without_ticket.into_artifact_verifier_error();
    let split_without = lifted_without.split_unconsumed_single_use_ticket();
    let downcast_without = split_without
        .error_without_ticket
        .downcast_member_source_ref::<SigstoreVerifierError>();

    // Assert
    assert_eq!(
        split_with.error_without_ticket.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        split_with.error_without_ticket.verifier(),
        Some(SIGSTORE_VERIFIER_IDENTIFIER)
    );
    assert_eq!(
        split_with.error_without_ticket.recovery_action(),
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    );
    assert_eq!(downcast_with, Some(&expected_inner_with));
    assert_eq!(wrong_downcast, None);
    assert_eq!(
        split_with.unconsumed_single_use_ticket,
        Some(expected_ticket)
    );

    assert_eq!(
        split_without.error_without_ticket.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(downcast_without, Some(&expected_inner_without));
    assert_eq!(split_without.unconsumed_single_use_ticket, None);
} // lift_value_refusal_preserves_downcast_and_ticket_recovery

/// Covers: XA-04, S30@v2, BRANCH-LIFT-PRE-EFFECT-FAILURE-WITH-OR-WITHOUT-TICKET
/// Contract: into_artifact_verifier_error and From lift PreEffectFailure errors into ArtifactVerifierError preserving VerifyConfigurationAndRetry, downcast, and moved ticket recovery.
/// Arrange: a PreEffectFailure SigstoreVerifierError with a ticket and one without a ticket.
/// Act: lift both into ArtifactVerifierError, split out tickets, and downcast member sources.
/// Assert: both lift with PreEffectFailure, SIGSTORE_VERIFIER_IDENTIFIER, VerifyConfigurationAndRetry, exact downcast &SigstoreVerifierError, and exact moved Option<SingleUseWrapper>.
#[test]
fn lift_pre_effect_failure_preserves_downcast_and_ticket_recovery() {
    // Arrange
    let ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_inner_with = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::VerificationDeadlineExceeded {
            deadline_millis: 2_500,
        }),
        unconsumed_single_use_ticket: Some(None),
    });
    let expected_inner_without =
        build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
            kind: Some(SigstoreVerifierErrorKind::PlanBoundsExceeded),
            unconsumed_single_use_ticket: Some(None),
        });
    let with_ticket = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::VerificationDeadlineExceeded {
            deadline_millis: 2_500,
        }),
        unconsumed_single_use_ticket: Some(Some(ticket)),
    });
    let without_ticket = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::PlanBoundsExceeded),
        unconsumed_single_use_ticket: Some(None),
    });

    // Act
    let lifted_with = with_ticket.into_artifact_verifier_error();
    let split_with = lifted_with.split_unconsumed_single_use_ticket();
    let downcast_with = split_with
        .error_without_ticket
        .downcast_member_source_ref::<SigstoreVerifierError>();

    let lifted_without: ArtifactVerifierError = without_ticket.into();
    let split_without = lifted_without.split_unconsumed_single_use_ticket();
    let downcast_without = split_without
        .error_without_ticket
        .downcast_member_source_ref::<SigstoreVerifierError>();

    // Assert
    assert_eq!(
        split_with.error_without_ticket.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        split_with.error_without_ticket.verifier(),
        Some(SIGSTORE_VERIFIER_IDENTIFIER)
    );
    assert_eq!(
        split_with.error_without_ticket.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_eq!(downcast_with, Some(&expected_inner_with));
    assert_eq!(
        split_with.unconsumed_single_use_ticket,
        Some(expected_ticket)
    );

    assert_eq!(
        split_without.error_without_ticket.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        split_without.error_without_ticket.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_eq!(downcast_without, Some(&expected_inner_without));
    assert_eq!(split_without.unconsumed_single_use_ticket, None);
} // lift_pre_effect_failure_preserves_downcast_and_ticket_recovery
