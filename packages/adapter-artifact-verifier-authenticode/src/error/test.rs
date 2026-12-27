//! Unit tests for closed diagnostic detail enums, failure classification, construction/inspection, single-use ticket recovery, and port-error lifting in [`super`].

use std::collections::BTreeSet;

use artifact_verifier_port::declaration::{
    ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture,
    ArtifactTargetOs, ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation,
    ArtifactVerifierDeclarationError, ArtifactVerifierIdentifier, ArtifactVerifierInputSlot,
    DowngradeComparisonPolicy, NativeArtifactRole, SignerTimestampDecision,
    SigningKeyLifecycleState,
};
use artifact_verifier_port::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierRecoveryAction,
    PreEffectArtifactVerifierDisposition, SampleArtifactVerifierMemberError,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::AuthenticodeDeclarationPolicyViolation;

use super::{
    AuthenticodeCryptoDetail, AuthenticodeTimestampDetail, AuthenticodeTrustDetail,
    AuthenticodeVerifierError, AuthenticodeVerifierErrorParams,
    AuthenticodeVerifierErrorParamsOverrides, AuthenticodeVerifierErrorTicketSplit,
    AuthenticodeVerifierFailure, build_authenticode_verifier_error,
    build_authenticode_verifier_error_params,
};

fn build_secret_ticket(sentinel: &[u8]) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: sentinel.len(),
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(sentinel.to_vec()),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

fn build_public_ticket(bytes: &[u8]) -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: bytes.len(),
        }),
        material: Some(SingleUseMaterial::Public(bytes.to_vec())),
    })
}

fn sample_version(
    major: u32,
    minor: u32,
    patch: u32,
    build_sequence: u64,
) -> ArtifactReleaseVersion {
    ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
        major,
        minor,
        patch,
        build_sequence,
    })
    .unwrap_or_else(|err| panic!("valid non-zero release version: {err}"))
}

fn all_value_refusal_failures() -> Vec<AuthenticodeVerifierFailure> {
    vec![
        AuthenticodeVerifierFailure::DeclarationPolicyViolation(
            AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows {
                target_os: ArtifactTargetOs::Linux,
            },
        ),
        AuthenticodeVerifierFailure::DeclarationReceiptInvalid(
            ArtifactVerifierDeclarationError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroFencingToken,
            ),
        ),
        AuthenticodeVerifierFailure::SingleUseTicketRefused(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            },
        ),
        AuthenticodeVerifierFailure::TargetPlatformMismatch {
            expected_os: ArtifactTargetOs::Windows,
            actual_os: ArtifactTargetOs::Linux,
            expected_arch: ArtifactTargetArchitecture::X86_64,
            actual_arch: ArtifactTargetArchitecture::Aarch64,
        },
        AuthenticodeVerifierFailure::ArtifactRoleOrChannelMismatch {
            expected_role: NativeArtifactRole::StandaloneExecutable,
            actual_role: NativeArtifactRole::SystemInstaller,
            expected_channel: ArtifactUpdateChannel::Stable,
            actual_channel: ArtifactUpdateChannel::Candidate,
        },
        AuthenticodeVerifierFailure::DowngradeRefused {
            candidate_version: sample_version(1, 0, 0, 1),
            floor_version: sample_version(1, 2, 0, 5),
            policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
        },
        AuthenticodeVerifierFailure::ArtifactPayloadCeilingExceeded {
            declared_bytes: 2_048,
            max_allowed_bytes: 1_024,
        },
        AuthenticodeVerifierFailure::SignatureOrProvenanceCeilingExceeded {
            slot: ArtifactVerifierInputSlot::SignedBundle,
            actual_bytes: 20_000,
            max_allowed_bytes: 16_384,
        },
        AuthenticodeVerifierFailure::ArtifactDigestMismatch,
        AuthenticodeVerifierFailure::CrossSlotBindingMismatch {
            relation: ArtifactVerifierCrossSlotRelation::ProvenanceMatchesBundleDigestAndForm,
        },
        AuthenticodeVerifierFailure::UntrustedOrRevokedSigner {
            lifecycle_state: Some(SigningKeyLifecycleState::Revoked),
            timestamp_decision: Some(SignerTimestampDecision::SignerRevoked),
        },
        AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
            detail: AuthenticodeCryptoDetail::InvalidCryptographicSignature,
        },
        AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
            detail: AuthenticodeTimestampDetail::ImprintDigestMismatch,
        },
        AuthenticodeVerifierFailure::WinVerifyTrustRefused {
            trust_status_code: 0x800B_0100,
            detail: AuthenticodeTrustDetail::NoSignaturePresent,
        },
    ]
}

fn all_pre_effect_failure_variants() -> Vec<AuthenticodeVerifierFailure> {
    vec![
        AuthenticodeVerifierFailure::HostPlatformNotWindows,
        AuthenticodeVerifierFailure::TrustProviderUnavailable {
            os_error_code: 0x8009_2004,
        },
        AuthenticodeVerifierFailure::VerificationDeadlineExceeded {
            deadline_millis: 5_000,
        },
        AuthenticodeVerifierFailure::RevocationCheckUnavailable {
            os_error_code: 0x8009_2013,
        },
    ]
}

/// Covers: SI-04@v2, XA-08@v2, S30@v2, BRANCH-CLOSED-DETAIL-ORDER-AND-METADATA
/// Contract: AuthenticodeCryptoDetail, AuthenticodeTimestampDetail, and AuthenticodeTrustDetail ALL arrays match BTreeSet Ord order with strictly ascending nonzero wire codes and exact canonical snake-case names.
/// Arrange: ALL slices and expected canonical (name, wire_code) tables for all three closed detail enums.
/// Act: insert each ALL slice into a BTreeSet and collect (name, wire_code) pairs across each ALL slice.
/// Assert: BTreeSet iteration order matches ALL verbatim, wire codes are strictly ascending 1..=N, and spellings match canonical snake-case names.
#[test]
fn closed_detail_enums_match_canonical_order_names_and_wire_codes() {
    // Arrange
    let expected_crypto = [
        ("malformed_pkcs7_container", 1_u8),
        ("unsupported_digest_algorithm", 2_u8),
        ("invalid_cryptographic_signature", 3_u8),
        ("certificate_chain_untrusted", 4_u8),
        ("code_signing_eku_absent", 5_u8),
    ];
    let expected_timestamp = [
        ("missing_countersignature", 1_u8),
        ("malformed_rfc3161_token", 2_u8),
        ("imprint_digest_mismatch", 3_u8),
        ("untrusted_timestamp_authority", 4_u8),
    ];
    let expected_trust = [
        ("no_signature_present", 1_u8),
        ("subject_not_trusted", 2_u8),
        ("certificate_expired_or_not_yet_valid", 3_u8),
        ("certificate_revoked", 4_u8),
        ("bad_digest", 5_u8),
    ];

    // Act
    let crypto_set: Vec<AuthenticodeCryptoDetail> = AuthenticodeCryptoDetail::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let crypto_meta: Vec<(&'static str, u8)> = AuthenticodeCryptoDetail::ALL
        .into_iter()
        .map(|d| (d.name(), d.wire_code()))
        .collect();

    let timestamp_set: Vec<AuthenticodeTimestampDetail> = AuthenticodeTimestampDetail::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let timestamp_meta: Vec<(&'static str, u8)> = AuthenticodeTimestampDetail::ALL
        .into_iter()
        .map(|d| (d.name(), d.wire_code()))
        .collect();

    let trust_set: Vec<AuthenticodeTrustDetail> = AuthenticodeTrustDetail::ALL
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let trust_meta: Vec<(&'static str, u8)> = AuthenticodeTrustDetail::ALL
        .into_iter()
        .map(|d| (d.name(), d.wire_code()))
        .collect();

    // Assert
    assert_eq!(crypto_set, AuthenticodeCryptoDetail::ALL.to_vec());
    assert_eq!(crypto_meta, expected_crypto.to_vec());
    assert_eq!(timestamp_set, AuthenticodeTimestampDetail::ALL.to_vec());
    assert_eq!(timestamp_meta, expected_timestamp.to_vec());
    assert_eq!(trust_set, AuthenticodeTrustDetail::ALL.to_vec());
    assert_eq!(trust_meta, expected_trust.to_vec());
} // closed_detail_enums_match_canonical_order_names_and_wire_codes

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-FAILURE-CLASSIFY-VALUE-REFUSAL
/// Contract: all 14 pre-execution value-refusal variants classify as ValueRefusal with FetchAuthenticCompatibleArtifact.
/// Arrange: all 14 value-refusal AuthenticodeVerifierFailure variants.
/// Act: evaluate pre_effect_disposition, disposition, and recovery_action on every variant.
/// Assert: every variant returns PreEffectArtifactVerifierDisposition::ValueRefusal, ArtifactVerifierDisposition::ValueRefusal, and ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact.
#[test]
fn failure_variants_classify_value_refusals_deterministically() {
    // Arrange
    let failures = all_value_refusal_failures();

    // Act
    let classifications: Vec<(
        PreEffectArtifactVerifierDisposition,
        ArtifactVerifierDisposition,
        ArtifactVerifierRecoveryAction,
    )> = failures
        .iter()
        .map(|failure| {
            (
                failure.pre_effect_disposition(),
                failure.disposition(),
                failure.recovery_action(),
            )
        })
        .collect();

    // Assert
    assert_eq!(classifications.len(), 14);
    for classification in classifications {
        assert_eq!(
            classification,
            (
                PreEffectArtifactVerifierDisposition::ValueRefusal,
                ArtifactVerifierDisposition::ValueRefusal,
                ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
            )
        );
    }
} // failure_variants_classify_value_refusals_deterministically

/// Covers: IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-FAILURE-CLASSIFY-PRE-EFFECT-FAILURE
/// Contract: all 4 pre-execution operational failure variants classify as PreEffectFailure with VerifyConfigurationAndRetry.
/// Arrange: all 4 pre-effect operational AuthenticodeVerifierFailure variants.
/// Act: evaluate pre_effect_disposition, disposition, and recovery_action on every variant.
/// Assert: every variant returns PreEffectArtifactVerifierDisposition::PreEffectFailure, ArtifactVerifierDisposition::PreEffectFailure, and ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry.
#[test]
fn failure_variants_classify_pre_effect_failures_deterministically() {
    // Arrange
    let failures = all_pre_effect_failure_variants();

    // Act
    let classifications: Vec<(
        PreEffectArtifactVerifierDisposition,
        ArtifactVerifierDisposition,
        ArtifactVerifierRecoveryAction,
    )> = failures
        .iter()
        .map(|failure| {
            (
                failure.pre_effect_disposition(),
                failure.disposition(),
                failure.recovery_action(),
            )
        })
        .collect();

    // Assert
    assert_eq!(classifications.len(), 4);
    for classification in classifications {
        assert_eq!(
            classification,
            (
                PreEffectArtifactVerifierDisposition::PreEffectFailure,
                ArtifactVerifierDisposition::PreEffectFailure,
                ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry,
            )
        );
    }
} // failure_variants_classify_pre_effect_failures_deterministically

/// Covers: SI-04@v2, XA-04, S30@v2, BRANCH-ERROR-CONSTRUCT-AND-INSPECT-WITH-TICKET
/// Contract: AuthenticodeVerifierError::new seals failure and Some(ticket) infallibly and projects all non-consuming inspection accessors accurately.
/// Arrange: secret-backed SingleUseWrapper ticket and VerificationDeadlineExceeded failure inside AuthenticodeVerifierErrorParams.
/// Act: construct AuthenticodeVerifierError::new and query all inspection accessors.
/// Assert: failure(), verifier(), pre_effect_disposition(), disposition(), recovery_action(), unconsumed_single_use_ticket(), and unconsumed_single_use_ticket_form() match expected values.
#[test]
fn error_construct_and_inspect_with_ticket_projects_all_fields() {
    // Arrange
    let expected_failure = AuthenticodeVerifierFailure::VerificationDeadlineExceeded {
        deadline_millis: 3_500,
    };
    let ticket = build_secret_ticket(b"TICKET_SECRET_16");
    let expected_form = ticket.form_descriptor();
    let expected_ticket = build_secret_ticket(b"TICKET_SECRET_16");
    let params =
        build_authenticode_verifier_error_params(AuthenticodeVerifierErrorParamsOverrides {
            failure: Some(expected_failure.clone()),
            unconsumed_single_use_ticket: Some(Some(ticket)),
        });

    // Act
    let error = AuthenticodeVerifierError::new(params);

    // Assert
    assert_eq!(error.failure(), &expected_failure);
    assert_eq!(error.verifier(), ArtifactVerifierIdentifier::Authenticode);
    assert_eq!(
        error.pre_effect_disposition(),
        PreEffectArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        error.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        error.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_eq!(error.unconsumed_single_use_ticket(), Some(&expected_ticket));
    assert_eq!(
        error.unconsumed_single_use_ticket_form(),
        Some(expected_form)
    );
} // error_construct_and_inspect_with_ticket_projects_all_fields

/// Covers: SI-04@v2, XA-04, S30@v2, BRANCH-ERROR-CONSTRUCT-AND-INSPECT-WITHOUT-TICKET
/// Contract: AuthenticodeVerifierError::without_ticket and AuthenticodeVerifierError::new with None seal failure without synthesizing any ticket.
/// Arrange: ArtifactDigestMismatch failure constructed via both without_ticket and new(None).
/// Act: query all inspection accessors on both errors.
/// Assert: both errors are equal, report Authenticode/ValueRefusal/FetchAuthenticCompatibleArtifact, and return None for ticket and ticket form.
#[test]
fn error_construct_and_inspect_without_ticket_returns_none_ticket() {
    // Arrange
    let failure = AuthenticodeVerifierFailure::ArtifactDigestMismatch;
    let via_new = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
        failure: failure.clone(),
        unconsumed_single_use_ticket: None,
    });

    // Act
    let via_without_ticket = AuthenticodeVerifierError::without_ticket(failure.clone());

    // Assert
    assert_eq!(via_without_ticket, via_new);
    assert_eq!(via_without_ticket.failure(), &failure);
    assert_eq!(
        via_without_ticket.verifier(),
        ArtifactVerifierIdentifier::Authenticode
    );
    assert_eq!(
        via_without_ticket.pre_effect_disposition(),
        PreEffectArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        via_without_ticket.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        via_without_ticket.recovery_action(),
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    );
    assert_eq!(via_without_ticket.unconsumed_single_use_ticket(), None);
    assert_eq!(via_without_ticket.unconsumed_single_use_ticket_form(), None);
} // error_construct_and_inspect_without_ticket_returns_none_ticket

/// Covers: SI-04@v2, XA-04, BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT
/// Contract: into_unconsumed_single_use_ticket and split_unconsumed_single_use_ticket move Some(ticket) out by value while split preserves the ticket-free error.
/// Arrange: two errors carrying public PresenceConfirmationNonce tickets for into_unconsumed and split recovery.
/// Act: invoke into_unconsumed_single_use_ticket on the first error and split_unconsumed_single_use_ticket on the second.
/// Assert: into_unconsumed returns Some(expected_ticket) and split returns the exact AuthenticodeVerifierErrorTicketSplit with ticket-free error and Some(expected_ticket).
#[test]
fn extract_and_split_unconsumed_ticket_when_present_moves_exact_ticket() {
    // Arrange
    let failure = AuthenticodeVerifierFailure::HostPlatformNotWindows;
    let first_error = build_authenticode_verifier_error(AuthenticodeVerifierErrorParamsOverrides {
        failure: Some(failure.clone()),
        unconsumed_single_use_ticket: Some(Some(build_public_ticket(b"PUBLIC_NONCE_001"))),
    });
    let second_error =
        build_authenticode_verifier_error(AuthenticodeVerifierErrorParamsOverrides {
            failure: Some(failure.clone()),
            unconsumed_single_use_ticket: Some(Some(build_public_ticket(b"PUBLIC_NONCE_001"))),
        });
    let expected_ticket_a = build_public_ticket(b"PUBLIC_NONCE_001");
    let expected_split = AuthenticodeVerifierErrorTicketSplit {
        error_without_ticket: AuthenticodeVerifierError::without_ticket(failure),
        unconsumed_single_use_ticket: Some(build_public_ticket(b"PUBLIC_NONCE_001")),
    };

    // Act
    let extracted = first_error.into_unconsumed_single_use_ticket();
    let split = second_error.split_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(extracted, Some(expected_ticket_a));
    assert_eq!(split, expected_split);
} // extract_and_split_unconsumed_ticket_when_present_moves_exact_ticket

/// Covers: SI-04@v2, XA-04, BRANCH-EXTRACT-UNCONSUMED-TICKET-ABSENT
/// Contract: into_unconsumed_single_use_ticket and split_unconsumed_single_use_ticket return None without synthesizing any ticket when absent.
/// Arrange: two ticket-free AuthenticodeVerifierError instances carrying ArtifactDigestMismatch.
/// Act: invoke into_unconsumed_single_use_ticket and split_unconsumed_single_use_ticket.
/// Assert: into_unconsumed returns None and split returns ticket-free error paired with None.
#[test]
fn extract_and_split_unconsumed_ticket_when_absent_returns_none() {
    // Arrange
    let failure = AuthenticodeVerifierFailure::ArtifactDigestMismatch;
    let first_error = AuthenticodeVerifierError::without_ticket(failure.clone());
    let second_error = AuthenticodeVerifierError::without_ticket(failure.clone());
    let expected_split = AuthenticodeVerifierErrorTicketSplit {
        error_without_ticket: AuthenticodeVerifierError::without_ticket(failure),
        unconsumed_single_use_ticket: None,
    };

    // Act
    let extracted = first_error.into_unconsumed_single_use_ticket();
    let split = second_error.split_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(extracted, None);
    assert_eq!(split, expected_split);
} // extract_and_split_unconsumed_ticket_when_absent_returns_none

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-LIFT-TO-PORT-ERROR-WITH-TICKET
/// Contract: into_port_error and From<AuthenticodeVerifierError> lift member errors with tickets into ArtifactVerifierError preserving Authenticode identity, disposition, downcastable ticket-free member source, and moved ticket.
/// Arrange: ValueRefusal and PreEffectFailure AuthenticodeVerifierError instances carrying secret tickets.
/// Act: lift the first via into_port_error and the second via ArtifactVerifierError::from, then downcast and extract tickets.
/// Assert: verifier is Authenticode, disposition and recovery_action match, downcast recovers exact ticket-free AuthenticodeVerifierError, unrelated downcast returns None, and extracted ticket matches.
#[test]
fn lift_to_port_error_with_ticket_preserves_member_source_and_ticket() {
    // Arrange
    let refusal_failure = AuthenticodeVerifierFailure::WinVerifyTrustRefused {
        trust_status_code: 0x800B_010C,
        detail: AuthenticodeTrustDetail::CertificateRevoked,
    };
    let operational_failure = AuthenticodeVerifierFailure::TrustProviderUnavailable {
        os_error_code: 0x8009_2004,
    };
    let refusal_error = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
        failure: refusal_failure.clone(),
        unconsumed_single_use_ticket: Some(build_secret_ticket(b"REFUSAL_SECRET_1")),
    });
    let operational_error = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
        failure: operational_failure.clone(),
        unconsumed_single_use_ticket: Some(build_secret_ticket(b"OPER_SECRET_0002")),
    });
    let expected_refusal_member = AuthenticodeVerifierError::without_ticket(refusal_failure);
    let expected_operational_member =
        AuthenticodeVerifierError::without_ticket(operational_failure);
    let expected_refusal_ticket = build_secret_ticket(b"REFUSAL_SECRET_1");
    let expected_operational_ticket = build_secret_ticket(b"OPER_SECRET_0002");

    // Act
    let refusal_port: ArtifactVerifierError = refusal_error.into_port_error();
    let operational_port: ArtifactVerifierError = ArtifactVerifierError::from(operational_error);
    let refusal_downcast_hit =
        refusal_port.downcast_member_source_ref::<AuthenticodeVerifierError>();
    let refusal_downcast_miss =
        refusal_port.downcast_member_source_ref::<SampleArtifactVerifierMemberError>();
    let operational_downcast_hit =
        operational_port.downcast_member_source_ref::<AuthenticodeVerifierError>();

    // Assert
    assert_eq!(
        refusal_port.verifier(),
        Some(ArtifactVerifierIdentifier::Authenticode)
    );
    assert_eq!(
        refusal_port.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        refusal_port.recovery_action(),
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    );
    assert_eq!(refusal_downcast_hit, Some(&expected_refusal_member));
    assert_eq!(refusal_downcast_miss, None);
    assert_eq!(
        refusal_port.into_unconsumed_single_use_ticket(),
        Some(expected_refusal_ticket)
    );

    assert_eq!(
        operational_port.verifier(),
        Some(ArtifactVerifierIdentifier::Authenticode)
    );
    assert_eq!(
        operational_port.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        operational_port.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_eq!(operational_downcast_hit, Some(&expected_operational_member));
    assert_eq!(
        operational_port.into_unconsumed_single_use_ticket(),
        Some(expected_operational_ticket)
    );
} // lift_to_port_error_with_ticket_preserves_member_source_and_ticket

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-LIFT-TO-PORT-ERROR-WITHOUT-TICKET
/// Contract: into_port_error and From<AuthenticodeVerifierError> lift ticket-free member errors into ArtifactVerifierError with unconsumed_single_use_ticket == None and exact downcastable member source.
/// Arrange: ticket-free ValueRefusal and PreEffectFailure AuthenticodeVerifierError instances.
/// Act: lift via into_port_error and ArtifactVerifierError::from and inspect verifier, disposition, recovery_action, downcast, and ticket.
/// Assert: verifier is Authenticode, dispositions and recovery actions match, downcast recovers exact member error, and unconsumed_single_use_ticket is None.
#[test]
fn lift_to_port_error_without_ticket_preserves_member_source_and_none_ticket() {
    // Arrange
    let refusal_failure = AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
        detail: AuthenticodeTimestampDetail::UntrustedTimestampAuthority,
    };
    let operational_failure = AuthenticodeVerifierFailure::RevocationCheckUnavailable {
        os_error_code: 0x8009_2013,
    };
    let refusal_error = AuthenticodeVerifierError::without_ticket(refusal_failure.clone());
    let operational_error = AuthenticodeVerifierError::without_ticket(operational_failure.clone());
    let expected_refusal_member = AuthenticodeVerifierError::without_ticket(refusal_failure);
    let expected_operational_member =
        AuthenticodeVerifierError::without_ticket(operational_failure);

    // Act
    let refusal_port = refusal_error.into_port_error();
    let operational_port = ArtifactVerifierError::from(operational_error);

    // Assert
    assert_eq!(
        refusal_port.verifier(),
        Some(ArtifactVerifierIdentifier::Authenticode)
    );
    assert_eq!(
        refusal_port.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        refusal_port.recovery_action(),
        ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact
    );
    assert_eq!(
        refusal_port.downcast_member_source_ref::<AuthenticodeVerifierError>(),
        Some(&expected_refusal_member)
    );
    assert_eq!(refusal_port.unconsumed_single_use_ticket(), None);

    assert_eq!(
        operational_port.verifier(),
        Some(ArtifactVerifierIdentifier::Authenticode)
    );
    assert_eq!(
        operational_port.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        operational_port.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_eq!(
        operational_port.downcast_member_source_ref::<AuthenticodeVerifierError>(),
        Some(&expected_operational_member)
    );
    assert_eq!(operational_port.unconsumed_single_use_ticket(), None);
} // lift_to_port_error_without_ticket_preserves_member_source_and_none_ticket
