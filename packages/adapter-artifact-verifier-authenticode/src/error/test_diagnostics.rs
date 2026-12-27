//! Unit tests for outer equality, secret-free `Debug`/`Display` diagnostics, `std::error::Error::source`, thread safety, and `test-support` builders in [`super`].

use std::error::Error;

use artifact_verifier_port::declaration::{
    ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture,
    ArtifactTargetOs, ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation,
    ArtifactVerifierDeclarationError, ArtifactVerifierInputSlot, DowngradeComparisonPolicy,
    NativeArtifactRole, SignerTimestampDecision, SigningKeyLifecycleState,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError, build_single_use_wrapper,
};

use crate::declaration::AuthenticodeDeclarationPolicyViolation;

use super::{
    AuthenticodeCryptoDetail, AuthenticodeTimestampDetail, AuthenticodeTrustDetail,
    AuthenticodeVerifierError, AuthenticodeVerifierErrorParams,
    AuthenticodeVerifierErrorParamsOverrides, AuthenticodeVerifierErrorTicketSplit,
    AuthenticodeVerifierErrorTicketSplitOverrides, AuthenticodeVerifierFailure,
    build_authenticode_verifier_error, build_authenticode_verifier_error_ticket_split,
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

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-04@v2, XA-04, S30@v2, BRANCH-ERROR-EQUALITY-MATCH-AND-MISMATCH
/// Contract: AuthenticodeVerifierError and AuthenticodeVerifierErrorTicketSplit PartialEq/Eq match iff both failure and unconsumed_single_use_ticket match under active test constant-time equality.
/// Arrange: pairs of AuthenticodeVerifierError and AuthenticodeVerifierErrorTicketSplit differing in failure, ticket presence, and ticket secret bytes.
/// Act: evaluate == across matching and mismatching pairs and check Send + Sync + 'static bounds.
/// Assert: identical pairs are equal, any difference in failure, ticket presence, or secret bytes is unequal, and all owned error types satisfy Send + Sync + 'static.
#[test]
fn error_equality_matches_only_when_failure_and_ticket_both_match() {
    // Arrange
    let failure_a = AuthenticodeVerifierFailure::ArtifactDigestMismatch;
    let failure_b = AuthenticodeVerifierFailure::HostPlatformNotWindows;
    let same_left = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
        failure: failure_a.clone(),
        unconsumed_single_use_ticket: Some(build_secret_ticket(b"EQUALITY_KEY_AAA")),
    });
    let same_right = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
        failure: failure_a.clone(),
        unconsumed_single_use_ticket: Some(build_secret_ticket(b"EQUALITY_KEY_AAA")),
    });
    let diff_bytes = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
        failure: failure_a.clone(),
        unconsumed_single_use_ticket: Some(build_secret_ticket(b"EQUALITY_KEY_BBB")),
    });
    let diff_failure = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
        failure: failure_b,
        unconsumed_single_use_ticket: Some(build_secret_ticket(b"EQUALITY_KEY_AAA")),
    });
    let no_ticket = AuthenticodeVerifierError::without_ticket(failure_a);
    let split_a = build_authenticode_verifier_error_ticket_split(
        AuthenticodeVerifierErrorTicketSplitOverrides::default(),
    );
    let split_b = build_authenticode_verifier_error_ticket_split(
        AuthenticodeVerifierErrorTicketSplitOverrides::default(),
    );
    let split_no_ticket = build_authenticode_verifier_error_ticket_split(
        AuthenticodeVerifierErrorTicketSplitOverrides {
            error_without_ticket: None,
            unconsumed_single_use_ticket: Some(None),
        },
    );

    // Act
    assert_send_sync_static::<AuthenticodeVerifierFailure>();
    assert_send_sync_static::<AuthenticodeVerifierErrorParams>();
    assert_send_sync_static::<AuthenticodeVerifierError>();
    assert_send_sync_static::<AuthenticodeVerifierErrorTicketSplit>();
    let equal_same = same_left == same_right;
    let equal_diff_bytes = same_left == diff_bytes;
    let equal_diff_failure = same_left == diff_failure;
    let equal_missing_ticket = same_left == no_ticket;
    let equal_splits = split_a == split_b;
    let equal_split_mismatch = split_a == split_no_ticket;

    // Assert
    assert!(equal_same);
    assert!(!equal_diff_bytes);
    assert!(!equal_diff_failure);
    assert!(!equal_missing_ticket);
    assert!(equal_splits);
    assert!(!equal_split_mismatch);
} // error_equality_matches_only_when_failure_and_ticket_both_match

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-WRAPPED
/// Contract: wrapped variants (DeclarationPolicyViolation, DeclarationReceiptInvalid, SingleUseTicketRefused) render secret-free Debug/Display with package/verifier/disposition/recovery/form metadata and return Some from Error::source.
/// Arrange: three AuthenticodeVerifierError instances for each wrapped variant carrying a secret ticket with sentinel bytes "TOP_SECRET_WRAP!".
/// Act: format each error with Debug and Display and inspect std::error::Error::source.
/// Assert: Debug and Display contain adapter-artifact-verifier-authenticode, authenticode, value_refusal, fetch_authentic_compatible_artifact, and form metadata, omit raw secret bytes and bypass words, and source() returns Some downcasting to the wrapped error.
#[test]
fn wrapped_variants_format_secret_free_diagnostics_and_expose_error_source() {
    // Arrange
    let sentinel = "TOP_SECRET_WRAP!";
    let expected_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel.len(),
        },
    }
    .to_string();
    let policy_err = build_authenticode_verifier_error(AuthenticodeVerifierErrorParamsOverrides {
        failure: Some(AuthenticodeVerifierFailure::DeclarationPolicyViolation(
            AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows {
                target_os: ArtifactTargetOs::Linux,
            },
        )),
        unconsumed_single_use_ticket: Some(Some(build_secret_ticket(sentinel.as_bytes()))),
    });
    let receipt_err = build_authenticode_verifier_error(AuthenticodeVerifierErrorParamsOverrides {
        failure: Some(AuthenticodeVerifierFailure::DeclarationReceiptInvalid(
            ArtifactVerifierDeclarationError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroFencingToken,
            ),
        )),
        unconsumed_single_use_ticket: Some(Some(build_secret_ticket(sentinel.as_bytes()))),
    });
    let ticket_err = build_authenticode_verifier_error(AuthenticodeVerifierErrorParamsOverrides {
        failure: Some(AuthenticodeVerifierFailure::SingleUseTicketRefused(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::EntitlementScope,
            },
        )),
        unconsumed_single_use_ticket: Some(Some(build_secret_ticket(sentinel.as_bytes()))),
    });

    // Act
    let policy_display = format!("{policy_err}");
    let policy_debug = format!("{policy_err:?}");
    let policy_source = policy_err
        .source()
        .and_then(|src| src.downcast_ref::<AuthenticodeDeclarationPolicyViolation>());

    let receipt_display = format!("{receipt_err}");
    let receipt_debug = format!("{receipt_err:?}");
    let receipt_source = receipt_err
        .source()
        .and_then(|src| src.downcast_ref::<ArtifactVerifierDeclarationError>());

    let ticket_display = format!("{ticket_err}");
    let ticket_debug = format!("{ticket_err:?}");
    let ticket_source = ticket_err
        .source()
        .and_then(|src| src.downcast_ref::<SingleUseWrapperError>());

    // Assert
    for rendered in [
        &policy_display,
        &policy_debug,
        &receipt_display,
        &receipt_debug,
        &ticket_display,
        &ticket_debug,
    ] {
        assert!(rendered.contains("adapter-artifact-verifier-authenticode"));
        assert!(rendered.contains("authenticode"));
        assert!(rendered.contains("value_refusal"));
        assert!(rendered.contains("fetch_authentic_compatible_artifact"));
        assert!(rendered.contains(&expected_form));
        assert!(!rendered.contains(sentinel));
        assert!(!rendered.to_ascii_lowercase().contains("bypass"));
    }
    assert_eq!(
        policy_source,
        Some(
            &AuthenticodeDeclarationPolicyViolation::TargetOsNotWindows {
                target_os: ArtifactTargetOs::Linux,
            }
        )
    );
    assert_eq!(
        receipt_source,
        Some(&ArtifactVerifierDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroFencingToken,
        ))
    );
    assert_eq!(
        ticket_source,
        Some(&SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::EntitlementScope,
        })
    );
} // wrapped_variants_format_secret_free_diagnostics_and_expose_error_source

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-DIRECT
/// Contract: all 15 direct AuthenticodeVerifierFailure variants render secret-free Debug/Display with closed identifier names and numeric codes and return None from Error::source.
/// Arrange: all 15 direct variants (including UntrustedOrRevokedSigner with both Some and None fields) wrapped in AuthenticodeVerifierError with a secret ticket carrying "DIRECT_SECRET_99".
/// Act: format each error with Debug and Display and inspect std::error::Error::source.
/// Assert: every variant includes expected package, verifier, disposition, recovery, and detail tokens, omits raw secret bytes and bypass wording, and returns None from source().
#[test]
fn direct_variants_format_secret_free_diagnostics_and_return_none_source() {
    // Arrange
    let sentinel = "DIRECT_SECRET_99";
    let cases: Vec<(AuthenticodeVerifierFailure, &str)> = vec![
        (
            AuthenticodeVerifierFailure::TargetPlatformMismatch {
                expected_os: ArtifactTargetOs::Windows,
                actual_os: ArtifactTargetOs::Macos,
                expected_arch: ArtifactTargetArchitecture::X86_64,
                actual_arch: ArtifactTargetArchitecture::Aarch64,
            },
            "windows",
        ),
        (
            AuthenticodeVerifierFailure::ArtifactRoleOrChannelMismatch {
                expected_role: NativeArtifactRole::StandaloneExecutable,
                actual_role: NativeArtifactRole::AtomicUpdatePackage,
                expected_channel: ArtifactUpdateChannel::Stable,
                actual_channel: ArtifactUpdateChannel::Rehearsal,
            },
            "standalone_executable",
        ),
        (
            AuthenticodeVerifierFailure::DowngradeRefused {
                candidate_version: sample_version(1, 0, 0, 1),
                floor_version: sample_version(2, 0, 0, 2),
                policy: DowngradeComparisonPolicy::AllowSameVersionReinstall,
            },
            "allow_same_version_reinstall",
        ),
        (
            AuthenticodeVerifierFailure::ArtifactPayloadCeilingExceeded {
                declared_bytes: 99_999,
                max_allowed_bytes: 65_536,
            },
            "99999",
        ),
        (
            AuthenticodeVerifierFailure::SignatureOrProvenanceCeilingExceeded {
                slot: ArtifactVerifierInputSlot::ProvenanceBundle,
                actual_bytes: 17_000,
                max_allowed_bytes: 16_384,
            },
            "provenance_bundle",
        ),
        (
            AuthenticodeVerifierFailure::ArtifactDigestMismatch,
            "sha-512",
        ),
        (
            AuthenticodeVerifierFailure::CrossSlotBindingMismatch {
                relation: ArtifactVerifierCrossSlotRelation::BundleSignerMatchesHandshakeCommitment,
            },
            "bundle_signer_matches_handshake_commitment",
        ),
        (
            AuthenticodeVerifierFailure::UntrustedOrRevokedSigner {
                lifecycle_state: Some(SigningKeyLifecycleState::RetiredHistorical),
                timestamp_decision: Some(SignerTimestampDecision::ExceedsKeyRetirement),
            },
            "exceeds_key_retirement",
        ),
        (
            AuthenticodeVerifierFailure::UntrustedOrRevokedSigner {
                lifecycle_state: None,
                timestamp_decision: None,
            },
            "untrusted",
        ),
        (
            AuthenticodeVerifierFailure::Pkcs7StructureInvalid {
                detail: AuthenticodeCryptoDetail::CodeSigningEkuAbsent,
            },
            "code_signing_eku_absent",
        ),
        (
            AuthenticodeVerifierFailure::CountersignatureTimestampInvalid {
                detail: AuthenticodeTimestampDetail::MalformedRfc3161Token,
            },
            "malformed_rfc3161_token",
        ),
        (
            AuthenticodeVerifierFailure::WinVerifyTrustRefused {
                trust_status_code: 0x800B_0109,
                detail: AuthenticodeTrustDetail::SubjectNotTrusted,
            },
            "subject_not_trusted",
        ),
        (
            AuthenticodeVerifierFailure::HostPlatformNotWindows,
            "windows",
        ),
        (
            AuthenticodeVerifierFailure::TrustProviderUnavailable {
                os_error_code: 1_234,
            },
            "1234",
        ),
        (
            AuthenticodeVerifierFailure::VerificationDeadlineExceeded {
                deadline_millis: 4_500,
            },
            "4500",
        ),
        (
            AuthenticodeVerifierFailure::RevocationCheckUnavailable {
                os_error_code: 5_678,
            },
            "5678",
        ),
    ];

    // Act
    let mut observed = Vec::with_capacity(cases.len());
    for (failure, expected_token) in cases {
        let error = AuthenticodeVerifierError::new(AuthenticodeVerifierErrorParams {
            failure,
            unconsumed_single_use_ticket: Some(build_secret_ticket(sentinel.as_bytes())),
        });
        let display = format!("{error}");
        let debug = format!("{error:?}");
        let disposition_name = error.disposition().name();
        let recovery_name = error.recovery_action().name();
        let has_source = error.source().is_some();
        observed.push((
            display,
            debug,
            disposition_name,
            recovery_name,
            expected_token,
            has_source,
        ));
    }

    // Assert
    assert_eq!(observed.len(), 16);
    for (display, debug, disposition_name, recovery_name, expected_token, has_source) in observed {
        assert!(!has_source);
        assert!(display.contains("adapter-artifact-verifier-authenticode"));
        assert!(display.contains("authenticode"));
        assert!(display.contains(disposition_name));
        assert!(display.contains(recovery_name));
        assert!(display.to_ascii_lowercase().contains(expected_token));
        assert!(debug.contains("adapter-artifact-verifier-authenticode"));
        assert!(debug.contains(disposition_name));
        assert!(debug.contains(recovery_name));
        assert!(!display.contains(sentinel));
        assert!(!debug.contains(sentinel));
        assert!(!display.to_ascii_lowercase().contains("bypass"));
        assert!(!debug.to_ascii_lowercase().contains("bypass"));
    }
} // direct_variants_format_secret_free_diagnostics_and_return_none_source
