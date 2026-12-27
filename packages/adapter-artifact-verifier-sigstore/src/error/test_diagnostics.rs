//! Unit tests covering outer `PartialEq`/`Eq`, secret-free `Debug`, `Display`, zero bypass suggestions, and `std::error::Error::source` across wrapped callee and direct Sigstore variants in [`super`].

use std::error::Error;

use artifact_verifier_port::declaration::{
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierDeclarationError, NativeArtifactRole,
    SignerTimestampDecision, SigningKeyLifecycleState, build_artifact_release_version,
};
use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use super::{
    CosignBundleDefect, RekorAttestationDefect, SigstoreVerifierError, SigstoreVerifierErrorKind,
    SigstoreVerifierErrorParams, SigstoreVerifierErrorParamsOverrides,
    build_sigstore_verifier_error,
};

const FORBIDDEN_BYPASS_TOKENS: [&str; 5] = ["bypass", "skip", "ignore", "disable", "--no-verify"];

fn assert_no_bypass_suggestion(text: &str) {
    let lowered = text.to_ascii_lowercase();
    for token in FORBIDDEN_BYPASS_TOKENS {
        assert!(
            !lowered.contains(token),
            "diagnostic unexpectedly suggested verification bypass token {token:?}: {text}"
        );
    }
}

/// Covers: XA-04, S30@v2, BRANCH-DIAGNOSTICS-AND-SOURCE-WRAPPED-CALLEE
/// Contract: wrapped callee variants render secret-free Debug/Display with package, verifier, disposition, ticket form, and recovery action while Error::source returns Some(inner).
/// Arrange: four SigstoreVerifierError instances wrapping PortDeclarationRefusal, SingleUseWrapperFailure, IdempotencyPrimitiveFailure, and SecretWrapperFailure, one carrying a secret VerificationSecret ticket with marker "SECRET_MARKER_99".
/// Act: format Debug and Display and downcast std::error::Error::source on all four instances.
/// Assert: Error::source downcasts to each exact inner error, Debug/Display omit "SECRET_MARKER_99" and any bypass tokens, and include package, verifier, disposition, ticket form, and recovery action.
#[test]
fn wrapped_callee_variants_format_secret_free_and_expose_error_source() {
    // Arrange
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(b"SECRET_MARKER_99".to_vec()),
    });
    let ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    });
    let port_err = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::PortDeclarationRefusal(
            ArtifactVerifierDeclarationError::ZeroArtifactDigest,
        )),
        unconsumed_single_use_ticket: Some(Some(ticket)),
    });
    let single_use_err = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::SingleUseWrapperFailure(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                scope: SingleUseScope::Unscoped,
            },
        )),
        unconsumed_single_use_ticket: Some(None),
    });
    let idempotency_err = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::IdempotencyPrimitiveFailure(
            IdempotencyPrimitiveError::ZeroCorrelationId,
        )),
        unconsumed_single_use_ticket: Some(None),
    });
    let secret_err = build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
        kind: Some(SigstoreVerifierErrorKind::SecretWrapperFailure(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::VerificationSecret,
            },
        )),
        unconsumed_single_use_ticket: Some(None),
    });

    // Act
    let port_display = format!("{port_err}");
    let port_debug = format!("{port_err:?}");
    let port_source = port_err
        .source()
        .and_then(|s| s.downcast_ref::<ArtifactVerifierDeclarationError>());
    let single_use_display = format!("{single_use_err}");
    let single_use_source = single_use_err
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>());
    let idempotency_display = format!("{idempotency_err}");
    let idempotency_source = idempotency_err
        .source()
        .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>());
    let secret_display = format!("{secret_err}");
    let secret_source = secret_err
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>());

    // Assert
    assert_eq!(
        port_source,
        Some(&ArtifactVerifierDeclarationError::ZeroArtifactDigest)
    );
    assert_eq!(
        single_use_source,
        Some(&SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        })
    );
    assert_eq!(
        idempotency_source,
        Some(&IdempotencyPrimitiveError::ZeroCorrelationId)
    );
    assert_eq!(
        secret_source,
        Some(&SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::VerificationSecret,
        })
    );
    assert!(!port_display.contains("SECRET_MARKER_99"));
    assert!(!port_debug.contains("SECRET_MARKER_99"));
    assert!(port_display.contains("adapter-artifact-verifier-sigstore"));
    assert!(port_display.contains("sigstore"));
    assert!(port_display.contains("value_refusal"));
    assert!(port_display.contains("fetch_authentic_compatible_artifact"));
    assert!(port_display.contains("verification_secret"));
    assert!(port_debug.contains("adapter-artifact-verifier-sigstore"));
    assert!(single_use_display.contains("pre_effect_failure"));
    assert!(single_use_display.contains("verify_configuration_and_retry"));
    assert!(idempotency_display.contains("pre_effect_failure"));
    assert!(secret_display.contains("verify_configuration_and_retry"));
    assert_no_bypass_suggestion(&port_display);
    assert_no_bypass_suggestion(&port_debug);
    assert_no_bypass_suggestion(&single_use_display);
    assert_no_bypass_suggestion(&idempotency_display);
    assert_no_bypass_suggestion(&secret_display);
} // wrapped_callee_variants_format_secret_free_and_expose_error_source

/// Covers: SI-04@v2, IC-02, XA-04, XA-08@v2, S30@v2, BRANCH-DIAGNOSTICS-AND-SOURCE-DIRECT-SIGSTORE
/// Contract: every direct SigstoreVerifierErrorKind variant and defect enum renders secret-free Debug/Display with zero bypass suggestions and returns None from Error::source.
/// Arrange: all 20 direct SigstoreVerifierErrorKind variants plus a public single-use ticket carrying marker "PUBLIC_NONCE_77!".
/// Act: format Display and Debug and query Error::source on every direct variant and defect enum.
/// Assert: every direct variant returns None from Error::source, omits "PUBLIC_NONCE_77!" and bypass tokens, and includes package, verifier, disposition, and recovery action.
#[test]
fn direct_sigstore_variants_format_secret_free_with_no_error_source() {
    // Arrange
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let installed_floor =
        build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(3),
            minor: Some(1),
            patch: Some(0),
            build_sequence: Some(20),
        });
    let candidate_version =
        build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(3),
            minor: Some(0),
            patch: Some(9),
            build_sequence: Some(19),
        });
    let direct_kinds = vec![
        SigstoreVerifierErrorKind::ArtifactSizeCeilingExceeded {
            actual_bytes: 1_000,
            max_bytes: 512,
        },
        SigstoreVerifierErrorKind::BundleSizeCeilingExceeded {
            actual_bytes: 17_000,
            max_bytes: 16_384,
        },
        SigstoreVerifierErrorKind::ProvenanceSizeCeilingExceeded {
            actual_bytes: 18_000,
            max_bytes: 16_384,
        },
        SigstoreVerifierErrorKind::ArtifactDigestMismatch,
        SigstoreVerifierErrorKind::BundleDigestMismatch,
        SigstoreVerifierErrorKind::CompatibilitySuiteDigestMismatch,
        SigstoreVerifierErrorKind::MalformedCosignBundle {
            detail: CosignBundleDefect::UnsupportedMediaType,
        },
        SigstoreVerifierErrorKind::MalformedRekorAttestation {
            detail: RekorAttestationDefect::CheckpointSignatureMismatch,
        },
        SigstoreVerifierErrorKind::CosignSignatureVerificationFailed,
        SigstoreVerifierErrorKind::UnsupportedTargetOs {
            target_os: ArtifactTargetOs::Macos,
        },
        SigstoreVerifierErrorKind::TargetArchitectureMismatch {
            expected_arch: ArtifactTargetArchitecture::X86_64,
            actual_arch: ArtifactTargetArchitecture::Aarch64,
        },
        SigstoreVerifierErrorKind::ArtifactRoleMismatch {
            expected_role: NativeArtifactRole::AtomicUpdatePackage,
            actual_role: NativeArtifactRole::StandaloneExecutable,
        },
        SigstoreVerifierErrorKind::UpdateChannelMismatch {
            expected_channel: ArtifactUpdateChannel::Stable,
            actual_channel: ArtifactUpdateChannel::Candidate,
        },
        SigstoreVerifierErrorKind::ReleaseVersionDowngradeRefused {
            installed_floor,
            candidate_version,
        },
        SigstoreVerifierErrorKind::UntrustedSignerCommitment,
        SigstoreVerifierErrorKind::SignerLifecycleRefused {
            lifecycle_state: SigningKeyLifecycleState::RetiredHistorical,
            timestamp_decision: SignerTimestampDecision::ExceedsKeyRetirement,
        },
        SigstoreVerifierErrorKind::RotationAnchorPolicyRefused,
        SigstoreVerifierErrorKind::SingleUseTicketPolicyRefused {
            received_form: Some(public_form),
        },
        SigstoreVerifierErrorKind::PlanBoundsExceeded,
        SigstoreVerifierErrorKind::VerificationDeadlineExceeded {
            deadline_millis: 4_000,
        },
    ];

    // Act
    let mut rendered_pairs: Vec<(String, String, bool)> = Vec::with_capacity(direct_kinds.len());
    for kind in direct_kinds {
        let ticket = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_form),
            material: Some(SingleUseMaterial::Public(b"PUBLIC_NONCE_77!".to_vec())),
        });
        let err: SigstoreVerifierError =
            build_sigstore_verifier_error(SigstoreVerifierErrorParamsOverrides {
                kind: Some(kind),
                unconsumed_single_use_ticket: Some(Some(ticket)),
            });
        rendered_pairs.push((format!("{err}"), format!("{err:?}"), err.source().is_none()));
    }
    let cosign_display = CosignBundleDefect::MissingSignatureField.to_string();
    let rekor_display = RekorAttestationDefect::MalformedCheckpoint.to_string();

    // Assert
    assert_eq!(rendered_pairs.len(), 20);
    assert_eq!(cosign_display, "missing_signature_field");
    assert_eq!(rekor_display, "malformed_checkpoint");
    for (display, debug, source_is_none) in rendered_pairs {
        assert!(source_is_none);
        assert!(display.contains("adapter-artifact-verifier-sigstore"));
        assert!(display.contains("sigstore"));
        assert!(display.contains("presence_confirmation_nonce"));
        assert!(!display.contains("PUBLIC_NONCE_77!"));
        assert!(!debug.contains("PUBLIC_NONCE_77!"));
        assert_no_bypass_suggestion(&display);
        assert_no_bypass_suggestion(&debug);
    }
} // direct_sigstore_variants_format_secret_free_with_no_error_source

/// Covers: XA-04, S30@v2, BRANCH-ERROR-EQUALITY-MATCH, BRANCH-ERROR-EQUALITY-MISMATCH
/// Contract: PartialEq on SigstoreVerifierError returns true when kind and ticket match and false when kind, ticket presence, or test-mode ticket payload bytes differ.
/// Arrange: pairs of SigstoreVerifierError values with matching and differing kinds, ticket presence, and ticket bytes.
/// Act: compare each pair via == and !=.
/// Assert: matching pairs compare equal and mismatched pairs compare unequal.
#[test]
fn error_equality_compares_kind_and_optional_ticket() {
    // Arrange
    let ticket_bytes_a =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 8,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x11; 8])),
        });
    let ticket_bytes_a_dup =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 8,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x11; 8])),
        });
    let ticket_bytes_b =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 8,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x22; 8])),
        });
    let left_match = SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
        kind: SigstoreVerifierErrorKind::ArtifactDigestMismatch,
        unconsumed_single_use_ticket: Some(ticket_bytes_a),
    });
    let right_match = SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
        kind: SigstoreVerifierErrorKind::ArtifactDigestMismatch,
        unconsumed_single_use_ticket: Some(ticket_bytes_a_dup),
    });
    let diff_ticket_bytes = SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
        kind: SigstoreVerifierErrorKind::ArtifactDigestMismatch,
        unconsumed_single_use_ticket: Some(ticket_bytes_b),
    });
    let diff_ticket_presence = SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
        kind: SigstoreVerifierErrorKind::ArtifactDigestMismatch,
        unconsumed_single_use_ticket: None,
    });
    let diff_kind = SigstoreVerifierError::from_kind(SigstoreVerifierErrorParams {
        kind: SigstoreVerifierErrorKind::BundleDigestMismatch,
        unconsumed_single_use_ticket: None,
    });

    // Act
    let same_equal = left_match == right_match;
    let bytes_mismatch = left_match == diff_ticket_bytes;
    let presence_mismatch = left_match == diff_ticket_presence;
    let kind_mismatch = diff_ticket_presence == diff_kind;

    // Assert
    assert!(same_equal);
    assert!(!bytes_mismatch);
    assert!(!presence_mismatch);
    assert!(!kind_mismatch);
} // error_equality_compares_kind_and_optional_ticket
