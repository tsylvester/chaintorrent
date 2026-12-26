//! Unit tests for [`InMemoryArtifactVerifierPortSubstitute`] construction, snapshots, and authority transitions.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::declaration::{
    ArtifactVerifierDeclarationConstructorParamsOverrides, ArtifactVerifierIdentifier,
    TrustedSignerKeyIdConstructorParamsOverrides, build_artifact_verifier_declaration,
    build_trusted_signer_key_id,
};

use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides, ArtifactVerifierSubstituteError,
    ArtifactVerifierSubstituteServiceMode, ArtifactVerifierSubstituteStateSnapshotOverrides,
    ArtifactVerifierSubstituteTransition, InMemoryArtifactVerifierPortSubstitute,
    MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS, MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS,
    build_artifact_verifier_substitute_constructor_params,
    build_artifact_verifier_substitute_state_snapshot,
    build_in_memory_artifact_verifier_port_substitute,
};

/// Covers: SI-04@v3, S30@v3, BRANCH-SUBSTITUTE-TRY-NEW-AUTHORITY-SECRET-MATERIAL-REFUSED
/// Contract: try_new refuses any authority_secret whose SecretMaterialKind is not VerificationSecret.
/// Arrange: constructor params carrying a WrappingKey SecretWrapper.
/// Act: call InMemoryArtifactVerifierPortSubstitute::try_new.
/// Assert: returns Err(AuthoritySecretMaterialMismatch { actual_material: WrappingKey }).
#[test]
fn try_new_refuses_non_verification_secret_material() {
    // Arrange
    let wrong_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        }),
        secret_bytes: Some(vec![0x33_u8; 32]),
    });
    let params = build_artifact_verifier_substitute_constructor_params(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            authority_secret: Some(wrong_secret),
            ..Default::default()
        },
    );

    // Act
    let result = InMemoryArtifactVerifierPortSubstitute::try_new(params);

    // Assert
    assert_eq!(
        result.expect_err("non-VerificationSecret authority secret must be refused"),
        ArtifactVerifierSubstituteError::AuthoritySecretMaterialMismatch {
            actual_material: SecretMaterialKind::WrappingKey,
        }
    );
} // try_new_refuses_non_verification_secret_material

/// Covers: SI-04@v3, S30@v3, BRANCH-SUBSTITUTE-TRY-NEW-ZERO-TEMPORAL-OR-SEQUENCE-REFUSED
/// Contract: try_new refuses zero minimum_transparency_sequence, zero initial_verification_unix_millis, and zero verification_tick_step_millis.
/// Arrange: three constructor params each setting one of the three temporal/sequence fields to 0.
/// Act: call InMemoryArtifactVerifierPortSubstitute::try_new on each configuration.
/// Assert: returns ZeroMinimumTransparencySequence, ZeroInitialVerificationTimestamp, and ZeroVerificationTickStep respectively.
#[test]
fn try_new_refuses_zero_sequence_timestamp_and_tick_step() {
    // Arrange
    let zero_seq = build_artifact_verifier_substitute_constructor_params(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            minimum_transparency_sequence: Some(0),
            ..Default::default()
        },
    );
    let zero_ts = build_artifact_verifier_substitute_constructor_params(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            initial_verification_unix_millis: Some(0),
            ..Default::default()
        },
    );
    let zero_step = build_artifact_verifier_substitute_constructor_params(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            verification_tick_step_millis: Some(0),
            ..Default::default()
        },
    );

    // Act
    let seq_err = InMemoryArtifactVerifierPortSubstitute::try_new(zero_seq)
        .expect_err("zero minimum_transparency_sequence must be refused");
    let ts_err = InMemoryArtifactVerifierPortSubstitute::try_new(zero_ts)
        .expect_err("zero initial_verification_unix_millis must be refused");
    let step_err = InMemoryArtifactVerifierPortSubstitute::try_new(zero_step)
        .expect_err("zero verification_tick_step_millis must be refused");

    // Assert
    assert_eq!(
        seq_err,
        ArtifactVerifierSubstituteError::ZeroMinimumTransparencySequence
    );
    assert_eq!(
        ts_err,
        ArtifactVerifierSubstituteError::ZeroInitialVerificationTimestamp
    );
    assert_eq!(
        step_err,
        ArtifactVerifierSubstituteError::ZeroVerificationTickStep
    );
} // try_new_refuses_zero_sequence_timestamp_and_tick_step

/// Covers: SI-04@v3, XA-08@v3, S30@v3, BRANCH-SUBSTITUTE-TRY-NEW-KEY-BOUND-OR-ZERO-DIGEST-REFUSED
/// Contract: try_new refuses max_tracked_execution_keys outside MIN..=MAX and all-zero digests in initial_revoked_artifact_digests.
/// Arrange: constructor params with 0 keys, MAX + 1 keys, and an all-zero initial revoked artifact digest.
/// Act: call InMemoryArtifactVerifierPortSubstitute::try_new on all three configurations.
/// Assert: returns TrackedExecutionKeyBoundOutOfRange for both out-of-bounds capacities and ZeroArtifactDigestInRevocation for the zero digest.
#[test]
fn try_new_refuses_out_of_range_key_bounds_and_zero_revocation_digest() {
    // Arrange
    let below_min = build_artifact_verifier_substitute_constructor_params(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            max_tracked_execution_keys: Some(0),
            ..Default::default()
        },
    );
    let above_max = build_artifact_verifier_substitute_constructor_params(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            max_tracked_execution_keys: Some(MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS + 1),
            ..Default::default()
        },
    );
    let zero_digest = build_artifact_verifier_substitute_constructor_params(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            initial_revoked_artifact_digests: Some(BTreeSet::from([
                [0_u8; BYTES64_IDENTIFIER_BYTES]
            ])),
            ..Default::default()
        },
    );

    // Act
    let below_err = InMemoryArtifactVerifierPortSubstitute::try_new(below_min)
        .expect_err("zero max_tracked_execution_keys must be refused");
    let above_err = InMemoryArtifactVerifierPortSubstitute::try_new(above_max)
        .expect_err("above-maximum max_tracked_execution_keys must be refused");
    let digest_err = InMemoryArtifactVerifierPortSubstitute::try_new(zero_digest)
        .expect_err("zero artifact digest in initial revocations must be refused");

    // Assert
    assert_eq!(
        below_err,
        ArtifactVerifierSubstituteError::TrackedExecutionKeyBoundOutOfRange {
            min_keys: MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS,
            max_keys: MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS,
            actual_keys: 0,
        }
    );
    assert_eq!(
        above_err,
        ArtifactVerifierSubstituteError::TrackedExecutionKeyBoundOutOfRange {
            min_keys: MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS,
            max_keys: MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS,
            actual_keys: MAX_SUBSTITUTE_TRACKED_EXECUTION_KEYS + 1,
        }
    );
    assert_eq!(
        digest_err,
        ArtifactVerifierSubstituteError::ZeroArtifactDigestInRevocation
    );
} // try_new_refuses_out_of_range_key_bounds_and_zero_revocation_digest

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-SUBSTITUTE-TRY-NEW-VALID-AND-SNAPSHOT
/// Contract: try_new admits valid constructor params and exposes exact identifier(), declaration(), and initial snapshot().
/// Arrange: valid constructor params for AppleNotarization with initial revoked signer, non-zero revoked digest, minimum sequence 7, timestamp 5_000, and capacity 1.
/// Act: construct via try_new and inspect identifier(), declaration(), and snapshot().
/// Assert: identifier equals AppleNotarization, declaration matches input, and snapshot equals exact initial fields with zero counters.
#[test]
fn try_new_admits_valid_params_and_exposes_exact_initial_snapshot() {
    // Arrange
    let declaration = build_artifact_verifier_declaration(
        ArtifactVerifierDeclarationConstructorParamsOverrides {
            identifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
            ..Default::default()
        },
    );
    let revoked_signer =
        build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides::default());
    let revoked_digest = [0x99_u8; BYTES64_IDENTIFIER_BYTES];
    let params = build_artifact_verifier_substitute_constructor_params(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_service_mode: Some(
                ArtifactVerifierSubstituteServiceMode::ProcessBoundaryDeadlineElapsed,
            ),
            initial_revoked_signers: Some(BTreeSet::from([revoked_signer])),
            initial_revoked_artifact_digests: Some(BTreeSet::from([revoked_digest])),
            minimum_transparency_sequence: Some(7),
            initial_verification_unix_millis: Some(5_000),
            verification_tick_step_millis: Some(25),
            max_tracked_execution_keys: Some(MIN_SUBSTITUTE_TRACKED_EXECUTION_KEYS),
            ..Default::default()
        },
    );

    // Act
    let substitute = InMemoryArtifactVerifierPortSubstitute::try_new(params)
        .expect("valid constructor params must succeed");
    let snap = substitute.snapshot();

    // Assert
    assert_eq!(
        substitute.identifier(),
        ArtifactVerifierIdentifier::AppleNotarization
    );
    assert_eq!(substitute.declaration(), &declaration);
    assert_eq!(
        snap,
        build_artifact_verifier_substitute_state_snapshot(
            ArtifactVerifierSubstituteStateSnapshotOverrides {
                verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                service_mode: Some(
                    ArtifactVerifierSubstituteServiceMode::ProcessBoundaryDeadlineElapsed,
                ),
                revoked_signers: Some(BTreeSet::from([revoked_signer])),
                revoked_artifact_digests: Some(BTreeSet::from([revoked_digest])),
                minimum_transparency_sequence: Some(7),
                next_verification_unix_millis: Some(5_000),
                ..Default::default()
            }
        )
    );
} // try_new_admits_valid_params_and_exposes_exact_initial_snapshot

/// Covers: SI-04@v3, XA-08@v3, BRANCH-TRANSITION-REVOCATION-ZERO-DIGEST-REFUSED
/// Contract: apply_transition refuses RevokeArtifactDigest carrying an all-zero digest without mutating authority state.
/// Arrange: operational substitute with default initial state.
/// Act: call apply_transition(RevokeArtifactDigest { [0; 64] }) and capture snapshot before and after.
/// Assert: returns Err(ZeroArtifactDigestInRevocation) and state snapshot is unchanged.
#[test]
fn apply_transition_refuses_zero_artifact_digest_without_mutating_state() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let before = substitute.snapshot();

    // Act
    let err = substitute
        .apply_transition(ArtifactVerifierSubstituteTransition::RevokeArtifactDigest {
            artifact_sha512_digest: [0_u8; BYTES64_IDENTIFIER_BYTES],
        })
        .expect_err("all-zero revocation digest must be refused");
    let after = substitute.snapshot();

    // Assert
    assert_eq!(
        err,
        ArtifactVerifierSubstituteError::ZeroArtifactDigestInRevocation
    );
    assert_eq!(after, before);
} // apply_transition_refuses_zero_artifact_digest_without_mutating_state

/// Covers: XA-08@v3, S30@v3, BRANCH-TRANSITION-NON-MONOTONIC-SEQUENCE-REFUSED
/// Contract: apply_transition refuses zero and backward minimum_transparency_sequence updates without mutating state.
/// Arrange: operational substitute initialized with minimum_transparency_sequence 10.
/// Act: attempt AdvanceMinimumTransparencySequence(0) and AdvanceMinimumTransparencySequence(9).
/// Assert: returns ZeroMinimumTransparencySequence and NonMonotonicTransparencySequenceFloor { 10, 9 } with state unchanged.
#[test]
fn apply_transition_refuses_zero_and_backward_transparency_sequence() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides {
            minimum_transparency_sequence: Some(10),
            ..Default::default()
        },
    );
    let before = substitute.snapshot();

    // Act
    let zero_err = substitute
        .apply_transition(
            ArtifactVerifierSubstituteTransition::AdvanceMinimumTransparencySequence {
                minimum_sequence: 0,
            },
        )
        .expect_err("zero transparency sequence floor must be refused");
    let back_err = substitute
        .apply_transition(
            ArtifactVerifierSubstituteTransition::AdvanceMinimumTransparencySequence {
                minimum_sequence: 9,
            },
        )
        .expect_err("backward transparency sequence floor must be refused");

    // Assert
    assert_eq!(
        zero_err,
        ArtifactVerifierSubstituteError::ZeroMinimumTransparencySequence
    );
    assert_eq!(
        back_err,
        ArtifactVerifierSubstituteError::NonMonotonicTransparencySequenceFloor {
            current_minimum: 10,
            attempted_minimum: 9,
        }
    );
    assert_eq!(substitute.snapshot(), before);
} // apply_transition_refuses_zero_and_backward_transparency_sequence

/// Covers: XA-08@v3, S30@v3, BRANCH-TRANSITION-APPLIED-AND-SNAPSHOTTED
/// Contract: apply_transition applies every valid variant (SetServiceMode, RevokeSignerKey, RevokeArtifactDigest, AdvanceMinimumTransparencySequence, ClearTrackedExecutionKeys) and returns the updated snapshot.
/// Arrange: operational substitute with default initial state, a signer key id, and a non-zero artifact digest.
/// Act: apply all five transition variants sequentially (including idempotent equal sequence floor and monotonic advance).
/// Assert: every transition succeeds and its returned snapshot matches the resulting authority state.
#[test]
fn apply_transition_applies_all_valid_transitions_and_returns_updated_snapshot() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let signer =
        build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides::default());
    let digest = [0xAB_u8; BYTES64_IDENTIFIER_BYTES];

    // Act
    let s1 = substitute
        .apply_transition(ArtifactVerifierSubstituteTransition::SetServiceMode {
            service_mode: ArtifactVerifierSubstituteServiceMode::VerifierRuntimeUnavailable,
        })
        .expect("SetServiceMode succeeds");
    let s2 = substitute
        .apply_transition(ArtifactVerifierSubstituteTransition::RevokeSignerKey {
            signer_key_id: signer,
        })
        .expect("RevokeSignerKey succeeds");
    let s3 = substitute
        .apply_transition(ArtifactVerifierSubstituteTransition::RevokeArtifactDigest {
            artifact_sha512_digest: digest,
        })
        .expect("RevokeArtifactDigest succeeds");
    let s4 = substitute
        .apply_transition(
            ArtifactVerifierSubstituteTransition::AdvanceMinimumTransparencySequence {
                minimum_sequence: 1,
            },
        )
        .expect("equal AdvanceMinimumTransparencySequence succeeds");
    let s5 = substitute
        .apply_transition(
            ArtifactVerifierSubstituteTransition::AdvanceMinimumTransparencySequence {
                minimum_sequence: 42,
            },
        )
        .expect("strictly greater AdvanceMinimumTransparencySequence succeeds");
    let s6 = substitute
        .apply_transition(ArtifactVerifierSubstituteTransition::ClearTrackedExecutionKeys)
        .expect("ClearTrackedExecutionKeys succeeds");

    // Assert
    assert_eq!(
        s1.service_mode,
        ArtifactVerifierSubstituteServiceMode::VerifierRuntimeUnavailable
    );
    assert!(s2.revoked_signers.contains(&signer));
    assert!(s3.revoked_artifact_digests.contains(&digest));
    assert_eq!(s4.minimum_transparency_sequence, 1);
    assert_eq!(s5.minimum_transparency_sequence, 42);
    assert_eq!(s6.observed_execution_key_count, 0);
    assert_eq!(s6, substitute.snapshot());
} // apply_transition_applies_all_valid_transitions_and_returns_updated_snapshot
