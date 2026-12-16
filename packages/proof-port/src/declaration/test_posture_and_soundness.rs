//! Unit tests for `DeliveryProofOperationKind` purpose gating/posture and `Lnp22QromSoundnessProfile` invariants.

use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::{DeliveryPurpose, LNP22_FIAT_SHAMIR_ROUND_COUNT};

use super::{
    CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS, DeliveryProofCrashRepetitionPolicy,
    DeliveryProofDeclarationError, DeliveryProofOperationKind, EXACT_LNP22_NORM_RELAXATION_C_BAR,
    EXACT_LNP22_NORM_SLACK_ALPHA, FORBIDDEN_OUTER_PARALLEL_REPETITIONS,
    LNP22_QROM_CHALLENGE_DIGEST_BITS, LNP22_QROM_FIAT_SHAMIR_ROUNDS, Lnp22QromSoundnessProfile,
    Lnp22QromSoundnessProfileParamsOverrides, build_lnp22_qrom_soundness_profile_params,
};

/// Covers: CD-01, CD-02, S32, BRANCH-OPERATION-ADMITS-MINT-OR-REPLACEMENT, BRANCH-OPERATION-ADMITS-TRANSFER-OR-VERIFY-PURPOSE, BRANCH-OPERATION-REFUSES-DISALLOWED-PURPOSE, BRANCH-OPERATION-SINGLE-USE-ENTROPY-AND-REPETITION-POSTURE
/// Contract: DeliveryProofOperationKind gates (DeliveryPurpose, IdentityScope) admission across ProveMint, ProveTransfer, and Verify and projects single-use consumption, entropy requirement, and crash-repetition policy.
/// Arrange: exhaustive (operation, purpose, identity_scope) matrix and posture expectations across all three DeliveryProofOperationKind variants.
/// Act: evaluate admits_purpose, consumes_single_use_inputs, requires_entropy, and crash_repetition_policy.
/// Assert: every cell matches its declared boolean or crash-repetition policy outcome, including Asset-only Grant admission.
#[test]
fn delivery_proof_operation_kind_gates_purposes_and_projects_execution_posture() {
    // Arrange
    let purpose_cases = [
        (
            DeliveryProofOperationKind::ProveMint,
            DeliveryPurpose::Mint,
            IdentityScope::Asset,
            true,
        ),
        (
            DeliveryProofOperationKind::ProveMint,
            DeliveryPurpose::Mint,
            IdentityScope::Entitlement,
            true,
        ),
        (
            DeliveryProofOperationKind::ProveMint,
            DeliveryPurpose::Replacement,
            IdentityScope::Asset,
            true,
        ),
        (
            DeliveryProofOperationKind::ProveMint,
            DeliveryPurpose::Replacement,
            IdentityScope::Entitlement,
            true,
        ),
        (
            DeliveryProofOperationKind::ProveMint,
            DeliveryPurpose::Resale,
            IdentityScope::Asset,
            false,
        ),
        (
            DeliveryProofOperationKind::ProveMint,
            DeliveryPurpose::Grant,
            IdentityScope::Asset,
            false,
        ),
        (
            DeliveryProofOperationKind::ProveTransfer,
            DeliveryPurpose::Mint,
            IdentityScope::Asset,
            false,
        ),
        (
            DeliveryProofOperationKind::ProveTransfer,
            DeliveryPurpose::Replacement,
            IdentityScope::Entitlement,
            false,
        ),
        (
            DeliveryProofOperationKind::ProveTransfer,
            DeliveryPurpose::Grant,
            IdentityScope::Entitlement,
            false,
        ),
        (
            DeliveryProofOperationKind::Verify,
            DeliveryPurpose::Grant,
            IdentityScope::Entitlement,
            false,
        ),
        (
            DeliveryProofOperationKind::ProveTransfer,
            DeliveryPurpose::Resale,
            IdentityScope::Asset,
            true,
        ),
        (
            DeliveryProofOperationKind::ProveTransfer,
            DeliveryPurpose::Resale,
            IdentityScope::Entitlement,
            true,
        ),
        (
            DeliveryProofOperationKind::ProveTransfer,
            DeliveryPurpose::Grant,
            IdentityScope::Asset,
            true,
        ),
        (
            DeliveryProofOperationKind::Verify,
            DeliveryPurpose::Mint,
            IdentityScope::Asset,
            true,
        ),
        (
            DeliveryProofOperationKind::Verify,
            DeliveryPurpose::Resale,
            IdentityScope::Entitlement,
            true,
        ),
        (
            DeliveryProofOperationKind::Verify,
            DeliveryPurpose::Replacement,
            IdentityScope::Entitlement,
            true,
        ),
        (
            DeliveryProofOperationKind::Verify,
            DeliveryPurpose::Grant,
            IdentityScope::Asset,
            true,
        ),
    ];

    // Act
    for (op, purpose, scope, expected) in purpose_cases {
        let actual = op.admits_purpose(purpose, scope);
        // Assert
        assert_eq!(
            actual,
            expected,
            "{}:{}:{}",
            op.name(),
            purpose.name(),
            scope.name()
        );
    }

    assert!(DeliveryProofOperationKind::ProveMint.consumes_single_use_inputs());
    assert!(DeliveryProofOperationKind::ProveMint.requires_entropy());
    assert_eq!(
        DeliveryProofOperationKind::ProveMint.crash_repetition_policy(),
        DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
    );
    assert!(DeliveryProofOperationKind::ProveTransfer.consumes_single_use_inputs());
    assert!(DeliveryProofOperationKind::ProveTransfer.requires_entropy());
    assert_eq!(
        DeliveryProofOperationKind::ProveTransfer.crash_repetition_policy(),
        DeliveryProofCrashRepetitionPolicy::FreshSingleUseInputsAfterCrash
    );
    assert!(!DeliveryProofOperationKind::Verify.consumes_single_use_inputs());
    assert!(!DeliveryProofOperationKind::Verify.requires_entropy());
    assert_eq!(
        DeliveryProofOperationKind::Verify.crash_repetition_policy(),
        DeliveryProofCrashRepetitionPolicy::SafeStatelessReplay
    );
} // delivery_proof_operation_kind_gates_purposes_and_projects_execution_posture

/// Covers: CD-02, CR-09, X31, BRANCH-LNP22-SOUNDNESS-NON-UNIT-NORM-RELAXATION-REFUSED, BRANCH-LNP22-SOUNDNESS-NON-UNIT-NORM-SLACK-REFUSED, BRANCH-LNP22-SOUNDNESS-INVALID-ROUND-COUNT-OR-DIGEST-BITS-REFUSED, BRANCH-LNP22-SOUNDNESS-OUTER-PARALLEL-REPETITION-REFUSED, BRANCH-LNP22-SOUNDNESS-VALID
/// Contract: Lnp22QromSoundnessProfile::try_new refuses non-unit c_bar, non-unit alpha_slack, non-4 Fiat-Shamir round counts, non-512 challenge digest widths, and nonzero outer parallel repetitions, while admitting canonical parameters.
/// Arrange: canonical Lnp22QromSoundnessProfileParams and single-field deviations for each of the five soundness invariants.
/// Act: call Lnp22QromSoundnessProfile::try_new on canonical and deviated parameter records and inspect getters on the admitted profile.
/// Assert: each deviation returns its exact typed refusal variant and canonical parameters return Ok(profile) matching upstream LNP22_FIAT_SHAMIR_ROUND_COUNT.
#[test]
fn lnp22_qrom_soundness_profile_enforces_unit_relaxation_four_rounds_512_bits_and_zero_outer_repetition()
 {
    // Arrange
    let non_unit_c_bar =
        build_lnp22_qrom_soundness_profile_params(Lnp22QromSoundnessProfileParamsOverrides {
            norm_relaxation_c_bar: Some(2_u8),
            ..Default::default()
        });
    let zero_c_bar =
        build_lnp22_qrom_soundness_profile_params(Lnp22QromSoundnessProfileParamsOverrides {
            norm_relaxation_c_bar: Some(0_u8),
            ..Default::default()
        });
    let non_unit_alpha =
        build_lnp22_qrom_soundness_profile_params(Lnp22QromSoundnessProfileParamsOverrides {
            norm_slack_alpha: Some(2_u8),
            ..Default::default()
        });
    let wrong_rounds =
        build_lnp22_qrom_soundness_profile_params(Lnp22QromSoundnessProfileParamsOverrides {
            fiat_shamir_rounds: Some(3_u8),
            ..Default::default()
        });
    let wrong_bits =
        build_lnp22_qrom_soundness_profile_params(Lnp22QromSoundnessProfileParamsOverrides {
            challenge_digest_bits: Some(256_u16),
            ..Default::default()
        });
    let outer_rep =
        build_lnp22_qrom_soundness_profile_params(Lnp22QromSoundnessProfileParamsOverrides {
            outer_parallel_repetitions: Some(1_u8),
            ..Default::default()
        });

    // Act
    let c_bar_res = Lnp22QromSoundnessProfile::try_new(non_unit_c_bar);
    let zero_c_bar_res = Lnp22QromSoundnessProfile::try_new(zero_c_bar);
    let alpha_res = Lnp22QromSoundnessProfile::try_new(non_unit_alpha);
    let rounds_res = Lnp22QromSoundnessProfile::try_new(wrong_rounds);
    let bits_res = Lnp22QromSoundnessProfile::try_new(wrong_bits);
    let rep_res = Lnp22QromSoundnessProfile::try_new(outer_rep);
    let valid_profile =
        Lnp22QromSoundnessProfile::try_new(CANONICAL_LNP22_QROM_SOUNDNESS_PROFILE_PARAMS)
            .expect("canonical LNP22 soundness profile parameters succeed");

    // Assert
    assert_eq!(
        usize::from(LNP22_QROM_FIAT_SHAMIR_ROUNDS),
        LNP22_FIAT_SHAMIR_ROUND_COUNT
    );
    assert_eq!(
        c_bar_res,
        Err(DeliveryProofDeclarationError::NonUnitLnp22NormRelaxation {
            attempted_c_bar: 2_u8,
        })
    );
    assert_eq!(
        zero_c_bar_res,
        Err(DeliveryProofDeclarationError::NonUnitLnp22NormRelaxation {
            attempted_c_bar: 0_u8,
        })
    );
    assert_eq!(
        alpha_res,
        Err(DeliveryProofDeclarationError::NonUnitLnp22NormSlack {
            attempted_alpha_slack: 2_u8,
        })
    );
    assert_eq!(
        rounds_res,
        Err(
            DeliveryProofDeclarationError::InvalidLnp22FiatShamirRoundCount {
                expected_rounds: LNP22_QROM_FIAT_SHAMIR_ROUNDS,
                actual_rounds: 3_u8,
            }
        )
    );
    assert_eq!(
        bits_res,
        Err(
            DeliveryProofDeclarationError::InvalidLnp22ChallengeDigestBits {
                expected_bits: LNP22_QROM_CHALLENGE_DIGEST_BITS,
                actual_bits: 256_u16,
            }
        )
    );
    assert_eq!(
        rep_res,
        Err(
            DeliveryProofDeclarationError::OuterParallelRepetitionForbidden {
                attempted_repetitions: 1_u8,
            }
        )
    );
    assert_eq!(
        valid_profile.norm_relaxation_c_bar(),
        EXACT_LNP22_NORM_RELAXATION_C_BAR
    );
    assert_eq!(
        valid_profile.norm_slack_alpha(),
        EXACT_LNP22_NORM_SLACK_ALPHA
    );
    assert_eq!(
        valid_profile.fiat_shamir_rounds(),
        LNP22_QROM_FIAT_SHAMIR_ROUNDS
    );
    assert_eq!(
        valid_profile.challenge_digest_bits(),
        LNP22_QROM_CHALLENGE_DIGEST_BITS
    );
    assert_eq!(
        valid_profile.outer_parallel_repetitions(),
        FORBIDDEN_OUTER_PARALLEL_REPETITIONS
    );
} // lnp22_qrom_soundness_profile_enforces_unit_relaxation_four_rounds_512_bits_and_zero_outer_repetition
