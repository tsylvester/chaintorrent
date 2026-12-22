//! Unit tests for `PendingSettlementBackoffBounds`, `HardZeroizationPolicy`, `ConsumptionStageExecutionContext`, and `UnverifiedAbsentPlaintextSlice` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::MAX_VERIFIED_SLICE_BYTES;

use super::interface::{
    ConsumptionDeclarationError, ConsumptionStageExecutionContext, DeviceAuthorizationStatus,
    HardZeroizationPolicy, IntervalZeroizationAction, MAX_BACKOFF_CEILING_DELAY_MILLIS,
    MAX_BACKOFF_INITIAL_DELAY_MILLIS, MAX_JITTER_BASIS_POINTS,
    MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS, MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
    MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, PendingSettlementBackoffBounds,
    UnverifiedAbsentPlaintextSlice,
};
use super::mock::{
    ConsumptionStageExecutionContextParamsOverrides,
    HardZeroizationPolicyConstructorParamsOverrides, IntervalTransitionParamsOverrides,
    PendingSettlementBackoffParamsOverrides,
    UnverifiedAbsentPlaintextSliceConstructorParamsOverrides,
    build_consumption_stage_execution_context_params, build_hard_zeroization_policy,
    build_hard_zeroization_policy_constructor_params, build_interval_transition_params,
    build_pending_settlement_backoff_bounds, build_pending_settlement_backoff_params,
    build_unverified_absent_plaintext_slice_constructor_params,
};

/// Covers: EC-05, XA-10, BRANCH-BACKOFF-ATTEMPTS-OUT-OF-BOUNDS, BRANCH-BACKOFF-DELAY-BOUNDS-INVALID, BRANCH-BACKOFF-JITTER-OUT-OF-BOUNDS, BRANCH-BACKOFF-VALID, BRANCH-BACKOFF-BUDGET-EXHAUSTED, BRANCH-BACKOFF-EXPONENTIAL-CAPPED, BRANCH-BACKOFF-EXPONENTIAL-UNCAPPED
/// Contract: PendingSettlementBackoffBounds validates attempt, delay, deadline, and jitter bounds and computes checked exponential backoff ceilings capped at max_delay_millis without overflow.
/// Arrange: out-of-bounds attempt, delay/deadline, and jitter parameter sets plus a valid backoff policy queried at uncapped, capped, overflow-shift, and exhausted attempt indices.
/// Act: call PendingSettlementBackoffBounds::try_new and compute_retry_delay_ceiling_millis.
/// Assert: invalid configs return exact ConsumptionDeclarationError variants; valid config returns exact uncapped, clamped, and RetryBudgetExhausted results.
#[test]
fn pending_settlement_backoff_bounds_validates_and_computes_checked_delays() {
    // Arrange
    let invalid_cases = [
        (
            "attempts_zero",
            "BRANCH-BACKOFF-ATTEMPTS-OUT-OF-BOUNDS",
            build_pending_settlement_backoff_params(PendingSettlementBackoffParamsOverrides {
                max_attempts: Some(0_u16),
                ..Default::default()
            }),
            ConsumptionDeclarationError::RetryAttemptBoundOutOfBounds {
                actual_attempts: 0_u16,
                min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                max_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
            },
        ),
        (
            "attempts_above_max",
            "BRANCH-BACKOFF-ATTEMPTS-OUT-OF-BOUNDS",
            build_pending_settlement_backoff_params(PendingSettlementBackoffParamsOverrides {
                max_attempts: Some(MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS.saturating_add(1_u16)),
                ..Default::default()
            }),
            ConsumptionDeclarationError::RetryAttemptBoundOutOfBounds {
                actual_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS.saturating_add(1_u16),
                min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                max_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
            },
        ),
        (
            "initial_delay_zero",
            "BRANCH-BACKOFF-DELAY-BOUNDS-INVALID",
            build_pending_settlement_backoff_params(PendingSettlementBackoffParamsOverrides {
                initial_delay_millis: Some(0_u64),
                ..Default::default()
            }),
            ConsumptionDeclarationError::BackoffDelayBoundsInvalid {
                initial_delay_millis: 0_u64,
                max_delay_millis: 16_000_u64,
                total_deadline_millis: 120_000_u64,
            },
        ),
        (
            "initial_delay_above_max",
            "BRANCH-BACKOFF-DELAY-BOUNDS-INVALID",
            build_pending_settlement_backoff_params(PendingSettlementBackoffParamsOverrides {
                initial_delay_millis: Some(MAX_BACKOFF_INITIAL_DELAY_MILLIS.saturating_add(1_u64)),
                max_delay_millis: Some(MAX_BACKOFF_CEILING_DELAY_MILLIS),
                total_deadline_millis: Some(MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS),
                ..Default::default()
            }),
            ConsumptionDeclarationError::BackoffDelayBoundsInvalid {
                initial_delay_millis: MAX_BACKOFF_INITIAL_DELAY_MILLIS.saturating_add(1_u64),
                max_delay_millis: MAX_BACKOFF_CEILING_DELAY_MILLIS,
                total_deadline_millis: MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS,
            },
        ),
        (
            "max_delay_below_initial",
            "BRANCH-BACKOFF-DELAY-BOUNDS-INVALID",
            build_pending_settlement_backoff_params(PendingSettlementBackoffParamsOverrides {
                initial_delay_millis: Some(5_000_u64),
                max_delay_millis: Some(4_000_u64),
                total_deadline_millis: Some(10_000_u64),
                ..Default::default()
            }),
            ConsumptionDeclarationError::BackoffDelayBoundsInvalid {
                initial_delay_millis: 5_000_u64,
                max_delay_millis: 4_000_u64,
                total_deadline_millis: 10_000_u64,
            },
        ),
        (
            "jitter_zero",
            "BRANCH-BACKOFF-JITTER-OUT-OF-BOUNDS",
            build_pending_settlement_backoff_params(PendingSettlementBackoffParamsOverrides {
                jitter_basis_points: Some(0_u16),
                ..Default::default()
            }),
            ConsumptionDeclarationError::JitterBasisPointsOutOfBounds {
                actual_basis_points: 0_u16,
            },
        ),
        (
            "jitter_above_max",
            "BRANCH-BACKOFF-JITTER-OUT-OF-BOUNDS",
            build_pending_settlement_backoff_params(PendingSettlementBackoffParamsOverrides {
                jitter_basis_points: Some(MAX_JITTER_BASIS_POINTS.saturating_add(1_u16)),
                ..Default::default()
            }),
            ConsumptionDeclarationError::JitterBasisPointsOutOfBounds {
                actual_basis_points: MAX_JITTER_BASIS_POINTS.saturating_add(1_u16),
            },
        ),
    ];

    // Act
    let actual_errors: Vec<(
        &str,
        &str,
        Result<PendingSettlementBackoffBounds, ConsumptionDeclarationError>,
    )> = invalid_cases
        .iter()
        .map(|(case_name, branch, params, _)| {
            (
                *case_name,
                *branch,
                PendingSettlementBackoffBounds::try_new(*params),
            )
        })
        .collect();
    let backoff =
        build_pending_settlement_backoff_bounds(PendingSettlementBackoffParamsOverrides {
            max_attempts: Some(64_u16),
            initial_delay_millis: Some(500_u64),
            max_delay_millis: Some(4_000_u64),
            total_deadline_millis: Some(60_000_u64),
            jitter_basis_points: Some(1_500_u16),
        });
    let d0 = backoff.compute_retry_delay_ceiling_millis(0_u16);
    let d2 = backoff.compute_retry_delay_ceiling_millis(2_u16);
    let d3_capped = backoff.compute_retry_delay_ceiling_millis(3_u16);
    let d63_overflow_clamped = backoff.compute_retry_delay_ceiling_millis(63_u16);
    let exhausted = backoff.compute_retry_delay_ceiling_millis(64_u16);

    // Assert
    for ((case_name, branch, res), (_, _, _, expected_err)) in
        actual_errors.into_iter().zip(invalid_cases.iter())
    {
        assert_eq!(
            res,
            Err(expected_err.clone()),
            "case {case_name} ({branch})"
        );
    }
    assert_eq!(backoff.max_attempts(), 64_u16);
    assert_eq!(backoff.initial_delay_millis(), 500_u64);
    assert_eq!(backoff.max_delay_millis(), 4_000_u64);
    assert_eq!(backoff.total_deadline_millis(), 60_000_u64);
    assert_eq!(backoff.jitter_basis_points(), 1_500_u16);
    assert_eq!(d0, Ok(500_u64));
    assert_eq!(d2, Ok(2_000_u64));
    assert_eq!(d3_capped, Ok(4_000_u64));
    assert_eq!(d63_overflow_clamped, Ok(4_000_u64));
    assert_eq!(
        exhausted,
        Err(ConsumptionDeclarationError::RetryBudgetExhausted {
            attempt_index: 64_u16,
            max_attempts: 64_u16,
        })
    );
} // pending_settlement_backoff_bounds_validates_and_computes_checked_delays

/// Covers: EC-04, EC-08, CR-07, BRANCH-HARD-POLICY-ZEROIZATION-TIER-NOT-HARD, BRANCH-HARD-POLICY-STOP-TIER-EXCEEDS-HARD, BRANCH-HARD-POLICY-PERSISTENT-CUSTODY-NOT-RETAINED, BRANCH-HARD-POLICY-REVOKED-PURGE-DISABLED, BRANCH-HARD-POLICY-MEMORY-ONLY-SET-INVALID, BRANCH-HARD-POLICY-VALID
/// Contract: HardZeroizationPolicy enforces HARD destruction tier, <= Hard stop tier, persistent custody retention, revoked-device purge, and strictly MemoryOnly decrypt material set, and delegates evaluate_transition deterministically.
/// Arrange: invalid parameter cases for each policy invariant plus a valid HardZeroizationPolicy and transition inputs.
/// Act: call HardZeroizationPolicy::try_new on all cases and evaluate_transition on the valid policy.
/// Assert: each invalid case returns its exact ConsumptionDeclarationError and evaluate_transition returns StopNewAttemptsRetainDecryptState at Soft and DestroyDecryptMaterialRetainPersistentCustody at Hard.
#[test]
fn hard_zeroization_policy_enforces_invariants_and_evaluates_transitions() {
    // Arrange
    let missing_cipher_state = BTreeSet::from([
        SecretMaterialKind::DecryptedCredential,
        SecretMaterialKind::PieceGroupKey,
        SecretMaterialKind::DerivedKeyMaterial,
    ]);
    let with_custody_protected = BTreeSet::from([
        SecretMaterialKind::DecryptedCredential,
        SecretMaterialKind::PieceGroupKey,
        SecretMaterialKind::CipherState,
        SecretMaterialKind::DerivedKeyMaterial,
        SecretMaterialKind::RecipientEnvelopeSecret,
    ]);
    let invalid_cases = [
        (
            "zeroization_tier_soft",
            "BRANCH-HARD-POLICY-ZEROIZATION-TIER-NOT-HARD",
            build_hard_zeroization_policy_constructor_params(
                HardZeroizationPolicyConstructorParamsOverrides {
                    destroy_decrypt_material_tier: Some(SettlementTierIdentifier::Soft),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::ZeroizationTierMustBeHard {
                actual_tier: SettlementTierIdentifier::Soft,
            },
        ),
        (
            "stop_tier_exceeds_hard",
            "BRANCH-HARD-POLICY-STOP-TIER-EXCEEDS-HARD",
            build_hard_zeroization_policy_constructor_params(
                HardZeroizationPolicyConstructorParamsOverrides {
                    stop_attempts_tier: Some(SettlementTierIdentifier::Settled),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::StopAttemptsTierExceedsHard {
                actual_tier: SettlementTierIdentifier::Settled,
            },
        ),
        (
            "persistent_custody_not_retained",
            "BRANCH-HARD-POLICY-PERSISTENT-CUSTODY-NOT-RETAINED",
            build_hard_zeroization_policy_constructor_params(
                HardZeroizationPolicyConstructorParamsOverrides {
                    retain_persistent_custody_on_interval_end: Some(false),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::PersistentCustodyMustBeRetainedOnIntervalEnd,
        ),
        (
            "revoked_purge_disabled",
            "BRANCH-HARD-POLICY-REVOKED-PURGE-DISABLED",
            build_hard_zeroization_policy_constructor_params(
                HardZeroizationPolicyConstructorParamsOverrides {
                    purge_envelopes_on_device_revocation: Some(false),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::RevokedDevicePurgeMustBeEnabled,
        ),
        (
            "missing_required_memory_only_kind",
            "BRANCH-HARD-POLICY-MEMORY-ONLY-SET-INVALID",
            build_hard_zeroization_policy_constructor_params(
                HardZeroizationPolicyConstructorParamsOverrides {
                    memory_only_material_kinds: Some(missing_cipher_state),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::MemoryOnlyMaterialSetInvalid,
        ),
        (
            "contains_custody_protected_kind",
            "BRANCH-HARD-POLICY-MEMORY-ONLY-SET-INVALID",
            build_hard_zeroization_policy_constructor_params(
                HardZeroizationPolicyConstructorParamsOverrides {
                    memory_only_material_kinds: Some(with_custody_protected),
                    ..Default::default()
                },
            ),
            ConsumptionDeclarationError::MemoryOnlyMaterialSetInvalid,
        ),
    ];

    // Act
    let actual_errors: Vec<(
        &str,
        &str,
        Result<HardZeroizationPolicy, ConsumptionDeclarationError>,
    )> = invalid_cases
        .iter()
        .map(|(case_name, branch, params, _)| {
            (
                *case_name,
                *branch,
                HardZeroizationPolicy::try_new(params.clone()),
            )
        })
        .collect();
    let policy =
        build_hard_zeroization_policy(HardZeroizationPolicyConstructorParamsOverrides::default());
    let at_soft = policy.evaluate_transition(build_interval_transition_params(
        IntervalTransitionParamsOverrides {
            observed_transfer_out_tier: Some(Some(SettlementTierIdentifier::Soft)),
            device_status: Some(DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow),
        },
    ));
    let at_hard = policy.evaluate_transition(build_interval_transition_params(
        IntervalTransitionParamsOverrides {
            observed_transfer_out_tier: Some(Some(SettlementTierIdentifier::Hard)),
            device_status: Some(DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow),
        },
    ));

    // Assert
    for ((case_name, branch, res), (_, _, _, expected_err)) in
        actual_errors.into_iter().zip(invalid_cases.iter())
    {
        assert_eq!(
            res,
            Err(expected_err.clone()),
            "case {case_name} ({branch})"
        );
    }
    assert_eq!(policy.stop_attempts_tier(), SettlementTierIdentifier::Soft);
    assert_eq!(
        policy.destroy_decrypt_material_tier(),
        SettlementTierIdentifier::Hard
    );
    assert!(policy.retain_persistent_custody_on_interval_end());
    assert!(policy.purge_envelopes_on_device_revocation());
    assert_eq!(policy.memory_only_material_kinds().len(), 4);
    assert_eq!(
        at_soft,
        IntervalZeroizationAction::StopNewAttemptsRetainDecryptState
    );
    assert_eq!(
        at_hard,
        IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody
    );
} // hard_zeroization_policy_enforces_invariants_and_evaluates_transitions

/// Covers: EC-07, BRANCH-EXECUTION-CONTEXT-VALID, BRANCH-UNVERIFIED-PLAINTEXT-SLICE-OUT-OF-BOUNDS, BRANCH-UNVERIFIED-PLAINTEXT-SLICE-VALID
/// Contract: ConsumptionStageExecutionContext::new binds run_key and input_fingerprint infallibly; UnverifiedAbsentPlaintextSlice admits 0-byte root-leaf and valid bounded non-empty slices while refusing out-of-bounds or overflowed ranges.
/// Arrange: valid execution-context params, 0-byte valid/invalid slices, empty non-zero slice, over-ceiling slice, overflowed slice, and valid non-empty slice.
/// Act: invoke ConsumptionStageExecutionContext::new and UnverifiedAbsentPlaintextSlice::try_new across all cases.
/// Assert: execution context exposes exact run_key and input_fingerprint; valid Absent slices succeed and every out-of-bounds case returns exact UnverifiedPlaintextSliceOutOfBounds.
#[test]
fn execution_context_and_unverified_absent_plaintext_slice_enforce_bounds() {
    // Arrange
    let ctx_params = build_consumption_stage_execution_context_params(
        ConsumptionStageExecutionContextParamsOverrides::default(),
    );
    let zero_valid = build_unverified_absent_plaintext_slice_constructor_params(
        UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
            total_byte_length: Some(0_u64),
            slice_start: Some(0_u64),
            plaintext_bytes: Some(Vec::new()),
        },
    );
    let non_empty_valid = build_unverified_absent_plaintext_slice_constructor_params(
        UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
            total_byte_length: Some(128_u64),
            slice_start: Some(64_u64),
            plaintext_bytes: Some(vec![0x55_u8; 64]),
        },
    );
    let over_ceiling_total = u64::try_from(MAX_VERIFIED_SLICE_BYTES)
        .expect("fits u64")
        .saturating_add(10_u64);
    let over_ceiling_len = MAX_VERIFIED_SLICE_BYTES.saturating_add(1);
    let invalid_cases = [
        (
            "zero_total_nonzero_start",
            "BRANCH-UNVERIFIED-PLAINTEXT-SLICE-OUT-OF-BOUNDS",
            build_unverified_absent_plaintext_slice_constructor_params(
                UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
                    total_byte_length: Some(0_u64),
                    slice_start: Some(1_u64),
                    plaintext_bytes: Some(Vec::new()),
                },
            ),
            ConsumptionDeclarationError::UnverifiedPlaintextSliceOutOfBounds {
                total_byte_length: 0_u64,
                slice_start: 1_u64,
                slice_byte_length: 0,
            },
        ),
        (
            "zero_total_nonempty_bytes",
            "BRANCH-UNVERIFIED-PLAINTEXT-SLICE-OUT-OF-BOUNDS",
            build_unverified_absent_plaintext_slice_constructor_params(
                UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
                    total_byte_length: Some(0_u64),
                    slice_start: Some(0_u64),
                    plaintext_bytes: Some(vec![0x01_u8]),
                },
            ),
            ConsumptionDeclarationError::UnverifiedPlaintextSliceOutOfBounds {
                total_byte_length: 0_u64,
                slice_start: 0_u64,
                slice_byte_length: 1,
            },
        ),
        (
            "nonzero_total_empty_slice",
            "BRANCH-UNVERIFIED-PLAINTEXT-SLICE-OUT-OF-BOUNDS",
            build_unverified_absent_plaintext_slice_constructor_params(
                UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
                    total_byte_length: Some(64_u64),
                    slice_start: Some(0_u64),
                    plaintext_bytes: Some(Vec::new()),
                },
            ),
            ConsumptionDeclarationError::UnverifiedPlaintextSliceOutOfBounds {
                total_byte_length: 64_u64,
                slice_start: 0_u64,
                slice_byte_length: 0,
            },
        ),
        (
            "slice_exceeds_max_verified_bytes",
            "BRANCH-UNVERIFIED-PLAINTEXT-SLICE-OUT-OF-BOUNDS",
            build_unverified_absent_plaintext_slice_constructor_params(
                UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
                    total_byte_length: Some(over_ceiling_total),
                    slice_start: Some(0_u64),
                    plaintext_bytes: Some(vec![0x11_u8; over_ceiling_len]),
                },
            ),
            ConsumptionDeclarationError::UnverifiedPlaintextSliceOutOfBounds {
                total_byte_length: over_ceiling_total,
                slice_start: 0_u64,
                slice_byte_length: over_ceiling_len,
            },
        ),
        (
            "slice_start_addition_overflow",
            "BRANCH-UNVERIFIED-PLAINTEXT-SLICE-OUT-OF-BOUNDS",
            build_unverified_absent_plaintext_slice_constructor_params(
                UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
                    total_byte_length: Some(100_u64),
                    slice_start: Some(u64::MAX),
                    plaintext_bytes: Some(vec![0x22_u8; 2]),
                },
            ),
            ConsumptionDeclarationError::UnverifiedPlaintextSliceOutOfBounds {
                total_byte_length: 100_u64,
                slice_start: u64::MAX,
                slice_byte_length: 2,
            },
        ),
        (
            "slice_end_exceeds_total",
            "BRANCH-UNVERIFIED-PLAINTEXT-SLICE-OUT-OF-BOUNDS",
            build_unverified_absent_plaintext_slice_constructor_params(
                UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
                    total_byte_length: Some(100_u64),
                    slice_start: Some(90_u64),
                    plaintext_bytes: Some(vec![0x33_u8; 11]),
                },
            ),
            ConsumptionDeclarationError::UnverifiedPlaintextSliceOutOfBounds {
                total_byte_length: 100_u64,
                slice_start: 90_u64,
                slice_byte_length: 11,
            },
        ),
    ];

    // Act
    let ctx = ConsumptionStageExecutionContext::new(ctx_params);
    let zero_slice = UnverifiedAbsentPlaintextSlice::try_new(zero_valid);
    let non_empty_slice = UnverifiedAbsentPlaintextSlice::try_new(non_empty_valid);
    let invalid_results: Vec<(
        &str,
        &str,
        Result<UnverifiedAbsentPlaintextSlice, ConsumptionDeclarationError>,
    )> = invalid_cases
        .iter()
        .map(|(case_name, branch, params, _)| {
            (
                *case_name,
                *branch,
                UnverifiedAbsentPlaintextSlice::try_new(params.clone()),
            )
        })
        .collect();

    // Assert
    assert_eq!(ctx.run_key(), &ctx_params.run_key);
    assert_eq!(ctx.input_fingerprint(), &ctx_params.input_fingerprint);
    let zero_slice = zero_slice.expect("0-byte Absent root-leaf slice is admitted");
    assert_eq!(zero_slice.total_byte_length(), 0_u64);
    assert_eq!(zero_slice.slice_start(), 0_u64);
    assert!(zero_slice.plaintext_bytes().is_empty());
    let non_empty_slice = non_empty_slice.expect("in-bounds non-empty Absent slice is admitted");
    assert_eq!(non_empty_slice.total_byte_length(), 128_u64);
    assert_eq!(non_empty_slice.slice_start(), 64_u64);
    assert_eq!(non_empty_slice.plaintext_bytes().len(), 64);
    for ((case_name, branch, res), (_, _, _, expected_err)) in
        invalid_results.into_iter().zip(invalid_cases.iter())
    {
        assert_eq!(
            res,
            Err(expected_err.clone()),
            "case {case_name} ({branch})"
        );
    }
} // execution_context_and_unverified_absent_plaintext_slice_enforce_bounds
