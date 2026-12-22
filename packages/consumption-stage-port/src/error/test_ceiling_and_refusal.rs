//! Unit tests proving `PendingSettlementCeilingReport` validation/projection and `ConsumptionStageRefusalDetail` kind/disposition admissibility for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    ConsumptionCrossSlotRelation, ConsumptionInputSlot, ConsumptionStageIdentifier,
    MAX_BACKOFF_CEILING_DELAY_MILLIS, MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS,
    MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS, MIN_BACKOFF_DELAY_MILLIS,
    MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS, PendingSettlementBackoffParamsOverrides,
    build_pending_settlement_backoff_bounds,
};

use super::interface::{
    ConsumptionStageDisposition, ConsumptionStageErrorValidationError,
    ConsumptionStageRefusalDetail, ConsumptionStageRefusalDetailKind, DeviceRejectionReason,
    IntervalStopReason, PendingSettlementCeilingReport, QuorumRejectionReason,
};
use super::mock::{
    PendingSettlementCeilingFromBoundsParamsOverrides,
    PendingSettlementCeilingReportParamsOverrides,
    build_pending_settlement_ceiling_from_bounds_params, build_pending_settlement_ceiling_report,
    build_pending_settlement_ceiling_report_params,
};

/// Covers: EC-05, XA-10, BRANCH-CEILING-REPORT-ATTEMPTS-OUT-OF-BOUNDS
/// Contract: `PendingSettlementCeilingReport::try_new` rejects zero, inverted, or out-of-range retry attempt counts with `RetryAttemptsOutOfBounds`.
/// Arrange: four out-of-bounds `(attempts_made, max_attempts)` cases covering below-min attempts, below-min max, above-ceiling max, and attempts exceeding max.
/// Act: call `PendingSettlementCeilingReport::try_new` on each case built from `build_pending_settlement_ceiling_report_params`.
/// Assert: every case returns the exact `RetryAttemptsOutOfBounds` validation error.
#[test]
fn ceiling_report_try_new_refuses_out_of_bounds_attempt_counts() {
    // Arrange
    let cases = [
        (0_u16, 4_u16),
        (1_u16, 0_u16),
        (1_u16, MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS + 1_u16),
        (6_u16, 5_u16),
    ];

    // Act & Assert
    for (attempts_made, max_attempts) in cases {
        let params = build_pending_settlement_ceiling_report_params(
            PendingSettlementCeilingReportParamsOverrides {
                attempts_made: Some(attempts_made),
                max_attempts: Some(max_attempts),
                ..Default::default()
            },
        );
        let result = PendingSettlementCeilingReport::try_new(params);
        assert_eq!(
            result,
            Err(
                ConsumptionStageErrorValidationError::RetryAttemptsOutOfBounds {
                    attempts_made,
                    max_attempts,
                    min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                    ceiling_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                }
            )
        );
    }
} // ceiling_report_try_new_refuses_out_of_bounds_attempt_counts

/// Covers: XA-10, BRANCH-CEILING-REPORT-DELAY-OR-DEADLINE-OUT-OF-BOUNDS
/// Contract: `PendingSettlementCeilingReport::try_new` rejects out-of-bounds or inverted `max_delay_millis` and `total_deadline_millis` with `BackoffCeilingOutOfBounds`.
/// Arrange: four cases with valid attempts covering zero max_delay, above-ceiling max_delay, deadline below max_delay, and deadline above ceiling.
/// Act: call `PendingSettlementCeilingReport::try_new` on each case.
/// Assert: every case returns the exact `BackoffCeilingOutOfBounds` validation error.
#[test]
fn ceiling_report_try_new_refuses_out_of_bounds_delay_or_deadline() {
    // Arrange
    let cases = [
        (0_u64, 5_000_u64),
        (
            MAX_BACKOFF_CEILING_DELAY_MILLIS + 1_u64,
            MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS,
        ),
        (10_000_u64, 9_999_u64),
        (10_000_u64, MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS + 1_u64),
    ];

    // Act & Assert
    for (max_delay_millis, total_deadline_millis) in cases {
        let params = build_pending_settlement_ceiling_report_params(
            PendingSettlementCeilingReportParamsOverrides {
                max_delay_millis: Some(max_delay_millis),
                total_deadline_millis: Some(total_deadline_millis),
                ..Default::default()
            },
        );
        let result = PendingSettlementCeilingReport::try_new(params);
        assert_eq!(
            result,
            Err(
                ConsumptionStageErrorValidationError::BackoffCeilingOutOfBounds {
                    max_delay_millis,
                    total_deadline_millis,
                }
            )
        );
    }
} // ceiling_report_try_new_refuses_out_of_bounds_delay_or_deadline

/// Covers: EC-05, XA-10, BRANCH-CEILING-REPORT-VALID
/// Contract: `PendingSettlementCeilingReport::try_new` admits valid attempt, delay, and deadline bounds at minimum, maximum, and default values and exposes exact getters.
/// Arrange: minimum-bound params, maximum-bound params, and builder-default report.
/// Act: construct via `PendingSettlementCeilingReport::try_new` and read all four getters.
/// Assert: every valid boundary succeeds and all getters match the supplied inputs.
#[test]
fn ceiling_report_try_new_admits_valid_boundaries_and_exposes_getters() {
    // Arrange
    let min_params = build_pending_settlement_ceiling_report_params(
        PendingSettlementCeilingReportParamsOverrides {
            attempts_made: Some(MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS),
            max_attempts: Some(MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS),
            max_delay_millis: Some(MIN_BACKOFF_DELAY_MILLIS),
            total_deadline_millis: Some(MIN_BACKOFF_DELAY_MILLIS),
        },
    );
    let max_params = build_pending_settlement_ceiling_report_params(
        PendingSettlementCeilingReportParamsOverrides {
            attempts_made: Some(MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS),
            max_attempts: Some(MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS),
            max_delay_millis: Some(MAX_BACKOFF_CEILING_DELAY_MILLIS),
            total_deadline_millis: Some(MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS),
        },
    );

    // Act
    let min_report = PendingSettlementCeilingReport::try_new(min_params)
        .expect("minimum ceiling bounds are admitted");
    let max_report = PendingSettlementCeilingReport::try_new(max_params)
        .expect("maximum ceiling bounds are admitted");
    let default_report = build_pending_settlement_ceiling_report(Default::default());

    // Assert
    assert_eq!(
        min_report.attempts_made(),
        MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS
    );
    assert_eq!(
        min_report.max_attempts(),
        MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS
    );
    assert_eq!(min_report.max_delay_millis(), MIN_BACKOFF_DELAY_MILLIS);
    assert_eq!(min_report.total_deadline_millis(), MIN_BACKOFF_DELAY_MILLIS);
    assert_eq!(
        max_report.attempts_made(),
        MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS
    );
    assert_eq!(
        max_report.max_attempts(),
        MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS
    );
    assert_eq!(
        max_report.max_delay_millis(),
        MAX_BACKOFF_CEILING_DELAY_MILLIS
    );
    assert_eq!(
        max_report.total_deadline_millis(),
        MAX_PENDING_SETTLEMENT_DEADLINE_MILLIS
    );
    assert!(default_report.attempts_made() <= default_report.max_attempts());
    assert!(default_report.max_delay_millis() <= default_report.total_deadline_millis());
} // ceiling_report_try_new_admits_valid_boundaries_and_exposes_getters

/// Covers: XA-10, BRANCH-CEILING-REPORT-FROM-BACKOFF-BOUNDS-OUT-OF-BOUNDS
/// Contract: `PendingSettlementCeilingReport::from_backoff_bounds` refuses `attempts_made < MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS` or `attempts_made > backoff_bounds.max_attempts()`.
/// Arrange: validated `PendingSettlementBackoffBounds` with `max_attempts = 4` and out-of-range `attempts_made` values `0` and `5`.
/// Act: invoke `PendingSettlementCeilingReport::from_backoff_bounds` for each out-of-range attempt count.
/// Assert: both return exact `RetryAttemptsOutOfBounds` errors citing `backoff_bounds.max_attempts()`.
#[test]
fn ceiling_report_from_backoff_bounds_refuses_attempts_outside_bounds() {
    // Arrange
    let bounds = build_pending_settlement_backoff_bounds(PendingSettlementBackoffParamsOverrides {
        max_attempts: Some(4_u16),
        ..Default::default()
    });
    let invalid_attempts = [0_u16, 5_u16];

    // Act & Assert
    for attempts_made in invalid_attempts {
        let params = build_pending_settlement_ceiling_from_bounds_params(
            &bounds,
            PendingSettlementCeilingFromBoundsParamsOverrides {
                attempts_made: Some(attempts_made),
            },
        );
        let result = PendingSettlementCeilingReport::from_backoff_bounds(params);
        assert_eq!(
            result,
            Err(
                ConsumptionStageErrorValidationError::RetryAttemptsOutOfBounds {
                    attempts_made,
                    max_attempts: 4_u16,
                    min_attempts: MIN_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                    ceiling_attempts: MAX_PENDING_SETTLEMENT_RETRY_ATTEMPTS,
                }
            )
        );
    }
} // ceiling_report_from_backoff_bounds_refuses_attempts_outside_bounds

/// Covers: EC-05, XA-10, BRANCH-CEILING-REPORT-FROM-BACKOFF-BOUNDS-VALID
/// Contract: `PendingSettlementCeilingReport::from_backoff_bounds` projects `max_attempts`, `max_delay_millis`, and `total_deadline_millis` directly from `PendingSettlementBackoffBounds`.
/// Arrange: validated `PendingSettlementBackoffBounds` with custom ceilings and `attempts_made = 3`.
/// Act: invoke `PendingSettlementCeilingReport::from_backoff_bounds`.
/// Assert: returns `Ok(report)` whose getters match `attempts_made` and every ceiling from `backoff_bounds`.
#[test]
fn ceiling_report_from_backoff_bounds_projects_validated_bounds() {
    // Arrange
    let bounds = build_pending_settlement_backoff_bounds(PendingSettlementBackoffParamsOverrides {
        max_attempts: Some(6_u16),
        initial_delay_millis: Some(100_u64),
        max_delay_millis: Some(8_000_u64),
        total_deadline_millis: Some(60_000_u64),
        jitter_basis_points: Some(250_u16),
    });
    let params = build_pending_settlement_ceiling_from_bounds_params(
        &bounds,
        PendingSettlementCeilingFromBoundsParamsOverrides {
            attempts_made: Some(3_u16),
        },
    );

    // Act
    let report = PendingSettlementCeilingReport::from_backoff_bounds(params)
        .expect("in-range attempts_made projects backoff bounds cleanly");

    // Assert
    assert_eq!(report.attempts_made(), 3_u16);
    assert_eq!(report.max_attempts(), bounds.max_attempts());
    assert_eq!(report.max_delay_millis(), bounds.max_delay_millis());
    assert_eq!(
        report.total_deadline_millis(),
        bounds.total_deadline_millis()
    );
} // ceiling_report_from_backoff_bounds_projects_validated_bounds

fn all_sample_refusal_details() -> Vec<(
    ConsumptionStageRefusalDetail,
    ConsumptionStageRefusalDetailKind,
)> {
    let ceiling_report = build_pending_settlement_ceiling_report(Default::default());
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    vec![
        (
            ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ConsumptionInputSlot::HashCard,
            },
            ConsumptionStageRefusalDetailKind::ReceiptFormRefusal,
        ),
        (
            ConsumptionStageRefusalDetail::UnselectedIdentifier {
                identifier: ConsumptionStageIdentifier::ReadPath,
            },
            ConsumptionStageRefusalDetailKind::UnselectedIdentifier,
        ),
        (
            ConsumptionStageRefusalDetail::ReplayedFailure { outcome },
            ConsumptionStageRefusalDetailKind::ReplayedFailure,
        ),
        (
            ConsumptionStageRefusalDetail::LiveLeaseConflict,
            ConsumptionStageRefusalDetailKind::LiveLeaseConflict,
        ),
        (
            ConsumptionStageRefusalDetail::KeyPayloadMismatch,
            ConsumptionStageRefusalDetailKind::KeyPayloadMismatch,
        ),
        (
            ConsumptionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            ConsumptionStageRefusalDetailKind::AlreadyClaimedSingleUseOutput,
        ),
        (
            ConsumptionStageRefusalDetail::CrossSlotRelationViolation {
                relation: ConsumptionCrossSlotRelation::PlaintextMatchesOptionC1AssetRoot,
            },
            ConsumptionStageRefusalDetailKind::CrossSlotRelationViolation,
        ),
        (
            ConsumptionStageRefusalDetail::QuorumViewRejection {
                reason: QuorumRejectionReason::DivergentStateAtCommonReference,
            },
            ConsumptionStageRefusalDetailKind::QuorumViewRejection,
        ),
        (
            ConsumptionStageRefusalDetail::DeviceAuthorizationRejection {
                reason: DeviceRejectionReason::RevokedPurgeRequired,
            },
            ConsumptionStageRefusalDetailKind::DeviceAuthorizationRejection,
        ),
        (
            ConsumptionStageRefusalDetail::AttemptDenied,
            ConsumptionStageRefusalDetailKind::AttemptDenied,
        ),
        (
            ConsumptionStageRefusalDetail::PendingSettlementRetryExhausted { ceiling_report },
            ConsumptionStageRefusalDetailKind::PendingSettlementRetryExhausted,
        ),
        (
            ConsumptionStageRefusalDetail::IntervalTransferObserved {
                observed_tier: SettlementTierIdentifier::Hard,
                stop_reason: IntervalStopReason::DestroyDecryptMaterialRetainPersistentCustody,
            },
            ConsumptionStageRefusalDetailKind::IntervalTransferObserved,
        ),
        (
            ConsumptionStageRefusalDetail::PreDecapsulationCheckFailure {
                slot: ConsumptionInputSlot::Capsule,
            },
            ConsumptionStageRefusalDetailKind::PreDecapsulationCheckFailure,
        ),
        (
            ConsumptionStageRefusalDetail::PlaintextIntegrityMismatch {
                disclosure_mode: PlaintextRootDisclosureMode::Public,
            },
            ConsumptionStageRefusalDetailKind::PlaintextIntegrityMismatch,
        ),
    ]
}

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, XA-06, XA-10, BRANCH-REFUSAL-DETAIL-KIND
/// Contract: `ConsumptionStageRefusalDetail::kind` maps every one of the fourteen closed refusal detail variants onto its matching `ConsumptionStageRefusalDetailKind`.
/// Arrange: one sample instance for each of the fourteen `ConsumptionStageRefusalDetail` variants.
/// Act: invoke `detail.kind()` across all fourteen samples.
/// Assert: every sample maps to its exact expected discriminant and covers all of `ConsumptionStageRefusalDetailKind::ALL`.
#[test]
fn refusal_detail_kind_maps_every_variant_one_to_one() {
    // Arrange
    let samples = all_sample_refusal_details();

    // Act
    let actual_kinds: Vec<ConsumptionStageRefusalDetailKind> =
        samples.iter().map(|(detail, _)| detail.kind()).collect();

    // Assert
    let expected_kinds: Vec<ConsumptionStageRefusalDetailKind> =
        samples.iter().map(|(_, expected)| *expected).collect();
    assert_eq!(actual_kinds, expected_kinds);
    assert_eq!(
        actual_kinds.as_slice(),
        &ConsumptionStageRefusalDetailKind::ALL
    );
} // refusal_detail_kind_maps_every_variant_one_to_one

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, XA-06, XA-10, BRANCH-REFUSAL-DETAIL-ADMITS-PRE-EFFECT-ONLY
/// Contract: all eleven pre-effect-only refusal detail variants admit `ValueRefusal` and `PreEffectFailure` and refuse `SettledPostEffectFailure` and `AmbiguousInFlightFailure`.
/// Arrange: all eleven pre-effect-only `ConsumptionStageRefusalDetail` samples.
/// Act: evaluate `admits_disposition` across all four `ConsumptionStageDisposition` variants for each sample.
/// Assert: each sample returns `[true, true, false, false]` over `[ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure]`.
#[test]
fn refusal_detail_pre_effect_only_variants_admit_only_value_refusal_and_pre_effect() {
    // Arrange
    let pre_effect_details: Vec<ConsumptionStageRefusalDetail> = all_sample_refusal_details()
        .into_iter()
        .filter_map(|(detail, kind)| match kind {
            ConsumptionStageRefusalDetailKind::ReplayedFailure
            | ConsumptionStageRefusalDetailKind::AlreadyClaimedSingleUseOutput
            | ConsumptionStageRefusalDetailKind::LiveLeaseConflict => None,
            ConsumptionStageRefusalDetailKind::ReceiptFormRefusal
            | ConsumptionStageRefusalDetailKind::UnselectedIdentifier
            | ConsumptionStageRefusalDetailKind::KeyPayloadMismatch
            | ConsumptionStageRefusalDetailKind::CrossSlotRelationViolation
            | ConsumptionStageRefusalDetailKind::QuorumViewRejection
            | ConsumptionStageRefusalDetailKind::DeviceAuthorizationRejection
            | ConsumptionStageRefusalDetailKind::AttemptDenied
            | ConsumptionStageRefusalDetailKind::PendingSettlementRetryExhausted
            | ConsumptionStageRefusalDetailKind::IntervalTransferObserved
            | ConsumptionStageRefusalDetailKind::PreDecapsulationCheckFailure
            | ConsumptionStageRefusalDetailKind::PlaintextIntegrityMismatch => Some(detail),
        })
        .collect();

    // Act & Assert
    assert_eq!(pre_effect_details.len(), 11);
    for detail in pre_effect_details {
        let matrix = ConsumptionStageDisposition::ALL
            .map(|disposition| detail.admits_disposition(disposition));
        assert_eq!(matrix, [true, true, false, false]);
    }
} // refusal_detail_pre_effect_only_variants_admit_only_value_refusal_and_pre_effect

/// Covers: EC-03, CR-07, BRANCH-REFUSAL-DETAIL-ADMITS-SETTLED-OR-VALUE-REFUSAL
/// Contract: `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` admit `ValueRefusal` and `SettledPostEffectFailure` and refuse `PreEffectFailure` and `AmbiguousInFlightFailure`.
/// Arrange: `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` samples.
/// Act: evaluate `admits_disposition` across all four `ConsumptionStageDisposition` variants for both samples.
/// Assert: both return `[true, false, true, false]` over `[ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure]`.
#[test]
fn refusal_detail_replayed_failure_and_already_claimed_admit_value_refusal_and_settled_post_effect()
{
    // Arrange
    let details = [
        ConsumptionStageRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        },
        ConsumptionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];

    // Act
    let matrices = details.map(|detail| {
        ConsumptionStageDisposition::ALL.map(|disposition| detail.admits_disposition(disposition))
    });

    // Assert
    assert_eq!(
        matrices,
        [[true, false, true, false], [true, false, true, false]]
    );
} // refusal_detail_replayed_failure_and_already_claimed_admit_value_refusal_and_settled_post_effect

/// Covers: EC-03, CR-07, BRANCH-REFUSAL-DETAIL-ADMITS-LIVE-LEASE-CONFLICT
/// Contract: `LiveLeaseConflict` admits `ValueRefusal`, `PreEffectFailure`, and `AmbiguousInFlightFailure` and refuses `SettledPostEffectFailure`.
/// Arrange: `ConsumptionStageRefusalDetail::LiveLeaseConflict`.
/// Act: evaluate `admits_disposition` across all four `ConsumptionStageDisposition` variants.
/// Assert: returns `[true, true, false, true]` over `[ValueRefusal, PreEffectFailure, SettledPostEffectFailure, AmbiguousInFlightFailure]`.
#[test]
fn refusal_detail_live_lease_conflict_admits_value_pre_effect_and_ambiguous_dispositions() {
    // Arrange
    let detail = ConsumptionStageRefusalDetail::LiveLeaseConflict;

    // Act
    let matrix =
        ConsumptionStageDisposition::ALL.map(|disposition| detail.admits_disposition(disposition));

    // Assert
    assert_eq!(matrix, [true, true, false, true]);
} // refusal_detail_live_lease_conflict_admits_value_pre_effect_and_ambiguous_dispositions
