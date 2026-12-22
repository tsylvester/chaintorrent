//! Unit tests proving `ResolutionStageError::try_from_refusal` validation, single-use recovery and batch ceiling gating, move preservation on refusal, and thread safety for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use crate::declaration::{
    MAX_GRANT_REQUEST_BATCH_SIZE, ResolutionOperatingMode, ResolutionStageInputSlot,
    ResolutionStageOperationKind, ResolutionStageUnconsumedSingleUseInputsParamsOverrides,
    build_resolution_stage_unconsumed_single_use_inputs,
};

use super::interface::{
    ResolutionFailedCapability, ResolutionRecoveryAction, ResolutionStageDisposition,
    ResolutionStageError, ResolutionStageErrorBuildError, ResolutionStageErrorValidationError,
    ResolutionStageRefusalDetail, ResolutionStageRefusalDetailKind,
};
use super::mock::{
    ResolutionStageErrorBuildErrorOverrides, ResolutionStageRefusalErrorParamsOverrides,
    build_resolution_stage_error_build_error, build_resolution_stage_refusal_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04, BRANCH-ERROR-FROM-REFUSAL-INCOMPATIBLE-DISPOSITION
/// Contract: `try_from_refusal` refuses an incompatible `(disposition, detail)` pair before construction and returns moved `unconsumed_single_use_inputs` intact with `returned_source: None`.
/// Arrange: `SettledPostEffectFailure` paired with `ReceiptFormRefusal` and a non-empty `ResolutionStageUnconsumedSingleUseInputs`.
/// Act: invoke `ResolutionStageError::try_from_refusal`.
/// Assert: returns `Err` equal to the whole expected `ResolutionStageErrorBuildError` carrying `IncompatibleDispositionForRefusalDetail`, `has_returned_source() == false`, `returned_source: None`, and exact recovered single-use inputs matching constant-time equality.
#[test]
fn try_from_refusal_rejects_incompatible_disposition_and_preserves_single_use_inputs() {
    // Arrange
    let inputs = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let expected_inputs = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let params =
        build_resolution_stage_refusal_error_params(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::SettledPostEffectFailure),
            detail: Some(ResolutionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ResolutionStageInputSlot::PackageRequest,
            }),
            unconsumed_single_use_inputs: Some(inputs),
            ..Default::default()
        });

    // Act
    let build_err = ResolutionStageError::try_from_refusal(params)
        .expect_err("SettledPostEffectFailure is incompatible with ReceiptFormRefusal");

    // Assert
    assert_eq!(
        build_err,
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(
                ResolutionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
                    disposition: ResolutionStageDisposition::SettledPostEffectFailure,
                    detail_kind: ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
                },
            ),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
                ),
            ),
            returned_source: Some(None),
        })
    );
    assert!(!build_err.has_returned_source());
    let parts = build_err.into_parts();
    assert_eq!(
        parts.reason,
        ResolutionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
            disposition: ResolutionStageDisposition::SettledPostEffectFailure,
            detail_kind: ResolutionStageRefusalDetailKind::ReceiptFormRefusal,
        }
    );
    assert!(parts.returned_source.is_none());
    assert_eq!(parts.unconsumed_single_use_inputs, expected_inputs);
} // try_from_refusal_rejects_incompatible_disposition_and_preserves_single_use_inputs

/// Covers: XA-04, BRANCH-ERROR-FROM-REFUSAL-SINGLE-USE-FORBIDDEN
/// Contract: `try_from_refusal` forbids non-empty single-use inputs for `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`, returning moved inputs intact.
/// Arrange: four admissible `(disposition, detail)` pairs that forbid single-use recovery, each carrying non-empty `ResolutionStageUnconsumedSingleUseInputs`.
/// Act: invoke `ResolutionStageError::try_from_refusal` for each pair.
/// Assert: every pair fails with whole `ResolutionStageErrorBuildError` equality for `SingleUseInputsForbiddenForDispositionOrDetail { disposition, detail_kind: Some(kind) }`, `has_returned_source() == false`, `returned_source: None`, and returns the exact moved single-use inputs.
#[test]
fn try_from_refusal_forbids_single_use_inputs_for_replayed_claimed_settled_or_ambiguous() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            ResolutionStageDisposition::ValueRefusal,
            ResolutionStageRefusalDetail::ReplayedFailure {
                outcome: outcome.clone(),
            },
            ResolutionStageRefusalDetailKind::ReplayedFailure,
        ),
        (
            ResolutionStageDisposition::ValueRefusal,
            ResolutionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            ResolutionStageRefusalDetailKind::AlreadyClaimedSingleUseOutput,
        ),
        (
            ResolutionStageDisposition::SettledPostEffectFailure,
            ResolutionStageRefusalDetail::ReplayedFailure { outcome },
            ResolutionStageRefusalDetailKind::ReplayedFailure,
        ),
        (
            ResolutionStageDisposition::AmbiguousInFlightFailure,
            ResolutionStageRefusalDetail::LiveLeaseConflict,
            ResolutionStageRefusalDetailKind::LiveLeaseConflict,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(disposition, detail, expected_kind)| {
            let params = build_resolution_stage_refusal_error_params(
                ResolutionStageRefusalErrorParamsOverrides {
                    disposition: Some(disposition),
                    detail: Some(detail),
                    unconsumed_single_use_inputs: Some(
                        build_resolution_stage_unconsumed_single_use_inputs(
                            ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
                        ),
                    ),
                    ..Default::default()
                },
            );
            let build_err = ResolutionStageError::try_from_refusal(params)
                .expect_err("single-use inputs must be forbidden");
            (disposition, expected_kind, build_err)
        })
        .collect();

    // Assert
    for (disposition, expected_kind, build_err) in results {
        let expected_inputs = build_resolution_stage_unconsumed_single_use_inputs(
            ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
        );
        let expected_reason =
            ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                disposition,
                detail_kind: Some(expected_kind),
            };
        assert_eq!(
            build_err,
            build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
                reason: Some(expected_reason.clone()),
                unconsumed_single_use_inputs: Some(
                    build_resolution_stage_unconsumed_single_use_inputs(
                        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
                    ),
                ),
                returned_source: Some(None),
            })
        );
        assert!(!build_err.has_returned_source());
        let parts = build_err.into_parts();
        assert_eq!(parts.reason, expected_reason);
        assert!(parts.returned_source.is_none());
        assert_eq!(parts.unconsumed_single_use_inputs, expected_inputs);
    }
} // try_from_refusal_forbids_single_use_inputs_for_replayed_claimed_settled_or_ambiguous

/// Covers: PR-10, XA-04, BRANCH-ERROR-FROM-REFUSAL-SINGLE-USE-COUNT-EXCEEDS-MAX
/// Contract: `try_from_refusal` refuses single-use buckets exceeding `MAX_GRANT_REQUEST_BATCH_SIZE` (`256`) on either signed intents or extra single-use wrappers and returns the moved inputs intact.
/// Arrange: one `PreEffectFailure` refusal with `257` signed intents and another with `257` extra single-use wrappers.
/// Act: invoke `ResolutionStageError::try_from_refusal` on both oversized batches.
/// Assert: both return `Err` matching whole `ResolutionStageErrorBuildError` equality with exact `SingleUseInputCountExceedsMaximum { actual_signed_intent_count, actual_extra_single_use_count, max_count: 256 }`, `returned_source: None`, and exact bucket counts preserved on moved inputs.
#[test]
fn try_from_refusal_rejects_oversized_single_use_buckets_and_preserves_inputs() {
    // Arrange
    let max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE);
    let over = max_count + 1;
    let params_signed =
        build_resolution_stage_refusal_error_params(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(
                            (0..over)
                                .map(|_| {
                                    build_signed_intent_product(
                                        SignedIntentConstructorParamsOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                        extra_single_use: Some(Vec::new()),
                    },
                ),
            ),
            ..Default::default()
        });
    let params_extra =
        build_resolution_stage_refusal_error_params(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(
                            (0..over)
                                .map(|_| {
                                    build_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                    },
                ),
            ),
            ..Default::default()
        });

    // Act
    let err_signed = ResolutionStageError::try_from_refusal(params_signed)
        .expect_err("257 signed intents exceeds MAX_GRANT_REQUEST_BATCH_SIZE");
    let err_extra = ResolutionStageError::try_from_refusal(params_extra)
        .expect_err("257 extra single-use wrappers exceeds MAX_GRANT_REQUEST_BATCH_SIZE");

    // Assert
    let expected_signed_reason =
        ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_signed_intent_count: over,
            actual_extra_single_use_count: 0,
            max_count,
        };
    assert_eq!(
        err_signed,
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(expected_signed_reason.clone()),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(
                            (0..over)
                                .map(|_| {
                                    build_signed_intent_product(
                                        SignedIntentConstructorParamsOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                        extra_single_use: Some(Vec::new()),
                    },
                ),
            ),
            returned_source: Some(None),
        })
    );
    let parts_signed = err_signed.into_parts();
    assert_eq!(parts_signed.reason, expected_signed_reason);
    assert!(parts_signed.returned_source.is_none());
    assert_eq!(
        parts_signed
            .unconsumed_single_use_inputs
            .signed_intent_count(),
        over
    );

    let expected_extra_reason =
        ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_signed_intent_count: 0,
            actual_extra_single_use_count: over,
            max_count,
        };
    assert_eq!(
        err_extra,
        build_resolution_stage_error_build_error(ResolutionStageErrorBuildErrorOverrides {
            reason: Some(expected_extra_reason.clone()),
            unconsumed_single_use_inputs: Some(
                build_resolution_stage_unconsumed_single_use_inputs(
                    ResolutionStageUnconsumedSingleUseInputsParamsOverrides {
                        signed_intents: Some(Vec::new()),
                        extra_single_use: Some(
                            (0..over)
                                .map(|_| {
                                    build_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides::default(),
                                    )
                                })
                                .collect(),
                        ),
                    },
                ),
            ),
            returned_source: Some(None),
        })
    );
    let parts_extra = err_extra.into_parts();
    assert_eq!(parts_extra.reason, expected_extra_reason);
    assert!(parts_extra.returned_source.is_none());
    assert_eq!(
        parts_extra
            .unconsumed_single_use_inputs
            .extra_single_use_count(),
        over
    );
} // try_from_refusal_rejects_oversized_single_use_buckets_and_preserves_inputs

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, SI-20, XA-04, BRANCH-ERROR-FROM-REFUSAL-VALID
/// Contract: `try_from_refusal` constructs a thread-safe `Send + Sync + 'static` `ResolutionStageError` carrying exact disposition, operating mode, operation kind, failed capability, recovery action, refusal detail, and moved single-use inputs.
/// Arrange: valid PreEffectFailure refusal parameters carrying non-empty single-use inputs.
/// Act: invoke `ResolutionStageError::try_from_refusal`, assert `Send + Sync + 'static`, and inspect all metadata getters.
/// Assert: returns `Ok` with exact fields and `ResolutionStageError`, `ResolutionStageErrorBuildError`, and `ResolutionStageErrorValidationError` satisfy `Send + Sync + 'static`.
#[test]
fn try_from_refusal_constructs_valid_thread_safe_family_error() {
    // Arrange
    assert_send_sync_static::<ResolutionStageError>();
    assert_send_sync_static::<ResolutionStageErrorBuildError>();
    assert_send_sync_static::<ResolutionStageErrorValidationError>();
    let inputs = build_resolution_stage_unconsumed_single_use_inputs(
        ResolutionStageUnconsumedSingleUseInputsParamsOverrides::default(),
    );
    let detail = ResolutionStageRefusalDetail::KeyPayloadMismatch;
    let params =
        build_resolution_stage_refusal_error_params(ResolutionStageRefusalErrorParamsOverrides {
            disposition: Some(ResolutionStageDisposition::PreEffectFailure),
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            failed_capability: Some(ResolutionFailedCapability::CacheOnlyIsolation),
            recovery_action: Some(ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode),
            detail: Some(detail.clone()),
            unconsumed_single_use_inputs: Some(inputs),
        });

    // Act
    let error = ResolutionStageError::try_from_refusal(params)
        .expect("valid PreEffectFailure refusal parameters construct ResolutionStageError");

    // Assert
    assert_eq!(
        error.disposition(),
        ResolutionStageDisposition::PreEffectFailure
    );
    assert_eq!(error.operating_mode(), ResolutionOperatingMode::CacheOnly);
    assert_eq!(
        error.operation_kind(),
        ResolutionStageOperationKind::ResolvePackage
    );
    assert_eq!(
        error.failed_capability(),
        ResolutionFailedCapability::CacheOnlyIsolation
    );
    assert_eq!(
        error.recovery_action(),
        ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode
    );
    assert_eq!(error.refusal_detail(), Some(&detail));
    assert!(error.has_unconsumed_single_use_inputs());
} // try_from_refusal_constructs_valid_thread_safe_family_error
