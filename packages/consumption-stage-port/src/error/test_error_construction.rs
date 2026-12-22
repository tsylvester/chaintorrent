//! Unit tests proving `ConsumptionStageError::try_from_refusal` validation, single-use count/recovery gating, move preservation on refusal, and thread safety for [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{
    ConsumptionDecryptSingleUseInputs, ConsumptionInputSlot, ConsumptionOperationKind,
    MAX_DECRYPT_PIECE_RANGE_COUNT, MemoryOnlySingleUseDecryptSecretParamsOverrides,
    build_memory_only_single_use_decrypt_secret,
};

use super::interface::{
    ConsumptionFailedCapability, ConsumptionRecoveryAction, ConsumptionStageDisposition,
    ConsumptionStageError, ConsumptionStageErrorBuildError, ConsumptionStageErrorValidationError,
    ConsumptionStageRefusalDetail, ConsumptionStageRefusalDetailKind, QuorumRejectionReason,
};
use super::mock::{
    ConsumptionStageRefusalErrorParamsOverrides, build_consumption_stage_refusal_error,
    build_consumption_stage_refusal_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-07, BRANCH-ERROR-FROM-REFUSAL-INCOMPATIBLE-DISPOSITION
/// Contract: `try_from_refusal` refuses an incompatible `(disposition, detail)` pair before construction and returns moved `unconsumed_single_use_inputs` intact with `returned_source: None`.
/// Arrange: `SettledPostEffectFailure` paired with `ReceiptFormRefusal` and one tagged single-use decrypt input.
/// Act: invoke `ConsumptionStageError::try_from_refusal` and unpack the build error.
/// Assert: returns `Err` with exact `IncompatibleDispositionForRefusalDetail`, `has_returned_source() == false`, `returned_source: None`, and exact recovered single-use input matching constant-time equality.
#[test]
fn try_from_refusal_rejects_incompatible_disposition_and_preserves_single_use_inputs() {
    // Arrange
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let input = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        build_memory_only_single_use_decrypt_secret(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x41_u8; 32]),
                            },
                        ))),
                    },
                )),
            },
        ),
    );
    let expected_input = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        build_memory_only_single_use_decrypt_secret(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(vec![0x41_u8; 32]),
                            },
                        ))),
                    },
                )),
            },
        ),
    );
    let params =
        build_consumption_stage_refusal_error_params(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::SettledPostEffectFailure),
            detail: Some(ConsumptionStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: ConsumptionInputSlot::CiphertextSlice,
            }),
            unconsumed_single_use_inputs: Some(vec![input]),
            ..Default::default()
        });

    // Act
    let build_err = ConsumptionStageError::try_from_refusal(params)
        .expect_err("SettledPostEffectFailure is incompatible with ReceiptFormRefusal");
    let has_source = build_err.has_returned_source();
    let parts = build_err.into_parts();

    // Assert
    assert!(!has_source);
    assert_eq!(
        parts.reason,
        ConsumptionStageErrorValidationError::IncompatibleDispositionForRefusalDetail {
            disposition: ConsumptionStageDisposition::SettledPostEffectFailure,
            detail_kind: ConsumptionStageRefusalDetailKind::ReceiptFormRefusal,
        }
    );
    assert!(parts.returned_source.is_none());
    assert_eq!(parts.unconsumed_single_use_inputs, vec![expected_input]);
} // try_from_refusal_rejects_incompatible_disposition_and_preserves_single_use_inputs

/// Covers: CR-07, BRANCH-ERROR-FROM-REFUSAL-SINGLE-USE-FORBIDDEN
/// Contract: `try_from_refusal` forbids non-empty single-use inputs for `ReplayedFailure`, `AlreadyClaimedSingleUseOutput`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`, returning moved inputs intact.
/// Arrange: four admissible `(disposition, detail)` pairs that forbid single-use recovery, each carrying a tagged single-use decrypt input.
/// Act: invoke `ConsumptionStageError::try_from_refusal` for each pair.
/// Assert: every pair fails with exact `SingleUseInputsForbiddenForDispositionOrDetail { disposition, detail_kind: Some(kind) }`, `has_returned_source() == false`, and returns the exact moved single-use input.
#[test]
fn try_from_refusal_forbids_single_use_inputs_for_replayed_claimed_settled_or_ambiguous() {
    // Arrange
    let secret_form = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let cases = [
        (
            "value_refusal_replayed_failure",
            ConsumptionStageDisposition::ValueRefusal,
            ConsumptionStageRefusalDetail::ReplayedFailure {
                outcome: outcome.clone(),
            },
            ConsumptionStageRefusalDetailKind::ReplayedFailure,
            0x51_u8,
        ),
        (
            "value_refusal_already_claimed",
            ConsumptionStageDisposition::ValueRefusal,
            ConsumptionStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            ConsumptionStageRefusalDetailKind::AlreadyClaimedSingleUseOutput,
            0x52_u8,
        ),
        (
            "settled_replayed_failure",
            ConsumptionStageDisposition::SettledPostEffectFailure,
            ConsumptionStageRefusalDetail::ReplayedFailure { outcome },
            ConsumptionStageRefusalDetailKind::ReplayedFailure,
            0x53_u8,
        ),
        (
            "ambiguous_live_lease_conflict",
            ConsumptionStageDisposition::AmbiguousInFlightFailure,
            ConsumptionStageRefusalDetail::LiveLeaseConflict,
            ConsumptionStageRefusalDetailKind::LiveLeaseConflict,
            0x54_u8,
        ),
    ];

    // Act & Assert
    for (case_name, disposition, detail, expected_kind, fill_byte) in cases {
        let input = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(vec![fill_byte; 32]),
                                },
                            ))),
                        },
                    )),
                },
            ),
        );
        let expected_input = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
            build_memory_only_single_use_decrypt_secret(
                MemoryOnlySingleUseDecryptSecretParamsOverrides {
                    wrapper: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(single_use_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(vec![fill_byte; 32]),
                                },
                            ))),
                        },
                    )),
                },
            ),
        );
        let params = build_consumption_stage_refusal_error_params(
            ConsumptionStageRefusalErrorParamsOverrides {
                disposition: Some(disposition),
                detail: Some(detail),
                unconsumed_single_use_inputs: Some(vec![input]),
                ..Default::default()
            },
        );
        let build_err = ConsumptionStageError::try_from_refusal(params)
            .expect_err("single-use inputs must be forbidden for this disposition/detail pair");
        assert_eq!(
            build_err.reason(),
            &ConsumptionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
                disposition,
                detail_kind: Some(expected_kind),
            },
            "case {case_name}"
        );
        assert!(!build_err.has_returned_source(), "case {case_name}");
        let recovered = build_err.into_unconsumed_single_use_inputs();
        assert_eq!(recovered, vec![expected_input], "case {case_name}");
    }
} // try_from_refusal_forbids_single_use_inputs_for_replayed_claimed_settled_or_ambiguous

/// Covers: CR-07, BRANCH-ERROR-FROM-REFUSAL-SINGLE-USE-COUNT-EXCEEDS-MAX
/// Contract: `try_from_refusal` refuses `unconsumed_single_use_inputs.len() > MAX_DECRYPT_PIECE_RANGE_COUNT` (`1_024`) while returning every moved input intact.
/// Arrange: `MAX_DECRYPT_PIECE_RANGE_COUNT + 1` (`1_025`) single-use decrypt inputs attached to a `PreEffectFailure` refusal.
/// Act: invoke `ConsumptionStageError::try_from_refusal`.
/// Assert: returns `SingleUseInputCountExceedsMaximum { actual_count: 1025, max_count: 1024 }`, `returned_source: None`, and moves all `1_025` inputs back intact.
#[test]
fn try_from_refusal_refuses_single_use_count_above_maximum_and_returns_all_inputs() {
    // Arrange
    let max_count = usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT)
        .expect("MAX_DECRYPT_PIECE_RANGE_COUNT fits in usize");
    let oversized_count = max_count + 1;
    let inputs: Vec<ConsumptionDecryptSingleUseInputs> = (0..oversized_count)
        .map(|_| {
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                ),
            )
        })
        .collect();
    let params =
        build_consumption_stage_refusal_error_params(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(inputs),
            ..Default::default()
        });

    // Act
    let build_err = ConsumptionStageError::try_from_refusal(params)
        .expect_err("1025 single-use inputs exceed MAX_DECRYPT_PIECE_RANGE_COUNT");
    let parts = build_err.into_parts();

    // Assert
    assert_eq!(
        parts.reason,
        ConsumptionStageErrorValidationError::SingleUseInputCountExceedsMaximum {
            actual_count: oversized_count,
            max_count,
        }
    );
    assert!(parts.returned_source.is_none());
    assert_eq!(parts.unconsumed_single_use_inputs.len(), oversized_count);
} // try_from_refusal_refuses_single_use_count_above_maximum_and_returns_all_inputs

/// Covers: EC-03, EC-04, EC-05, EC-06, EC-07, EC-08, CR-07, XA-04, XA-06, XA-10, BRANCH-ERROR-FROM-REFUSAL-VALID
/// Contract: `try_from_refusal` constructs a thread-safe `ConsumptionStageError` when disposition, single-use gating, and count bounds hold (including exact max boundary `1_024`).
/// Arrange: valid pre-effect refusal carrying `1_024` single-use inputs and a settled post-effect `ReplayedFailure` refusal carrying zero single-use inputs.
/// Act: construct both errors and read their outer fields.
/// Assert: error types are `Send + Sync + 'static`, and both errors succeed with exact disposition, operation, capability, recovery action, refusal detail, and single-use count.
#[test]
fn try_from_refusal_admits_valid_errors_up_to_maximum_single_use_count() {
    // Arrange
    let max_count = usize::try_from(MAX_DECRYPT_PIECE_RANGE_COUNT)
        .expect("MAX_DECRYPT_PIECE_RANGE_COUNT fits in usize");
    let inputs: Vec<ConsumptionDecryptSingleUseInputs> = (0..max_count)
        .map(|_| {
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
                ),
            )
        })
        .collect();
    let expected_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );

    // Act
    let max_boundary_error =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(inputs),
            ..Default::default()
        });
    let settled_replay =
        build_consumption_stage_refusal_error(ConsumptionStageRefusalErrorParamsOverrides {
            disposition: Some(ConsumptionStageDisposition::SettledPostEffectFailure),
            detail: Some(ConsumptionStageRefusalDetail::ReplayedFailure {
                outcome: expected_outcome.clone(),
            }),
            unconsumed_single_use_inputs: Some(Vec::new()),
            ..Default::default()
        });

    // Assert
    assert_send_sync_static::<ConsumptionStageError>();
    assert_send_sync_static::<ConsumptionStageErrorBuildError>();
    assert_send_sync_static::<ConsumptionStageErrorValidationError>();
    assert_eq!(
        max_boundary_error.disposition(),
        ConsumptionStageDisposition::PreEffectFailure
    );
    assert_eq!(
        max_boundary_error.operation(),
        ConsumptionOperationKind::AuthorizeAttempt
    );
    assert_eq!(
        max_boundary_error.failed_capability(),
        ConsumptionFailedCapability::QuorumAuthorization
    );
    assert_eq!(
        max_boundary_error.recovery_action(),
        ConsumptionRecoveryAction::RefreshQuorumStateView
    );
    assert_eq!(
        max_boundary_error.refusal_detail(),
        Some(&ConsumptionStageRefusalDetail::QuorumViewRejection {
            reason: QuorumRejectionReason::InsufficientFreshReachableNodes,
        })
    );
    assert_eq!(
        max_boundary_error.unconsumed_single_use_input_count(),
        max_count
    );
    assert_eq!(
        settled_replay.disposition(),
        ConsumptionStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        settled_replay.operation(),
        ConsumptionOperationKind::AuthorizeAttempt
    );
    assert_eq!(
        settled_replay.failed_capability(),
        ConsumptionFailedCapability::QuorumAuthorization
    );
    assert_eq!(
        settled_replay.recovery_action(),
        ConsumptionRecoveryAction::RefreshQuorumStateView
    );
    assert_eq!(
        settled_replay.refusal_detail(),
        Some(&ConsumptionStageRefusalDetail::ReplayedFailure {
            outcome: expected_outcome,
        })
    );
    assert_eq!(settled_replay.unconsumed_single_use_input_count(), 0);
} // try_from_refusal_admits_valid_errors_up_to_maximum_single_use_count
