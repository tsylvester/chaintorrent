//! Unit tests for [`FirstFinderStageError`] `from_validated` and `try_new` construction and validation precedence in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, FencingToken,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_settlement_outcome,
};

use crate::declaration::{FirstFinderBootstrapPhase, FirstFinderStageIdentifier};

use super::interface::{
    FirstFinderFailedCapability, FirstFinderPostEffectDisposition, FirstFinderPreEffectDisposition,
    FirstFinderRecoveryAction, FirstFinderRefusalDetailKind, FirstFinderSettledRefusalDetail,
    FirstFinderSettledRefusalDisposition, FirstFinderStageCauseKind, FirstFinderStageDisposition,
    FirstFinderStageError, FirstFinderStageErrorCause, FirstFinderStageErrorValidationError,
    FirstFinderStageRefusalDetail, FirstFinderStageUnconsumedInputs,
    FirstFinderValidatedErrorPayload,
};
use super::mock::{
    FirstFinderKeyPayloadMismatchOverrides, FirstFinderReceiptFormMismatchOverrides,
    FirstFinderStageErrorConstructorParamsOverrides, FirstFinderStageUnconsumedInputsOverrides,
    FirstFinderValidatedErrorParamsOverrides, build_first_finder_key_payload_mismatch,
    build_first_finder_receipt_form_mismatch, build_first_finder_stage_error_constructor_params,
    build_first_finder_stage_unconsumed_inputs, build_first_finder_validated_error_params,
};

#[derive(Debug, PartialEq, Eq)]
struct SyntheticConcreteFailure {
    code: u32,
}

impl Display for SyntheticConcreteFailure {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "synthetic_concrete_failure(code={})", self.code)
    }
}

impl Error for SyntheticConcreteFailure {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: FF-01, FF-02, FF-03, FF-04, FF-05, FF-06, FF-07, FF-08, FF-09, CR-05, XA-04, BRANCH-ERROR-FROM-VALIDATED-MEMBER-SOURCE, BRANCH-ERROR-FROM-VALIDATED-REFUSAL-DETAIL
/// Contract: FirstFinderStageError::from_validated constructs valid pointer-sized thread-safe errors across all five FirstFinderValidatedErrorPayload arms with zero runtime failures.
/// Arrange: all five FirstFinderValidatedErrorPayload variants built via build_first_finder_validated_error_params covering PreEffectMemberSource, PostEffectMemberSource, ValueRefusalDetail, LiveLeaseConflict, and SettledRefusalDetail.
/// Act: build each error via from_validated and inspect disposition, phase, failed_capability, recovery_action, cause_kind, and size/trait invariants.
/// Assert: every arm widens its disposition and detail accurately, FirstFinderStageError is pointer-sized and Send + Sync + 'static, and unconsumed inputs are absent on post-effect and settled refusal arms.
#[test]
fn error_from_validated_constructs_all_five_payload_arms_pointer_sized_and_thread_safe() {
    // Arrange
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let pre_member_params =
        build_first_finder_validated_error_params(FirstFinderValidatedErrorParamsOverrides {
            phase: Some(FirstFinderBootstrapPhase::KemSetupAndEncryption),
            failed_capability: Some(FirstFinderFailedCapability::PayloadEncryptionAndSidecar),
            recovery_action: Some(FirstFinderRecoveryAction::RetryWithFreshInputs),
            payload: Some(FirstFinderValidatedErrorPayload::PreEffectMemberSource {
                disposition: FirstFinderPreEffectDisposition::PreEffectFailure,
                source: Box::new(SyntheticConcreteFailure { code: 11 }),
                unconsumed_inputs: Some(build_first_finder_stage_unconsumed_inputs(
                    FirstFinderStageUnconsumedInputsOverrides::default(),
                )),
            }),
        });
    let post_member_params =
        build_first_finder_validated_error_params(FirstFinderValidatedErrorParamsOverrides {
            payload: Some(FirstFinderValidatedErrorPayload::PostEffectMemberSource {
                disposition: FirstFinderPostEffectDisposition::AmbiguousInFlight,
                source: Box::new(SyntheticConcreteFailure { code: 12 }),
            }),
            ..FirstFinderValidatedErrorParamsOverrides::default()
        });
    let default_validated = build_first_finder_validated_error_params(
        FirstFinderValidatedErrorParamsOverrides::default(),
    );
    let live_lease_params =
        build_first_finder_validated_error_params(FirstFinderValidatedErrorParamsOverrides {
            payload: Some(FirstFinderValidatedErrorPayload::LiveLeaseConflict {
                idempotency_key: key,
                active_fencing_token: FencingToken::initial(),
                unconsumed_inputs: Some(build_first_finder_stage_unconsumed_inputs(
                    FirstFinderStageUnconsumedInputsOverrides::default(),
                )),
            }),
            ..FirstFinderValidatedErrorParamsOverrides::default()
        });
    let settled_refusal_params =
        build_first_finder_validated_error_params(FirstFinderValidatedErrorParamsOverrides {
            payload: Some(FirstFinderValidatedErrorPayload::SettledRefusalDetail {
                disposition: FirstFinderSettledRefusalDisposition::SettledPostEffectFailure,
                detail: FirstFinderSettledRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            }),
            ..FirstFinderValidatedErrorParamsOverrides::default()
        });

    // Act
    let pre_member = FirstFinderStageError::from_validated(pre_member_params);
    let post_member = FirstFinderStageError::from_validated(post_member_params);
    let value_refusal = FirstFinderStageError::from_validated(default_validated);
    let live_lease = FirstFinderStageError::from_validated(live_lease_params);
    let settled_refusal = FirstFinderStageError::from_validated(settled_refusal_params);

    // Assert
    assert_send_sync_static::<FirstFinderStageError>();
    assert_send_sync_static::<FirstFinderStageErrorValidationError>();
    assert_send_sync_static::<FirstFinderStageUnconsumedInputs>();
    assert_eq!(size_of::<FirstFinderStageError>(), size_of::<usize>());
    assert_eq!(
        size_of::<Option<FirstFinderStageUnconsumedInputs>>(),
        size_of::<usize>()
    );
    assert_eq!(
        pre_member.disposition(),
        FirstFinderStageDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_member.phase(),
        FirstFinderBootstrapPhase::KemSetupAndEncryption
    );
    assert_eq!(
        pre_member.failed_capability(),
        FirstFinderFailedCapability::PayloadEncryptionAndSidecar
    );
    assert_eq!(
        pre_member.recovery_action(),
        FirstFinderRecoveryAction::RetryWithFreshInputs
    );
    assert_eq!(
        pre_member.cause_kind(),
        FirstFinderStageCauseKind::MemberSource
    );
    assert!(pre_member.has_unconsumed_inputs());

    assert_eq!(
        post_member.disposition(),
        FirstFinderStageDisposition::AmbiguousInFlightFailure
    );
    assert!(!post_member.has_unconsumed_inputs());

    assert_eq!(
        value_refusal.disposition(),
        FirstFinderStageDisposition::ValueRefusal
    );
    assert_eq!(
        value_refusal.cause_kind(),
        FirstFinderStageCauseKind::RefusalDetail
    );
    assert_eq!(
        value_refusal.refusal_detail(),
        Some(&FirstFinderStageRefusalDetail::UnselectedIdentifier {
            identifier: FirstFinderStageIdentifier::Bootstrap,
        })
    );

    assert_eq!(
        live_lease.disposition(),
        FirstFinderStageDisposition::PreEffectFailure
    );
    assert!(live_lease.has_unconsumed_inputs());
    assert_eq!(
        live_lease.refusal_detail(),
        Some(&FirstFinderStageRefusalDetail::LiveLeaseConflict {
            idempotency_key: key,
            active_fencing_token: FencingToken::initial(),
        })
    );

    assert_eq!(
        settled_refusal.disposition(),
        FirstFinderStageDisposition::SettledPostEffectFailure
    );
    assert!(!settled_refusal.has_unconsumed_inputs());
    assert_eq!(
        settled_refusal.refusal_detail(),
        Some(&FirstFinderStageRefusalDetail::ReplayedFailure { outcome })
    );
} // error_from_validated_constructs_all_five_payload_arms_pointer_sized_and_thread_safe

/// Covers: FF-03, FF-04, FF-07, CR-05, BRANCH-ERROR-TRY-NEW-DISPOSITION-DETAIL-MISMATCH, BRANCH-ERROR-TRY-NEW-UNCONSUMED-INPUTS-DISALLOWED, BRANCH-ERROR-TRY-NEW-VALID-REFUSAL-DETAIL, BRANCH-ERROR-TRY-NEW-VALID-MEMBER-SOURCE
/// Contract: FirstFinderStageError::try_new validates disposition-detail compatibility ahead of recovery eligibility, enforces disposition eligibility ahead of refusal-detail eligibility, and accepts valid refusal-detail and member-source pairings.
/// Arrange: constructor parameter structs built via build_first_finder_stage_error_constructor_params for incompatible disposition/detail pairs, post-effect disposition with unconsumed inputs (including paired with ReplayedFailure to test precedence), ValueRefusal+AlreadyClaimedSingleUseOutput with unconsumed inputs, and valid refusal-detail and member-source pairings.
/// Act: invoke FirstFinderStageError::try_new across every invalid and valid combination.
/// Assert: exact validation errors match precedence rules and valid combinations construct exact FirstFinderStageError values.
#[test]
fn error_try_new_enforces_validation_precedence_and_admits_valid_combinations() {
    // Arrange
    let key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
    );
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let receipt_mismatch = build_first_finder_receipt_form_mismatch(
        FirstFinderReceiptFormMismatchOverrides::default(),
    );
    let key_mismatch =
        build_first_finder_key_payload_mismatch(FirstFinderKeyPayloadMismatchOverrides::default());

    let incompat_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::AmbiguousInFlightFailure),
            cause: Some(FirstFinderStageErrorCause::RefusalDetail(
                FirstFinderStageRefusalDetail::LiveLeaseConflict {
                    idempotency_key: key,
                    active_fencing_token: FencingToken::initial(),
                },
            )),
            unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
                FirstFinderStageUnconsumedInputsOverrides::default(),
            ))),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );
    let settled_precedence_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::SettledPostEffectFailure),
            cause: Some(FirstFinderStageErrorCause::RefusalDetail(
                FirstFinderStageRefusalDetail::ReplayedFailure { outcome },
            )),
            unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
                FirstFinderStageUnconsumedInputsOverrides::default(),
            ))),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );
    let member_post_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::AmbiguousInFlightFailure),
            cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
                SyntheticConcreteFailure { code: 44 },
            ))),
            unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
                FirstFinderStageUnconsumedInputsOverrides::default(),
            ))),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );
    let claimed_recovery_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::ValueRefusal),
            cause: Some(FirstFinderStageErrorCause::RefusalDetail(
                FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput {
                    idempotency_key: key,
                    output_slot_index: 1,
                },
            )),
            unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
                FirstFinderStageUnconsumedInputsOverrides::default(),
            ))),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );
    let valid_receipt_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::ValueRefusal),
            cause: Some(FirstFinderStageErrorCause::RefusalDetail(
                FirstFinderStageRefusalDetail::ReceiptFormRefusal(Box::new(receipt_mismatch)),
            )),
            unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
                FirstFinderStageUnconsumedInputsOverrides::default(),
            ))),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );
    let valid_key_mismatch_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::ValueRefusal),
            cause: Some(FirstFinderStageErrorCause::RefusalDetail(
                FirstFinderStageRefusalDetail::KeyPayloadMismatch(Box::new(key_mismatch)),
            )),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );
    let valid_claimed_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::ValueRefusal),
            cause: Some(FirstFinderStageErrorCause::RefusalDetail(
                FirstFinderStageRefusalDetail::AlreadyClaimedSingleUseOutput {
                    idempotency_key: key,
                    output_slot_index: 0,
                },
            )),
            unconsumed_inputs: Some(None),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );
    let valid_pre_member_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::PreEffectFailure),
            cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
                SyntheticConcreteFailure { code: 77 },
            ))),
            unconsumed_inputs: Some(Some(build_first_finder_stage_unconsumed_inputs(
                FirstFinderStageUnconsumedInputsOverrides::default(),
            ))),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );
    let valid_post_member_params = build_first_finder_stage_error_constructor_params(
        FirstFinderStageErrorConstructorParamsOverrides {
            disposition: Some(FirstFinderStageDisposition::SettledPostEffectFailure),
            cause: Some(FirstFinderStageErrorCause::MemberSource(Box::new(
                SyntheticConcreteFailure { code: 88 },
            ))),
            unconsumed_inputs: Some(None),
            ..FirstFinderStageErrorConstructorParamsOverrides::default()
        },
    );

    // Act
    let incompat_err = FirstFinderStageError::try_new(incompat_params);
    let settled_precedence_err = FirstFinderStageError::try_new(settled_precedence_params);
    let member_post_err = FirstFinderStageError::try_new(member_post_params);
    let claimed_recovery_err = FirstFinderStageError::try_new(claimed_recovery_params);
    let valid_receipt_res = FirstFinderStageError::try_new(valid_receipt_params);
    let valid_key_mismatch_res = FirstFinderStageError::try_new(valid_key_mismatch_params);
    let valid_claimed_res = FirstFinderStageError::try_new(valid_claimed_params);
    let valid_pre_member_res = FirstFinderStageError::try_new(valid_pre_member_params);
    let valid_post_member_res = FirstFinderStageError::try_new(valid_post_member_params);

    // Assert
    assert_eq!(
        incompat_err,
        Err(
            FirstFinderStageErrorValidationError::IncompatibleRefusalDetailDisposition {
                disposition: FirstFinderStageDisposition::AmbiguousInFlightFailure,
                detail_kind: FirstFinderRefusalDetailKind::LiveLeaseConflict,
            }
        )
    );
    assert_eq!(
        settled_precedence_err,
        Err(
            FirstFinderStageErrorValidationError::UnconsumedInputsDisallowedForDisposition {
                disposition: FirstFinderStageDisposition::SettledPostEffectFailure,
            }
        )
    );
    assert_eq!(
        member_post_err,
        Err(
            FirstFinderStageErrorValidationError::UnconsumedInputsDisallowedForDisposition {
                disposition: FirstFinderStageDisposition::AmbiguousInFlightFailure,
            }
        )
    );
    assert_eq!(
        claimed_recovery_err,
        Err(
            FirstFinderStageErrorValidationError::UnconsumedInputsDisallowedForRefusalDetail {
                detail_kind: FirstFinderRefusalDetailKind::AlreadyClaimedSingleUseOutput,
            }
        )
    );

    let valid_receipt = valid_receipt_res
        .expect("ValueRefusal + ReceiptFormRefusal with unconsumed inputs is admitted");
    assert!(valid_receipt.has_unconsumed_inputs());

    let valid_key_mismatch =
        valid_key_mismatch_res.expect("ValueRefusal + KeyPayloadMismatch is admitted");
    assert_eq!(
        valid_key_mismatch.refusal_detail(),
        Some(&FirstFinderStageRefusalDetail::KeyPayloadMismatch(
            Box::new(key_mismatch)
        ))
    );

    let valid_claimed = valid_claimed_res
        .expect("ValueRefusal + AlreadyClaimedSingleUseOutput without inputs is admitted");
    assert!(!valid_claimed.has_unconsumed_inputs());

    let valid_pre_member = valid_pre_member_res
        .expect("PreEffectFailure + MemberSource with unconsumed inputs is admitted");
    assert_eq!(
        valid_pre_member.downcast_member_source_ref::<SyntheticConcreteFailure>(),
        Some(&SyntheticConcreteFailure { code: 77 })
    );

    let valid_post_member = valid_post_member_res
        .expect("SettledPostEffectFailure + MemberSource without inputs is admitted");
    assert_eq!(
        valid_post_member.downcast_member_source_ref::<SyntheticConcreteFailure>(),
        Some(&SyntheticConcreteFailure { code: 88 })
    );
    assert!(!valid_post_member.has_unconsumed_inputs());
} // error_try_new_enforces_validation_precedence_and_admits_valid_combinations
