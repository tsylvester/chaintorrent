//! Unit tests proving total `IdempotencyStoreError` arm constructors, `IdempotencyStoreError::try_new` validation and pre-custody slot recovery, and `IdempotencyStoreErrorRejectedError` in [`super`].

use std::error::Error;

use crate::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    MAX_SINGLE_USE_CUSTODY_SLOTS, SingleUseCustodySlot, SingleUseCustodySlotOverrides,
    build_observed_settlement_outcome_record, build_single_use_custody_slot,
};

use super::interface::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorBuildReason, IdempotencyStoreErrorConstructorParams,
    IdempotencyStoreErrorRejectedError, IdempotencyStoreErrorTryNewReturn,
    IdempotencyStorePostCustodyDisposition, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, IdempotencyStoreRefusalDetail, IdempotencyStoreRefusalKind,
    IdempotencyStoreSlotKind,
};
use super::mock::{
    IdempotencyStoreErrorConstructorParamsOverrides, IdempotencyStoreErrorRejectedParamsOverrides,
    PostCustodyEmittedOutputRefusalParamsOverrides, PostCustodyMemberErrorParamsOverrides,
    PreCustodyMemberErrorParamsOverrides, PreCustodyReceiptRefusalErrorParamsOverrides,
    PreCustodyRefusalErrorParamsOverrides, ReceiptFormRefusalContextConstructorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SampleIdempotencyMemberError,
    SampleIdempotencyMemberErrorOverrides, build_idempotency_store_error,
    build_idempotency_store_error_constructor_params,
    build_idempotency_store_error_rejected_params, build_live_lease_conflict_context,
    build_post_custody_emitted_output_refusal_params, build_post_custody_member_error_params,
    build_pre_custody_member_error_params, build_pre_custody_receipt_refusal_error_params,
    build_pre_custody_refusal_error_params, build_receipt_form_refusal_context,
    build_replayed_failure_error_params, build_sample_idempotency_member_error,
};

/// Covers: XA-03, BRANCH-ERROR-TOTAL-PRE-CUSTODY-CONSTRUCTORS, BRANCH-ERROR-TOTAL-REPLAY-AND-POST-CUSTODY-CONSTRUCTORS
/// Contract: the six total arm constructors build IdempotencyStoreError infallibly, preserving arbitrary oversized/duplicate/out-of-order pre-custody slot batches in encounter order on pre-custody arms and enforcing empty slots by type on replay and post-custody arms.
/// Arrange: 18-slot (> MAX_SINGLE_USE_CUSTODY_SLOTS) out-of-order duplicate-index pre-custody slot batches and parameter structs for all six total constructors.
/// Act: invoke from_pre_custody_member, from_pre_custody_receipt_refusal, from_pre_custody_refusal, from_replayed_failure, from_post_custody_member, and from_post_custody_emitted_output_refusal.
/// Assert: each constructed error equals its whole expected IdempotencyStoreError via assert_eq!, downcasts opaque member sources where present, and preserves exact slot encounter order.
#[test]
fn six_total_arm_constructors_match_validated_errors_and_preserve_encounter_order() {
    // Arrange
    let oversized_indices: [u16; 18] = [9, 8, 8, 7, 7, 6, 6, 5, 5, 4, 4, 3, 3, 2, 2, 1, 1, 0];
    let member_err = build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
        code: Some(77),
        detail: Some("pre-custody wal lock busy".to_owned()),
    });
    let receipt_ctx =
        build_receipt_form_refusal_context(ReceiptFormRefusalContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
            rejected_slot: Some(IdempotencyStoreSlotKind::TimingWindow),
            declaration_error: Some(None),
        });
    let live_ctx = build_live_lease_conflict_context(Default::default());
    let observed = build_observed_settlement_outcome_record(Default::default());
    let post_member_err =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides {
            code: Some(88),
            detail: Some("fsync timeout after durability fence".to_owned()),
        });
    let decl_err = IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch;

    // Act
    let pre_member = IdempotencyStoreError::from_pre_custody_member(
        build_pre_custody_member_error_params(PreCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            source: Some(Box::new(member_err.clone())),
            unconsumed_single_use_slots: Some(
                oversized_indices
                    .map(|idx| {
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(idx),
                            ..Default::default()
                        })
                    })
                    .into(),
            ),
        }),
    );
    let pre_receipt = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        build_pre_custody_receipt_refusal_error_params(
            PreCustodyReceiptRefusalErrorParamsOverrides {
                disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
                member_identifier: Some(None),
                receipt_refusal: Some(receipt_ctx.clone()),
                unconsumed_single_use_slots: Some(
                    oversized_indices
                        .map(|idx| {
                            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                                slot_index: Some(idx),
                                ..Default::default()
                            })
                        })
                        .into(),
                ),
            },
        ),
    );
    let pre_refusal = IdempotencyStoreError::from_pre_custody_refusal(
        build_pre_custody_refusal_error_params(PreCustodyRefusalErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            refusal: Some(IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(
                Box::new(live_ctx.clone()),
            )),
            unconsumed_single_use_slots: Some(
                oversized_indices
                    .map(|idx| {
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(idx),
                            ..Default::default()
                        })
                    })
                    .into(),
            ),
        }),
    );
    let replayed = IdempotencyStoreError::from_replayed_failure(
        build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
            disposition: Some(IdempotencyStorePreCustodyDisposition::ValueRefusal),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            observed_outcome: Some(observed.clone()),
        }),
    );
    let post_member = IdempotencyStoreError::from_post_custody_member(
        build_post_custody_member_error_params(PostCustodyMemberErrorParamsOverrides {
            disposition: Some(IdempotencyStorePostCustodyDisposition::AmbiguousInFlight),
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            source: Some(Box::new(post_member_err.clone())),
        }),
    );
    let post_emitted = IdempotencyStoreError::from_post_custody_emitted_output_refusal(
        build_post_custody_emitted_output_refusal_params(
            PostCustodyEmittedOutputRefusalParamsOverrides {
                disposition: Some(IdempotencyStorePostCustodyDisposition::SettledPostEffect),
                operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                declaration_error: Some(Some(decl_err.clone())),
            },
        ),
    );

    // Assert
    let expected_pre_member =
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            cause: Some(IdempotencyStoreCause::from_member_error(member_err.clone())),
            unconsumed_single_use_slots: Some(
                oversized_indices
                    .map(|idx| {
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(idx),
                            ..Default::default()
                        })
                    })
                    .into(),
            ),
        });
    assert_eq!(pre_member, expected_pre_member);
    assert_eq!(
        pre_member.downcast_member_source::<SampleIdempotencyMemberError>(),
        Some(&member_err)
    );
    assert_eq!(
        pre_member.unconsumed_single_use_slots().len(),
        MAX_SINGLE_USE_CUSTODY_SLOTS.saturating_add(2)
    );
    assert_eq!(
        pre_member
            .unconsumed_single_use_slots()
            .iter()
            .map(SingleUseCustodySlot::slot_index)
            .collect::<Vec<_>>(),
        oversized_indices
    );

    let expected_pre_receipt =
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
            operation_kind: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
            member_identifier: Some(None),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(receipt_ctx)),
            )),
            unconsumed_single_use_slots: Some(
                oversized_indices
                    .map(|idx| {
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(idx),
                            ..Default::default()
                        })
                    })
                    .into(),
            ),
        });
    assert_eq!(pre_receipt, expected_pre_receipt);
    assert_eq!(
        pre_receipt.operation_kind(),
        IdempotencyStoreOperationKind::ResumeStageByKey
    );

    let expected_pre_refusal =
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::LiveLeaseConflict(Box::new(live_ctx)),
            )),
            unconsumed_single_use_slots: Some(
                oversized_indices
                    .map(|idx| {
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(idx),
                            ..Default::default()
                        })
                    })
                    .into(),
            ),
        });
    assert_eq!(pre_refusal, expected_pre_refusal);

    let expected_replayed =
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::from_replayed_failure(observed),
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
        });
    assert_eq!(replayed, expected_replayed);
    assert!(!replayed.has_unconsumed_single_use_inputs());

    let expected_post_member =
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            cause: Some(IdempotencyStoreCause::from_member_error(
                post_member_err.clone(),
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
        });
    assert_eq!(post_member, expected_post_member);
    assert_eq!(
        post_member.downcast_member_source::<SampleIdempotencyMemberError>(),
        Some(&post_member_err)
    );

    let expected_emitted_ctx =
        build_receipt_form_refusal_context(ReceiptFormRefusalContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            rejected_slot: Some(IdempotencyStoreSlotKind::EmittedOutputForm),
            declaration_error: Some(Some(decl_err)),
        });
    let expected_post_emitted =
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides {
            disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
            cause: Some(IdempotencyStoreCause::RefusalDetail(
                IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(expected_emitted_ctx)),
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
        });
    assert_eq!(post_emitted, expected_post_emitted);
} // six_total_arm_constructors_match_validated_errors_and_preserve_encounter_order

struct StoreErrorTryNewRow {
    case_name: &'static str,
    params: IdempotencyStoreErrorConstructorParams,
    expected: IdempotencyStoreErrorTryNewReturn,
}

/// Covers: XA-03, BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-INVALID-DISPOSITION, BRANCH-ERROR-TRY-NEW-OPERATION-KIND-MISMATCH, BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-INVALID, BRANCH-ERROR-TRY-NEW-SINGLE-USE-RECOVERY-FORBIDDEN-DISPOSITION, BRANCH-ERROR-TRY-NEW-ARBITRARY-PRE-CUSTODY-SLOT-BATCH, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: IdempotencyStoreError::try_new enforces cause-disposition compatibility, operation_kind alignment, zero-slot ReplayedFailure, and zero-slot post-custody dispositions while preserving unconsumed single-use slots intact inside IdempotencyStoreErrorRejectedError on every rejection and admitting arbitrary pre-custody slot batches and post-custody EmittedOutputForm receipt refusals.
/// Arrange: table-driven rows prefixed with their proven BRANCH-* tags across all four rejection rules and both valid admission rules.
/// Act: invoke IdempotencyStoreError::try_new on each row, assert whole-outcome equality, and recover unconsumed slots and Error::source from each rejected error.
/// Assert: every row equals its whole expected Ok(IdempotencyStoreError) or Err(IdempotencyStoreErrorRejectedError), Error::source delegates to &IdempotencyStoreErrorBuildReason, and into_unconsumed_single_use_slots recovers exact move-only slots.
#[test]
fn store_error_try_new_enforces_invariants_and_recovers_single_use_slots_on_rejection() {
    // Arrange
    let live_detail = IdempotencyStoreRefusalDetail::LiveLeaseConflict(Box::new(
        build_live_lease_conflict_context(Default::default()),
    ));
    let input_receipt = IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
        build_receipt_form_refusal_context(ReceiptFormRefusalContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            rejected_slot: Some(IdempotencyStoreSlotKind::OperationInputForm),
            declaration_error: Some(None),
        }),
    ));
    let emitted_receipt = IdempotencyStoreRefusalDetail::ReceiptFormRefusal(Box::new(
        build_receipt_form_refusal_context(ReceiptFormRefusalContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
            rejected_slot: Some(IdempotencyStoreSlotKind::EmittedOutputForm),
            declaration_error: Some(None),
        }),
    ));
    let replay_detail = IdempotencyStoreRefusalDetail::from_replayed_failure(
        build_observed_settlement_outcome_record(Default::default()),
    );

    let arbitrary_indices = [5_u16, 2, 5, 19, 0, 2, 7, 1, 9, 4, 4, 12, 3, 8, 6, 11, 10];

    let rows = [
        StoreErrorTryNewRow {
            case_name: "BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-INVALID-DISPOSITION: LiveLeaseConflict refused under SettledPostEffectFailure with slot recovery",
            params: build_idempotency_store_error_constructor_params(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    cause: Some(IdempotencyStoreCause::RefusalDetail(live_detail)),
                    unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                        SingleUseCustodySlotOverrides {
                            slot_index: Some(4),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorRejectedError::from_parts(
                build_idempotency_store_error_rejected_params(
                    IdempotencyStoreErrorRejectedParamsOverrides {
                        reason: Some(
                            IdempotencyStoreErrorBuildReason::RefusalDetailRequiresPreEffectOrValueDisposition {
                                disposition: IdempotencyStoreDisposition::SettledPostEffectFailure,
                                refusal_kind: IdempotencyStoreRefusalKind::LiveLeaseConflict,
                            },
                        ),
                        unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                            SingleUseCustodySlotOverrides {
                                slot_index: Some(4),
                                ..Default::default()
                            },
                        )]),
                    },
                ),
            )),
        },
        StoreErrorTryNewRow {
            case_name: "BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-INVALID-DISPOSITION: non-EmittedOutputForm ReceiptFormRefusal refused under AmbiguousInFlightFailure",
            params: build_idempotency_store_error_constructor_params(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    cause: Some(IdempotencyStoreCause::RefusalDetail(input_receipt.clone())),
                    unconsumed_single_use_slots: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorRejectedError::from_parts(
                build_idempotency_store_error_rejected_params(
                    IdempotencyStoreErrorRejectedParamsOverrides {
                        reason: Some(
                            IdempotencyStoreErrorBuildReason::RefusalDetailRequiresPreEffectOrValueDisposition {
                                disposition: IdempotencyStoreDisposition::AmbiguousInFlightFailure,
                                refusal_kind: IdempotencyStoreRefusalKind::ReceiptFormRefusal,
                            },
                        ),
                        unconsumed_single_use_slots: Some(Vec::new()),
                    },
                ),
            )),
        },
        StoreErrorTryNewRow {
            case_name: "BRANCH-ERROR-TRY-NEW-OPERATION-KIND-MISMATCH: pre-custody ReceiptFormRefusal operation disagrees with outer operation_kind",
            params: build_idempotency_store_error_constructor_params(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                    operation_kind: Some(IdempotencyStoreOperationKind::RenewStageLease),
                    cause: Some(IdempotencyStoreCause::RefusalDetail(input_receipt)),
                    unconsumed_single_use_slots: Some(vec![
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(1),
                            ..Default::default()
                        }),
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(0),
                            ..Default::default()
                        }),
                    ]),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorRejectedError::from_parts(
                build_idempotency_store_error_rejected_params(
                    IdempotencyStoreErrorRejectedParamsOverrides {
                        reason: Some(IdempotencyStoreErrorBuildReason::OperationKindMismatch {
                            error_operation: IdempotencyStoreOperationKind::RenewStageLease,
                            detail_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                        }),
                        unconsumed_single_use_slots: Some(vec![
                            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                                slot_index: Some(1),
                                ..Default::default()
                            }),
                            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                                slot_index: Some(0),
                                ..Default::default()
                            }),
                        ]),
                    },
                ),
            )),
        },
        StoreErrorTryNewRow {
            case_name: "BRANCH-ERROR-TRY-NEW-OPERATION-KIND-MISMATCH: post-custody EmittedOutputForm ReceiptFormRefusal operation disagrees with outer operation_kind",
            params: build_idempotency_store_error_constructor_params(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                    operation_kind: Some(IdempotencyStoreOperationKind::PurgeExpiredRecords),
                    cause: Some(IdempotencyStoreCause::RefusalDetail(
                        emitted_receipt.clone(),
                    )),
                    unconsumed_single_use_slots: Some(Vec::new()),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorRejectedError::from_parts(
                build_idempotency_store_error_rejected_params(
                    IdempotencyStoreErrorRejectedParamsOverrides {
                        reason: Some(IdempotencyStoreErrorBuildReason::OperationKindMismatch {
                            error_operation: IdempotencyStoreOperationKind::PurgeExpiredRecords,
                            detail_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                        }),
                        unconsumed_single_use_slots: Some(Vec::new()),
                    },
                ),
            )),
        },
        StoreErrorTryNewRow {
            case_name: "BRANCH-ERROR-TRY-NEW-REPLAYED-FAILURE-INVALID: ReplayedFailure refuses non-empty single-use recovery slots",
            params: build_idempotency_store_error_constructor_params(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    cause: Some(IdempotencyStoreCause::RefusalDetail(replay_detail.clone())),
                    unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                        SingleUseCustodySlotOverrides {
                            slot_index: Some(2),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorRejectedError::from_parts(
                build_idempotency_store_error_rejected_params(
                    IdempotencyStoreErrorRejectedParamsOverrides {
                        reason: Some(
                            IdempotencyStoreErrorBuildReason::ReplayedFailureForbidsSingleUseRecovery {
                                slot_count: 1,
                            },
                        ),
                        unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
                            SingleUseCustodySlotOverrides {
                                slot_index: Some(2),
                                ..Default::default()
                            },
                        )]),
                    },
                ),
            )),
        },
        StoreErrorTryNewRow {
            case_name: "BRANCH-ERROR-TRY-NEW-SINGLE-USE-RECOVERY-FORBIDDEN-DISPOSITION: MemberSource under AmbiguousInFlightFailure refuses non-empty slots",
            params: build_idempotency_store_error_constructor_params(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
                    operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                    cause: Some(IdempotencyStoreCause::from_member_error(
                        build_sample_idempotency_member_error(Default::default()),
                    )),
                    unconsumed_single_use_slots: Some(vec![
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(0),
                            ..Default::default()
                        }),
                        build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                            slot_index: Some(8),
                            ..Default::default()
                        }),
                    ]),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorRejectedError::from_parts(
                build_idempotency_store_error_rejected_params(
                    IdempotencyStoreErrorRejectedParamsOverrides {
                        reason: Some(
                            IdempotencyStoreErrorBuildReason::SingleUseRecoveryForbiddenForDisposition {
                                disposition: IdempotencyStoreDisposition::AmbiguousInFlightFailure,
                                slot_count: 2,
                            },
                        ),
                        unconsumed_single_use_slots: Some(vec![
                            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                                slot_index: Some(0),
                                ..Default::default()
                            }),
                            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                                slot_index: Some(8),
                                ..Default::default()
                            }),
                        ]),
                    },
                ),
            )),
        },
        StoreErrorTryNewRow {
            case_name: "BRANCH-ERROR-TRY-NEW-ARBITRARY-PRE-CUSTODY-SLOT-BATCH: 17-slot (> 16) duplicate out-of-order batch admitted verbatim",
            params: build_idempotency_store_error_constructor_params(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                    cause: Some(IdempotencyStoreCause::from_member_error(
                        build_sample_idempotency_member_error(Default::default()),
                    )),
                    unconsumed_single_use_slots: Some(
                        arbitrary_indices
                            .map(|idx| {
                                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                                    slot_index: Some(idx),
                                    ..Default::default()
                                })
                            })
                            .into(),
                    ),
                },
            ),
            expected: Ok(build_idempotency_store_error(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                    cause: Some(IdempotencyStoreCause::from_member_error(
                        build_sample_idempotency_member_error(Default::default()),
                    )),
                    unconsumed_single_use_slots: Some(
                        arbitrary_indices
                            .map(|idx| {
                                build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                                    slot_index: Some(idx),
                                    ..Default::default()
                                })
                            })
                            .into(),
                    ),
                },
            )),
        },
        StoreErrorTryNewRow {
            case_name: "BRANCH-ERROR-TRY-NEW-VALID: zero-slot post-custody EmittedOutputForm ReceiptFormRefusal admitted",
            params: build_idempotency_store_error_constructor_params(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                    operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                    member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                    cause: Some(IdempotencyStoreCause::RefusalDetail(emitted_receipt.clone())),
                    unconsumed_single_use_slots: Some(Vec::new()),
                },
            ),
            expected: Ok(build_idempotency_store_error(
                IdempotencyStoreErrorConstructorParamsOverrides {
                    disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
                    operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                    member_identifier: Some(Some(IdempotencyStoreIdentifier::Redb)),
                    cause: Some(IdempotencyStoreCause::RefusalDetail(emitted_receipt)),
                    unconsumed_single_use_slots: Some(Vec::new()),
                },
            )),
        },
    ];

    for row in rows {
        // Act
        let case_name = row.case_name;
        let actual = IdempotencyStoreError::try_new(row.params);

        // Assert
        assert_eq!(actual, row.expected, "{case_name}");
        if let (Err(actual_rejected), Err(expected_rejected)) = (actual, row.expected) {
            let reason_clone = actual_rejected.reason().clone();
            let source_downcast = actual_rejected
                .source()
                .and_then(|src| src.downcast_ref::<IdempotencyStoreErrorBuildReason>());
            assert_eq!(source_downcast, Some(&reason_clone), "{case_name}");
            assert!(!format!("{actual_rejected:?}").is_empty(), "{case_name}");
            assert!(!format!("{actual_rejected}").is_empty(), "{case_name}");
            assert_eq!(
                actual_rejected.unconsumed_single_use_slots().len(),
                expected_rejected.unconsumed_single_use_slots().len(),
                "{case_name}"
            );
            assert_eq!(
                actual_rejected.into_unconsumed_single_use_slots(),
                expected_rejected.into_unconsumed_single_use_slots(),
                "{case_name}"
            );
        }
    }
} // store_error_try_new_enforces_invariants_and_recovers_single_use_slots_on_rejection
