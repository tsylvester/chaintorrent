//! Unit tests proving `ReceiptFormRefusalContext` and infallible lease/fencing witness constructors in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenComparison, FencingTokenConstructorParamsOverrides,
    build_fencing_token,
};

use crate::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
    InFlightRecordLease, LapsedRecordLease, NonCurrentFencingWitnessConstructorParamsOverrides,
    build_in_flight_saga_lease, build_in_flight_stage_lease, build_lapsed_saga_lease,
    build_lapsed_stage_lease, build_namespaced_record_key, build_non_current_fencing_witness,
};

use super::interface::{
    IdempotencyStoreErrorBuildReason, IdempotencyStoreSlotKind, IdempotencyStoreStageOperationKind,
    IdempotencyStoreStageSlotKind, IdempotencyStoreUniversalSlotKind, LeaseLapsedContext,
    LiveLeaseConflictContext, OperationScopedReceiptSlot, ReceiptFormRefusalContext,
    ReceiptFormRefusalContextConstructorParams, ReceiptFormRefusalContextReturn,
    SupersededFencingTokenContext,
};
use super::mock::{
    LeaseLapsedFromWitnessParamsOverrides, LiveLeaseConflictFromLeaseParamsOverrides,
    ReceiptFormRefusalContextConstructorParamsOverrides, ScopedReceiptFormRefusalParamsOverrides,
    SupersededTokenFromWitnessParamsOverrides, build_lease_lapsed_from_witness_params,
    build_live_lease_conflict_from_lease_params, build_receipt_form_refusal_context,
    build_receipt_form_refusal_context_constructor_params,
    build_scoped_receipt_form_refusal_params, build_superseded_token_from_witness_params,
};

struct ReceiptRefusalTryNewRow {
    case_name: &'static str,
    params: ReceiptFormRefusalContextConstructorParams,
    expected: ReceiptFormRefusalContextReturn,
}

struct ReceiptRefusalEvaluatedRow {
    case_name: &'static str,
    actual: ReceiptFormRefusalContextReturn,
    expected: ReceiptFormRefusalContextReturn,
}

/// Covers: XA-03, BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT, BRANCH-RECEIPT-REFUSAL-SLOT-INAPPLICABLE, BRANCH-RECEIPT-REFUSAL-VALID
/// Contract: ReceiptFormRefusalContext::from_scoped_slot constructs Universal, StageTable, and SagaProgressCheckpoint contexts totally while try_new admits applicable (operation_kind, rejected_slot) pairs and refuses inapplicable pairs with SlotNotApplicableToOperation.
/// Arrange: Universal, StageTable, and SagaProgressCheckpoint scoped parameters and table-driven try_new valid and inapplicable rows.
/// Act: invoke ReceiptFormRefusalContext::from_scoped_slot and ReceiptFormRefusalContext::try_new on each case.
/// Assert: from_scoped_slot matches the corresponding try_new Ok context preserving declaration_error intact, and inapplicable slot pairs equal Err(SlotNotApplicableToOperation).
#[test]
fn receipt_form_refusal_context_from_scoped_slot_and_try_new_enforce_slot_applicability() {
    // Arrange
    let decl_err = IdempotencyStoreDeclarationError::InvalidNamespaceSyntax;
    let universal_scoped =
        build_scoped_receipt_form_refusal_params(ScopedReceiptFormRefusalParamsOverrides {
            target: Some(OperationScopedReceiptSlot::Universal {
                operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
                rejected_slot: IdempotencyStoreUniversalSlotKind::HolderNamespace,
            }),
            declaration_error: Some(Some(decl_err.clone())),
        });
    let stage_scoped =
        build_scoped_receipt_form_refusal_params(ScopedReceiptFormRefusalParamsOverrides {
            target: Some(OperationScopedReceiptSlot::StageTable {
                stage_operation: IdempotencyStoreStageOperationKind::AcquireStageLease,
                rejected_slot: IdempotencyStoreStageSlotKind::SingleUseCustodyBatch,
            }),
            declaration_error: Some(None),
        });
    let saga_scoped =
        build_scoped_receipt_form_refusal_params(ScopedReceiptFormRefusalParamsOverrides {
            target: Some(OperationScopedReceiptSlot::SagaProgressCheckpoint),
            declaration_error: Some(Some(IdempotencyStoreDeclarationError::EmptyAdmittedSet)),
        });
    let expected_universal_ctx =
        build_receipt_form_refusal_context(ReceiptFormRefusalContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
            rejected_slot: Some(IdempotencyStoreSlotKind::HolderNamespace),
            declaration_error: Some(Some(decl_err.clone())),
        });
    let expected_stage_ctx =
        build_receipt_form_refusal_context(ReceiptFormRefusalContextConstructorParamsOverrides {
            operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
            rejected_slot: Some(IdempotencyStoreSlotKind::SingleUseCustodyBatch),
            declaration_error: Some(None),
        });
    let rows = [
        ReceiptRefusalTryNewRow {
            case_name: "BRANCH-RECEIPT-REFUSAL-VALID: Universal HolderNamespace on ListLapsedRecords preserves declaration_error",
            params: build_receipt_form_refusal_context_constructor_params(
                ReceiptFormRefusalContextConstructorParamsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::ListLapsedRecords),
                    rejected_slot: Some(IdempotencyStoreSlotKind::HolderNamespace),
                    declaration_error: Some(Some(decl_err.clone())),
                },
            ),
            expected: Ok(expected_universal_ctx),
        },
        ReceiptRefusalTryNewRow {
            case_name: "BRANCH-RECEIPT-REFUSAL-VALID: StageTable SingleUseCustodyBatch on AcquireStageLease admitted",
            params: build_receipt_form_refusal_context_constructor_params(
                ReceiptFormRefusalContextConstructorParamsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::AcquireStageLease),
                    rejected_slot: Some(IdempotencyStoreSlotKind::SingleUseCustodyBatch),
                    declaration_error: Some(None),
                },
            ),
            expected: Ok(expected_stage_ctx),
        },
        ReceiptRefusalTryNewRow {
            case_name: "BRANCH-RECEIPT-REFUSAL-SLOT-INAPPLICABLE: StageTable InputFingerprintRecord refused on CheckpointSagaRun",
            params: build_receipt_form_refusal_context_constructor_params(
                ReceiptFormRefusalContextConstructorParamsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::CheckpointSagaRun),
                    rejected_slot: Some(IdempotencyStoreSlotKind::InputFingerprintRecord),
                    declaration_error: Some(None),
                },
            ),
            expected: Err(
                IdempotencyStoreErrorBuildReason::SlotNotApplicableToOperation {
                    operation_kind: IdempotencyStoreOperationKind::CheckpointSagaRun,
                    rejected_slot: IdempotencyStoreSlotKind::InputFingerprintRecord,
                },
            ),
        },
        ReceiptRefusalTryNewRow {
            case_name: "BRANCH-RECEIPT-REFUSAL-SLOT-INAPPLICABLE: SagaProgressCheckpoint refused on SettleStageOutcome",
            params: build_receipt_form_refusal_context_constructor_params(
                ReceiptFormRefusalContextConstructorParamsOverrides {
                    operation_kind: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
                    rejected_slot: Some(IdempotencyStoreSlotKind::SagaProgressCheckpoint),
                    declaration_error: Some(None),
                },
            ),
            expected: Err(
                IdempotencyStoreErrorBuildReason::SlotNotApplicableToOperation {
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    rejected_slot: IdempotencyStoreSlotKind::SagaProgressCheckpoint,
                },
            ),
        },
    ];

    // Act
    let universal_ctx = ReceiptFormRefusalContext::from_scoped_slot(universal_scoped);
    let stage_ctx = ReceiptFormRefusalContext::from_scoped_slot(stage_scoped);
    let saga_ctx = ReceiptFormRefusalContext::from_scoped_slot(saga_scoped);
    let try_new_outcomes: Vec<ReceiptRefusalEvaluatedRow> = rows
        .into_iter()
        .map(|row| ReceiptRefusalEvaluatedRow {
            case_name: row.case_name,
            actual: ReceiptFormRefusalContext::try_new(row.params),
            expected: row.expected,
        })
        .collect();

    // Assert
    assert_eq!(
        universal_ctx.operation_kind(),
        IdempotencyStoreOperationKind::ListLapsedRecords,
        "BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT: Universal operation_kind"
    );
    assert_eq!(
        universal_ctx.rejected_slot(),
        IdempotencyStoreSlotKind::HolderNamespace,
        "BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT: Universal rejected_slot"
    );
    assert_eq!(
        universal_ctx.declaration_error(),
        Some(&decl_err),
        "BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT: Universal declaration_error preserved"
    );
    assert_eq!(
        stage_ctx.operation_kind(),
        IdempotencyStoreOperationKind::AcquireStageLease,
        "BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT: StageTable operation_kind"
    );
    assert_eq!(
        stage_ctx.rejected_slot(),
        IdempotencyStoreSlotKind::SingleUseCustodyBatch,
        "BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT: StageTable rejected_slot"
    );
    assert_eq!(stage_ctx.declaration_error(), None);
    assert_eq!(
        saga_ctx.operation_kind(),
        IdempotencyStoreOperationKind::CheckpointSagaRun,
        "BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT: SagaProgressCheckpoint operation_kind"
    );
    assert_eq!(
        saga_ctx.rejected_slot(),
        IdempotencyStoreSlotKind::SagaProgressCheckpoint,
        "BRANCH-RECEIPT-REFUSAL-FROM-SCOPED-SLOT: SagaProgressCheckpoint rejected_slot"
    );
    for outcome in try_new_outcomes {
        assert_eq!(outcome.actual, outcome.expected, "{}", outcome.case_name);
    }
} // receipt_form_refusal_context_from_scoped_slot_and_try_new_enforce_slot_applicability

/// Covers: XA-03, BRANCH-LEASE-AND-FENCING-CONTEXTS-INFALLIBLE
/// Contract: LiveLeaseConflictContext::from_in_flight_lease, SupersededFencingTokenContext::from_non_current_witness, and LeaseLapsedContext::from_lapsed_lease project Stage and Saga witnesses infallibly with identical fields to their fallible counterparts.
/// Arrange: Stage and Saga InFlightRecordLease and LapsedRecordLease witnesses and Superseded and AheadOfGrant NonCurrentFencingWitness values.
/// Act: construct contexts via from_in_flight_lease, from_non_current_witness, and from_lapsed_lease and inspect every accessor.
/// Assert: each infallibly constructed context exposes the exact namespace, table_kind, stage_key, tokens, comparison, and timestamps of its source witness.
#[test]
fn lease_and_fencing_contexts_construct_infallibly_from_declaration_witnesses() {
    // Arrange
    let stage_lease = InFlightRecordLease::Stage(build_in_flight_stage_lease(Default::default()));
    let saga_lease =
        InFlightRecordLease::Saga(Box::new(build_in_flight_saga_lease(Default::default())));
    let t1 = FencingToken::initial();
    let t2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let t4 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(4) });
    let record_key = build_namespaced_record_key(Default::default());
    let superseded_witness =
        build_non_current_fencing_witness(NonCurrentFencingWitnessConstructorParamsOverrides {
            record_key: Some(record_key.clone()),
            presented_token: Some(t1),
            current_grant: Some(t2),
        });
    let ahead_witness =
        build_non_current_fencing_witness(NonCurrentFencingWitnessConstructorParamsOverrides {
            record_key: Some(record_key.clone()),
            presented_token: Some(t4),
            current_grant: Some(t2),
        });
    let lapsed_stage = LapsedRecordLease::Stage(build_lapsed_stage_lease(Default::default()));
    let lapsed_saga =
        LapsedRecordLease::Saga(Box::new(build_lapsed_saga_lease(Default::default())));

    // Act
    let live_stage_ctx = LiveLeaseConflictContext::from_in_flight_lease(
        build_live_lease_conflict_from_lease_params(LiveLeaseConflictFromLeaseParamsOverrides {
            lease: Some(stage_lease.clone()),
        }),
    );
    let live_saga_ctx = LiveLeaseConflictContext::from_in_flight_lease(
        build_live_lease_conflict_from_lease_params(LiveLeaseConflictFromLeaseParamsOverrides {
            lease: Some(saga_lease.clone()),
        }),
    );
    let superseded_ctx = SupersededFencingTokenContext::from_non_current_witness(
        build_superseded_token_from_witness_params(SupersededTokenFromWitnessParamsOverrides {
            witness: Some(superseded_witness),
        }),
    );
    let ahead_ctx = SupersededFencingTokenContext::from_non_current_witness(
        build_superseded_token_from_witness_params(SupersededTokenFromWitnessParamsOverrides {
            witness: Some(ahead_witness),
        }),
    );
    let lapsed_stage_ctx = LeaseLapsedContext::from_lapsed_lease(
        build_lease_lapsed_from_witness_params(LeaseLapsedFromWitnessParamsOverrides {
            lapsed_lease: Some(lapsed_stage.clone()),
        }),
    );
    let lapsed_saga_ctx = LeaseLapsedContext::from_lapsed_lease(
        build_lease_lapsed_from_witness_params(LeaseLapsedFromWitnessParamsOverrides {
            lapsed_lease: Some(lapsed_saga.clone()),
        }),
    );

    // Assert
    assert_eq!(live_stage_ctx.namespace(), stage_lease.namespace());
    assert_eq!(
        live_stage_ctx.table_kind(),
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    );
    assert_eq!(live_stage_ctx.stage_key(), stage_lease.key());
    assert_eq!(
        live_stage_ctx.active_fencing_token(),
        stage_lease.active_fencing_token()
    );
    assert_eq!(
        live_stage_ctx.lease_expires_at_unix_millis(),
        stage_lease.lease_expires_at_unix_millis()
    );
    assert_eq!(
        live_saga_ctx.table_kind(),
        IdempotencyRecordTableKind::SagaRuns
    );
    assert_eq!(live_saga_ctx.stage_key(), saga_lease.key());
    assert_eq!(superseded_ctx.namespace(), record_key.namespace());
    assert_eq!(superseded_ctx.table_kind(), record_key.table_kind());
    assert_eq!(superseded_ctx.stage_key(), record_key.key());
    assert_eq!(superseded_ctx.presented_token(), t1);
    assert_eq!(superseded_ctx.current_grant(), t2);
    assert_eq!(
        superseded_ctx.comparison(),
        FencingTokenComparison::Superseded
    );
    assert_eq!(ahead_ctx.comparison(), FencingTokenComparison::AheadOfGrant);
    assert_eq!(
        lapsed_stage_ctx.table_kind(),
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    );
    assert_eq!(
        lapsed_stage_ctx.lapsed_fencing_token(),
        lapsed_stage.lapsed_fencing_token()
    );
    assert_eq!(
        lapsed_stage_ctx.lease_expires_at_unix_millis(),
        lapsed_stage.lease_expires_at_unix_millis()
    );
    assert_eq!(
        lapsed_stage_ctx.observed_at_unix_millis(),
        lapsed_stage.observed_at_unix_millis()
    );
    assert_eq!(
        lapsed_saga_ctx.table_kind(),
        IdempotencyRecordTableKind::SagaRuns
    );
    assert_eq!(lapsed_saga_ctx.stage_key(), lapsed_saga.key());
} // lease_and_fencing_contexts_construct_infallibly_from_declaration_witnesses
