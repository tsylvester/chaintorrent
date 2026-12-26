//! Unit tests for `reconcile_claim_stage` already-settled replay and recorded deduplication parity in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, OutputSlotCustodyMode, SettledOutputSlot,
    SettlementOutcomeEnvelope, SettlementOutcomeEnvelopeConstructorParams,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationForm, ServiceDeduplicationIdentity,
    ServiceDeduplicationIdentityConstructorParams, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::port::{
    IdempotencyStoreInput, IdempotencyStorePayload, SettleStageOutcomeRequest,
    SettledOutputSlotClaimEntry, SettledOutputSlotStatus,
};

use crate::declaration::ClaimStageOperation;
use crate::port::ClaimStageSettlementObservation;

use super::interface::{
    ClaimStageReconcileError, ClaimStageReconcileFailureDisposition, ClaimStageReconcileOutcome,
    ClaimStageReconcileOutcomeKind,
};
use super::reconcile_claim_stage;
use super::test_harness::{
    INITIAL_UNIX_MILLIS, SETTLED_AT_MILLIS, ScriptedClaimPort, block_on_ready,
    build_operation_fixture, build_reconcile_deps, seed_lapsed_lease,
};
use super::test_harness_fixtures::build_matching_output_for_operation;

/// Covers: XA-03@v3, PC-05@v3, PC-06@v3, CD-06@v3, LC-09@v3, BRANCH-RECONCILE-ALREADY-SETTLED-REPLAY@v3
/// Contract: when ResumeStageByKey returns StageResumeDecision::SettledReplay, reconcile_claim_stage returns Ok(AlreadySettled) without querying or re-executing IClaimStagePort.
/// Arrange: settled OutputProducts stage record in IdempotencyStorePortSubstitute paired with empty ScriptedClaimPort.
/// Act: execute reconcile_claim_stage.
/// Assert: returns Ok(AlreadySettled) carrying stage_key, operation, and settled_replay with zero claim port calls.
#[test]
fn replays_already_settled_output_without_invoking_claim_port() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let (_sub, store_deps) = seed_lapsed_lease(&fixture, None, false);
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: FencingToken::initial(),
        settled_at_unix_millis: SETTLED_AT_MILLIS,
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![
                SettledOutputSlot::try_new(
                    boundary_wrappers::idempotency_primitives::SettledOutputSlotConstructorParams {
                        slot_index: 0,
                        custody_mode: OutputSlotCustodyMode::PublicMultiUse,
                        encoded_bytes: vec![1_u8, 1_u8, 0xAB],
                    },
                )
                .expect("valid settled slot"),
            ],
        },
    })
    .expect("valid envelope");
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: fixture.params.store_params.plan_params.namespace().clone(),
            stage_key: fixture.payload.stage_key.into_stage_idempotency_key(),
            input_fingerprint: fixture.fingerprint_record.composite_fingerprint(),
            deduplication_identity: Some(fixture.recorded_deduplication.clone()),
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .expect("valid outcome record");
    let expected_outcome_record = outcome_record.clone();
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: fixture.payload.stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: fixture.expected_outcome_form.clone(),
        observed_fact_kind: None,
    };
    let settle_input_form = settle_slots.to_input_form();
    let _ = block_on_ready(call_idempotency_store(
        &store_deps,
        fixture.params.store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: fixture.payload.run_key,
                call_started_at_unix_millis: INITIAL_UNIX_MILLIS,
            },
            operation_slots: settle_slots,
            store_payload: IdempotencyStorePayload {
                input_form: settle_input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: FencingToken::initial(),
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    ))
    .expect("seed settlement succeeds");

    let claim_port = ScriptedClaimPort::new(Vec::new(), Vec::new());
    let deps = build_reconcile_deps(store_deps, fixture.declaration, claim_port.clone());

    // Act
    let outcome = block_on_ready(reconcile_claim_stage(
        &deps,
        fixture.params,
        fixture.payload.clone(),
    ))
    .expect("already-settled record replays cleanly");

    // Assert
    assert_eq!(
        outcome.kind(),
        ClaimStageReconcileOutcomeKind::AlreadySettled
    );
    assert_eq!(outcome.stage_key(), fixture.payload.stage_key);
    assert_eq!(outcome.operation(), ClaimStageOperation::ClaimEscrow);
    let ClaimStageReconcileOutcome::AlreadySettled(already) = outcome else {
        panic!("expected AlreadySettled");
    };
    assert_eq!(already.stage_key, fixture.payload.stage_key);
    assert_eq!(already.operation, ClaimStageOperation::ClaimEscrow);
    assert_eq!(
        already.settled_replay.outcome_record,
        expected_outcome_record
    );
    assert_eq!(
        already.settled_replay.output_slot_statuses,
        vec![SettledOutputSlotClaimEntry {
            declaration: slot_decl,
            status: SettledOutputSlotStatus::MultiUseAvailable,
        }]
    );
    assert_eq!(claim_port.observe_call_count(), 0);
    assert!(claim_port.invoked_keys().is_empty());
} // replays_already_settled_output_without_invoking_claim_port

/// Covers: XA-03@v3, PC-03@v3, PC-04@v3, PC-06@v3, PC-07@v3, BRANCH-RECONCILE-RECORDED-DEDUPLICATION-MISSING-OR-MISMATCH@v3
/// Contract: after ReclaimedInFlight, reconcile_claim_stage refuses missing or conflicting recorded_deduplication with OperatorEscalation without querying IClaimStagePort, while accepting ChainIntent parity on ClaimEscrow as well as ClaimVoucher parity.
/// Arrange: (1) lapsed lease with recorded_deduplication == None, (2) lapsed lease with HostResource recorded_deduplication conflicting with ClaimEscrow, and (3) lapsed ClaimEscrow lease with matching ChainIntent recorded_deduplication.
/// Act: execute reconcile_claim_stage on all three cases.
/// Assert: case (1) returns MissingRecordedDeduplication (OperatorEscalation), case (2) returns RecordedDeduplicationMismatch (HostScopedLabel, OperatorEscalation), and case (3) passes deduplication parity and settles via observe_settlement.
#[test]
fn enforces_recorded_deduplication_presence_and_parity() {
    // Arrange
    let fixture = build_operation_fixture(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
    );
    let (_sub_missing, store_missing) = seed_lapsed_lease(&fixture, Some(None), true);
    let host_dedup = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::HostResource {
            resource_label: "wrong.host.dedup".to_owned(),
        },
    )
    .expect("valid host dedup");
    let (_sub_mismatch, store_mismatch) = seed_lapsed_lease(&fixture, Some(Some(host_dedup)), true);

    let chain_intent_dedup = ServiceDeduplicationIdentity::try_new(
        ServiceDeduplicationIdentityConstructorParams::ChainIntent {
            chain_id: fixture
                .payload
                .deduplication_identity
                .caip2_chain_id()
                .clone(),
            acting_principal: fixture
                .payload
                .deduplication_identity
                .acting_identity()
                .clone(),
            action_kind: ClaimStageOperation::ClaimEscrow.primary_intent_action(),
            intent_nonce: fixture.payload.deduplication_identity.intent_nonce(),
        },
    )
    .expect("valid ChainIntent dedup for ClaimEscrow");
    let (_sub_intent, store_intent) =
        seed_lapsed_lease(&fixture, Some(Some(chain_intent_dedup)), true);

    let empty_port = ScriptedClaimPort::new(Vec::new(), Vec::new());
    let observed_output = build_matching_output_for_operation(
        ClaimStageOperation::ClaimEscrow,
        false,
        ExecutionIdempotencyScopeKind::StageExecution,
        FencingToken::initial().advance().expect("token 2"),
        SETTLED_AT_MILLIS,
    );
    let ok_port = ScriptedClaimPort::new(
        vec![Ok(ClaimStageSettlementObservation::SettledOutput(
            Box::new(observed_output),
        ))],
        Vec::new(),
    );

    let deps_missing = build_reconcile_deps(
        store_missing,
        fixture.declaration.clone(),
        empty_port.clone(),
    );
    let deps_mismatch = build_reconcile_deps(
        store_mismatch,
        fixture.declaration.clone(),
        empty_port.clone(),
    );
    let deps_intent = build_reconcile_deps(store_intent, fixture.declaration, ok_port.clone());

    // Act
    let missing_res = block_on_ready(reconcile_claim_stage(
        &deps_missing,
        fixture.params.clone(),
        fixture.payload.clone(),
    ));
    let mismatch_res = block_on_ready(reconcile_claim_stage(
        &deps_mismatch,
        fixture.params.clone(),
        fixture.payload.clone(),
    ));
    let intent_res = block_on_ready(reconcile_claim_stage(
        &deps_intent,
        fixture.params,
        fixture.payload.clone(),
    ));

    // Assert
    let expected_reclaimed_token = FencingToken::initial().advance().expect("token 2");
    let missing_err = missing_res.expect_err("missing recorded deduplication must fail");
    assert_eq!(
        missing_err,
        ClaimStageReconcileError::MissingRecordedDeduplication {
            stage_key: Box::new(fixture.payload.stage_key),
            operation: ClaimStageOperation::ClaimEscrow,
            active_fencing_token: expected_reclaimed_token,
        }
    );
    assert_eq!(
        missing_err.disposition(),
        ClaimStageReconcileFailureDisposition::OperatorEscalation
    );
    assert!(missing_err.requires_operator_escalation());
    let mismatch_err = mismatch_res.expect_err("conflicting recorded deduplication must fail");
    assert_eq!(
        mismatch_err,
        ClaimStageReconcileError::RecordedDeduplicationMismatch {
            stage_key: Box::new(fixture.payload.stage_key),
            operation: ClaimStageOperation::ClaimEscrow,
            recorded_form: ServiceDeduplicationForm::HostScopedLabel,
        }
    );
    assert_eq!(
        mismatch_err.disposition(),
        ClaimStageReconcileFailureDisposition::OperatorEscalation
    );
    assert!(mismatch_err.requires_operator_escalation());
    assert_eq!(empty_port.observe_call_count(), 0);
    assert!(empty_port.invoked_keys().is_empty());
    let settled = intent_res.expect("ChainIntent deduplication parity on ClaimEscrow succeeds");
    assert_eq!(
        settled.kind(),
        ClaimStageReconcileOutcomeKind::ObservedOutput
    );
    assert_eq!(ok_port.observe_call_count(), 1);
} // enforces_recorded_deduplication_presence_and_parity
