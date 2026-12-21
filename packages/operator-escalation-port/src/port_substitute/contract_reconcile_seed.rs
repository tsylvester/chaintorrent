//! Durable idempotency-store seeding and reconciliation parameter helpers for [`super::contract_checks_reconcile`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyOutcomeRecordForm, IdempotencyRecordTableKind,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    InputFingerprintRecordOverrides, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    RetentionAndLeasePolicy, SingleOutputOutcomeFormParams, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams, build_idempotency_namespace, build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
};

use crate::acceptance::{EscalationFinalityOrderContext, EscalationStageRepetitionPolicy};
use crate::declaration::{
    DegradedDependencyKind, EscalationCrashRepetition, OperatorEscalationIdentifier,
    OperatorEscalationPlanParams, OperatorRecoveryAction,
};
use crate::reconcile::{OperatorEscalationAbsentSinkPolicy, OperatorEscalationReconcileParams};

use super::interface::{
    OperatorEscalationPortContractCheck, OperatorEscalationPortContractViolation,
};
use super::interface_contract::{InternalCheckUnitReturn, InternalFencingTokenReturn};

pub(super) fn build_reconcile_store_plan_params(
    timing_policy: RetentionAndLeasePolicy,
) -> IdempotencyStorePlanParams {
    IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::AcquireStageLease,
            IdempotencyStoreOperationKind::SettleStageOutcome,
            IdempotencyStoreOperationKind::ListLapsedRecords,
        ]),
    })
}

pub(super) fn output_products_slot0_form() -> IdempotencyOutcomeRecordForm {
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0_u16,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    });
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: slot_decl,
    })
}

pub(super) struct SeedLapsedLeaseParams<'a> {
    pub(super) check: OperatorEscalationPortContractCheck,
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) store_plan_params: &'a IdempotencyStorePlanParams,
    pub(super) run_key: StageIdempotencyKey,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) fingerprint: InputFingerprint,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) async fn seed_lapsed_lease(
    params: SeedLapsedLeaseParams<'_>,
) -> InternalFencingTokenReturn {
    let SeedLapsedLeaseParams {
        check,
        store_deps,
        store_plan_params,
        run_key,
        stage_key,
        fingerprint,
        expected_outcome_form,
    } = params;
    let fingerprint_record = build_input_fingerprint_record(InputFingerprintRecordOverrides {
        composite_fingerprint: Some(fingerprint),
        ..Default::default()
    });
    let fingerprint_slots = fingerprint_record
        .slots()
        .iter()
        .map(|slot| slot.slot_form())
        .collect();
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots,
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fingerprint_record,
                        single_use_custody_inputs: Vec::new(),
                        deduplication_identity: None,
                        expected_outcome_form,
                    },
                )),
            },
        },
    )
    .await
    .map_err(|source| {
        Box::new(
            OperatorEscalationPortContractViolation::IdempotencyStoreSeed {
                check,
                source: Box::new(source),
            },
        )
    })?;
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => Ok(grant.active_fencing_token),
            StageLeaseAcquisitionDecision::SettledReplay(_) => Err(Box::new(
                OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
            )),
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(Box::new(
            OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
        )),
    }
}

pub(super) fn advance_store_past_lease(
    check: OperatorEscalationPortContractCheck,
    store_sub: &IdempotencyStorePortSubstitute,
    store_plan_params: &IdempotencyStorePlanParams,
) -> InternalCheckUnitReturn {
    let delta_millis = store_plan_params
        .timing_policy()
        .lease_duration_millis()
        .saturating_add(1_000_u64);
    store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams { delta_millis },
            AdvanceSubstituteClockPayload,
        )
        .map_err(|_| {
            Box::new(
                OperatorEscalationPortContractViolation::ReceiptOrStateInvariantMismatch { check },
            )
        })?;
    Ok(())
}

pub(super) fn build_reconcile_params(
    escalation_identifier: OperatorEscalationIdentifier,
    escalation_plan_params: OperatorEscalationPlanParams,
    crash_repetition: EscalationCrashRepetition,
    absent_sink_policy: OperatorEscalationAbsentSinkPolicy,
    store_plan_params: IdempotencyStorePlanParams,
) -> OperatorEscalationReconcileParams {
    let repetition_policy = match crash_repetition {
        EscalationCrashRepetition::KeyDeduplicated => {
            EscalationStageRepetitionPolicy::KeyDeduplicatedOnly
        }
        EscalationCrashRepetition::MayRepeatAfterCrash => {
            EscalationStageRepetitionPolicy::CrashRepetitionAdmitted
        }
    };
    OperatorEscalationReconcileParams {
        escalation_identifier,
        escalation_plan_params,
        finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
        repetition_policy,
        absent_sink_policy,
        degraded_dependency: DegradedDependencyKind::LocalIpcChannel,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        store_identifier: IdempotencyStoreIdentifier::Redb,
        store_plan_params,
    }
}
