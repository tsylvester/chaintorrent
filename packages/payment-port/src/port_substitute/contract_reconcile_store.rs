//! Durable idempotency-store fixture setup and scenario dispatch helpers for [`super::contract_reconcile`].

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, IdempotencyScopeKind, InputFingerprint, OutputSlotCustodyMode,
    SettledOutputSlot, SettledOutputSlotConstructorParams, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyNamespaceOverrides, IdempotencyOutcomeRecord,
    IdempotencyOutcomeRecordConstructorParams, IdempotencyOutcomeRecordForm,
    IdempotencyRecordTableKind, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, InputFingerprintRecordOverrides, MultiUseOutputCustodyMode,
    OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams, SingleUseCustodySlot,
    SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm, SingleUseCustodyValue,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams, build_idempotency_namespace,
    build_input_fingerprint_record, build_retention_and_lease_policy,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParams, AdvanceSubstituteClockPayload, IdempotencyStorePortSubstitute,
    InspectSubstituteSnapshotParams, InspectSubstituteSnapshotPayload,
};
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use crate::acceptance::{DownstreamRefusalPosture, PaymentStageFinalityWiring};
use crate::declaration::{
    CheckedPaymentAmount, PaymentInputFormDescriptor, PaymentLockId, PaymentOperationKind,
    PaymentPlanParams,
};
use crate::reconcile::{
    PaymentReconcileDeps, PaymentReconcileOutcome, PaymentReconcileParams, PaymentReconcilePayload,
    reconcile_payment_lease,
};

use super::contract_helpers::ContractFixtureGen;
use super::interface::{PaymentPortContractCheck, PaymentPortContractViolation};

pub(super) struct ReconcileScenarioCtx<'a> {
    pub(super) store_sub: &'a Arc<IdempotencyStorePortSubstitute>,
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) reconcile_deps: &'a PaymentReconcileDeps,
    pub(super) min_amount: CheckedPaymentAmount,
    pub(super) max_amount: CheckedPaymentAmount,
    pub(super) version: SettlementOutcomeRecordVersion,
    pub(super) chain_id: u64,
}

pub(super) struct ReconcileScenarioInput<'a> {
    pub(super) ns_suffix: &'a str,
    pub(super) plan: &'a PaymentPlanParams,
    pub(super) input_form: PaymentInputFormDescriptor,
    pub(super) lock_id: PaymentLockId,
    pub(super) amount: CheckedPaymentAmount,
    pub(super) observed_at_unix_seconds: u64,
    pub(super) settle_immediately: bool,
}

fn build_reconcile_store_params(
    namespace_suffix: &str,
    version: SettlementOutcomeRecordVersion,
) -> (IdempotencyStoreCallParams, IdempotencyOutcomeRecordForm) {
    let timing_policy = build_retention_and_lease_policy(Default::default());
    let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(IdempotencyNamespaceOverrides {
            namespace: Some(format!("stage.payment.port_contract.{namespace_suffix}")),
        }),
        timing_policy,
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        additional_operations: BTreeSet::from([
            IdempotencyStoreOperationKind::ResumeStageByKey,
            IdempotencyStoreOperationKind::SettleStageOutcome,
        ]),
    });
    let expected_outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: version,
            output_slot: OutcomeOutputSlotDeclaration::from_valid_slot(
                ValidOutcomeOutputSlotParams {
                    slot_index: 0,
                    slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                        MultiUseOutputCustodyMode::PublicCanonical,
                    ),
                },
            ),
        });
    let store_params = IdempotencyStoreCallParams {
        identifier: IdempotencyStoreIdentifier::Redb,
        plan_params,
    };
    (store_params, expected_outcome_form)
}

fn finality_wiring(op: PaymentOperationKind) -> PaymentStageFinalityWiring {
    match op {
        PaymentOperationKind::CreateLock => PaymentStageFinalityWiring {
            finalizer_operation: Some(PaymentOperationKind::ReleaseOnDelivery),
            compensation_operation: Some(PaymentOperationKind::RefundOnExpiry),
            downstream_refusal_posture: DownstreamRefusalPosture::Isolated,
        },
        PaymentOperationKind::ReleaseOnDelivery | PaymentOperationKind::RefundOnExpiry => {
            PaymentStageFinalityWiring {
                finalizer_operation: None,
                compensation_operation: None,
                downstream_refusal_posture: DownstreamRefusalPosture::Isolated,
            }
        }
    }
}

struct StageSetupArgs<'a> {
    store_params: &'a IdempotencyStoreCallParams,
    expected_outcome_form: &'a IdempotencyOutcomeRecordForm,
    execution_key: ExecutionStageIdempotencyKey,
    input_form: PaymentInputFormDescriptor,
    settle_immediately: bool,
}

async fn setup_store_stage(
    ctx: &ReconcileScenarioCtx<'_>,
    fixtures: &mut ContractFixtureGen,
    args: StageSetupArgs<'_>,
) -> Result<(InputFingerprint, u64), PaymentPortContractViolation> {
    let check = PaymentPortContractCheck::LapsedLeaseReconciliation;
    let stage_key = args.execution_key.into_stage_idempotency_key();
    let issued_at = stage_key.issued_at_unix_millis();
    let store_now = ctx
        .store_sub
        .inspect_snapshot(
            InspectSubstituteSnapshotParams {
                namespace_filter: None,
            },
            InspectSubstituteSnapshotPayload,
        )
        .current_unix_millis;
    if let Some(catchup) = issued_at.checked_sub(store_now)
        && catchup > 0
    {
        let _ = ctx
            .store_sub
            .advance_virtual_clock(
                AdvanceSubstituteClockParams {
                    delta_millis: catchup,
                },
                AdvanceSubstituteClockPayload {},
            )
            .map_err(
                |err| PaymentPortContractViolation::IdempotencyStoreControl { check, source: err },
            )?;
    }
    let run_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        issued_at_unix_millis: Some(issued_at),
        ..Default::default()
    });
    let action_kind = match args.input_form.operation_kind() {
        PaymentOperationKind::CreateLock => IntentActionKind::Lock,
        PaymentOperationKind::ReleaseOnDelivery => IntentActionKind::Deliver,
        PaymentOperationKind::RefundOnExpiry => IntentActionKind::WithdrawLapsedLock,
    };
    let intent_form = args.input_form.signed_intent_form();
    let signed_intent =
        fixtures.build_signed_intent(intent_form, ctx.chain_id, action_kind, None, 0x6A);
    let custody_slot = SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
        slot_index: 0,
        slot_form: SingleUseCustodySlotForm::SignedIntent(intent_form),
        value: SingleUseCustodyValue::SignedIntent(signed_intent),
    })
    .map_err(|_| PaymentPortContractViolation::StateInvariantMismatch {
        check,
        operation_kind: args.input_form.operation_kind(),
    })?;
    let fp_record = build_input_fingerprint_record(InputFingerprintRecordOverrides::default());
    let fingerprint = fp_record.composite_fingerprint();
    let fp_slots = fp_record.slot_forms();

    let acquire_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fp_slots,
        custody_slots: vec![SingleUseCustodySlotForm::SignedIntent(intent_form)],
        deduplication_form: None,
        expected_outcome_form: args.expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let acquire_form = acquire_slots.to_input_form();
    let out = call_idempotency_store(
        ctx.store_deps,
        args.store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: issued_at,
            },
            operation_slots: acquire_slots,
            store_payload: IdempotencyStorePayload {
                input_form: acquire_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fp_record,
                        single_use_custody_inputs: vec![custody_slot],
                        deduplication_identity: None,
                        expected_outcome_form: args.expected_outcome_form.clone(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|err| PaymentPortContractViolation::IdempotencyStore {
        check,
        source: Box::new(err),
    })?;

    let initial_token = match out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
            StageLeaseAcquisitionDecision::SettledReplay(_) => {
                return Err(
                    PaymentPortContractViolation::ReconciliationOutcomeMismatch {
                        check,
                        operation_kind: args.input_form.operation_kind(),
                    },
                );
            }
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            return Err(
                PaymentPortContractViolation::ReconciliationOutcomeMismatch {
                    check,
                    operation_kind: args.input_form.operation_kind(),
                },
            );
        }
    };

    if args.settle_immediately {
        let settled_at = issued_at.saturating_add(500);
        let slot = SettledOutputSlot::try_new(SettledOutputSlotConstructorParams {
            slot_index: 0,
            custody_mode: OutputSlotCustodyMode::PublicMultiUse,
            encoded_bytes: vec![0xCA, 0xFE],
        })
        .map_err(|_| PaymentPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: args.input_form.operation_kind(),
        })?;
        let env = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
            record_version: SettlementOutcomeRecordVersion::V1,
            fencing_token: initial_token,
            settled_at_unix_millis: settled_at,
            payload: SettlementOutcomePayload::OutputProducts { slots: vec![slot] },
        })
        .map_err(|_| PaymentPortContractViolation::StateInvariantMismatch {
            check,
            operation_kind: args.input_form.operation_kind(),
        })?;
        let outcome_record =
            IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
                namespace: args.store_params.plan_params.namespace().clone(),
                stage_key,
                input_fingerprint: fingerprint,
                deduplication_identity: None,
                envelope: env,
                output_slot_declarations: vec![OutcomeOutputSlotDeclaration::from_valid_slot(
                    ValidOutcomeOutputSlotParams {
                        slot_index: 0,
                        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                            MultiUseOutputCustodyMode::PublicCanonical,
                        ),
                    },
                )],
            })
            .map_err(|_| PaymentPortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: args.input_form.operation_kind(),
            })?;
        let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
            scope_kind: stage_key.scope_kind(),
            record_version: SettlementOutcomeRecordVersion::V1,
            outcome_form: args.expected_outcome_form.clone(),
            observed_fact_kind: None,
        };
        let settle_form = settle_slots.to_input_form();
        let _ = call_idempotency_store(
            ctx.store_deps,
            args.store_params.clone(),
            IdempotencyStoreCallPayload {
                execution_context: IdempotencyCallExecutionContext {
                    run_key,
                    call_started_at_unix_millis: settled_at,
                },
                operation_slots: settle_slots,
                store_payload: IdempotencyStorePayload {
                    input_form: settle_form,
                    input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                        SettleStageOutcomeRequest {
                            fencing_token: initial_token,
                            outcome_record,
                            single_use_output_custody: Vec::new(),
                        },
                    )),
                },
            },
        )
        .await
        .map_err(|err| PaymentPortContractViolation::IdempotencyStore {
            check,
            source: Box::new(err),
        })?;
        return Ok((fingerprint, settled_at));
    }

    let lease_dur = args
        .store_params
        .plan_params
        .timing_policy()
        .lease_duration_millis();
    let advanced = ctx
        .store_sub
        .advance_virtual_clock(
            AdvanceSubstituteClockParams {
                delta_millis: lease_dur.saturating_add(1_000),
            },
            AdvanceSubstituteClockPayload {},
        )
        .map_err(
            |err| PaymentPortContractViolation::IdempotencyStoreControl { check, source: err },
        )?;
    Ok((fingerprint, advanced.current_unix_millis))
}

pub(super) async fn run_reconcile_scenario(
    ctx: &ReconcileScenarioCtx<'_>,
    fixtures: &mut ContractFixtureGen,
    input: ReconcileScenarioInput<'_>,
) -> Result<PaymentReconcileOutcome, PaymentPortContractViolation> {
    let check = PaymentPortContractCheck::LapsedLeaseReconciliation;
    let (store_params, expected_form) = build_reconcile_store_params(input.ns_suffix, ctx.version);
    let call_ctx = fixtures.next_context(1, input.observed_at_unix_seconds);
    let (fp, now_ms) = setup_store_stage(
        ctx,
        fixtures,
        StageSetupArgs {
            store_params: &store_params,
            expected_outcome_form: &expected_form,
            execution_key: call_ctx.idempotency_key,
            input_form: input.input_form,
            settle_immediately: input.settle_immediately,
        },
    )
    .await?;
    reconcile_payment_lease(
        ctx.reconcile_deps,
        PaymentReconcileParams {
            payment_plan_params: input.plan.clone(),
            min_payment_amount: ctx.min_amount,
            max_payment_amount: ctx.max_amount,
            finality_wiring: finality_wiring(input.plan.operation_kind),
            idempotency_store_params: store_params,
            expected_outcome_form: expected_form,
        },
        PaymentReconcilePayload {
            execution_key: call_ctx.idempotency_key,
            run_key: build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                issued_at_unix_millis: Some(call_ctx.idempotency_key.issued_at_unix_millis()),
                ..Default::default()
            }),
            lock_id: input.lock_id,
            input_form: input.input_form,
            declared_amount: Some(input.amount),
            expected_fingerprint: Some(fp),
            observed_at_unix_seconds: input.observed_at_unix_seconds,
            reconciled_at_unix_millis: now_ms,
        },
    )
    .await
    .map_err(|e| PaymentPortContractViolation::ReconcileFailure {
        check,
        source: Box::new(e),
    })
}
