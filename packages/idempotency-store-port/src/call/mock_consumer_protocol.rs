//! `KeyPayloadMismatch`, data-only `ReplayedFailure`, and request-descriptor drift consumer contract checks across [`super::call_idempotency_store`] and [`crate::port::IIdempotencyStorePort::invoke`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion, build_observed_service_settlement,
    build_settlement_outcome_envelope,
};

use crate::acceptance::IdempotencyStoreOperationSlotForms;
use crate::declaration::{
    ClassifiedOutcomeRecord, IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordOverrides, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, build_idempotency_namespace, build_idempotency_outcome_record,
};
use crate::error::{IdempotencyStoreDisposition, IdempotencyStoreRefusalDetail};
use crate::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, IdempotencyStorePortParams, PurgeExpiredRecordsRequest,
    ResumeStageByKeyRequest, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};

use super::call_idempotency_store;
use super::interface::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    IdempotencyStoreContractKind, IdempotencyStoreContractRunnerDeps,
    IdempotencyStoreContractViolation, IdempotencyStoreOutputConformanceCheck,
    IdempotencyStoreRegisteredMember,
};
use super::interface_contract::{InternalContractCaseCountReturn, InternalContractCheckReturn};
use super::mock_consumer_contract::{
    expect_port_value_refusal_with_valid_recovery, expect_value_refusal_with_valid_recovery,
    valid_recovery_probe_slot,
};
use super::mock_contract_types::{block_on_future, prepare_fresh_member};
use super::mock_producer_contract::{
    execution_context_for_seed, plan_params_for_member, single_slot_fingerprint, stage_key_for_seed,
};

fn verify_replayed_failure_on_both(
    member: &IdempotencyStoreRegisteredMember,
    plan_params: &IdempotencyStorePlanParams,
    operation_slots: IdempotencyStoreOperationSlotForms,
    call_input: IdempotencyStoreInput,
    port_input: IdempotencyStoreInput,
    expected_observed: &ObservedSettlementOutcomeRecord,
    seed_byte: u8,
) -> InternalContractCheckReturn {
    let operation_kind = operation_slots.operation_kind();
    let input_form = operation_slots.to_input_form();
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(member.declaration.identifier(), member.clone())]),
    };
    let call_out = block_on_future(call_idempotency_store(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: execution_context_for_seed(seed_byte),
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form: input_form.clone(),
                input: call_input,
            },
        },
    ));
    match call_out {
        Ok(_) => {
            return Err(
                IdempotencyStoreContractViolation::ExpectedValueRefusalMissing {
                    contract_kind: IdempotencyStoreContractKind::Consumer,
                    operation_kind,
                },
            );
        }
        Err(err) => {
            let ok = err.disposition() == IdempotencyStoreDisposition::ValueRefusal
                && matches!(
                    err.refusal_detail(),
                    Some(IdempotencyStoreRefusalDetail::ReplayedFailure(obs))
                        if obs.as_ref() == expected_observed
                );
            if !ok {
                return Err(IdempotencyStoreContractViolation::IdempotencyStoreCall {
                    contract_kind: IdempotencyStoreContractKind::Consumer,
                    source: Box::new(err),
                });
            }
        }
    }

    let port_out = block_on_future(member.port.invoke(
        IdempotencyStorePortParams {
            plan_params: plan_params.clone(),
        },
        IdempotencyStorePayload {
            input_form,
            input: port_input,
        },
    ));
    match port_out {
        Ok(_) => Err(
            IdempotencyStoreContractViolation::ExpectedValueRefusalMissing {
                contract_kind: IdempotencyStoreContractKind::Consumer,
                operation_kind,
            },
        ),
        Err(err) => {
            let ok = err.disposition() == IdempotencyStoreDisposition::ValueRefusal
                && matches!(
                    err.refusal_detail(),
                    Some(IdempotencyStoreRefusalDetail::ReplayedFailure(obs))
                        if obs.as_ref() == expected_observed
                );
            if ok {
                Ok(())
            } else {
                Err(IdempotencyStoreContractViolation::IdempotencyStoreCall {
                    contract_kind: IdempotencyStoreContractKind::Consumer,
                    source: Box::new(err),
                })
            }
        }
    }
}

pub(super) fn run_key_mismatch_and_replay_failure_checks(
    deps: &IdempotencyStoreContractRunnerDeps,
) -> InternalContractCaseCountReturn {
    let member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Consumer)?;
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("contract.consumer.protocol".to_owned()),
    });
    let plan_params = plan_params_for_member(&member.declaration, namespace.clone());
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(member.declaration.identifier(), member.clone())]),
    };
    let stage_key = stage_key_for_seed(80_u8);
    let fp_initial = single_slot_fingerprint(80_u8);
    let fp_divergent = single_slot_fingerprint(81_u8);
    let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
        },
    );
    let initial_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: IdempotencyScopeKind::StageExecution,
        fingerprint_slots: fp_initial.slot_forms(),
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: observed_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let grant_out = block_on_future(call_idempotency_store(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: execution_context_for_seed(80_u8),
            operation_slots: initial_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: initial_slots.to_input_form(),
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fp_initial.clone(),
                        single_use_custody_inputs: Vec::new(),
                        deduplication_identity: None,
                        expected_outcome_form: observed_form.clone(),
                    },
                )),
            },
        },
    ))
    .map_err(
        |err| IdempotencyStoreContractViolation::IdempotencyStoreCall {
            contract_kind: IdempotencyStoreContractKind::Consumer,
            source: Box::new(err),
        },
    )?;
    let active_token = match &grant_out {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match &resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => grant.active_fencing_token,
            StageLeaseAcquisitionDecision::SettledReplay(_) => FencingToken::initial(),
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => FencingToken::initial(),
    };

    let mismatch_probe_a = valid_recovery_probe_slot();
    let mismatch_probe_b = valid_recovery_probe_slot();
    let mismatch_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: IdempotencyScopeKind::StageExecution,
        fingerprint_slots: fp_divergent.slot_forms(),
        custody_slots: vec![mismatch_probe_a.slot_form()],
        deduplication_form: None,
        expected_outcome_form: observed_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let mismatch_input_form = mismatch_slots.to_input_form();
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: execution_context_for_seed(80_u8),
            operation_slots: mismatch_slots,
            store_payload: IdempotencyStorePayload {
                input_form: mismatch_input_form.clone(),
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fp_divergent.clone(),
                        single_use_custody_inputs: vec![mismatch_probe_a],
                        deduplication_identity: None,
                        expected_outcome_form: observed_form.clone(),
                    },
                )),
            },
        },
        1,
    )?;
    expect_port_value_refusal_with_valid_recovery(
        &member,
        plan_params.clone(),
        IdempotencyStorePayload {
            input_form: mismatch_input_form,
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_divergent,
                single_use_custody_inputs: vec![mismatch_probe_b],
                deduplication_identity: None,
                expected_outcome_form: observed_form.clone(),
            })),
        },
        1,
    )?;

    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            observed_at_unix_millis: Some(1_700_000_000_800_u64),
            observed_fact_bytes: Some(vec![0xE1_u8]),
        });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(active_token),
            settled_at_unix_millis: Some(1_700_000_001_000_u64),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(observation)),
        });
    let outcome_record = build_idempotency_outcome_record(IdempotencyOutcomeRecordOverrides {
        namespace: Some(namespace),
        stage_key: Some(stage_key),
        input_fingerprint: Some(fp_initial.composite_fingerprint()),
        deduplication_identity: Some(None),
        envelope: Some(envelope),
        output_slot_declarations: Some(Vec::new()),
    });
    let expected_observed = match ObservedSettlementOutcomeRecord::classify(outcome_record.clone())
    {
        ClassifiedOutcomeRecord::ObservedSettlement(obs) => *obs,
        ClassifiedOutcomeRecord::OutputProducts(_) => {
            return Err(
                IdempotencyStoreContractViolation::EmittedOutputConformance {
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    check: IdempotencyStoreOutputConformanceCheck::OutputFormMatchesAccepted,
                },
            );
        }
    };
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: IdempotencyScopeKind::StageExecution,
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: observed_form.clone(),
        observed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
    };
    let _settled = block_on_future(call_idempotency_store(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: execution_context_for_seed(80_u8),
            operation_slots: settle_slots.clone(),
            store_payload: IdempotencyStorePayload {
                input_form: settle_slots.to_input_form(),
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: active_token,
                        outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    ))
    .map_err(
        |err| IdempotencyStoreContractViolation::IdempotencyStoreCall {
            contract_kind: IdempotencyStoreContractKind::Consumer,
            source: Box::new(err),
        },
    )?;

    verify_replayed_failure_on_both(
        &member,
        &plan_params,
        initial_slots,
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key,
            input_fingerprint: fp_initial.clone(),
            single_use_custody_inputs: Vec::new(),
            deduplication_identity: None,
            expected_outcome_form: observed_form.clone(),
        })),
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key,
            input_fingerprint: fp_initial.clone(),
            single_use_custody_inputs: Vec::new(),
            deduplication_identity: None,
            expected_outcome_form: observed_form.clone(),
        })),
        &expected_observed,
        82_u8,
    )?;

    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: IdempotencyScopeKind::StageExecution,
        custodied_input_slots: Vec::new(),
        expected_outcome_form: observed_form.clone(),
    };
    verify_replayed_failure_on_both(
        &member,
        &plan_params,
        resume_slots,
        IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
            stage_key,
            expected_fingerprint: Some(fp_initial.composite_fingerprint()),
            expected_outcome_form: Some(observed_form.clone()),
        })),
        IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
            stage_key,
            expected_fingerprint: Some(fp_initial.composite_fingerprint()),
            expected_outcome_form: Some(observed_form),
        })),
        &expected_observed,
        83_u8,
    )?;

    let bad_batch_slots = IdempotencyStoreOperationSlotForms::PurgeExpiredRecords {
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        max_records: 8_u16,
    };
    let bad_batch_form = bad_batch_slots.to_input_form();
    expect_value_refusal_with_valid_recovery(
        &call_deps,
        IdempotencyStoreCallParams {
            identifier: member.declaration.identifier(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: execution_context_for_seed(84_u8),
            operation_slots: bad_batch_slots,
            store_payload: IdempotencyStorePayload {
                input_form: bad_batch_form.clone(),
                input: IdempotencyStoreInput::PurgeExpiredRecords(PurgeExpiredRecordsRequest {
                    table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                    batch_limit: 4_u16,
                }),
            },
        },
        0,
    )?;
    expect_port_value_refusal_with_valid_recovery(
        &member,
        plan_params,
        IdempotencyStorePayload {
            input_form: bad_batch_form,
            input: IdempotencyStoreInput::PurgeExpiredRecords(PurgeExpiredRecordsRequest {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                batch_limit: 4_u16,
            }),
        },
        0,
    )?;
    Ok(8_u32)
}
