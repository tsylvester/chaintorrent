//! Stage output-products, claim-once delivery, observed-settlement release, and replayed-failure execution cycles for [`super::run_idempotency_store_producer_contract`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope,
};

use crate::acceptance::{
    IdempotencyStoreAcceptanceDeps, IdempotencyStoreAcceptanceParams,
    IdempotencyStoreAcceptancePayload, IdempotencyStoreOperationSlotForms,
    accept_idempotency_store_forms,
};
use crate::declaration::{
    ClassifiedOutcomeRecord, IdempotencyNamespaceOverrides, IdempotencyOutcomeRecordForm,
    IdempotencyOutcomeRecordOverrides, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES, ObservedSettlementOutcomeFormParams,
    ObservedSettlementOutcomeRecord, ServiceDeduplicationIdentity, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, SingleUseCustodySlotForm, SingleUseCustodySlotOverrides,
    build_idempotency_namespace, build_idempotency_outcome_record, build_single_use_custody_slot,
};
use crate::error::{IdempotencyStoreDisposition, IdempotencyStoreRefusalDetail};
use crate::port::{
    AcquireStageLeaseRequest, ClaimSingleUseOutputsRequest, IdempotencyStoreInput,
    IdempotencyStoreOutput, IdempotencyStorePayload, RenewStageLeaseRequest,
    ResumeStageByKeyRequest, SettleStageOutcomeRequest, StageLeaseAcquisitionDecision,
};

use super::call_idempotency_store;
use super::interface::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreContractKind, IdempotencyStoreContractRunnerDeps,
    IdempotencyStoreContractViolation, IdempotencyStoreOutputConformanceCheck,
    IdempotencyStoreRegisteredMember,
};
use super::interface_contract::{
    InternalContractCaseCountReturn, InternalContractCheckReturn, InternalContractFencingReturn,
    InternalContractOutputReturn,
};
use super::mock_contract_types::{
    block_on_future, prepare_fresh_member, verify_emitted_output_conformance,
    verify_recovered_single_use_inputs_receipts,
};
use super::mock_producer_fixtures::{
    build_claimable_output_slot_and_custody, execution_context_for_seed, plan_params_for_member,
    single_slot_fingerprint, stage_key_for_seed,
};

pub(super) fn invoke_and_verify_producer_call(
    registered_member: &IdempotencyStoreRegisteredMember,
    plan_params: &IdempotencyStorePlanParams,
    execution_context: IdempotencyCallExecutionContext,
    operation_slots: IdempotencyStoreOperationSlotForms,
    input: IdempotencyStoreInput,
) -> InternalContractOutputReturn {
    let input_form = operation_slots.to_input_form();
    let expected_output_form = accept_idempotency_store_forms(
        &IdempotencyStoreAcceptanceDeps,
        IdempotencyStoreAcceptanceParams {
            declaration: registered_member.declaration.clone(),
            plan_params: plan_params.clone(),
        },
        IdempotencyStoreAcceptancePayload {
            input_form: input_form.clone(),
            operation_slots: operation_slots.clone(),
        },
    )
    .map_err(
        |_| IdempotencyStoreContractViolation::EmittedOutputConformance {
            operation_kind: operation_slots.operation_kind(),
            check: IdempotencyStoreOutputConformanceCheck::OutputFormMatchesAccepted,
        },
    )?;
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            registered_member.declaration.identifier(),
            registered_member.clone(),
        )]),
    };
    let call_params = IdempotencyStoreCallParams {
        identifier: registered_member.declaration.identifier(),
        plan_params: plan_params.clone(),
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context,
        operation_slots,
        store_payload: IdempotencyStorePayload { input_form, input },
    };
    let output = block_on_future(call_idempotency_store(
        &call_deps,
        call_params,
        call_payload,
    ))
    .map_err(
        |err| IdempotencyStoreContractViolation::IdempotencyStoreCall {
            contract_kind: IdempotencyStoreContractKind::Producer,
            source: Box::new(err),
        },
    )?;
    verify_emitted_output_conformance(&expected_output_form, &output)?;
    Ok(output)
}

fn extract_granted_token(output: &IdempotencyStoreOutput) -> InternalContractFencingReturn {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(resp) => match &resp.decision {
            StageLeaseAcquisitionDecision::LeaseGranted(grant) => Ok(grant.active_fencing_token),
            StageLeaseAcquisitionDecision::SettledReplay(_) => Err(
                IdempotencyStoreContractViolation::EmittedOutputConformance {
                    operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                    check:
                        IdempotencyStoreOutputConformanceCheck::StageKeyAndFencingTokenConsistent,
                },
            ),
        },
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(
            IdempotencyStoreContractViolation::EmittedOutputConformance {
                operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                check: IdempotencyStoreOutputConformanceCheck::VariantMatchesOperation,
            },
        ),
    }
}

fn reindex_single_slot(slot: SingleUseCustodySlot) -> SingleUseCustodySlot {
    let slot_form = slot.slot_form();
    let value = slot.into_value();
    build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(slot_form),
        value: Some(value),
    })
}

pub(super) fn run_output_products_and_claim_cycle(
    deps: &IdempotencyStoreContractRunnerDeps,
    kind_index: usize,
    input_slot: Option<SingleUseCustodySlot>,
    dedup: Option<ServiceDeduplicationIdentity>,
    seed_byte: u8,
) -> InternalContractCaseCountReturn {
    let member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Producer)?;
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("contract.producer.stage".to_owned()),
    });
    let plan_params = plan_params_for_member(&member.declaration, namespace.clone());
    let exec_ctx = execution_context_for_seed(seed_byte);
    let stage_key = stage_key_for_seed(seed_byte);
    let fingerprint = single_slot_fingerprint(seed_byte);
    let out_fixture = build_claimable_output_slot_and_custody(kind_index);
    let output_slot_decl = out_fixture.declaration;
    let output_custody_opt = out_fixture.custody;
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: output_slot_decl,
        });
    let custody_inputs: Vec<SingleUseCustodySlot> =
        input_slot.into_iter().map(reindex_single_slot).collect();
    let custody_forms: Vec<SingleUseCustodySlotForm> = custody_inputs
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let dedup_form = dedup
        .as_ref()
        .map(ServiceDeduplicationIdentity::form_descriptor);

    let acquire_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fingerprint.slot_forms(),
        custody_slots: custody_forms.clone(),
        deduplication_form: dedup_form,
        expected_outcome_form: outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let acquire_out = invoke_and_verify_producer_call(
        &member,
        &plan_params,
        exec_ctx,
        acquire_slots,
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key,
            input_fingerprint: fingerprint.clone(),
            single_use_custody_inputs: custody_inputs,
            deduplication_identity: dedup.clone(),
            expected_outcome_form: outcome_form.clone(),
        })),
    )?;
    let mut cases: u32 = 1;
    let active_token = extract_granted_token(&acquire_out)?;

    let renew_slots = IdempotencyStoreOperationSlotForms::RenewStageLease {
        scope_kind: stage_key.scope_kind(),
    };
    let _renew_out = invoke_and_verify_producer_call(
        &member,
        &plan_params,
        exec_ctx,
        renew_slots,
        IdempotencyStoreInput::RenewStageLease(RenewStageLeaseRequest {
            stage_key,
            fencing_token: active_token,
        }),
    )?;
    cases = cases.saturating_add(1);

    let settled_slot = build_settled_output_slot(SettledOutputSlotConstructorParamsOverrides {
        slot_index: Some(output_slot_decl.slot_index()),
        custody_mode: Some(output_slot_decl.custody_mode()),
        encoded_bytes: Some(vec![0xCD_u8; MIN_ENCRYPTED_CUSTODY_CIPHERTEXT_BYTES]),
    });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            record_version: Some(SettlementOutcomeRecordVersion::V1),
            fencing_token: Some(active_token),
            settled_at_unix_millis: Some(1_700_000_001_000_u64),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![settled_slot],
            }),
        });
    let outcome_record = build_idempotency_outcome_record(IdempotencyOutcomeRecordOverrides {
        namespace: Some(namespace),
        stage_key: Some(stage_key),
        input_fingerprint: Some(fingerprint.composite_fingerprint()),
        deduplication_identity: Some(dedup.clone()),
        envelope: Some(envelope),
        output_slot_declarations: Some(vec![output_slot_decl]),
    });
    let settle_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: outcome_form.clone(),
        observed_fact_kind: None,
    };
    let _settle_out = invoke_and_verify_producer_call(
        &member,
        &plan_params,
        exec_ctx,
        settle_slots,
        IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token: active_token,
            outcome_record,
            single_use_output_custody: output_custody_opt.into_iter().collect(),
        })),
    )?;
    cases = cases.saturating_add(1);

    if let Some(claim_form) = output_slot_decl.single_use_custody_form() {
        let claim_slots = IdempotencyStoreOperationSlotForms::ClaimSingleUseOutputs {
            scope_kind: stage_key.scope_kind(),
            claimed_output_slots: vec![claim_form],
        };
        let claim_out = invoke_and_verify_producer_call(
            &member,
            &plan_params,
            exec_ctx,
            claim_slots,
            IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(ClaimSingleUseOutputsRequest {
                stage_key,
                requested_slots: vec![output_slot_decl],
            })),
        )?;
        if let IdempotencyStoreOutput::SingleUseOutputsClaimed(claimed_resp) = &claim_out {
            verify_recovered_single_use_inputs_receipts(
                IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
                &claimed_resp.claimed_outputs,
            )?;
        }
        cases = cases.saturating_add(1);
    }

    if custody_forms.is_empty() {
        let replay_acquire_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: fingerprint.slot_forms(),
            custody_slots: Vec::new(),
            deduplication_form: dedup_form,
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        };
        let _replay_acq = invoke_and_verify_producer_call(
            &member,
            &plan_params,
            exec_ctx,
            replay_acquire_slots,
            IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fingerprint.clone(),
                single_use_custody_inputs: Vec::new(),
                deduplication_identity: dedup,
                expected_outcome_form: outcome_form.clone(),
            })),
        )?;
        cases = cases.saturating_add(1);
    }

    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: custody_forms,
        expected_outcome_form: outcome_form.clone(),
    };
    let _resume_out = invoke_and_verify_producer_call(
        &member,
        &plan_params,
        exec_ctx,
        resume_slots,
        IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
            stage_key,
            expected_fingerprint: Some(fingerprint.composite_fingerprint()),
            expected_outcome_form: Some(outcome_form),
        })),
    )?;
    Ok(cases.saturating_add(1))
}

fn verify_replayed_failure_call(
    member: &IdempotencyStoreRegisteredMember,
    plan_params: &IdempotencyStorePlanParams,
    exec_ctx: IdempotencyCallExecutionContext,
    operation_slots: IdempotencyStoreOperationSlotForms,
    input: IdempotencyStoreInput,
    expected_observed: &ObservedSettlementOutcomeRecord,
) -> InternalContractCheckReturn {
    let operation_kind = operation_slots.operation_kind();
    let input_form = operation_slots.to_input_form();
    let call_deps = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(member.declaration.identifier(), member.clone())]),
    };
    let call_params = IdempotencyStoreCallParams {
        identifier: member.declaration.identifier(),
        plan_params: plan_params.clone(),
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: exec_ctx,
        operation_slots,
        store_payload: IdempotencyStorePayload { input_form, input },
    };
    match block_on_future(call_idempotency_store(
        &call_deps,
        call_params,
        call_payload,
    )) {
        Ok(_) => Err(
            IdempotencyStoreContractViolation::ExpectedValueRefusalMissing {
                contract_kind: IdempotencyStoreContractKind::Producer,
                operation_kind,
            },
        ),
        Err(err) => {
            let matches_replay = err.disposition() == IdempotencyStoreDisposition::ValueRefusal
                && matches!(
                    err.refusal_detail(),
                    Some(IdempotencyStoreRefusalDetail::ReplayedFailure(obs))
                        if obs.as_ref() == expected_observed
                );
            if matches_replay {
                Ok(())
            } else {
                Err(IdempotencyStoreContractViolation::IdempotencyStoreCall {
                    contract_kind: IdempotencyStoreContractKind::Producer,
                    source: Box::new(err),
                })
            }
        }
    }
}

pub(super) fn run_observed_settlement_and_replayed_failure_cycle(
    deps: &IdempotencyStoreContractRunnerDeps,
    input_slot: Option<SingleUseCustodySlot>,
    fact_kind: ObservedSettlementFactKind,
    seed_byte: u8,
) -> InternalContractCaseCountReturn {
    let member = prepare_fresh_member(deps, IdempotencyStoreContractKind::Producer)?;
    let namespace = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("contract.producer.observed".to_owned()),
    });
    let plan_params = plan_params_for_member(&member.declaration, namespace.clone());
    let exec_ctx = execution_context_for_seed(seed_byte);
    let stage_key = stage_key_for_seed(seed_byte);
    let fingerprint = single_slot_fingerprint(seed_byte);
    let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(fact_kind),
        },
    );
    let custody_inputs: Vec<SingleUseCustodySlot> =
        input_slot.into_iter().map(reindex_single_slot).collect();
    let expected_released_count = match fact_kind {
        ObservedSettlementFactKind::NoEffectObserved => custody_inputs.len(),
        ObservedSettlementFactKind::CounterpartyStateOccupied
        | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
        | ObservedSettlementFactKind::RevertedOnServiceState => 0,
    };
    let custody_forms: Vec<SingleUseCustodySlotForm> = custody_inputs
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let acquire_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fingerprint.slot_forms(),
        custody_slots: custody_forms.clone(),
        deduplication_form: None,
        expected_outcome_form: outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let acquire_out = invoke_and_verify_producer_call(
        &member,
        &plan_params,
        exec_ctx,
        acquire_slots,
        IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
            stage_key,
            input_fingerprint: fingerprint.clone(),
            single_use_custody_inputs: custody_inputs,
            deduplication_identity: None,
            expected_outcome_form: outcome_form.clone(),
        })),
    )?;
    let mut cases: u32 = 1;
    let active_token = extract_granted_token(&acquire_out)?;

    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(fact_kind),
            observed_at_unix_millis: Some(1_700_000_000_800_u64),
            observed_fact_bytes: Some(vec![seed_byte.max(1_u8)]),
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
        input_fingerprint: Some(fingerprint.composite_fingerprint()),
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
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: outcome_form.clone(),
        observed_fact_kind: Some(fact_kind),
    };
    let settle_out = invoke_and_verify_producer_call(
        &member,
        &plan_params,
        exec_ctx,
        settle_slots,
        IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
            fencing_token: active_token,
            outcome_record,
            single_use_output_custody: Vec::new(),
        })),
    )?;
    if let IdempotencyStoreOutput::StageOutcomeSettled(settled_resp) = &settle_out {
        let actual_released = settled_resp.released_unconsumed_inputs.total_slot_count();
        if actual_released != expected_released_count {
            return Err(
                IdempotencyStoreContractViolation::SingleUseRecoveryConformance {
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    expected_slots: expected_released_count,
                    actual_slots: actual_released,
                },
            );
        }
        verify_recovered_single_use_inputs_receipts(
            IdempotencyStoreOperationKind::SettleStageOutcome,
            &settled_resp.released_unconsumed_inputs,
        )?;
    }
    cases = cases.saturating_add(1);

    if custody_forms.is_empty() {
        let replay_acq_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
            scope_kind: stage_key.scope_kind(),
            fingerprint_slots: fingerprint.slot_forms(),
            custody_slots: Vec::new(),
            deduplication_form: None,
            expected_outcome_form: outcome_form.clone(),
            expected_issuance_scope: None,
            expected_artifact_commitment_scheme: None,
            expected_replay_keying_mode: None,
            required_minimum_settlement_tier: None,
        };
        verify_replayed_failure_call(
            &member,
            &plan_params,
            exec_ctx,
            replay_acq_slots,
            IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fingerprint.clone(),
                single_use_custody_inputs: Vec::new(),
                deduplication_identity: None,
                expected_outcome_form: outcome_form.clone(),
            })),
            &expected_observed,
        )?;
        cases = cases.saturating_add(1);
    }

    let resume_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: custody_forms,
        expected_outcome_form: outcome_form.clone(),
    };
    verify_replayed_failure_call(
        &member,
        &plan_params,
        exec_ctx,
        resume_slots,
        IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
            stage_key,
            expected_fingerprint: Some(fingerprint.composite_fingerprint()),
            expected_outcome_form: Some(outcome_form),
        })),
        &expected_observed,
    )?;
    Ok(cases.saturating_add(1))
}
