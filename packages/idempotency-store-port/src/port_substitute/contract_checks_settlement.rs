//! Port-contract verification checks for claim-once output erasure and data-only observed settlement and `ReplayedFailure` in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, OutputSlotCustodyMode, SettledOutputSlotConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion, build_observed_service_settlement, build_settled_output_slot,
    build_settlement_outcome_envelope,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};

use crate::declaration::{
    CustodyEligibleProtocolProduct, IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyOutcomeRecordForm, IdempotencyStoreInputForm, IdempotencyStoreOperationKind,
    ObservedSettlementOutcomeFormParams, OutcomeOutputSlotDeclaration,
    ProtocolProductCustodySlotParams, SingleOutputOutcomeFormParams, SingleUseCustodySlot,
    SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
    build_idempotency_outcome_record,
};
use crate::error::IdempotencyStoreRefusalKind;
use crate::port::{
    ClaimSingleUseOutputsRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
    SettledOutputSlotStatus, StageResumeDecision,
};

use super::contract_helpers::{
    contract_default_fingerprint, contract_default_output_form, contract_namespace,
    contract_plan_params, contract_stage_key, invoke_port_expect_refusal, invoke_port_ok,
    make_acquire_payload, make_seeded_runner, prepare_subject, sample_seeded_custody_slot,
    verify_recovered_bundle_receipts,
};
use super::interface::{
    IdempotencyStorePortContractCheck, IdempotencyStorePortContractRunnerDeps,
    IdempotencyStorePortContractRunnerParams, IdempotencyStorePortContractViolation,
};
use super::interface_contract::InternalPortCheckReturn;

pub(super) fn check_claim_once_output_custody_and_at_rest_erasure(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check = IdempotencyStorePortContractCheck::ClaimOnceOutputCustodyAndAtRestErasure;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let ns = contract_namespace("contract.claim");
    let plan = contract_plan_params(&subject.registered_member.declaration, ns.clone());
    let key = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x71,
        params.initial_unix_millis,
    );
    let fp = contract_default_fingerprint();
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::IssuanceSecret(
            IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
        ),
    });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            output_slot: slot_decl,
        });

    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(key, fp.clone(), Vec::new(), None, outcome_form.clone()),
    )?;

    let out_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            view: None,
        });
    let out_slot = SingleUseCustodySlot::from_protocol_product(ProtocolProductCustodySlotParams {
        slot_index: 0,
        product: CustodyEligibleProtocolProduct::IssuanceSecret(out_secret),
    });
    let envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(params.initial_unix_millis.saturating_add(100)),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::EncryptedSingleUseClaimOnce),
                        encoded_bytes: Some(vec![0xAA; 32]),
                    },
                )],
            }),
            ..Default::default()
        });
    let record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns),
            stage_key: Some(key),
            input_fingerprint: Some(fp.composite_fingerprint()),
            deduplication_identity: Some(None),
            envelope: Some(envelope),
            output_slot_declarations: Some(vec![slot_decl]),
        });
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: outcome_form.clone(),
                observed_fact_kind: None,
            },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: FencingToken::initial(),
                outcome_record: record,
                single_use_output_custody: vec![out_slot],
            })),
        },
    )?;

    let make_claim = || IdempotencyStorePayload {
        input_form: IdempotencyStoreInputForm::ClaimSingleUseOutputs {
            scope_kind: IdempotencyScopeKind::StageExecution,
            claimed_output_slots: vec![SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
            )],
        },
        input: IdempotencyStoreInput::ClaimSingleUseOutputs(Box::new(
            ClaimSingleUseOutputsRequest {
                stage_key: key,
                requested_slots: vec![slot_decl],
            },
        )),
    };
    let claimed_out = invoke_port_ok(&subject, check, plan.clone(), make_claim())?;
    let IdempotencyStoreOutput::SingleUseOutputsClaimed(claimed) = claimed_out else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
            },
        );
    };
    verify_recovered_bundle_receipts(
        check,
        IdempotencyStoreOperationKind::ClaimSingleUseOutputs,
        1,
        &claimed.claimed_outputs,
    )?;

    let _ = invoke_port_expect_refusal(
        &subject,
        check,
        plan.clone(),
        make_claim(),
        IdempotencyStoreRefusalKind::AlreadyClaimedSingleUseOutput,
    )?;

    let replay_out = invoke_port_ok(
        &subject,
        check,
        plan,
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                scope_kind: IdempotencyScopeKind::StageExecution,
                custodied_input_slots: Vec::new(),
                expected_outcome_form: outcome_form.clone(),
            },
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key: key,
                expected_fingerprint: Some(fp.composite_fingerprint()),
                expected_outcome_form: Some(outcome_form),
            })),
        },
    )?;
    let IdempotencyStoreOutput::StageResumedOrReplay(replay_resp) = replay_out else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            },
        );
    };
    let StageResumeDecision::SettledReplay(replay) = replay_resp.decision else {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            },
        );
    };
    if replay.output_slot_statuses.first().map(|e| e.status)
        != Some(SettledOutputSlotStatus::SingleUseAlreadyClaimed)
    {
        return Err(
            IdempotencyStorePortContractViolation::StateInvariantMismatch {
                check,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            },
        );
    }
    Ok(3)
}

pub(super) fn check_data_only_observed_settlement_and_replayed_failure(
    deps: &IdempotencyStorePortContractRunnerDeps,
    params: IdempotencyStorePortContractRunnerParams,
) -> InternalPortCheckReturn {
    let check = IdempotencyStorePortContractCheck::DataOnlyObservedSettlementAndReplayedFailure;
    let subject = prepare_subject(deps, check, params.initial_unix_millis, None)?;
    let ns = contract_namespace("contract.observed");
    let plan = contract_plan_params(&subject.registered_member.declaration, ns.clone());
    let fp = contract_default_fingerprint();
    let mut runner = make_seeded_runner(params.seed);

    let mut cases: u32 = 0;
    for (idx, fact_kind) in ObservedSettlementFactKind::ALL.into_iter().enumerate() {
        let key = contract_stage_key(
            IdempotencyScopeKind::StageExecution,
            u8::try_from(idx.saturating_add(0x80)).unwrap_or(0x80),
            params.initial_unix_millis,
        );
        let outcome_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: Some(fact_kind),
            },
        );
        let slot = sample_seeded_custody_slot(&mut runner, idx, 0);
        let _ = invoke_port_ok(
            &subject,
            check,
            plan.clone(),
            make_acquire_payload(key, fp.clone(), vec![slot], None, outcome_form.clone()),
        )?;
        let observed = build_observed_service_settlement(
            ObservedServiceSettlementConstructorParamsOverrides {
                fact_kind: Some(fact_kind),
                observed_at_unix_millis: Some(params.initial_unix_millis.saturating_add(100)),
                observed_fact_bytes: Some(vec![0x55, 0x66]),
            },
        );
        let envelope = build_settlement_outcome_envelope(
            SettlementOutcomeEnvelopeConstructorParamsOverrides {
                fencing_token: Some(FencingToken::initial()),
                settled_at_unix_millis: Some(params.initial_unix_millis.saturating_add(100)),
                payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
                ..Default::default()
            },
        );
        let record =
            build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
                namespace: Some(ns.clone()),
                stage_key: Some(key),
                input_fingerprint: Some(fp.composite_fingerprint()),
                deduplication_identity: Some(None),
                envelope: Some(envelope),
                output_slot_declarations: Some(Vec::new()),
            });
        let settle_out = invoke_port_ok(
            &subject,
            check,
            plan.clone(),
            IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: outcome_form.clone(),
                    observed_fact_kind: Some(fact_kind),
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: FencingToken::initial(),
                        outcome_record: record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        )?;
        let IdempotencyStoreOutput::StageOutcomeSettled(settled) = settle_out else {
            return Err(
                IdempotencyStorePortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                },
            );
        };
        let expected_released =
            usize::from(fact_kind == ObservedSettlementFactKind::NoEffectObserved);
        verify_recovered_bundle_receipts(
            check,
            IdempotencyStoreOperationKind::SettleStageOutcome,
            expected_released,
            &settled.released_unconsumed_inputs,
        )?;
        let _ = invoke_port_expect_refusal(
            &subject,
            check,
            plan.clone(),
            make_acquire_payload(key, fp.clone(), Vec::new(), None, outcome_form),
            IdempotencyStoreRefusalKind::ReplayedFailure,
        )?;
        cases = cases.saturating_add(1);
    }

    let output_products_form = contract_default_output_form();
    for (idx, fact_kind) in ObservedSettlementFactKind::ALL.into_iter().enumerate() {
        let key = contract_stage_key(
            IdempotencyScopeKind::StageExecution,
            u8::try_from(idx.saturating_add(0x90)).unwrap_or(0x90),
            params.initial_unix_millis,
        );
        let observed_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
            ObservedSettlementOutcomeFormParams {
                minimum_record_version: SettlementOutcomeRecordVersion::V1,
                allowed_fact_kind: Some(fact_kind),
            },
        );
        let slot = sample_seeded_custody_slot(&mut runner, idx, 0);
        let _ = invoke_port_ok(
            &subject,
            check,
            plan.clone(),
            make_acquire_payload(
                key,
                fp.clone(),
                vec![slot],
                None,
                output_products_form.clone(),
            ),
        )?;
        let observed = build_observed_service_settlement(
            ObservedServiceSettlementConstructorParamsOverrides {
                fact_kind: Some(fact_kind),
                observed_at_unix_millis: Some(params.initial_unix_millis.saturating_add(100)),
                observed_fact_bytes: Some(vec![0x55, 0x66]),
            },
        );
        let envelope = build_settlement_outcome_envelope(
            SettlementOutcomeEnvelopeConstructorParamsOverrides {
                fencing_token: Some(FencingToken::initial()),
                settled_at_unix_millis: Some(params.initial_unix_millis.saturating_add(100)),
                payload: Some(SettlementOutcomePayload::ObservedSettlement(observed)),
                ..Default::default()
            },
        );
        let record =
            build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
                namespace: Some(ns.clone()),
                stage_key: Some(key),
                input_fingerprint: Some(fp.composite_fingerprint()),
                deduplication_identity: Some(None),
                envelope: Some(envelope),
                output_slot_declarations: Some(Vec::new()),
            });
        let settle_out = invoke_port_ok(
            &subject,
            check,
            plan.clone(),
            IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    record_version: SettlementOutcomeRecordVersion::V1,
                    outcome_form: observed_form,
                    observed_fact_kind: Some(fact_kind),
                },
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: FencingToken::initial(),
                        outcome_record: record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        )?;
        let IdempotencyStoreOutput::StageOutcomeSettled(settled) = settle_out else {
            return Err(
                IdempotencyStorePortContractViolation::StateInvariantMismatch {
                    check,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                },
            );
        };
        let expected_released =
            usize::from(fact_kind == ObservedSettlementFactKind::NoEffectObserved);
        verify_recovered_bundle_receipts(
            check,
            IdempotencyStoreOperationKind::SettleStageOutcome,
            expected_released,
            &settled.released_unconsumed_inputs,
        )?;
        let _ = invoke_port_expect_refusal(
            &subject,
            check,
            plan.clone(),
            make_acquire_payload(
                key,
                fp.clone(),
                Vec::new(),
                None,
                output_products_form.clone(),
            ),
            IdempotencyStoreRefusalKind::ReplayedFailure,
        )?;
        let _ = invoke_port_expect_refusal(
            &subject,
            check,
            plan.clone(),
            IdempotencyStorePayload {
                input_form: IdempotencyStoreInputForm::ResumeStageByKey {
                    scope_kind: IdempotencyScopeKind::StageExecution,
                    custodied_input_slots: Vec::new(),
                    expected_outcome_form: output_products_form.clone(),
                },
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: key,
                    expected_fingerprint: Some(fp.composite_fingerprint()),
                    expected_outcome_form: Some(output_products_form.clone()),
                })),
            },
            IdempotencyStoreRefusalKind::ReplayedFailure,
        )?;
        cases = cases.saturating_add(1);
    }

    let restricted_key = contract_stage_key(
        IdempotencyScopeKind::StageExecution,
        0x98,
        params.initial_unix_millis,
    );
    let restricted_obs_form = IdempotencyOutcomeRecordForm::from_observed_settlement_form(
        ObservedSettlementOutcomeFormParams {
            minimum_record_version: SettlementOutcomeRecordVersion::V1,
            allowed_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
        },
    );
    let _ = invoke_port_ok(
        &subject,
        check,
        plan.clone(),
        make_acquire_payload(
            restricted_key,
            fp.clone(),
            Vec::new(),
            None,
            restricted_obs_form,
        ),
    )?;
    let public_slot_decl =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: 0,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                crate::declaration::MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let output_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(params.initial_unix_millis.saturating_add(100)),
            payload: Some(SettlementOutcomePayload::OutputProducts {
                slots: vec![build_settled_output_slot(
                    SettledOutputSlotConstructorParamsOverrides {
                        slot_index: Some(0),
                        custody_mode: Some(OutputSlotCustodyMode::PublicMultiUse),
                        encoded_bytes: Some(vec![0x77, 0x88]),
                    },
                )],
            }),
            ..Default::default()
        });
    let output_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns.clone()),
            stage_key: Some(restricted_key),
            input_fingerprint: Some(fp.composite_fingerprint()),
            deduplication_identity: Some(None),
            envelope: Some(output_envelope),
            output_slot_declarations: Some(vec![public_slot_decl]),
        });
    let _ = invoke_port_expect_refusal(
        &subject,
        check,
        plan.clone(),
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: output_products_form,
                observed_fact_kind: None,
            },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: FencingToken::initial(),
                outcome_record: output_record,
                single_use_output_custody: Vec::new(),
            })),
        },
        IdempotencyStoreRefusalKind::ReceiptFormRefusal,
    )?;
    let disallowed_obs =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            observed_at_unix_millis: Some(params.initial_unix_millis.saturating_add(100)),
            observed_fact_bytes: Some(vec![0x99]),
        });
    let disallowed_envelope =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(FencingToken::initial()),
            settled_at_unix_millis: Some(params.initial_unix_millis.saturating_add(100)),
            payload: Some(SettlementOutcomePayload::ObservedSettlement(disallowed_obs)),
            ..Default::default()
        });
    let disallowed_record =
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            namespace: Some(ns),
            stage_key: Some(restricted_key),
            input_fingerprint: Some(fp.composite_fingerprint()),
            deduplication_identity: Some(None),
            envelope: Some(disallowed_envelope),
            output_slot_declarations: Some(Vec::new()),
        });
    let _ = invoke_port_expect_refusal(
        &subject,
        check,
        plan,
        IdempotencyStorePayload {
            input_form: IdempotencyStoreInputForm::SettleStageOutcome {
                scope_kind: IdempotencyScopeKind::StageExecution,
                record_version: SettlementOutcomeRecordVersion::V1,
                outcome_form: IdempotencyOutcomeRecordForm::from_observed_settlement_form(
                    ObservedSettlementOutcomeFormParams {
                        minimum_record_version: SettlementOutcomeRecordVersion::V1,
                        allowed_fact_kind: Some(
                            ObservedSettlementFactKind::CounterpartyStateOccupied,
                        ),
                    },
                ),
                observed_fact_kind: Some(ObservedSettlementFactKind::CounterpartyStateOccupied),
            },
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token: FencingToken::initial(),
                outcome_record: disallowed_record,
                single_use_output_custody: Vec::new(),
            })),
        },
        IdempotencyStoreRefusalKind::ReceiptFormRefusal,
    )?;
    cases = cases.saturating_add(2);
    Ok(cases)
}
