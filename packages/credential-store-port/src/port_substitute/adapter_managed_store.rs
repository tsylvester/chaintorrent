//! Backing `idempotency-store-port` request/response/error mapping and reclaimed custody sealing helpers for [`super::adapter_managed`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, SettlementOutcomeNarrowing, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{ReceiptInspectionParams, SingleUseWrapper};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm, IdempotencyStoreOperationKind,
    InputFingerprintRecord, MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration,
    SingleOutputOutcomeFormParams, SingleUseCustodySlot, SingleUseCustodySlotForm,
    SingleUseCustodyValue, ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::{
    IdempotencyStoreDisposition, IdempotencyStoreError, IdempotencyStoreRefusalDetail,
    RecoveredSingleUseInputs,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
    SettledStageReplay,
};

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreOperationKind,
    CredentialStoreStagePlanParams,
};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParams, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectMemberErrorParams, PreEffectRefusalErrorParams,
    ReplayedFailureErrorParams, SettledCredentialStoreDisposition,
};
use crate::reconcile::CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;

use super::interface::{CredentialStorePortSubstitute, CredentialStoreSubstituteMemberError};
use super::interface_contract::{
    InternalLeaseDecisionReturn, InternalPortInvokeReturn, InternalResumeDecisionReturn,
    InternalSettledResponseReturn,
};
use super::interface_substitute::SealedKeystoreMaterial;
use super::sealing::seal_wrapping_key_bytes;
use super::slot_mutations::build_irreversible_output;

pub(super) struct ExpectedPublicOutcomeForm {
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) fn expected_public_outcome_form(
    record_version: SettlementOutcomeRecordVersion,
) -> ExpectedPublicOutcomeForm {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
            slot_kind: ValidOutcomeOutputSlotKind::MultiUse(
                MultiUseOutputCustodyMode::PublicCanonical,
            ),
        });
    let outcome_form =
        IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
            minimum_record_version: record_version,
            output_slot: slot_declaration,
        });
    ExpectedPublicOutcomeForm {
        slot_declaration,
        outcome_form,
    }
}

pub(super) const fn store_output_operation_kind(
    output: &IdempotencyStoreOutput,
) -> IdempotencyStoreOperationKind {
    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(_) => {
            IdempotencyStoreOperationKind::AcquireStageLease
        }
        IdempotencyStoreOutput::StageResumedOrReplay(_) => {
            IdempotencyStoreOperationKind::ResumeStageByKey
        }
        IdempotencyStoreOutput::StageLeaseRenewed(_) => {
            IdempotencyStoreOperationKind::RenewStageLease
        }
        IdempotencyStoreOutput::StageOutcomeSettled(_) => {
            IdempotencyStoreOperationKind::SettleStageOutcome
        }
        IdempotencyStoreOutput::SingleUseOutputsClaimed(_) => {
            IdempotencyStoreOperationKind::ClaimSingleUseOutputs
        }
        IdempotencyStoreOutput::SagaRunCheckpointed(_) => {
            IdempotencyStoreOperationKind::CheckpointSagaRun
        }
        IdempotencyStoreOutput::LapsedRecordsListed(_) => {
            IdempotencyStoreOperationKind::ListLapsedRecords
        }
        IdempotencyStoreOutput::ExpiredRecordsPurged(_) => {
            IdempotencyStoreOperationKind::PurgeExpiredRecords
        }
    }
}

pub(super) fn extract_recovered_wrapping_key(
    mut recovered: RecoveredSingleUseInputs,
) -> CredentialStoreUnconsumedInputs {
    let single_use_wrapping_key = recovered.raw_wrappers.pop().map(|slot| slot.wrapper);
    drop(recovered);
    CredentialStoreUnconsumedInputs {
        single_use_wrapping_key,
        secret_material: None,
    }
}

pub(super) fn map_idempotency_store_error(
    member_identifier: CredentialStoreIdentifier,
    operation_kind: CredentialStoreOperationKind,
    store_error: IdempotencyStoreError,
) -> CredentialStoreError {
    let split = store_error.split_unconsumed_single_use_inputs();
    let unconsumed_inputs = extract_recovered_wrapping_key(split.recovered_inputs);
    let err = split.error_without_inputs;

    if let Some(refusal) = err.refusal_detail() {
        match refusal {
            IdempotencyStoreRefusalDetail::LiveLeaseConflict(_) => {
                return CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::LiveLeaseConflict,
                    unconsumed_inputs,
                });
            }
            IdempotencyStoreRefusalDetail::KeyPayloadMismatch(_) => {
                return CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs,
                });
            }
            IdempotencyStoreRefusalDetail::AlreadyClaimedSingleUseOutput(_) => {
                return CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail: PreEffectCredentialStoreRefusalDetail::AlreadyClaimedSingleUseOutput,
                    unconsumed_inputs,
                });
            }
            IdempotencyStoreRefusalDetail::ReplayedFailure(record) => {
                let envelope = record.as_ref().clone().into_record().envelope().clone();
                if let SettlementOutcomeNarrowing::ObservedSettlement(observed_outcome) =
                    envelope.into_narrowing()
                {
                    drop(unconsumed_inputs);
                    return CredentialStoreError::new_replayed_failure(
                        ReplayedFailureErrorParams {
                            disposition: SettledCredentialStoreDisposition::ValueRefusal,
                            operation_kind,
                            outcome: observed_outcome,
                        },
                    );
                }
            }
            IdempotencyStoreRefusalDetail::ReceiptFormRefusal(_)
            | IdempotencyStoreRefusalDetail::UnselectedIdentifier { .. }
            | IdempotencyStoreRefusalDetail::SupersededFencingToken(_)
            | IdempotencyStoreRefusalDetail::LeaseLapsed(_)
            | IdempotencyStoreRefusalDetail::RecordNotFound(_)
            | IdempotencyStoreRefusalDetail::RecordNotSettled(_)
            | IdempotencyStoreRefusalDetail::RecordAlreadySettled(_) => {}
        }
    }

    match err.disposition() {
        IdempotencyStoreDisposition::ValueRefusal => {
            CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                member_identifier,
                source: Box::new(CredentialStoreSubstituteMemberError::IdempotencyStore(
                    Box::new(err),
                )),
                unconsumed_inputs,
            })
        }
        IdempotencyStoreDisposition::PreEffectFailure => {
            CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                member_identifier,
                source: Box::new(CredentialStoreSubstituteMemberError::IdempotencyStore(
                    Box::new(err),
                )),
                unconsumed_inputs,
            })
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            drop(unconsumed_inputs);
            CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                operation_kind,
                member_identifier,
                source: Box::new(CredentialStoreSubstituteMemberError::IdempotencyStore(
                    Box::new(err),
                )),
            })
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            drop(unconsumed_inputs);
            CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                member_identifier,
                source: Box::new(CredentialStoreSubstituteMemberError::IdempotencyStore(
                    Box::new(err),
                )),
            })
        }
    }
}

pub(super) fn verify_and_build_settled_replay(
    effective_declaration: &CredentialStoreDeclaration,
    stage_plan_params: &CredentialStoreStagePlanParams,
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
    settled_replay: &SettledStageReplay,
) -> InternalPortInvokeReturn {
    let record_version = settled_replay.outcome_record.record_version();
    let settled_fencing_token = settled_replay.outcome_record.fencing_token();
    if !effective_declaration
        .supported_outcome_record_versions()
        .contains(&record_version)
        || !settled_replay
            .outcome_record
            .matches_form(expected_outcome_form)
    {
        return Err(Box::new(
            CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                operation_kind: stage_plan_params.operation_kind(),
                member_identifier: effective_declaration.identifier(),
                source: Box::new(
                    CredentialStoreSubstituteMemberError::IncompatibleRetainedOutcomeRecord {
                        record_version,
                        settled_fencing_token,
                    },
                ),
            }),
        ));
    }
    Ok(build_irreversible_output(
        effective_declaration.identifier(),
        stage_plan_params,
        settled_fencing_token,
    ))
}

pub(super) struct AcquireStageLeaseSubmitInput<'a> {
    pub(super) substitute: &'a CredentialStorePortSubstitute,
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) operation_kind: CredentialStoreOperationKind,
    pub(super) fingerprint_record: InputFingerprintRecord,
    pub(super) custody_slots: Vec<SingleUseCustodySlot>,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) async fn submit_acquire_stage_lease(
    input: AcquireStageLeaseSubmitInput<'_>,
) -> InternalLeaseDecisionReturn {
    let member_identifier = input.substitute.declaration.identifier();
    let fingerprint_slot_forms = input
        .fingerprint_record
        .slots()
        .iter()
        .map(|slot| slot.slot_form())
        .collect();
    let custody_slot_forms = input
        .custody_slots
        .iter()
        .map(SingleUseCustodySlot::slot_form)
        .collect();
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: input.stage_key.scope_kind(),
        fingerprint_slots: fingerprint_slot_forms,
        custody_slots: custody_slot_forms,
        deduplication_form: None,
        expected_outcome_form: input.expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        input.store_deps,
        input.substitute.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: input.stage_key,
                call_started_at_unix_millis: input.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key: input.stage_key,
                        input_fingerprint: input.fingerprint_record,
                        single_use_custody_inputs: input.custody_slots,
                        deduplication_identity: None,
                        expected_outcome_form: input.expected_outcome_form,
                    },
                )),
            },
        },
    )
    .await
    .map_err(|store_err| {
        Box::new(map_idempotency_store_error(
            member_identifier,
            input.operation_kind,
            store_err,
        ))
    })?;

    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(response) => Ok(response.decision),
        other @ (IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(Box::new(
            CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind: input.operation_kind,
                member_identifier,
                source: Box::new(
                    CredentialStoreSubstituteMemberError::UnexpectedIdempotencyStoreResponse {
                        expected_operation: IdempotencyStoreOperationKind::AcquireStageLease,
                        actual_operation: store_output_operation_kind(&other),
                    },
                ),
            }),
        )),
    }
}

pub(super) async fn submit_resume_stage_by_key(
    substitute: &CredentialStorePortSubstitute,
    store_deps: &IdempotencyStoreCallDeps,
    stage_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    stage_plan_params: &CredentialStoreStagePlanParams,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
) -> InternalResumeDecisionReturn {
    let member_identifier = substitute.declaration.identifier();
    let operation_kind = stage_plan_params.operation_kind();
    let custodied_input_slots = if operation_kind.consumes_single_use_wrapping_key() {
        vec![SingleUseCustodySlotForm::RawWrapper(
            stage_plan_params
                .expected_width()
                .single_use_form_descriptor(),
        )]
    } else {
        Vec::new()
    };
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        store_deps,
        substitute.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key,
                    expected_fingerprint: None,
                    expected_outcome_form: Some(expected_outcome_form),
                })),
            },
        },
    )
    .await
    .map_err(|store_err| {
        Box::new(map_idempotency_store_error(
            member_identifier,
            operation_kind,
            store_err,
        ))
    })?;

    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(response) => Ok(response.decision),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(Box::new(
            CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                member_identifier,
                source: Box::new(
                    CredentialStoreSubstituteMemberError::UnexpectedIdempotencyStoreResponse {
                        expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                        actual_operation: store_output_operation_kind(&other),
                    },
                ),
            }),
        )),
    }
}

pub(super) struct SettlementCommitInput<'a> {
    pub(super) substitute: &'a CredentialStorePortSubstitute,
    pub(super) store_deps: &'a IdempotencyStoreCallDeps,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) operation_kind: CredentialStoreOperationKind,
    pub(super) active_fencing_token: FencingToken,
    pub(super) operation_slots: IdempotencyStoreOperationSlotForms,
    pub(super) outcome_record: IdempotencyOutcomeRecord,
}

pub(super) async fn submit_settle_stage_outcome(
    input: SettlementCommitInput<'_>,
) -> InternalSettledResponseReturn {
    let member_identifier = input.substitute.declaration.identifier();
    let input_form = input.operation_slots.to_input_form();
    let output = call_idempotency_store(
        input.store_deps,
        input.substitute.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: input.stage_key,
                call_started_at_unix_millis: input.call_started_at_unix_millis,
            },
            operation_slots: input.operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::SettleStageOutcome(Box::new(
                    SettleStageOutcomeRequest {
                        fencing_token: input.active_fencing_token,
                        outcome_record: input.outcome_record,
                        single_use_output_custody: Vec::new(),
                    },
                )),
            },
        },
    )
    .await
    .map_err(|store_err| {
        Box::new(map_idempotency_store_error(
            member_identifier,
            input.operation_kind,
            store_err,
        ))
    })?;

    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        other @ (IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_)) => Err(Box::new(
            CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind: input.operation_kind,
                member_identifier,
                source: Box::new(
                    CredentialStoreSubstituteMemberError::UnexpectedIdempotencyStoreResponse {
                        expected_operation: IdempotencyStoreOperationKind::SettleStageOutcome,
                        actual_operation: store_output_operation_kind(&other),
                    },
                ),
            }),
        )),
    }
}

pub(super) fn validate_and_seal_reclaimed_custody(
    substitute: &CredentialStorePortSubstitute,
    keystore_namespace: &str,
    stage_plan_params: &CredentialStoreStagePlanParams,
    mut custody_slots: Vec<SingleUseCustodySlot>,
) -> Result<Option<SealedKeystoreMaterial>, CredentialStoreSubstituteMemberError> {
    let operation_kind = stage_plan_params.operation_kind();
    let expected_slots = usize::from(operation_kind.consumes_single_use_wrapping_key());
    if custody_slots.len() != expected_slots {
        drop(custody_slots);
        return Err(
            CredentialStoreSubstituteMemberError::IncompatibleSlotLifecycleState {
                operation_kind,
                slot_id: Box::new(stage_plan_params.primary_target_slot_id()),
                actual_state: stage_plan_params.operation_kind().resulting_slot_state(),
            },
        );
    }
    let Some(slot) = custody_slots.pop() else {
        return Ok(None);
    };
    if slot.slot_index() != CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX {
        drop(slot);
        return Err(
            CredentialStoreSubstituteMemberError::KeystoreCipherIntegrityFailed {
                slot_id: Box::new(stage_plan_params.primary_target_slot_id()),
            },
        );
    }
    let wrapper: SingleUseWrapper = match slot.into_value() {
        SingleUseCustodyValue::RawWrapper(wrapper) => wrapper,
        other @ (SingleUseCustodyValue::DeploymentAllocation(_)
        | SingleUseCustodyValue::IssuanceSecret(_)
        | SingleUseCustodyValue::SignedIntent(_)
        | SingleUseCustodyValue::ClaimVoucher(_)) => {
            drop(other);
            return Err(
                CredentialStoreSubstituteMemberError::KeystoreCipherIntegrityFailed {
                    slot_id: Box::new(stage_plan_params.primary_target_slot_id()),
                },
            );
        }
    };
    wrapper
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: stage_plan_params
                .expected_width()
                .single_use_form_descriptor(),
        })
        .map_err(CredentialStoreSubstituteMemberError::WrappingKeyCustodyInspection)?;
    let raw_bytes = wrapper
        .expose_for_custody()
        .map_err(CredentialStoreSubstituteMemberError::WrappingKeyCustodyInspection)?;
    let sealed = seal_wrapping_key_bytes(
        &substitute.keystore_master_seal_key,
        keystore_namespace,
        stage_plan_params.holder_principal(),
        stage_plan_params.primary_target_slot_id(),
        stage_plan_params.expected_width(),
        raw_bytes,
    )?;
    drop(wrapper);
    Ok(Some(sealed))
}
