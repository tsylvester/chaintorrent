//! `idempotency-store-port/call` request/response/error mapping and submission helpers for [`super::invoke`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, SettlementOutcomeNarrowing, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreOperationKind, CredentialStoreOperationPlan,
    CredentialStoreStagePlanParams, SingleSlotOperationPlan, SlotTransitionOperationPlan,
    WrappingKeySlotId,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectRefusalErrorParams, ReplayedFailureErrorParams, SettledCredentialStoreDisposition,
};
use credential_store_port::port::{
    CredentialStoreOutput, SingleSlotIrreversibleOperationKind,
    SingleSlotIrreversibleReceiptParams, SlotTransitionOperationKind, SlotTransitionReceiptParams,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm, InputFingerprintRecord,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams,
    SingleUseCustodySlot, SingleUseCustodySlotForm, ValidOutcomeOutputSlotKind,
    ValidOutcomeOutputSlotParams,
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

use crate::error::{
    MacosKeychainCause, MacosKeychainError, MacosKeychainOsFailureKind,
    PostCustodyMacosKeychainCause, PostCustodyMacosKeychainErrorParams,
    PreEffectMacosKeychainErrorParams,
};
use crate::settings::MACOS_KEYCHAIN_MEMBER_IDENTIFIER;

use super::interface::{
    InternalInvokeReturn, InternalLeaseDecisionReturn, InternalResumeDecisionReturn,
    InternalSettledResponseReturn, MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX, MacosKeychainAdapter,
};

pub(super) struct ExpectedPublicOutcomeForm {
    pub(super) slot_declaration: OutcomeOutputSlotDeclaration,
    pub(super) outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) fn expected_public_outcome_form(
    record_version: SettlementOutcomeRecordVersion,
) -> ExpectedPublicOutcomeForm {
    let slot_declaration =
        OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
            slot_index: MACOS_KEYCHAIN_OUTCOME_SLOT_INDEX,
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

pub(super) fn build_irreversible_output(
    stage_plan_params: &CredentialStoreStagePlanParams,
    settled_fencing_token: FencingToken,
) -> CredentialStoreOutput {
    let holder_principal = stage_plan_params.holder_principal().clone();
    match stage_plan_params.operation_plan() {
        CredentialStoreOperationPlan::SingleSlot(single) => {
            let (operation, target_slot_id, wrapping_key_width) = match single {
                SingleSlotOperationPlan::StoreWrappingKey {
                    target_slot_id,
                    expected_width,
                    ..
                } => (
                    SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::FinalizeWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::FinalizeWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::CompensateWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::CompensateWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
                SingleSlotOperationPlan::LoadWrappingKey {
                    target_slot_id,
                    expected_width,
                } => (
                    SingleSlotIrreversibleOperationKind::StoreWrappingKey,
                    target_slot_id,
                    expected_width,
                ),
            };
            CredentialStoreOutput::new_single_slot_irreversible(
                SingleSlotIrreversibleReceiptParams {
                    member_identifier: MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
                    holder_principal,
                    operation,
                    target_slot_id,
                    wrapping_key_width,
                    settled_fencing_token,
                },
            )
        }
        CredentialStoreOperationPlan::SlotTransition(transition) => {
            let (operation, slot_pair, wrapping_key_width) = match transition {
                SlotTransitionOperationPlan::RotateWrappingKey {
                    slot_pair,
                    expected_width,
                    ..
                } => (
                    SlotTransitionOperationKind::RotateWrappingKey,
                    slot_pair,
                    expected_width,
                ),
                SlotTransitionOperationPlan::RetireWrappingKey {
                    slot_pair,
                    expected_width,
                } => (
                    SlotTransitionOperationKind::RetireWrappingKey,
                    slot_pair,
                    expected_width,
                ),
            };
            CredentialStoreOutput::new_slot_transition(SlotTransitionReceiptParams {
                member_identifier: MACOS_KEYCHAIN_MEMBER_IDENTIFIER,
                holder_principal,
                operation,
                slot_pair,
                wrapping_key_width,
                settled_fencing_token,
            })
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
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                operation_kind,
                cause: MacosKeychainCause::IdempotencyStore(Box::new(err)),
                unconsumed_inputs,
            })
            .into_credential_store_error()
        }
        IdempotencyStoreDisposition::PreEffectFailure => {
            MacosKeychainError::new_pre_effect(PreEffectMacosKeychainErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind,
                cause: MacosKeychainCause::IdempotencyStore(Box::new(err)),
                unconsumed_inputs,
            })
            .into_credential_store_error()
        }
        IdempotencyStoreDisposition::SettledPostEffectFailure => {
            drop(unconsumed_inputs);
            MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                operation_kind,
                cause: PostCustodyMacosKeychainCause::IdempotencyStore(Box::new(err)),
            })
            .into_credential_store_error()
        }
        IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
            drop(unconsumed_inputs);
            MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                operation_kind,
                cause: PostCustodyMacosKeychainCause::IdempotencyStore(Box::new(err)),
            })
            .into_credential_store_error()
        }
    }
}

pub(super) fn verify_and_build_settled_replay(
    declaration: &CredentialStoreDeclaration,
    stage_plan_params: &CredentialStoreStagePlanParams,
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
    settled_replay: &SettledStageReplay,
) -> InternalInvokeReturn {
    let record_version = settled_replay.outcome_record.record_version();
    let settled_fencing_token = settled_replay.outcome_record.fencing_token();
    if !declaration
        .supported_outcome_record_versions()
        .contains(&record_version)
        || !settled_replay
            .outcome_record
            .matches_form(expected_outcome_form)
    {
        return Err(Box::new(
            MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                operation_kind: stage_plan_params.operation_kind(),
                cause: PostCustodyMacosKeychainCause::OsKeychain {
                    kind: MacosKeychainOsFailureKind::CorruptItem,
                    os_status_code: None,
                    target_slot_id: Some(stage_plan_params.primary_target_slot_id()),
                },
            })
            .into_credential_store_error(),
        ));
    }
    Ok(build_irreversible_output(
        stage_plan_params,
        settled_fencing_token,
    ))
}

pub(super) fn post_custody_syscall_error(
    disposition: PostCustodyCredentialStoreDisposition,
    operation_kind: CredentialStoreOperationKind,
    target_slot_id: Option<WrappingKeySlotId>,
) -> Box<CredentialStoreError> {
    Box::new(
        MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
            disposition,
            operation_kind,
            cause: PostCustodyMacosKeychainCause::OsKeychain {
                kind: MacosKeychainOsFailureKind::SystemCallFailed,
                os_status_code: None,
                target_slot_id,
            },
        })
        .into_credential_store_error(),
    )
}

pub(super) struct AcquireLeaseSubmitParams<'a> {
    pub(super) adapter: &'a MacosKeychainAdapter,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) operation_kind: CredentialStoreOperationKind,
    pub(super) fingerprint_record: InputFingerprintRecord,
    pub(super) custody_slots: Vec<SingleUseCustodySlot>,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) async fn submit_acquire_stage_lease(
    input: AcquireLeaseSubmitParams<'_>,
) -> InternalLeaseDecisionReturn {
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
        &input.adapter.idempotency_store_deps,
        input.adapter.idempotency_store_params.clone(),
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
    .map_err(|store_err| Box::new(map_idempotency_store_error(input.operation_kind, store_err)))?;

    match output {
        IdempotencyStoreOutput::StageLeaseOrReplay(response) => Ok(response.decision),
        IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(post_custody_syscall_error(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            input.operation_kind,
            None,
        )),
    }
}

pub(super) struct ResumeStageSubmitParams<'a> {
    pub(super) adapter: &'a MacosKeychainAdapter,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) call_started_at_unix_millis: u64,
    pub(super) stage_plan_params: &'a CredentialStoreStagePlanParams,
    pub(super) expected_outcome_form: IdempotencyOutcomeRecordForm,
}

pub(super) async fn submit_resume_stage_by_key(
    input: ResumeStageSubmitParams<'_>,
) -> InternalResumeDecisionReturn {
    let operation_kind = input.stage_plan_params.operation_kind();
    let custodied_input_slots = if operation_kind.consumes_single_use_wrapping_key() {
        vec![SingleUseCustodySlotForm::RawWrapper(
            input
                .stage_plan_params
                .expected_width()
                .single_use_form_descriptor(),
        )]
    } else {
        Vec::new()
    };
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: input.stage_key.scope_kind(),
        custodied_input_slots,
        expected_outcome_form: input.expected_outcome_form.clone(),
    };
    let input_form = operation_slots.to_input_form();
    let output = call_idempotency_store(
        &input.adapter.idempotency_store_deps,
        input.adapter.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: input.stage_key,
                call_started_at_unix_millis: input.call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                    stage_key: input.stage_key,
                    expected_fingerprint: None,
                    expected_outcome_form: Some(input.expected_outcome_form),
                })),
            },
        },
    )
    .await
    .map_err(|store_err| Box::new(map_idempotency_store_error(operation_kind, store_err)))?;

    match output {
        IdempotencyStoreOutput::StageResumedOrReplay(response) => Ok(response.decision),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::StageOutcomeSettled(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(post_custody_syscall_error(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            None,
        )),
    }
}

pub(super) struct SettleStageSubmitParams<'a> {
    pub(super) adapter: &'a MacosKeychainAdapter,
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) settled_at_unix_millis: u64,
    pub(super) operation_kind: CredentialStoreOperationKind,
    pub(super) active_fencing_token: FencingToken,
    pub(super) operation_slots: IdempotencyStoreOperationSlotForms,
    pub(super) outcome_record: IdempotencyOutcomeRecord,
    pub(super) post_effect_disposition: PostCustodyCredentialStoreDisposition,
}

pub(super) async fn submit_settle_stage_outcome(
    input: SettleStageSubmitParams<'_>,
) -> InternalSettledResponseReturn {
    let input_form = input.operation_slots.to_input_form();
    let output = call_idempotency_store(
        &input.adapter.idempotency_store_deps,
        input.adapter.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: input.stage_key,
                call_started_at_unix_millis: input.settled_at_unix_millis,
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
        Box::new(
            MacosKeychainError::new_post_custody(PostCustodyMacosKeychainErrorParams {
                disposition: input.post_effect_disposition,
                operation_kind: input.operation_kind,
                cause: PostCustodyMacosKeychainCause::IdempotencyStore(Box::new(store_err)),
            })
            .into_credential_store_error(),
        )
    })?;

    match output {
        IdempotencyStoreOutput::StageOutcomeSettled(settled) => Ok(settled),
        IdempotencyStoreOutput::StageLeaseOrReplay(_)
        | IdempotencyStoreOutput::StageResumedOrReplay(_)
        | IdempotencyStoreOutput::StageLeaseRenewed(_)
        | IdempotencyStoreOutput::SingleUseOutputsClaimed(_)
        | IdempotencyStoreOutput::SagaRunCheckpointed(_)
        | IdempotencyStoreOutput::LapsedRecordsListed(_)
        | IdempotencyStoreOutput::ExpiredRecordsPurged(_) => Err(post_custody_syscall_error(
            input.post_effect_disposition,
            input.operation_kind,
            None,
        )),
    }
}
