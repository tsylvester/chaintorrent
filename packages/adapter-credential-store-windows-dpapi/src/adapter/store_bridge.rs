//! `AdapterManagedLease` stage-lease acquisition, `ResumeStageByKey` reclaim, and DPAPI execution coordinator for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use credential_store_port::declaration::{
    CredentialStoreDeclaration, CredentialStoreStagePlanParams,
};
use credential_store_port::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition,
};
use credential_store_port::port::{
    CredentialStoreInvocationEnvelope, CredentialStoreOutput, CredentialStorePortParams,
    CredentialStorePortPayload,
};
use credential_store_port::reconcile::CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX;
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallPayload, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordForm, InputFingerprintRecord,
    SingleUseCustodySlot, SingleUseCustodySlotConstructorParams, SingleUseCustodySlotForm,
    SingleUseCustodyValue,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, StageLeaseAcquisitionDecision,
    StageResumeDecision,
};

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;
use crate::error::{
    PostCustodyBackendErrorParams, PreEffectBackendErrorParams, WindowsDpapiBackendDetail,
    WindowsDpapiBackendFailureKind, WindowsDpapiError,
};

use super::dpapi_backend::{
    ProtectedDpapiBlob, execute_bounded_dpapi_op, lock_backend, protect_wrapping_key,
};
use super::interface::{WINDOWS_DPAPI_ADAPTER_TRACING_TARGET, WindowsDpapiCredentialStoreAdapter};
use super::slot_encoding::build_stage_input_fingerprint_record;
use super::slot_ops::{
    apply_irreversible_slot_mutation, build_irreversible_output, is_primary_slot_already_applied,
    observe_slot,
};
use super::store_settle::{
    NoEffectSettlementContext, OutputProductsSettlementContext, expected_public_outcome_form,
    map_store_error, post_custody_backend_err, settle_no_effect_and_release,
    settle_output_products_and_emit,
};

struct ActiveLease {
    active_fencing_token: FencingToken,
    granted_at_unix_millis: u64,
    recorded_fingerprint: InputFingerprintRecord,
    prepared_blob: Option<ProtectedDpapiBlob>,
    from_reclaimed_resume: bool,
}

enum LeaseOrReplay {
    Active(ActiveLease),
    Replayed(CredentialStoreOutput),
}

fn verify_replay_output(
    effective_declaration: &CredentialStoreDeclaration,
    stage_plan_params: &CredentialStoreStagePlanParams,
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
    outcome_record: &IdempotencyOutcomeRecord,
) -> Result<CredentialStoreOutput, Box<CredentialStoreError>> {
    let record_version = outcome_record.record_version();
    let token = outcome_record.fencing_token();
    if !effective_declaration
        .supported_outcome_record_versions()
        .contains(&record_version)
        || !outcome_record.matches_form(expected_outcome_form)
    {
        return Err(Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            stage_plan_params.operation_kind(),
            WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
            stage_plan_params,
            Some(token),
        )));
    }
    tracing::info!(
        target: WINDOWS_DPAPI_ADAPTER_TRACING_TARGET,
        member_identifier = WINDOWS_DPAPI_IDENTIFIER.name(),
        operation_kind = stage_plan_params.operation_kind().name(),
        outcome = "settled_replay",
        fencing_token = token.sequence(),
        "replayed settled Windows DPAPI credential-store outcome"
    );
    Ok(build_irreversible_output(stage_plan_params, token))
}

fn seal_reclaimed_custody(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    stage_plan_params: &CredentialStoreStagePlanParams,
    fencing_token: FencingToken,
    mut custody_slots: Vec<SingleUseCustodySlot>,
) -> Result<Option<ProtectedDpapiBlob>, Box<CredentialStoreError>> {
    let operation_kind = stage_plan_params.operation_kind();
    let corrupt_err = || {
        Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
            operation_kind,
            WindowsDpapiBackendFailureKind::SlotRecordCorrupted,
            stage_plan_params,
            Some(fencing_token),
        ))
    };
    let expected_slots = usize::from(operation_kind.consumes_single_use_wrapping_key());
    if custody_slots.len() != expected_slots {
        drop(custody_slots);
        return Err(corrupt_err());
    }
    let Some(slot) = custody_slots.pop() else {
        return Ok(None);
    };
    if slot.slot_index() != CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX {
        drop(slot);
        return Err(corrupt_err());
    }
    let wrapper = match slot.into_value() {
        SingleUseCustodyValue::RawWrapper(wrapper) => wrapper,
        other @ (SingleUseCustodyValue::DeploymentAllocation(_)
        | SingleUseCustodyValue::IssuanceSecret(_)
        | SingleUseCustodyValue::SignedIntent(_)
        | SingleUseCustodyValue::ClaimVoucher(_)) => {
            drop(other);
            return Err(corrupt_err());
        }
    };
    if wrapper
        .inspect_for_receipt(ReceiptInspectionParams {
            accepted_form: stage_plan_params
                .expected_width()
                .single_use_form_descriptor(),
        })
        .is_err()
    {
        drop(wrapper);
        return Err(corrupt_err());
    }
    let raw_bytes = match wrapper.expose_for_custody() {
        Ok(bytes) => bytes,
        Err(_) => {
            drop(wrapper);
            return Err(corrupt_err());
        }
    };
    let sealed = {
        let guard = lock_backend(&adapter.backend);
        protect_wrapping_key(
            guard.seal_key(),
            &adapter.settings,
            stage_plan_params.holder_principal(),
            stage_plan_params.primary_target_slot_id(),
            stage_plan_params.expected_width(),
            raw_bytes,
        )
    };
    drop(wrapper);
    sealed.map(Some).map_err(|detail| {
        Box::new(
            WindowsDpapiError::new_post_custody_backend(PostCustodyBackendErrorParams {
                disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                operation_kind,
                detail,
            })
            .into_credential_store_error(),
        )
    })
}

async fn acquire_fresh_lease(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    effective_declaration: &CredentialStoreDeclaration,
    stage_plan_params: &CredentialStoreStagePlanParams,
    stage_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    input: credential_store_port::port::CredentialStoreInput,
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
) -> Result<LeaseOrReplay, Box<CredentialStoreError>> {
    let operation_kind = stage_plan_params.operation_kind();
    let namespace = effective_declaration.holder_scope().keystore_namespace();
    let (fp_res, blob_res) = {
        let guard = lock_backend(&adapter.backend);
        let seal_key = guard.seal_key();
        let fp =
            build_stage_input_fingerprint_record(seal_key, namespace, stage_plan_params, &input);
        let blob = match input.single_use_wrapping_key() {
            Some(wrapper) => match wrapper.expose_for_custody() {
                Ok(bytes) => protect_wrapping_key(
                    seal_key,
                    &adapter.settings,
                    input.holder_principal(),
                    stage_plan_params.primary_target_slot_id(),
                    stage_plan_params.expected_width(),
                    bytes,
                )
                .map(Some),
                Err(_) => Err(WindowsDpapiBackendDetail {
                    failure_kind: WindowsDpapiBackendFailureKind::ProtectDataFailed,
                    slot_id: Some(stage_plan_params.primary_target_slot_id()),
                    expected_width: Some(stage_plan_params.expected_width()),
                    fencing_token: None,
                    win32_error_code: None,
                }),
            },
            None => Ok(None),
        };
        (fp, blob)
    };

    let fingerprint_record = match fp_res {
        Ok(fp) => fp,
        Err(detail) => {
            return Err(Box::new(
                WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind,
                    detail,
                    unconsumed_inputs: input.into_unconsumed_inputs(),
                })
                .into_credential_store_error(),
            ));
        }
    };
    let prepared_blob = match blob_res {
        Ok(blob) => blob,
        Err(detail) => {
            return Err(Box::new(
                WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind,
                    detail,
                    unconsumed_inputs: input.into_unconsumed_inputs(),
                })
                .into_credential_store_error(),
            ));
        }
    };

    let parts = input.into_parts();
    let mut custody_slots = Vec::new();
    if let Some(wrapper) = parts.single_use_wrapping_key {
        let slot_form = SingleUseCustodySlotForm::RawWrapper(wrapper.form_descriptor());
        match SingleUseCustodySlot::try_new(SingleUseCustodySlotConstructorParams {
            slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
            slot_form,
            value: SingleUseCustodyValue::RawWrapper(wrapper),
        }) {
            Ok(slot) => custody_slots.push(slot),
            Err(rejected) => {
                drop(prepared_blob);
                let recovered = match rejected.into_unconsumed() {
                    SingleUseCustodyValue::RawWrapper(w) => Some(w),
                    other @ (SingleUseCustodyValue::DeploymentAllocation(_)
                    | SingleUseCustodyValue::IssuanceSecret(_)
                    | SingleUseCustodyValue::SignedIntent(_)
                    | SingleUseCustodyValue::ClaimVoucher(_)) => {
                        drop(other);
                        None
                    }
                };
                return Err(Box::new(
                    WindowsDpapiError::new_pre_effect_backend(PreEffectBackendErrorParams {
                        disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                        operation_kind,
                        detail: WindowsDpapiBackendDetail {
                            failure_kind: WindowsDpapiBackendFailureKind::ProtectDataFailed,
                            slot_id: Some(stage_plan_params.primary_target_slot_id()),
                            expected_width: Some(stage_plan_params.expected_width()),
                            fencing_token: None,
                            win32_error_code: None,
                        },
                        unconsumed_inputs: CredentialStoreUnconsumedInputs {
                            single_use_wrapping_key: recovered,
                            secret_material: None,
                        },
                    })
                    .into_credential_store_error(),
                ));
            }
        }
    }

    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fingerprint_record
            .slots()
            .iter()
            .map(|s| s.slot_form())
            .collect(),
        custody_slots: custody_slots
            .iter()
            .map(SingleUseCustodySlot::slot_form)
            .collect(),
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = operation_slots.to_input_form();
    let output = match call_idempotency_store(
        &adapter.idempotency_store_deps,
        adapter.idempotency_store_params.clone(),
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key: stage_key,
                call_started_at_unix_millis,
            },
            operation_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fingerprint_record.clone(),
                        single_use_custody_inputs: custody_slots,
                        deduplication_identity: None,
                        expected_outcome_form: expected_outcome_form.clone(),
                    },
                )),
            },
        },
    )
    .await
    {
        Ok(output) => output,
        Err(err) => {
            drop(prepared_blob);
            return Err(Box::new(map_store_error(operation_kind, err)));
        }
    };

    let IdempotencyStoreOutput::StageLeaseOrReplay(response) = output else {
        drop(prepared_blob);
        return Err(Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
            stage_plan_params,
            None,
        )));
    };
    match response.decision {
        StageLeaseAcquisitionDecision::SettledReplay(replay) => {
            drop(prepared_blob);
            verify_replay_output(
                effective_declaration,
                stage_plan_params,
                expected_outcome_form,
                &replay.outcome_record,
            )
            .map(LeaseOrReplay::Replayed)
        }
        StageLeaseAcquisitionDecision::LeaseGranted(grant) => {
            Ok(LeaseOrReplay::Active(ActiveLease {
                active_fencing_token: grant.active_fencing_token,
                granted_at_unix_millis: grant.granted_at_unix_millis,
                recorded_fingerprint: fingerprint_record,
                prepared_blob,
                from_reclaimed_resume: false,
            }))
        }
    }
}

async fn resume_existing_lease(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    effective_declaration: &CredentialStoreDeclaration,
    stage_plan_params: &CredentialStoreStagePlanParams,
    stage_key: StageIdempotencyKey,
    call_started_at_unix_millis: u64,
    expected_outcome_form: &IdempotencyOutcomeRecordForm,
) -> Result<LeaseOrReplay, Box<CredentialStoreError>> {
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
        &adapter.idempotency_store_deps,
        adapter.idempotency_store_params.clone(),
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
                    expected_outcome_form: Some(expected_outcome_form.clone()),
                })),
            },
        },
    )
    .await
    .map_err(|err| Box::new(map_store_error(operation_kind, err)))?;

    let IdempotencyStoreOutput::StageResumedOrReplay(response) = output else {
        return Err(Box::new(post_custody_backend_err(
            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
            operation_kind,
            WindowsDpapiBackendFailureKind::PostEffectVerificationFailed,
            stage_plan_params,
            None,
        )));
    };
    match response.decision {
        StageResumeDecision::SettledReplay(replay) => verify_replay_output(
            effective_declaration,
            stage_plan_params,
            expected_outcome_form,
            &replay.outcome_record,
        )
        .map(LeaseOrReplay::Replayed),
        StageResumeDecision::ReclaimedInFlight(resumed) => {
            let already_applied = {
                let guard = lock_backend(&adapter.backend);
                is_primary_slot_already_applied(
                    &guard,
                    stage_plan_params,
                    resumed.active_fencing_token,
                )
            };
            let prepared_blob = if already_applied {
                drop(resumed.in_flight_custody_slots);
                None
            } else {
                seal_reclaimed_custody(
                    adapter,
                    stage_plan_params,
                    resumed.active_fencing_token,
                    resumed.in_flight_custody_slots,
                )?
            };
            Ok(LeaseOrReplay::Active(ActiveLease {
                active_fencing_token: resumed.active_fencing_token,
                granted_at_unix_millis: resumed.granted_at_unix_millis,
                recorded_fingerprint: resumed.recorded_fingerprint,
                prepared_blob,
                from_reclaimed_resume: true,
            }))
        }
    }
}

pub(super) async fn execute_adapter_managed(
    adapter: &WindowsDpapiCredentialStoreAdapter,
    effective_declaration: CredentialStoreDeclaration,
    params: CredentialStorePortParams,
    payload: CredentialStorePortPayload,
) -> Result<CredentialStoreOutput, Box<CredentialStoreError>> {
    let operation_kind = params.stage_plan_params.operation_kind();
    let exec_stage_key = payload.idempotency_key;
    let stage_key = exec_stage_key.into_stage_idempotency_key();
    let call_started_at_unix_millis = exec_stage_key.issued_at_unix_millis();
    let (slot_declaration, expected_outcome_form) =
        expected_public_outcome_form(adapter.outcome_record_version);

    let lease_or_replay = match payload.envelope {
        CredentialStoreInvocationEnvelope::Fresh(input) => {
            acquire_fresh_lease(
                adapter,
                &effective_declaration,
                &params.stage_plan_params,
                stage_key,
                call_started_at_unix_millis,
                input,
                &expected_outcome_form,
            )
            .await?
        }
        CredentialStoreInvocationEnvelope::ResumeByKey => {
            resume_existing_lease(
                adapter,
                &effective_declaration,
                &params.stage_plan_params,
                stage_key,
                call_started_at_unix_millis,
                &expected_outcome_form,
            )
            .await?
        }
    };
    let lease = match lease_or_replay {
        LeaseOrReplay::Active(active) => active,
        LeaseOrReplay::Replayed(output) => return Ok(output),
    };

    let mut prepared_blob_opt = lease.prepared_blob;
    let from_reclaimed = lease.from_reclaimed_resume;
    let active_token = lease.active_fencing_token;
    let plan_ref = &params.stage_plan_params;
    let mutation_result = execute_bounded_dpapi_op(
        &adapter.settings,
        &adapter.backend,
        operation_kind,
        plan_ref.primary_target_slot_id(),
        plan_ref.expected_width(),
        |guard| {
            if from_reclaimed && is_primary_slot_already_applied(guard, plan_ref, active_token) {
                drop(prepared_blob_opt.take());
                return Ok(());
            }
            apply_irreversible_slot_mutation(
                guard,
                plan_ref,
                exec_stage_key,
                active_token,
                prepared_blob_opt.take(),
            )
        },
    )
    .await;
    drop(prepared_blob_opt);

    if let Err(slot_detail) = mutation_result {
        let observation = {
            let guard = lock_backend(&adapter.backend);
            observe_slot(
                &guard,
                plan_ref.holder_principal(),
                plan_ref.primary_target_slot_id(),
            )
        };
        return Err(settle_no_effect_and_release(
            adapter,
            NoEffectSettlementContext {
                stage_plan_params: plan_ref,
                stage_key,
                call_started_at_unix_millis,
                granted_at_unix_millis: lease.granted_at_unix_millis,
                active_fencing_token: active_token,
                recorded_fingerprint: &lease.recorded_fingerprint,
                slot_detail,
                observation,
            },
        )
        .await);
    }

    settle_output_products_and_emit(
        adapter,
        OutputProductsSettlementContext {
            stage_plan_params: plan_ref,
            stage_key,
            call_started_at_unix_millis,
            granted_at_unix_millis: lease.granted_at_unix_millis,
            active_fencing_token: active_token,
            recorded_fingerprint: &lease.recorded_fingerprint,
            slot_declaration,
            expected_outcome_form,
        },
    )
    .await
}
