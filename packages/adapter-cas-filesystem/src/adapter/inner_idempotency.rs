//! `idempotency-store-port` family-call helpers (`AcquireStageLease`, `ResumeStageByKey`, `SettleStageOutcome`) for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomePayload,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use cas_port::declaration::CasOperationKind;
use cas_port::error::{CasDisposition, CasError};
use cas_port::port::CasOutput;
use cas_port::reconcile::{
    CasOutcomeSlotFrame, CasOutcomeSlotFrameConstructorParams, CasOutcomeSlotSource,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallParams, IdempotencyStoreCallPayload,
    call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParams,
    IdempotencyOutcomeRecordForm, InputFingerprintRecord, InputFingerprintRecordConstructorParams,
    InputFingerprintSlot, InputFingerprintSlotConstructorParams, InputFingerprintSlotForm,
    MultiUseOutputCustodyMode, OutcomeOutputSlotDeclaration, SingleOutputOutcomeFormParams,
    ValidOutcomeOutputSlotKind, ValidOutcomeOutputSlotParams,
};
use idempotency_store_port::error::IdempotencyStoreError;
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IdempotencyStoreInput, IdempotencyStoreOutput,
    IdempotencyStorePayload, ResumeStageByKeyRequest, SettleStageOutcomeRequest,
};

use crate::error::{FilesystemCasBoundaryFailureKind, FilesystemCasErrorCause};

use super::inner_calls::{
    await_inner_call_with_deadline, lift_adapter_cause, lift_idempotency_store_error,
};
use super::interface::FilesystemCasAdapter;

fn cas_output_slot_declaration() -> OutcomeOutputSlotDeclaration {
    OutcomeOutputSlotDeclaration::from_valid_slot(ValidOutcomeOutputSlotParams {
        slot_index: 0,
        slot_kind: ValidOutcomeOutputSlotKind::MultiUse(MultiUseOutputCustodyMode::PublicCanonical),
    })
}

/// Canonical single-slot outcome form used for `CasOutcomeSlotFrame` custody in `idempotency-store-port`.
pub(super) fn cas_outcome_record_form() -> IdempotencyOutcomeRecordForm {
    IdempotencyOutcomeRecordForm::from_single_output_slot(SingleOutputOutcomeFormParams {
        minimum_record_version: SettlementOutcomeRecordVersion::V1,
        output_slot: cas_output_slot_declaration(),
    })
}

/// Calls `call_idempotency_store(AcquireStageLease)` under `self.settings.call_deadline()`.
pub(super) async fn invoke_idempotency_acquire(
    adapter: &FilesystemCasAdapter,
    operation: CasOperationKind,
    execution_key: ExecutionStageIdempotencyKey,
    fingerprint: InputFingerprint,
    ticket: Option<SingleUseWrapper>,
) -> Result<
    (
        Result<IdempotencyStoreOutput, IdempotencyStoreError>,
        Option<SingleUseWrapper>,
    ),
    Box<CasError>,
> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let expected_outcome_form = cas_outcome_record_form();
    let slot_form = InputFingerprintSlotForm::PublicProductEncoding {
        declared_max_encoded_bytes: 64,
    };
    let fp_slot = InputFingerprintSlot::try_new(InputFingerprintSlotConstructorParams {
        slot_index: 0,
        slot_form,
        slot_digest: fingerprint.keyed_digest(),
    })
    .map_err(|_| {
        lift_adapter_cause(
            operation,
            CasDisposition::PreEffectFailure,
            FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
            },
            false,
            None,
        )
    })?;
    let fp_record = InputFingerprintRecord::try_new(InputFingerprintRecordConstructorParams {
        composite_fingerprint: fingerprint,
        slots: vec![fp_slot],
    })
    .map_err(|_| {
        lift_adapter_cause(
            operation,
            CasDisposition::PreEffectFailure,
            FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::CallDeadlineExpired,
            },
            false,
            None,
        )
    })?;
    let operation_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: vec![slot_form],
        custody_slots: Vec::new(),
        deduplication_form: None,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: stage_key,
            call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
        },
        operation_slots: operation_slots.clone(),
        store_payload: IdempotencyStorePayload {
            input_form: operation_slots.to_input_form(),
            input: IdempotencyStoreInput::AcquireStageLease(Box::new(AcquireStageLeaseRequest {
                stage_key,
                input_fingerprint: fp_record,
                single_use_custody_inputs: Vec::new(),
                deduplication_identity: None,
                expected_outcome_form,
            })),
        },
    };
    let fut = call_idempotency_store(
        &adapter.deps.idempotency_store_deps,
        IdempotencyStoreCallParams {
            identifier: adapter.deps.idempotency_store_identifier,
            plan_params: adapter.deps.idempotency_store_plan_params.clone(),
        },
        call_payload,
    );
    await_inner_call_with_deadline(
        adapter.settings.call_deadline().as_duration(),
        operation,
        "idempotency_store",
        "acquire_stage_lease",
        false,
        ticket,
        fut,
    )
    .await
}

/// Calls `call_idempotency_store(ResumeStageByKey)` under `self.settings.call_deadline()`.
pub(super) async fn invoke_idempotency_resume(
    adapter: &FilesystemCasAdapter,
    operation: CasOperationKind,
    execution_key: ExecutionStageIdempotencyKey,
) -> Result<Result<IdempotencyStoreOutput, IdempotencyStoreError>, Box<CasError>> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let expected_outcome_form = cas_outcome_record_form();
    let operation_slots = IdempotencyStoreOperationSlotForms::ResumeStageByKey {
        scope_kind: stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: expected_outcome_form.clone(),
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: stage_key,
            call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
        },
        operation_slots: operation_slots.clone(),
        store_payload: IdempotencyStorePayload {
            input_form: operation_slots.to_input_form(),
            input: IdempotencyStoreInput::ResumeStageByKey(Box::new(ResumeStageByKeyRequest {
                stage_key,
                expected_fingerprint: None,
                expected_outcome_form: Some(expected_outcome_form),
            })),
        },
    };
    let fut = call_idempotency_store(
        &adapter.deps.idempotency_store_deps,
        IdempotencyStoreCallParams {
            identifier: adapter.deps.idempotency_store_identifier,
            plan_params: adapter.deps.idempotency_store_plan_params.clone(),
        },
        call_payload,
    );
    let (res, _) = await_inner_call_with_deadline(
        adapter.settings.call_deadline().as_duration(),
        operation,
        "idempotency_store",
        "resume_stage_by_key",
        false,
        None,
        fut,
    )
    .await?;
    Ok(res)
}

/// Calls `call_idempotency_store(SettleStageOutcome)` persisting a data-only [`CasOutcomeSlotFrame`] under `fencing_token`.
pub(super) async fn invoke_idempotency_settle(
    adapter: &FilesystemCasAdapter,
    operation: CasOperationKind,
    execution_key: ExecutionStageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    fencing_token: FencingToken,
    cas_output: &CasOutput,
) -> Result<(), Box<CasError>> {
    let stage_key = execution_key.into_stage_idempotency_key();
    let frame = CasOutcomeSlotFrame::try_new(CasOutcomeSlotFrameConstructorParams {
        source: CasOutcomeSlotSource::MutatingOutput(cas_output),
    })
    .map_err(|_| {
        lift_adapter_cause(
            operation,
            CasDisposition::AmbiguousInFlightFailure,
            FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
            },
            true,
            None,
        )
    })?;
    let settled_slot = frame.into_settled_output_slot().map_err(|_| {
        lift_adapter_cause(
            operation,
            CasDisposition::AmbiguousInFlightFailure,
            FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
            },
            true,
            None,
        )
    })?;
    let slot_decl = cas_output_slot_declaration();
    let expected_outcome_form = cas_outcome_record_form();
    let envelope = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token,
        settled_at_unix_millis: stage_key.issued_at_unix_millis(),
        payload: SettlementOutcomePayload::OutputProducts {
            slots: vec![settled_slot],
        },
    })
    .map_err(|_| {
        lift_adapter_cause(
            operation,
            CasDisposition::AmbiguousInFlightFailure,
            FilesystemCasErrorCause::BoundaryFailure {
                kind: FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
            },
            true,
            None,
        )
    })?;
    let outcome_record =
        IdempotencyOutcomeRecord::try_new(IdempotencyOutcomeRecordConstructorParams {
            namespace: adapter
                .deps
                .idempotency_store_plan_params
                .namespace()
                .clone(),
            stage_key,
            input_fingerprint,
            deduplication_identity: None,
            envelope,
            output_slot_declarations: vec![slot_decl],
        })
        .map_err(|_| {
            lift_adapter_cause(
                operation,
                CasDisposition::AmbiguousInFlightFailure,
                FilesystemCasErrorCause::BoundaryFailure {
                    kind: FilesystemCasBoundaryFailureKind::ProvisionalCommitNotFinalized,
                },
                true,
                None,
            )
        })?;
    let operation_slots = IdempotencyStoreOperationSlotForms::SettleStageOutcome {
        scope_kind: stage_key.scope_kind(),
        record_version: SettlementOutcomeRecordVersion::V1,
        outcome_form: expected_outcome_form,
        observed_fact_kind: None,
    };
    let call_payload = IdempotencyStoreCallPayload {
        execution_context: IdempotencyCallExecutionContext {
            run_key: stage_key,
            call_started_at_unix_millis: stage_key.issued_at_unix_millis(),
        },
        operation_slots: operation_slots.clone(),
        store_payload: IdempotencyStorePayload {
            input_form: operation_slots.to_input_form(),
            input: IdempotencyStoreInput::SettleStageOutcome(Box::new(SettleStageOutcomeRequest {
                fencing_token,
                outcome_record,
                single_use_output_custody: Vec::new(),
            })),
        },
    };
    let fut = call_idempotency_store(
        &adapter.deps.idempotency_store_deps,
        IdempotencyStoreCallParams {
            identifier: adapter.deps.idempotency_store_identifier,
            plan_params: adapter.deps.idempotency_store_plan_params.clone(),
        },
        call_payload,
    );
    let (res, _) = await_inner_call_with_deadline(
        adapter.settings.call_deadline().as_duration(),
        operation,
        "idempotency_store",
        "settle_stage_outcome",
        true,
        None,
        fut,
    )
    .await?;
    match res {
        Ok(_) => Ok(()),
        Err(err) => Err(lift_idempotency_store_error(operation, err, true, None)),
    }
}
