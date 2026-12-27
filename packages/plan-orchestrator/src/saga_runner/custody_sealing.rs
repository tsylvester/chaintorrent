//! `at-rest-cipher-port` sealing/erasure and [`OrchestratorError`] / single-use wrapper recovery helpers for [`super`].

use at_rest_cipher_port::call::{
    AtRestCipherCallDeps, AtRestCipherCallParams, call_at_rest_cipher,
};
use at_rest_cipher_port::declaration::{
    AtRestAssociatedDataContext, AtRestCiphertextProduct, AtRestContextConstructorParams,
    AtRestContextView, AtRestCustodySubject, AtRestEraseInputSlots, AtRestErasureReason,
    AtRestErasureReceiptProduct, AtRestInputSlotForms, AtRestPlaintextFormDescriptor,
    AtRestRecoverableInputParts, AtRestSealInputSlots, InFlightLeaseContextView,
};
use at_rest_cipher_port::error::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherError, AtRestCipherRefusalDetail,
};
use at_rest_cipher_port::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestEraseInput, AtRestSealInput,
};
use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedSettlementOutcome, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};

use crate::error::{
    CompensationStageFailure, MAX_COMPENSATION_FAILURE_COUNT, MAX_RECOVERED_SINGLE_USE_INPUT_COUNT,
    OrchestratorError, OrchestratorErrorConstructorParams, OrchestratorFailureDisposition,
    OrchestratorFamilyIdentifier, RecoveredInputOrigin, RecoveredSingleUseInput,
    RecoveredSingleUseInputParams, StageFailureContext, StageId,
};

use super::clock_and_custody::{BoxedOpaqueError, fallback_slot_name};
use super::interface::{
    QueuedSingleUseInputMap, SagaAtRestCustodyConfig, SagaExecutionPhase, SagaInternalFailureKind,
    SagaRunnerInternalError,
};

pub(super) struct SealedInFlightCiphertext {
    pub(super) stage_key: StageIdempotencyKey,
    pub(super) ciphertext: AtRestCiphertextProduct,
    pub(super) context: AtRestAssociatedDataContext,
}

pub(super) struct ClassifiedAtRestFailure {
    pub(super) disposition: OrchestratorFailureDisposition,
    pub(super) observed_settlement: Option<ObservedSettlementOutcome>,
    pub(super) error: BoxedOpaqueError,
    pub(super) recovered_wrapper: Option<SingleUseWrapper>,
}

pub(super) struct BuildOrchestratorErrorInput {
    pub(super) trigger_stage: StageFailureContext,
    pub(super) run_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) disposition: OrchestratorFailureDisposition,
    pub(super) observed_settlement: Option<ObservedSettlementOutcome>,
    pub(super) trigger_source: BoxedOpaqueError,
    pub(super) compensation_failures: Vec<CompensationStageFailure>,
    pub(super) recovered_single_use_inputs: Vec<RecoveredSingleUseInput>,
}

pub(super) fn classify_at_rest_cipher_error(
    cipher_err: AtRestCipherError,
) -> ClassifiedAtRestFailure {
    let observed_settlement = match cipher_err.cause() {
        AtRestCipherCause::RefusalDetail(AtRestCipherRefusalDetail::ReplayedFailure {
            outcome,
        }) => Some(outcome.clone()),
        AtRestCipherCause::MemberSource { .. }
        | AtRestCipherCause::RefusalDetail(
            AtRestCipherRefusalDetail::ReceiptFormRefusal { .. }
            | AtRestCipherRefusalDetail::UnselectedIdentifier { .. }
            | AtRestCipherRefusalDetail::LiveLeaseConflict
            | AtRestCipherRefusalDetail::KeyPayloadMismatch
            | AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
        ) => None,
    };

    let disposition = if observed_settlement.is_some() {
        OrchestratorFailureDisposition::ReplayedFailure
    } else {
        match cipher_err.disposition() {
            AtRestCipherDisposition::ValueRefusal => OrchestratorFailureDisposition::ValueRefusal,
            AtRestCipherDisposition::PreEffectFailure => {
                OrchestratorFailureDisposition::PreEffectFailure
            }
            AtRestCipherDisposition::SettledPostEffectFailure => {
                OrchestratorFailureDisposition::SettledPostEffectFailure
            }
            AtRestCipherDisposition::AmbiguousInFlightFailure => {
                OrchestratorFailureDisposition::AmbiguousInFlightFailure
            }
        }
    };

    let split = cipher_err.split_unconsumed_input();
    let recovered_wrapper = if disposition.admits_triggering_stage_single_use_recovery() {
        split
            .unconsumed_input
            .and_then(|recoverable| match recoverable.into_parts() {
                AtRestRecoverableInputParts {
                    subject: Some(AtRestCustodySubject::SingleUseBuffer(wrapper)),
                    ..
                } => Some(wrapper),
                AtRestRecoverableInputParts { .. } => None,
            })
    } else {
        None
    };

    ClassifiedAtRestFailure {
        disposition,
        observed_settlement,
        error: Box::new(split.error),
        recovered_wrapper,
    }
}

pub(super) async fn seal_in_flight_single_use_input(
    cipher_deps: &AtRestCipherCallDeps,
    config: &SagaAtRestCustodyConfig,
    stage_key: StageIdempotencyKey,
    fencing_token: FencingToken,
    now_unix_millis: u64,
    custody_slot_index: u16,
    wrapper: SingleUseWrapper,
) -> Result<(SealedInFlightCiphertext, Option<SingleUseCommitReceipt>), Box<ClassifiedAtRestFailure>>
{
    let single_use_form = wrapper.form_descriptor();
    let context = match AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
        form_descriptor: config.context_form,
        view: AtRestContextView::InFlightLease(InFlightLeaseContextView {
            holder_principal: config.holder_principal.clone(),
            idempotency_key: stage_key,
            fencing_token,
            input_fingerprint: config.input_fingerprint,
            custody_slot_index,
        }),
    }) {
        Ok(ctx) => ctx,
        Err(decl_err) => {
            return Err(Box::new(ClassifiedAtRestFailure {
                disposition: OrchestratorFailureDisposition::ValueRefusal,
                observed_settlement: None,
                error: Box::new(decl_err),
                recovered_wrapper: Some(wrapper),
            }));
        }
    };

    let plaintext_form = AtRestPlaintextFormDescriptor::SingleUseBuffer { single_use_form };
    let expected_input_slots = AtRestInputSlotForms::Seal(AtRestSealInputSlots {
        plaintext_form,
        context_form: config.context_form,
        pairwise_session_key_form: None,
    });
    let payload = AtRestCipherPayload {
        idempotency_key: stage_key,
        call_started_at_unix_millis: now_unix_millis,
        envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Seal(AtRestSealInput {
            subject: AtRestCustodySubject::SingleUseBuffer(wrapper),
            context: context.clone(),
            pairwise_session_key: None,
        })),
    };
    let output = call_at_rest_cipher(
        cipher_deps,
        AtRestCipherCallParams {
            identifier: config.cipher_identifier,
            plan_params: config.seal_plan_params,
            expected_input_slots,
        },
        payload,
    )
    .await
    .map_err(|err| Box::new(classify_at_rest_cipher_error(err)))?;

    match output {
        AtRestCipherOutput::SealedCiphertext(sealed) => Ok((
            SealedInFlightCiphertext {
                stage_key,
                ciphertext: sealed.ciphertext,
                context,
            },
            sealed.single_use_commit_receipt,
        )),
        AtRestCipherOutput::OpenedPlaintext(_) | AtRestCipherOutput::ErasureConfirmed(_) => {
            Err(Box::new(ClassifiedAtRestFailure {
                disposition: OrchestratorFailureDisposition::AmbiguousInFlightFailure,
                observed_settlement: None,
                error: Box::new(SagaRunnerInternalError {
                    kind: SagaInternalFailureKind::MissingAtRestCipherConfig,
                    phase: SagaExecutionPhase::Preflight,
                    stage_id: None,
                    family: Some(OrchestratorFamilyIdentifier::AtRestCipher),
                }),
                recovered_wrapper: None,
            }))
        }
    }
}

pub(super) async fn erase_sealed_in_flight_inputs(
    cipher_deps: &AtRestCipherCallDeps,
    config: &SagaAtRestCustodyConfig,
    sealed_records: Vec<SealedInFlightCiphertext>,
    erasure_reason: AtRestErasureReason,
    now_unix_millis: u64,
) -> Vec<AtRestErasureReceiptProduct> {
    let mut receipts = Vec::new();
    for record in sealed_records {
        let ciphertext_form = record.ciphertext.form_descriptor();
        let expected_input_slots = AtRestInputSlotForms::Erase(AtRestEraseInputSlots {
            ciphertext_form,
            context_form: config.context_form,
            erasure_reason,
        });
        let payload = AtRestCipherPayload {
            idempotency_key: record.stage_key,
            call_started_at_unix_millis: now_unix_millis,
            envelope: AtRestCipherInvocationEnvelope::Fresh(AtRestCipherInput::Erase(
                AtRestEraseInput {
                    ciphertext: record.ciphertext,
                    context: record.context,
                    erasure_reason,
                },
            )),
        };
        if let Ok(AtRestCipherOutput::ErasureConfirmed(erased)) = call_at_rest_cipher(
            cipher_deps,
            AtRestCipherCallParams {
                identifier: config.cipher_identifier,
                plan_params: config.erase_plan_params,
                expected_input_slots,
            },
            payload,
        )
        .await
        {
            receipts.push(erased.erasure_receipt);
        }
    }
    receipts
}

pub(super) fn drain_queued_inputs_for_failure(
    queued: &mut QueuedSingleUseInputMap,
    disposition: OrchestratorFailureDisposition,
    trigger_stage_id: Option<&StageId>,
    extra_trigger_wrappers: Vec<SingleUseWrapper>,
) -> Vec<RecoveredSingleUseInput> {
    if disposition.forbids_all_single_use_recovery() {
        queued.clear();
        return Vec::new();
    }

    let mut recovered = Vec::new();
    let slot_fallback = fallback_slot_name();

    if disposition.admits_triggering_stage_single_use_recovery()
        && let Some(stage_id) = trigger_stage_id
    {
        for wrapper in extra_trigger_wrappers {
            if recovered.len() >= MAX_RECOVERED_SINGLE_USE_INPUT_COUNT {
                break;
            }
            recovered.push(RecoveredSingleUseInput::new(
                RecoveredSingleUseInputParams {
                    stage_id: stage_id.clone(),
                    slot_name: slot_fallback.clone(),
                    origin: RecoveredInputOrigin::TriggeringStage,
                    wrapper,
                },
            ));
        }
        if let Some(stage_queued) = queued.remove(stage_id) {
            for item in stage_queued {
                if recovered.len() >= MAX_RECOVERED_SINGLE_USE_INPUT_COUNT {
                    break;
                }
                recovered.push(RecoveredSingleUseInput::new(
                    RecoveredSingleUseInputParams {
                        stage_id: stage_id.clone(),
                        slot_name: item.slot_name,
                        origin: RecoveredInputOrigin::TriggeringStage,
                        wrapper: item.wrapper,
                    },
                ));
            }
        }
    } else if let Some(stage_id) = trigger_stage_id {
        let _ = queued.remove(stage_id);
    }

    let remaining = std::mem::take(queued);
    for (stage_id, items) in remaining {
        for item in items {
            if recovered.len() >= MAX_RECOVERED_SINGLE_USE_INPUT_COUNT {
                break;
            }
            recovered.push(RecoveredSingleUseInput::new(
                RecoveredSingleUseInputParams {
                    stage_id: stage_id.clone(),
                    slot_name: item.slot_name,
                    origin: RecoveredInputOrigin::UnexecutedDownstreamStage,
                    wrapper: item.wrapper,
                },
            ));
        }
    }

    recovered
}

pub(super) fn build_orchestrator_error(input: BuildOrchestratorErrorInput) -> OrchestratorError {
    let mut compensation_failures = input.compensation_failures;
    compensation_failures.truncate(MAX_COMPENSATION_FAILURE_COUNT);

    let mut recovered_single_use_inputs = if input.disposition.forbids_all_single_use_recovery() {
        Vec::new()
    } else if !input
        .disposition
        .admits_triggering_stage_single_use_recovery()
    {
        input
            .recovered_single_use_inputs
            .into_iter()
            .filter(|entry| entry.origin() == RecoveredInputOrigin::UnexecutedDownstreamStage)
            .collect()
    } else {
        input.recovered_single_use_inputs
    };
    recovered_single_use_inputs.truncate(MAX_RECOVERED_SINGLE_USE_INPUT_COUNT);

    let run_idempotency_key = input
        .run_idempotency_key
        .filter(|key| key.scope_kind() == IdempotencyScopeKind::SagaRun);

    let (disposition, observed_settlement) = match (input.disposition, input.observed_settlement) {
        (OrchestratorFailureDisposition::ReplayedFailure, Some(outcome)) => (
            OrchestratorFailureDisposition::ReplayedFailure,
            Some(outcome),
        ),
        (OrchestratorFailureDisposition::ReplayedFailure, None) => (
            OrchestratorFailureDisposition::SettledPostEffectFailure,
            None,
        ),
        (other, _) => (other, None),
    };

    OrchestratorError::try_new(OrchestratorErrorConstructorParams {
        trigger_stage: input.trigger_stage,
        run_idempotency_key,
        disposition,
        observed_settlement,
        trigger_source: input.trigger_source,
        compensation_failures,
        recovered_single_use_inputs,
    })
    .unwrap_or_else(|_| unreachable!("all OrchestratorError invariants pre-normalized"))
}
