//! Pre-decode slot-descriptor inspection, exhaustive [`crate::acceptance::ChainFormsCompositionRefusal`] slot attribution, move-only single-use pre-effect recovery, [`ChainFormsCallDeps`] `Debug` formatting, and [`call_chain_forms`] dispatch for [`super`].

use std::fmt::{Debug, Formatter};
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    accept_chain_forms,
};
use crate::declaration::{ChainFormsDeclaration, ChainFormsIdentifier, ChainFormsOperationKind};
use crate::error::{
    ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext, ChainFormsErrorParams,
    ChainFormsFailureClassification, ChainFormsInputSlot, ChainFormsMemberContext,
    ChainFormsPreEffectCause, ChainFormsPreEffectDisposition, ChainFormsRefusalDetail,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};
use crate::port::{
    AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentPayload, ChainFormsInput,
    ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    ChainFormsPortReturn, DerivePrincipalInvocationEnvelope, DerivePrincipalPayload,
    EncodeStatementTranscriptInvocationEnvelope, EncodeStatementTranscriptPayload,
    EncodeUnsignedIntentTranscriptInvocationEnvelope, EncodeUnsignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptInvocationEnvelope, ExtractSignedIntentTranscriptPayload,
    IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment,
};

use super::inspect_slots::inspect_pre_decode_slots;
use super::interface::{
    ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload, PreDecodeInspectionOutcome,
};
use super::map_refusal_slots::{
    map_composition_refusal_to_input_slot, verify_computed_output_forms,
};

impl Debug for ChainFormsCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let registered_members: Vec<&'static str> = self
            .members
            .keys()
            .copied()
            .map(ChainFormsIdentifier::name)
            .collect();
        f.debug_struct("ChainFormsCallDeps")
            .field("registered_members", &registered_members)
            .finish()
    }
}

pub(super) const fn operation_kind_for_params(
    operation_params: &ChainFormsOperationParams,
) -> ChainFormsOperationKind {
    match operation_params {
        ChainFormsOperationParams::DerivePrincipal(_) => ChainFormsOperationKind::DerivePrincipal,
        ChainFormsOperationParams::EncodeStatementTranscript(_) => {
            ChainFormsOperationKind::EncodeStatementTranscript
        }
        ChainFormsOperationParams::EncodeUnsignedIntentTranscript(_) => {
            ChainFormsOperationKind::EncodeUnsignedIntentTranscript
        }
        ChainFormsOperationParams::AssembleSignedIntent(_) => {
            ChainFormsOperationKind::AssembleSignedIntent
        }
        ChainFormsOperationParams::ExtractSignedIntentTranscript(_) => {
            ChainFormsOperationKind::ExtractSignedIntentTranscript
        }
    }
}

pub(super) fn extract_single_use_from_input(
    input: ChainFormsInput,
) -> Vec<ChainFormsSingleUseInput> {
    match input {
        ChainFormsInput::DerivePrincipal(_)
        | ChainFormsInput::EncodeStatementTranscript(_)
        | ChainFormsInput::AssembleSignedIntent(_) => Vec::new(),
        ChainFormsInput::EncodeUnsignedIntentTranscript(boxed) => {
            let attachments = boxed.single_use_attachments;
            let mut recovered = Vec::new();
            match attachments.deployment_allocation {
                IntentDeploymentAllocationAttachment::Absent => (),
                IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
                    recovered.push(ChainFormsSingleUseInput::BoundaryWrapper(wrapper));
                }
            }
            match attachments.claim_voucher {
                IntentClaimVoucherAttachment::Absent => (),
                IntentClaimVoucherAttachment::ClaimVoucher(voucher) => {
                    recovered.push(ChainFormsSingleUseInput::ClaimVoucher(voucher));
                }
            }
            recovered
        }
        ChainFormsInput::ExtractSignedIntentTranscript(extract) => {
            vec![ChainFormsSingleUseInput::SignedIntent(
                extract.signed_intent,
            )]
        }
    }
}

pub(super) fn extract_single_use_from_envelope(
    envelope: ChainFormsInvocationEnvelope,
) -> Vec<ChainFormsSingleUseInput> {
    match envelope {
        ChainFormsInvocationEnvelope::ResumeByKey => Vec::new(),
        ChainFormsInvocationEnvelope::Fresh(input) => extract_single_use_from_input(input),
    }
}

fn build_receipt_refusal_error(
    identifier: ChainFormsIdentifier,
    operation: ChainFormsOperationKind,
    stage_key: StageIdempotencyKey,
    expected_slot: ChainFormsInputSlot,
    unconsumed_inputs: Vec<ChainFormsSingleUseInput>,
) -> ChainFormsError {
    ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(identifier),
            operation,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification: ChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            cause: ChainFormsPreEffectCause::ReceiptFormRefusal { expected_slot },
            unconsumed_inputs,
        },
    })
}

fn record_call_outcome(started_at: Instant, result: &ChainFormsPortReturn) {
    let duration_us = u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
    match result {
        Ok(output) => {
            let output_form = match output {
                ChainFormsOutput::DerivePrincipal(o) => o.identity_form.name(),
                ChainFormsOutput::EncodeStatementTranscript(o) => o.transcript_form.name(),
                ChainFormsOutput::EncodeUnsignedIntentTranscript(o) => {
                    o.intent_transcript_form.name()
                }
                ChainFormsOutput::AssembleSignedIntent(o) => o.signed_intent_form.name(),
                ChainFormsOutput::ExtractSignedIntentTranscript(o) => {
                    o.intent_transcript_form.name()
                }
            };
            tracing::info!(duration_us, output_form, "chain_forms_call_succeeded");
        }
        Err(err) => {
            let disposition = err.disposition().name();
            match err.refusal_detail() {
                Some(detail) => {
                    tracing::warn!(
                        duration_us,
                        disposition,
                        refusal_detail = %detail,
                        "chain_forms_call_refused"
                    );
                }
                None => {
                    tracing::warn!(
                        duration_us,
                        disposition,
                        refusal_detail = "member_source",
                        "chain_forms_call_member_failed"
                    );
                }
            }
        }
    }
}

/// Primary `chain-forms-port` family call entrypoint enforcing member selection, stateless `ResumeByKey` refusal, borrow-only pre-decode slot-form verification, and pre-decode [`accept_chain_forms`] acceptance before synchronous `dyn IChainFormsPort` dispatch (`CR-09`, `LC-13`).
pub fn call_chain_forms(
    deps: &ChainFormsCallDeps,
    params: ChainFormsCallParams,
    payload: ChainFormsCallPayload,
) -> ChainFormsPortReturn {
    let operation = operation_kind_for_params(&params.operation_params);
    let stage_key = payload.idempotency_key;
    let span = tracing::info_span!(
        "call_chain_forms",
        run_key = ?stage_key.correlation_id(),
        stage_identifier = ?stage_key.stage_identity_digest(),
        member_identifier = params.identifier.name(),
        operation = operation.name(),
    );
    let _entered = span.enter();
    let started_at = Instant::now();

    let result = dispatch_chain_forms_inner(deps, params, stage_key, payload.envelope, operation);
    record_call_outcome(started_at, &result);
    result
}

fn dispatch_chain_forms_inner(
    deps: &ChainFormsCallDeps,
    params: ChainFormsCallParams,
    stage_key: StageIdempotencyKey,
    envelope: ChainFormsInvocationEnvelope,
    operation: ChainFormsOperationKind,
) -> ChainFormsPortReturn {
    let Some(member) = deps.members.get(&params.identifier) else {
        let unconsumed_inputs = extract_single_use_from_envelope(envelope);
        return Err(ChainFormsError::new(ChainFormsErrorParams {
            context: ChainFormsErrorContext {
                member: ChainFormsMemberContext::Unbound,
                operation,
                stage_key: ChainFormsStageKeyContext::Bound(stage_key),
            },
            classification: ChainFormsFailureClassification::PreEffectRecovered {
                disposition: ChainFormsPreEffectDisposition::PreEffectFailure,
                cause: ChainFormsPreEffectCause::UnselectedIdentifier {
                    identifier: params.identifier,
                },
                unconsumed_inputs,
            },
        }));
    };

    let input = match envelope {
        ChainFormsInvocationEnvelope::ResumeByKey => {
            return Err(ChainFormsError::new(ChainFormsErrorParams {
                context: ChainFormsErrorContext {
                    member: ChainFormsMemberContext::Selected(params.identifier),
                    operation,
                    stage_key: ChainFormsStageKeyContext::Bound(stage_key),
                },
                classification: ChainFormsFailureClassification::WithoutInputRecovery {
                    disposition: crate::error::ChainFormsDisposition::PreEffectFailure,
                    cause: ChainFormsErrorCause::RefusalDetail(
                        ChainFormsRefusalDetail::KeyPayloadMismatch,
                    ),
                },
            }));
        }
        ChainFormsInvocationEnvelope::Fresh(input) => input,
    };

    let request = match inspect_pre_decode_slots(&params.operation_params, &input) {
        PreDecodeInspectionOutcome::Matched(req) => req,
        PreDecodeInspectionOutcome::MismatchedSlot(expected_slot) => {
            return Err(build_receipt_refusal_error(
                params.identifier,
                operation,
                stage_key,
                expected_slot,
                extract_single_use_from_input(input),
            ));
        }
    };

    let computed = match accept_chain_forms(
        &ChainFormsAcceptanceDeps,
        ChainFormsAcceptanceParams {
            declaration: ChainFormsDeclaration::for_identifier(params.identifier),
            plan_params: request.plan_params,
        },
        ChainFormsAcceptancePayload {
            input_forms: request.input_forms,
            single_use_inspection: request.single_use_inspection,
        },
    ) {
        Ok(computed) => computed,
        Err(refusal) => {
            let expected_slot =
                map_composition_refusal_to_input_slot(&refusal, params.identifier, operation);
            return Err(build_receipt_refusal_error(
                params.identifier,
                operation,
                stage_key,
                expected_slot,
                extract_single_use_from_input(input),
            ));
        }
    };

    if let Some(expected_slot) =
        verify_computed_output_forms(params.identifier, &params.operation_params, computed)
    {
        return Err(build_receipt_refusal_error(
            params.identifier,
            operation,
            stage_key,
            expected_slot,
            extract_single_use_from_input(input),
        ));
    }

    match (params.operation_params, input) {
        (
            ChainFormsOperationParams::DerivePrincipal(op_params),
            ChainFormsInput::DerivePrincipal(op_input),
        ) => member
            .derive_principal(
                op_params,
                DerivePrincipalPayload {
                    idempotency_key: stage_key,
                    envelope: DerivePrincipalInvocationEnvelope::Fresh(op_input),
                },
            )
            .map(ChainFormsOutput::DerivePrincipal),
        (
            ChainFormsOperationParams::EncodeStatementTranscript(op_params),
            ChainFormsInput::EncodeStatementTranscript(op_input),
        ) => member
            .encode_statement_transcript(
                op_params,
                EncodeStatementTranscriptPayload {
                    idempotency_key: stage_key,
                    envelope: EncodeStatementTranscriptInvocationEnvelope::Fresh(op_input),
                },
            )
            .map(ChainFormsOutput::EncodeStatementTranscript),
        (
            ChainFormsOperationParams::EncodeUnsignedIntentTranscript(op_params),
            ChainFormsInput::EncodeUnsignedIntentTranscript(op_input),
        ) => member
            .encode_unsigned_intent_transcript(
                op_params,
                EncodeUnsignedIntentTranscriptPayload {
                    idempotency_key: stage_key,
                    envelope: EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(op_input),
                },
            )
            .map(ChainFormsOutput::EncodeUnsignedIntentTranscript),
        (
            ChainFormsOperationParams::AssembleSignedIntent(op_params),
            ChainFormsInput::AssembleSignedIntent(op_input),
        ) => member
            .assemble_signed_intent(
                op_params,
                AssembleSignedIntentPayload {
                    idempotency_key: stage_key,
                    envelope: AssembleSignedIntentInvocationEnvelope::Fresh(op_input),
                },
            )
            .map(ChainFormsOutput::AssembleSignedIntent),
        (
            ChainFormsOperationParams::ExtractSignedIntentTranscript(op_params),
            ChainFormsInput::ExtractSignedIntentTranscript(op_input),
        ) => member
            .extract_signed_intent_transcript(
                op_params,
                ExtractSignedIntentTranscriptPayload {
                    idempotency_key: stage_key,
                    envelope: ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(op_input),
                },
            )
            .map(ChainFormsOutput::ExtractSignedIntentTranscript),
        (
            ChainFormsOperationParams::DerivePrincipal(_)
            | ChainFormsOperationParams::EncodeStatementTranscript(_)
            | ChainFormsOperationParams::EncodeUnsignedIntentTranscript(_)
            | ChainFormsOperationParams::AssembleSignedIntent(_)
            | ChainFormsOperationParams::ExtractSignedIntentTranscript(_),
            other_input @ (ChainFormsInput::DerivePrincipal(_)
            | ChainFormsInput::EncodeStatementTranscript(_)
            | ChainFormsInput::EncodeUnsignedIntentTranscript(_)
            | ChainFormsInput::AssembleSignedIntent(_)
            | ChainFormsInput::ExtractSignedIntentTranscript(_)),
        ) => Err(build_receipt_refusal_error(
            params.identifier,
            operation,
            stage_key,
            ChainFormsInputSlot::CompatibilitySuite,
            extract_single_use_from_input(other_input),
        )),
    }
}
