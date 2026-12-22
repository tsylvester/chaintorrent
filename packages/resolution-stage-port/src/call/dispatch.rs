//! Pre-dispatch conformance, `SI-20` cache-only isolation, `ResumeByKey` fencing/short-circuiting, and post-call output verification helpers for [`super::call_resolution_stage`].

use std::time::Instant;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenComparison, ObservedSettlementFactKind,
};

use tracing::Instrument as _;

use crate::acceptance::{
    ResolutionStageAcceptanceParams, ResolutionStageCompositionRefusal,
    admit_resolution_stage_composition,
};
use crate::declaration::{
    MAX_GRANT_REQUEST_BATCH_SIZE, ResolutionCrossSlotRelation, ResolutionOperatingMode,
    ResolutionStageCallParams, ResolutionStageInputForm, ResolutionStageInvocationEnvelope,
    ResolutionStageMemberDeclaration, ResolutionStageOperationKind, ResolutionStagePayload,
    ResolutionStageUnconsumedSingleUseInputs,
};
use crate::error::{
    DefaultHedgedOnlyOperation, ResolutionFailedCapability, ResolutionRecoveryAction,
    ResolutionStageDisposition, ResolutionStageError, ResolutionStageErrorValidationError,
    ResolutionStageRefusalDetail, ResolutionStageRefusalErrorParams,
};
use crate::port::ResolutionStageCallFuture;

use super::interface::ResolutionStageCallDeps;

fn extract_unconsumed_single_use_inputs(
    envelope: ResolutionStageInvocationEnvelope,
) -> ResolutionStageUnconsumedSingleUseInputs {
    match envelope {
        ResolutionStageInvocationEnvelope::Fresh(fresh_input) => {
            fresh_input.into_unconsumed_single_use_inputs()
        }
        ResolutionStageInvocationEnvelope::ResumeByKey(_) => {
            ResolutionStageUnconsumedSingleUseInputs::empty()
        }
    }
}

const fn envelope_operation_and_form(
    envelope: &ResolutionStageInvocationEnvelope,
) -> (ResolutionStageOperationKind, ResolutionStageInputForm) {
    match envelope {
        ResolutionStageInvocationEnvelope::Fresh(fresh_input) => {
            (fresh_input.operation_kind(), fresh_input.input_form())
        }
        ResolutionStageInvocationEnvelope::ResumeByKey(resume) => {
            (resume.operation_kind, resume.input_form)
        }
    }
}

const fn is_single_use_count_exceeded(reason: &ResolutionStageErrorValidationError) -> bool {
    match reason {
        ResolutionStageErrorValidationError::SingleUseInputCountExceedsMaximum { .. } => true,
        ResolutionStageErrorValidationError::UnknownIdentifierName { .. }
        | ResolutionStageErrorValidationError::UnknownWireCode { .. }
        | ResolutionStageErrorValidationError::NonCiphertextSourceStage { .. }
        | ResolutionStageErrorValidationError::OperationAdmittedInCacheOnly { .. }
        | ResolutionStageErrorValidationError::EligibleGrantAssetNotRefused
        | ResolutionStageErrorValidationError::ReadyProbeStatusNotAFailure
        | ResolutionStageErrorValidationError::HedgeDelayOutOfBounds { .. }
        | ResolutionStageErrorValidationError::GrantWaitBudgetOutOfBounds { .. }
        | ResolutionStageErrorValidationError::InvalidSourceExhaustionState { .. }
        | ResolutionStageErrorValidationError::CompetingRootsCountOutOfBounds { .. }
        | ResolutionStageErrorValidationError::DuplicateCompetingRoot
        | ResolutionStageErrorValidationError::IdenticalParameterSetsNotAMismatch
        | ResolutionStageErrorValidationError::IncompatibleDispositionForRefusalDetail { .. }
        | ResolutionStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
            ..
        } => false,
    }
}

fn build_refusal_with_fallback(params: ResolutionStageRefusalErrorParams) -> ResolutionStageError {
    let disposition = params.disposition;
    let operating_mode = params.operating_mode;
    let operation_kind = params.operation_kind;
    let failed_capability = params.failed_capability;
    let recovery_action = params.recovery_action;
    let fallback_detail = params.detail.clone();
    match ResolutionStageError::try_from_refusal(params) {
        Ok(error) => error,
        Err(build_error) => {
            if is_single_use_count_exceeded(build_error.reason()) {
                tracing::warn!(
                    setting = "declaration.max_grant_request_batch_size",
                    signed_intent_count = build_error.unconsumed_signed_intent_count(),
                    extra_single_use_count = build_error.unconsumed_extra_single_use_count(),
                    max_count = usize::from(MAX_GRANT_REQUEST_BATCH_SIZE),
                    "pre-dispatch single-use input count exceeded maximum; falling back to empty recovery carrier"
                );
            }
            match ResolutionStageError::try_from_refusal(ResolutionStageRefusalErrorParams {
                disposition,
                operating_mode,
                operation_kind,
                failed_capability,
                recovery_action,
                detail: fallback_detail,
                unconsumed_single_use_inputs: ResolutionStageUnconsumedSingleUseInputs::empty(),
            }) {
                Ok(error) => error,
                Err(_) => unreachable!(
                    "admitted refusal detail with empty single-use inputs satisfies ResolutionStageError::try_from_refusal"
                ),
            }
        }
    }
}

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2_usize));
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0F);
        encoded.push(char::from(LOWER_HEX_DIGITS[high]));
        encoded.push(char::from(LOWER_HEX_DIGITS[low]));
    }
    encoded
}

fn elapsed_duration_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

pub(super) fn make_call_span(
    params: &ResolutionStageCallParams,
    payload: &ResolutionStagePayload,
) -> tracing::Span {
    let operating_mode = params.port_params.plan_parameters.operating_mode();
    let plan_operation_kind = params.port_params.plan_parameters.operation_kind();
    let member_id = params.member_id;
    let idempotency_key = payload.execution_context.idempotency_key();
    let run_key_correlation_id = encode_lower_hex(idempotency_key.correlation_id());
    let stage_identity_digest = encode_lower_hex(idempotency_key.stage_identity_digest());
    tracing::info_span!(
        "resolution_stage_call",
        run_key_scope = idempotency_key.scope_kind().name(),
        run_key_correlation_id = %run_key_correlation_id,
        run_key_issued_at_unix_millis = idempotency_key.issued_at_unix_millis(),
        stage_identity_digest = %stage_identity_digest,
        stage_operating_mode = operating_mode.name(),
        stage_operation_kind = plan_operation_kind.name(),
        member_id = member_id.name(),
    )
}

fn emit_error_event(error: &ResolutionStageError, started_at: Instant) {
    let duration_micros = elapsed_duration_micros(started_at);
    let refusal_detail_kind = error
        .refusal_detail()
        .map(|detail| detail.kind().name())
        .unwrap_or("member_source");
    tracing::warn!(
        duration_micros,
        outcome = "err",
        disposition = error.disposition().name(),
        failed_capability = error.failed_capability().name(),
        recovery_action = error.recovery_action().name(),
        refusal_detail_kind,
        has_member_source = error.has_member_source(),
        "resolution_stage_call returned error"
    );
}

const fn capability_for_cross_slot_relation(
    relation: ResolutionCrossSlotRelation,
) -> ResolutionFailedCapability {
    match relation {
        ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic => {
            ResolutionFailedCapability::CacheOnlyIsolation
        }
        ResolutionCrossSlotRelation::StrictFiveStageSourceOrder
        | ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot
        | ResolutionCrossSlotRelation::CiphertextRequiresAuthenticatedDecryption
        | ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment
        | ResolutionCrossSlotRelation::OpenGrantRequestConfersZeroAuthorization
        | ResolutionCrossSlotRelation::PrincipalAndSignedIntentFormMatch
        | ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment
        | ResolutionCrossSlotRelation::ActiveEndToEndHealthProbeRequired
        | ResolutionCrossSlotRelation::CompensableFinalityWhenRefusalFollowsEffect => {
            ResolutionFailedCapability::ReceiptValidation
        }
    }
}

pub(super) fn execute_call_resolution_stage<'a>(
    deps: &'a ResolutionStageCallDeps,
    params: ResolutionStageCallParams,
    payload: ResolutionStagePayload,
    span: tracing::Span,
) -> ResolutionStageCallFuture<'a> {
    let started_at = Instant::now();
    Box::pin(
        async move {
            let operating_mode = params.port_params.plan_parameters.operating_mode();
            let plan_operation_kind = params.port_params.plan_parameters.operation_kind();
            let member_id = params.member_id;

            let Some(member) = deps.members.get(&member_id) else {
                let unconsumed = extract_unconsumed_single_use_inputs(payload.envelope);
                let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                    disposition: ResolutionStageDisposition::ValueRefusal,
                    operating_mode,
                    operation_kind: plan_operation_kind,
                    failed_capability: ResolutionFailedCapability::FamilyDispatch,
                    recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                    detail: ResolutionStageRefusalDetail::UnselectedIdentifier {
                        identifier: member_id,
                    },
                    unconsumed_single_use_inputs: unconsumed,
                });
                emit_error_event(&error, started_at);
                return Err(error);
            };

            let (envelope_operation_kind, envelope_input_form) =
                envelope_operation_and_form(&payload.envelope);

            if operating_mode == ResolutionOperatingMode::CacheOnly {
                let candidate_operations = [
                    params.port_params.accepted_input_form.operation_kind(),
                    payload.execution_context.operation_kind(),
                    envelope_operation_kind,
                    envelope_input_form.operation_kind(),
                ];
                for candidate in candidate_operations {
                    if let Ok(forbidden_operation) =
                        DefaultHedgedOnlyOperation::try_from_operation_kind(candidate)
                    {
                        let unconsumed = extract_unconsumed_single_use_inputs(payload.envelope);
                        let error =
                            build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                                disposition: ResolutionStageDisposition::ValueRefusal,
                                operating_mode,
                                operation_kind: plan_operation_kind,
                                failed_capability: ResolutionFailedCapability::CacheOnlyIsolation,
                                recovery_action:
                                    ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
                                detail: ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                                    forbidden_operation,
                                },
                                unconsumed_single_use_inputs: unconsumed,
                            });
                        emit_error_event(&error, started_at);
                        return Err(error);
                    }
                }
            }

            let declaration = ResolutionStageMemberDeclaration::for_member(member_id);
            let computed_output_form = match admit_resolution_stage_composition(
                ResolutionStageAcceptanceParams {
                    declaration: &declaration,
                    plan_parameters: &params.port_params.plan_parameters,
                    input_form: params.port_params.accepted_input_form,
                },
            ) {
                Ok(output_form) => output_form,
                Err(ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                    relation,
                    input_slot: _,
                }) => {
                    let unconsumed = extract_unconsumed_single_use_inputs(payload.envelope);
                    let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_operation_kind,
                        failed_capability: capability_for_cross_slot_relation(relation),
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::CrossSlotRelationViolation {
                            relation,
                        },
                        unconsumed_single_use_inputs: unconsumed,
                    });
                    emit_error_event(&error, started_at);
                    return Err(error);
                }
                Err(
                    ResolutionStageCompositionRefusal::UnsupportedOperatingMode { .. }
                    | ResolutionStageCompositionRefusal::UnsupportedOperationKind { .. }
                    | ResolutionStageCompositionRefusal::InputFormOperationMismatch { .. }
                    | ResolutionStageCompositionRefusal::InputFormOperatingModeMismatch { .. }
                    | ResolutionStageCompositionRefusal::UnacceptedInputForm { .. }
                    | ResolutionStageCompositionRefusal::MissingRequiredInnerFamilySlot { .. }
                    | ResolutionStageCompositionRefusal::MissingRequiredCrossSlotRelation { .. }
                    | ResolutionStageCompositionRefusal::ConsentRequiredForOperation { .. }
                    | ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible {
                        ..
                    }
                    | ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch { .. }
                    | ResolutionStageCompositionRefusal::GrantBatchNamespaceMismatch { .. }
                    | ResolutionStageCompositionRefusal::UnsupportedFinalityMode { .. }
                    | ResolutionStageCompositionRefusal::InputFormFinalityModeMismatch { .. }
                    | ResolutionStageCompositionRefusal::IrreversibleEffectDeclarationMismatch {
                        ..
                    }
                    | ResolutionStageCompositionRefusal::IncompatibleCrashRepetitionPolicy { .. }
                    | ResolutionStageCompositionRefusal::CompensableFinalityRequiredAfterEffect {
                        ..
                    }
                    | ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm { .. },
                ) => {
                    let unconsumed = extract_unconsumed_single_use_inputs(payload.envelope);
                    let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_operation_kind,
                        failed_capability: ResolutionFailedCapability::ReceiptValidation,
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                            expected_slot: params.port_params.accepted_input_form.input_slot(),
                        },
                        unconsumed_single_use_inputs: unconsumed,
                    });
                    emit_error_event(&error, started_at);
                    return Err(error);
                }
            };

            if computed_output_form != params.port_params.expected_output_form
                || payload.execution_context.operation_kind() != plan_operation_kind
                || envelope_operation_kind != plan_operation_kind
                || envelope_input_form != params.port_params.accepted_input_form
            {
                let unconsumed = extract_unconsumed_single_use_inputs(payload.envelope);
                let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                    disposition: ResolutionStageDisposition::ValueRefusal,
                    operating_mode,
                    operation_kind: plan_operation_kind,
                    failed_capability: ResolutionFailedCapability::ReceiptValidation,
                    recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                    detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                        expected_slot: params.port_params.accepted_input_form.input_slot(),
                    },
                    unconsumed_single_use_inputs: unconsumed,
                });
                emit_error_event(&error, started_at);
                return Err(error);
            }

            let dispatch_payload = match payload.envelope {
                ResolutionStageInvocationEnvelope::Fresh(fresh) => ResolutionStagePayload {
                    execution_context: payload.execution_context,
                    envelope: ResolutionStageInvocationEnvelope::Fresh(fresh),
                },
                ResolutionStageInvocationEnvelope::ResumeByKey(resume) => {
                    let reconcilable_capability = match plan_operation_kind {
                        ResolutionStageOperationKind::EnqueueGrantRequestBatch => {
                            Some(ResolutionFailedCapability::GrantRequestBatching)
                        }
                        ResolutionStageOperationKind::PrefetchSetMatch => {
                            Some(ResolutionFailedCapability::SetMatchPrefetch)
                        }
                        ResolutionStageOperationKind::ResolvePackage
                        | ResolutionStageOperationKind::SynthesizeOutagePackument
                        | ResolutionStageOperationKind::EvaluateIndependenceHealth => None,
                    };
                    let Some(reconcilable_capability) = reconcilable_capability else {
                        let _ = plan_operation_kind.requires_reconciliation_on_lease_lapse();
                        let error =
                            build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                                disposition: ResolutionStageDisposition::ValueRefusal,
                                operating_mode,
                                operation_kind: plan_operation_kind,
                                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                                recovery_action:
                                    ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                                detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                                    expected_slot: params
                                        .port_params
                                        .accepted_input_form
                                        .input_slot(),
                                },
                                unconsumed_single_use_inputs:
                                    ResolutionStageUnconsumedSingleUseInputs::empty(),
                            });
                        emit_error_event(&error, started_at);
                        return Err(error);
                    };

                    let fencing_current = match payload.execution_context.fencing_token() {
                        Some(token) => {
                            match token.compare_to_grant(resume.expected_fencing_token) {
                                FencingTokenComparison::Current => true,
                                FencingTokenComparison::Superseded
                                | FencingTokenComparison::AheadOfGrant => false,
                            }
                        }
                        None => false,
                    };
                    if !fencing_current {
                        tracing::warn!(
                            setting = "execution_context.fencing_token",
                            expected_fencing_token = resume.expected_fencing_token.sequence(),
                            "resume_by_key fencing token conflicted with expected grant"
                        );
                        let error =
                            build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                                disposition: ResolutionStageDisposition::ValueRefusal,
                                operating_mode,
                                operation_kind: plan_operation_kind,
                                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                                recovery_action:
                                    ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                                detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
                                unconsumed_single_use_inputs:
                                    ResolutionStageUnconsumedSingleUseInputs::empty(),
                            });
                        emit_error_event(&error, started_at);
                        return Err(error);
                    }

                    if let Some(outcome) = resume.recorded_settlement {
                        let disposition = match outcome.observation().fact_kind() {
                            ObservedSettlementFactKind::NoEffectObserved => {
                                ResolutionStageDisposition::ValueRefusal
                            }
                            ObservedSettlementFactKind::CounterpartyStateOccupied
                            | ObservedSettlementFactKind::DeadlineElapsedUnfulfilled
                            | ObservedSettlementFactKind::RevertedOnServiceState => {
                                ResolutionStageDisposition::SettledPostEffectFailure
                            }
                        };
                        let error =
                            build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                                disposition,
                                operating_mode,
                                operation_kind: plan_operation_kind,
                                failed_capability: reconcilable_capability,
                                recovery_action:
                                    ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                                detail: ResolutionStageRefusalDetail::ReplayedFailure { outcome },
                                unconsumed_single_use_inputs:
                                    ResolutionStageUnconsumedSingleUseInputs::empty(),
                            });
                        emit_error_event(&error, started_at);
                        return Err(error);
                    }

                    ResolutionStagePayload {
                        execution_context: payload.execution_context,
                        envelope: ResolutionStageInvocationEnvelope::ResumeByKey(resume),
                    }
                }
            };

            let expected_output_form = params.port_params.expected_output_form;
            match member.invoke(params.port_params, dispatch_payload).await {
                Ok(output) => {
                    if output.output_form() == expected_output_form {
                        let duration_micros = elapsed_duration_micros(started_at);
                        tracing::info!(
                            duration_micros,
                            outcome = "ok",
                            output_operation = output.operation_kind().name(),
                            "resolution_stage_call succeeded"
                        );
                        Ok(output)
                    } else {
                        let error =
                            build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                                disposition: ResolutionStageDisposition::ValueRefusal,
                                operating_mode,
                                operation_kind: plan_operation_kind,
                                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                                recovery_action:
                                    ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                                detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                                    expected_slot: expected_output_form.inherited_input_slot(),
                                },
                                unconsumed_single_use_inputs:
                                    ResolutionStageUnconsumedSingleUseInputs::empty(),
                            });
                        emit_error_event(&error, started_at);
                        Err(error)
                    }
                }
                Err(member_error) => {
                    emit_error_event(&member_error, started_at);
                    Err(member_error)
                }
            }
        }
        .instrument(span),
    )
}
