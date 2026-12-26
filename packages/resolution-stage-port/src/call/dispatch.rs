//! Pre-dispatch conformance, `SI-20` cache-only isolation, `ResumeByKey` fencing/short-circuiting, and post-call output verification helpers for [`super::call_resolution_stage`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenComparison, ObservedSettlementFactKind,
};

use crate::acceptance::{
    ResolutionStageAcceptanceParams, ResolutionStageCompositionRefusal,
    admit_resolution_stage_composition,
};
use crate::declaration::{
    ResolutionCrossSlotRelation, ResolutionOperatingMode, ResolutionStageCallParams,
    ResolutionStageInputForm, ResolutionStageInvocationEnvelope, ResolutionStageMemberDeclaration,
    ResolutionStageOperationKind, ResolutionStagePayload, ResolutionStageUnconsumedSingleUseInputs,
};
use crate::error::{
    DefaultHedgedOnlyOperation, ResolutionFailedCapability, ResolutionRecoveryAction,
    ResolutionStageDisposition, ResolutionStageError, ResolutionStageRefusalDetail,
    ResolutionStageRefusalErrorParams,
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

fn build_refusal_with_fallback(params: ResolutionStageRefusalErrorParams) -> ResolutionStageError {
    let disposition = params.disposition;
    let operating_mode = params.operating_mode;
    let operation_kind = params.operation_kind;
    let failed_capability = params.failed_capability;
    let recovery_action = params.recovery_action;
    let fallback_detail = params.detail.clone();
    match ResolutionStageError::try_from_refusal(params) {
        Ok(error) => error,
        Err(_) => {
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
) -> ResolutionStageCallFuture<'a> {
    Box::pin(async move {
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
                    let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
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
                    return Err(error);
                }
            }
        }

        let declaration = ResolutionStageMemberDeclaration::for_member(member_id);
        let computed_output_form =
            match admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
                declaration: &declaration,
                plan_parameters: &params.port_params.plan_parameters,
                input_form: params.port_params.accepted_input_form,
            }) {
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
                    let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_operation_kind,
                        failed_capability: ResolutionFailedCapability::ReceiptValidation,
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                            expected_slot: params.port_params.accepted_input_form.input_slot(),
                        },
                        unconsumed_single_use_inputs:
                            ResolutionStageUnconsumedSingleUseInputs::empty(),
                    });
                    return Err(error);
                };

                let fencing_current = match payload.execution_context.fencing_token() {
                    Some(token) => match token.compare_to_grant(resume.expected_fencing_token) {
                        FencingTokenComparison::Current => true,
                        FencingTokenComparison::Superseded
                        | FencingTokenComparison::AheadOfGrant => false,
                    },
                    None => false,
                };
                if !fencing_current {
                    let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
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
                    let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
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
                    Ok(output)
                } else {
                    let error = build_refusal_with_fallback(ResolutionStageRefusalErrorParams {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_operation_kind,
                        failed_capability: ResolutionFailedCapability::ReceiptValidation,
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                            expected_slot: expected_output_form.inherited_input_slot(),
                        },
                        unconsumed_single_use_inputs:
                            ResolutionStageUnconsumedSingleUseInputs::empty(),
                    });
                    Err(error)
                }
            }
            Err(member_error) => Err(member_error),
        }
    })
}
