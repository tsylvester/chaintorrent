//! Test-only conformant `IResolutionStagePort` fixture and future polling helpers shared across [`super`] unit test modules.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenComparison, ObservedSettlementFactKind,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::acceptance::{
    ResolutionStageAcceptanceParams, ResolutionStageCompositionRefusal,
    admit_resolution_stage_composition,
};
use crate::declaration::{
    MAX_GRANT_REQUEST_BATCH_SIZE, ResolutionCrossSlotRelation, ResolutionOperatingMode,
    ResolutionStageCallParams, ResolutionStageCallParamsOverrides, ResolutionStageFinalityMode,
    ResolutionStageFreshInput, ResolutionStageIdentifier, ResolutionStageInputForm,
    ResolutionStageInputSlot, ResolutionStageInvocationEnvelope, ResolutionStageMemberDeclaration,
    ResolutionStageOperationKind, ResolutionStageOutputForm, ResolutionStagePayload,
    ResolutionStagePlanParametersConstructorParamsOverrides, ResolutionStagePortParams,
    ResolutionStagePortParamsOverrides, ResolutionStageUnconsumedSignedIntentsParams,
    ResolutionStageUnconsumedSingleUseInputs, build_resolution_stage_call_params,
    build_resolution_stage_plan_parameters, build_resolution_stage_port_params,
};
use crate::error::{
    DefaultHedgedOnlyOperation, ResolutionFailedCapability, ResolutionRecoveryAction,
    ResolutionStageDisposition, ResolutionStageError, ResolutionStageRefusalDetail,
    ResolutionStageRefusalErrorParamsOverrides, build_resolution_stage_refusal_error,
};
use crate::port::{IResolutionStagePort, ResolutionStageCallFuture, ResolutionStageCallReturn};

use super::interface::{ResolutionStageContractFuture, ResolutionStageContractReturn};
use super::mock::build_output_for_form;

pub(super) fn poll_call_ready(
    mut future: ResolutionStageCallFuture<'_>,
) -> Option<ResolutionStageCallReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => Some(outcome),
        Poll::Pending => None,
    }
}

pub(super) fn poll_contract_ready(
    mut future: ResolutionStageContractFuture<'_>,
) -> Option<ResolutionStageContractReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(outcome) => Some(outcome),
        Poll::Pending => None,
    }
}

pub(super) struct CountingConformantPort {
    pub(super) invocations: AtomicUsize,
}

impl CountingConformantPort {
    pub(super) const fn new() -> Self {
        Self {
            invocations: AtomicUsize::new(0),
        }
    }
}

fn port_extract_unconsumed(
    envelope: ResolutionStageInvocationEnvelope,
) -> ResolutionStageUnconsumedSingleUseInputs {
    match envelope {
        ResolutionStageInvocationEnvelope::Fresh(fresh) => {
            fresh.into_unconsumed_single_use_inputs()
        }
        ResolutionStageInvocationEnvelope::ResumeByKey(_) => {
            ResolutionStageUnconsumedSingleUseInputs::empty()
        }
    }
}

struct PortRefusalSpec {
    disposition: ResolutionStageDisposition,
    operating_mode: ResolutionOperatingMode,
    operation_kind: ResolutionStageOperationKind,
    failed_capability: ResolutionFailedCapability,
    recovery_action: ResolutionRecoveryAction,
    detail: ResolutionStageRefusalDetail,
    unconsumed: ResolutionStageUnconsumedSingleUseInputs,
}

fn port_build_refusal(spec: PortRefusalSpec) -> ResolutionStageError {
    build_resolution_stage_refusal_error(ResolutionStageRefusalErrorParamsOverrides {
        disposition: Some(spec.disposition),
        operating_mode: Some(spec.operating_mode),
        operation_kind: Some(spec.operation_kind),
        failed_capability: Some(spec.failed_capability),
        recovery_action: Some(spec.recovery_action),
        detail: Some(spec.detail),
        unconsumed_single_use_inputs: Some(spec.unconsumed),
    })
}

impl IResolutionStagePort for CountingConformantPort {
    fn invoke<'a>(
        &'a self,
        params: ResolutionStagePortParams,
        payload: ResolutionStagePayload,
    ) -> ResolutionStageCallFuture<'a> {
        let _ = self.invocations.fetch_add(1, Ordering::SeqCst);
        let operating_mode = params.plan_parameters.operating_mode();
        let plan_op = params.plan_parameters.operation_kind();
        let (env_op, env_form) = match &payload.envelope {
            ResolutionStageInvocationEnvelope::Fresh(fresh) => {
                (fresh.operation_kind(), fresh.input_form())
            }
            ResolutionStageInvocationEnvelope::ResumeByKey(resume) => {
                (resume.operation_kind, resume.input_form)
            }
        };
        if operating_mode == ResolutionOperatingMode::CacheOnly {
            for candidate in [
                params.accepted_input_form.operation_kind(),
                payload.execution_context.operation_kind(),
                env_op,
                env_form.operation_kind(),
            ] {
                if let Ok(forbidden_operation) =
                    DefaultHedgedOnlyOperation::try_from_operation_kind(candidate)
                {
                    let unconsumed = port_extract_unconsumed(payload.envelope);
                    let err = port_build_refusal(PortRefusalSpec {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_op,
                        failed_capability: ResolutionFailedCapability::CacheOnlyIsolation,
                        recovery_action:
                            ResolutionRecoveryAction::RestoreEndpointHealthOrSwitchMode,
                        detail: ResolutionStageRefusalDetail::CacheOnlyModeViolation {
                            forbidden_operation,
                        },
                        unconsumed,
                    });
                    return Box::pin(async move { Err(err) });
                }
            }
        }
        let declaration = ResolutionStageMemberDeclaration::for_member(
            ResolutionStageIdentifier::HedgedResolution,
        );
        match admit_resolution_stage_composition(ResolutionStageAcceptanceParams {
            declaration: &declaration,
            plan_parameters: &params.plan_parameters,
            input_form: params.accepted_input_form,
        }) {
            Ok(computed) if computed == params.expected_output_form => {}
            Ok(_) => {
                let unconsumed = port_extract_unconsumed(payload.envelope);
                let err = port_build_refusal(PortRefusalSpec {
                    disposition: ResolutionStageDisposition::ValueRefusal,
                    operating_mode,
                    operation_kind: plan_op,
                    failed_capability: ResolutionFailedCapability::ReceiptValidation,
                    recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                    detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                        expected_slot: params.accepted_input_form.input_slot(),
                    },
                    unconsumed,
                });
                return Box::pin(async move { Err(err) });
            }
            Err(ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                relation, ..
            }) => {
                let failed_capability = match relation {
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
                };
                let unconsumed = port_extract_unconsumed(payload.envelope);
                let err = port_build_refusal(PortRefusalSpec {
                    disposition: ResolutionStageDisposition::ValueRefusal,
                    operating_mode,
                    operation_kind: plan_op,
                    failed_capability,
                    recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                    detail: ResolutionStageRefusalDetail::CrossSlotRelationViolation { relation },
                    unconsumed,
                });
                return Box::pin(async move { Err(err) });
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
                | ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible { .. }
                | ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch { .. }
                | ResolutionStageCompositionRefusal::GrantBatchNamespaceMismatch { .. }
                | ResolutionStageCompositionRefusal::UnsupportedFinalityMode { .. }
                | ResolutionStageCompositionRefusal::InputFormFinalityModeMismatch { .. }
                | ResolutionStageCompositionRefusal::IrreversibleEffectDeclarationMismatch { .. }
                | ResolutionStageCompositionRefusal::IncompatibleCrashRepetitionPolicy { .. }
                | ResolutionStageCompositionRefusal::CompensableFinalityRequiredAfterEffect {
                    ..
                }
                | ResolutionStageCompositionRefusal::UndeclaredEmittedOutputForm { .. },
            ) => {
                let unconsumed = port_extract_unconsumed(payload.envelope);
                let err = port_build_refusal(PortRefusalSpec {
                    disposition: ResolutionStageDisposition::ValueRefusal,
                    operating_mode,
                    operation_kind: plan_op,
                    failed_capability: ResolutionFailedCapability::ReceiptValidation,
                    recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                    detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                        expected_slot: params.accepted_input_form.input_slot(),
                    },
                    unconsumed,
                });
                return Box::pin(async move { Err(err) });
            }
        }
        if payload.execution_context.operation_kind() != plan_op
            || env_op != plan_op
            || env_form != params.accepted_input_form
        {
            let unconsumed = port_extract_unconsumed(payload.envelope);
            let err = port_build_refusal(PortRefusalSpec {
                disposition: ResolutionStageDisposition::ValueRefusal,
                operating_mode,
                operation_kind: plan_op,
                failed_capability: ResolutionFailedCapability::ReceiptValidation,
                recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                    expected_slot: params.accepted_input_form.input_slot(),
                },
                unconsumed,
            });
            return Box::pin(async move { Err(err) });
        }
        match payload.envelope {
            ResolutionStageInvocationEnvelope::ResumeByKey(resume) => {
                if !plan_op.requires_reconciliation_on_lease_lapse() {
                    let err = port_build_refusal(PortRefusalSpec {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_op,
                        failed_capability: ResolutionFailedCapability::ReceiptValidation,
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                            expected_slot: params.accepted_input_form.input_slot(),
                        },
                        unconsumed: ResolutionStageUnconsumedSingleUseInputs::empty(),
                    });
                    return Box::pin(async move { Err(err) });
                }
                let token_ok = match payload.execution_context.fencing_token() {
                    Some(token) => {
                        token.compare_to_grant(resume.expected_fencing_token)
                            == FencingTokenComparison::Current
                    }
                    None => false,
                };
                if !token_ok {
                    let err = port_build_refusal(PortRefusalSpec {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_op,
                        failed_capability: ResolutionFailedCapability::ReceiptValidation,
                        recovery_action:
                            ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                        detail: ResolutionStageRefusalDetail::LiveLeaseConflict,
                        unconsumed: ResolutionStageUnconsumedSingleUseInputs::empty(),
                    });
                    return Box::pin(async move { Err(err) });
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
                    let failed_capability = match plan_op {
                        ResolutionStageOperationKind::EnqueueGrantRequestBatch => {
                            ResolutionFailedCapability::GrantRequestBatching
                        }
                        ResolutionStageOperationKind::PrefetchSetMatch => {
                            ResolutionFailedCapability::SetMatchPrefetch
                        }
                        ResolutionStageOperationKind::ResolvePackage
                        | ResolutionStageOperationKind::SynthesizeOutagePackument
                        | ResolutionStageOperationKind::EvaluateIndependenceHealth => {
                            ResolutionFailedCapability::ReceiptValidation
                        }
                    };
                    let err = port_build_refusal(PortRefusalSpec {
                        disposition,
                        operating_mode,
                        operation_kind: plan_op,
                        failed_capability,
                        recovery_action:
                            ResolutionRecoveryAction::ReconcileLeaseFencedResolutionEffect,
                        detail: ResolutionStageRefusalDetail::ReplayedFailure { outcome },
                        unconsumed: ResolutionStageUnconsumedSingleUseInputs::empty(),
                    });
                    return Box::pin(async move { Err(err) });
                }
            }
            ResolutionStageInvocationEnvelope::Fresh(fresh) => match *fresh {
                ResolutionStageFreshInput::SynthesizeOutagePackument(input)
                    if input.candidate_roots.is_empty() =>
                {
                    let err = port_build_refusal(PortRefusalSpec {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_op,
                        failed_capability: ResolutionFailedCapability::OutagePackumentSynthesis,
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                            expected_slot: ResolutionStageInputSlot::OutageAliasQuery,
                        },
                        unconsumed: ResolutionStageUnconsumedSingleUseInputs::empty(),
                    });
                    return Box::pin(async move { Err(err) });
                }
                ResolutionStageFreshInput::EnqueueGrantRequestBatch(input)
                    if input.asset_entries.is_empty()
                        || input.asset_entries.len()
                            > usize::from(MAX_GRANT_REQUEST_BATCH_SIZE) =>
                {
                    let unconsumed = ResolutionStageUnconsumedSingleUseInputs::from_signed_intents(
                        ResolutionStageUnconsumedSignedIntentsParams {
                            signed_intents: input.signed_intents,
                        },
                    );
                    let err = port_build_refusal(PortRefusalSpec {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_op,
                        failed_capability: ResolutionFailedCapability::GrantRequestBatching,
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                            expected_slot: ResolutionStageInputSlot::GrantRequestBatch,
                        },
                        unconsumed,
                    });
                    return Box::pin(async move { Err(err) });
                }
                ResolutionStageFreshInput::EvaluateIndependenceHealth(input)
                    if input.probe_components.is_empty() =>
                {
                    let err = port_build_refusal(PortRefusalSpec {
                        disposition: ResolutionStageDisposition::ValueRefusal,
                        operating_mode,
                        operation_kind: plan_op,
                        failed_capability: ResolutionFailedCapability::IndependenceHealthProbe,
                        recovery_action: ResolutionRecoveryAction::AlignPlanDeclarationAndRetry,
                        detail: ResolutionStageRefusalDetail::ReceiptFormRefusal {
                            expected_slot: ResolutionStageInputSlot::HealthProbeQuery,
                        },
                        unconsumed: ResolutionStageUnconsumedSingleUseInputs::empty(),
                    });
                    return Box::pin(async move { Err(err) });
                }
                ResolutionStageFreshInput::ResolvePackage(_)
                | ResolutionStageFreshInput::SynthesizeOutagePackument(_)
                | ResolutionStageFreshInput::EnqueueGrantRequestBatch(_)
                | ResolutionStageFreshInput::PrefetchSetMatch(_)
                | ResolutionStageFreshInput::EvaluateIndependenceHealth(_) => {}
            },
        }
        let output = build_output_for_form(params.expected_output_form);
        Box::pin(async move { Ok(output) })
    }
}

pub(super) fn grant_batch_call_params() -> ResolutionStageCallParams {
    let input_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let output_form = ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
        open_request_authorizes_nothing: true,
    };
    build_resolution_stage_call_params(ResolutionStageCallParamsOverrides {
        port_params: Some(build_resolution_stage_port_params(
            ResolutionStagePortParamsOverrides {
                plan_parameters: Some(build_resolution_stage_plan_parameters(
                    ResolutionStagePlanParametersConstructorParamsOverrides {
                        operation_kind: Some(
                            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
                        ),
                        finality_mode: Some(ResolutionStageFinalityMode::Compensable),
                        ..Default::default()
                    },
                )),
                accepted_input_form: Some(input_form),
                expected_output_form: Some(output_form),
            },
        )),
        ..Default::default()
    })
}
