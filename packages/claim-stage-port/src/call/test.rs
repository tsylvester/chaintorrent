//! Shared async test harness, configurable stub [`IClaimStagePort`], and multi-operation call-params builder for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, build_observed_settlement_outcome,
};
use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarEntryProductConstructorParamsOverrides,
    build_sidecar_entry_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestViewOverrides, build_parameter_set_digest, build_parameter_set_digest_view,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::acceptance::{
    ClaimStageAcceptancePlanParamsOverrides, ClaimStageFinalityOrderingContextOverrides,
    build_claim_stage_acceptance_plan_params, build_claim_stage_finality_ordering_context,
};
use crate::declaration::{
    ClaimStageFinalityMode, ClaimStageIdentifier, ClaimStageMemberDeclaration, ClaimStageOperation,
    ClaimStagePlanParametersOverrides, EscrowClaimOperationDeclarationParamsOverrides,
    MIN_LIVE_PARAMETER_SETS_AT_CLAIM, ParameterSetLifecycleAction, SidecarMutationPolicy,
    build_claim_stage_plan_parameters, build_escrow_claim_operation_declaration_params,
};
use crate::error::{
    ClaimStageError, ClaimStageFailedCapability, ClaimStagePostEffectMemberErrorParams,
    ClaimStagePostEffectMemberOutcome, ClaimStagePreEffectDisposition,
    ClaimStagePreEffectMemberErrorParams, ClaimStagePreEffectRecoveryAction,
    ClaimStagePreEffectRefusalDetail, ClaimStagePreEffectRefusalParams,
    ClaimStageSettledOrInFlightRefusalDetail, ClaimStageSettledOrInFlightRefusalParams,
    ClaimStageSettledRecoveryAction, ClaimStageUnconsumedInputs,
    StubClaimStageMemberErrorParamsOverrides, build_claim_escrow_unconsumed_inputs,
    build_stub_claim_stage_member_error,
};
use crate::port::{
    AddSidecarInput, AddSidecarInputConstructorParamsOverrides, ClaimStageCallFuture,
    ClaimStageObservationFuture, ClaimStageObservationParams, ClaimStageObservationPayload,
    ClaimStageOutput, ClaimStagePayload, ClaimStagePortParams, ClaimStageSettlementObservation,
    ClaimStageSidecarBundle, ClaimStageSidecarBundleConstructorParamsOverrides, IClaimStagePort,
    PublishSuccessorInput, PublishSuccessorInputConstructorParamsOverrides,
    build_add_sidecar_input, build_added_sidecar_output, build_claim_escrow_output,
    build_claim_stage_sidecar_bundle, build_migrated_credential_output,
    build_publish_successor_input, build_retired_parameter_set_output,
    build_successor_hash_card_output,
};

use super::interface::{ClaimStageCallDeps, ClaimStageCallParams};
use super::mock::{
    ClaimStageCallDepsOverrides, ClaimStageCallParamsOverrides, build_claim_stage_call_deps,
    build_claim_stage_call_params,
};

pub(super) fn assert_send_future<F: Future + Send>(future: F) -> F {
    future
}

pub(super) fn poll_ready<F: Future + Send>(future: F) -> F::Output {
    let mut pinned = pin!(assert_send_future(future));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-process claim-stage test future must resolve immediately"),
    }
}

#[derive(Clone, Copy)]
pub(super) enum StubPortBehavior {
    SucceedMatchingOperation,
    SucceedWrongOperation,
    SucceedWrongOutputForm,
    PreEffectMemberFailure,
    SucceedFirstThenPreEffectFailure,
    SucceedFirstThenValueRefusalMember,
    SucceedFirstThenValueRefusalDroppingUnconsumed,
    SettledReplayedFailure,
    SettledAlreadyClaimed,
    AmbiguousLiveLeaseConflict,
    PreEffectLiveLeaseConflictWithUnconsumed,
    PostEffectMemberError,
}

pub(super) struct StubClaimStagePort {
    behavior: StubPortBehavior,
    invoke_count: AtomicUsize,
}

impl StubClaimStagePort {
    pub(super) fn new(behavior: StubPortBehavior) -> Arc<Self> {
        Arc::new(Self {
            behavior,
            invoke_count: AtomicUsize::new(0),
        })
    }

    pub(super) fn invoke_count(&self) -> usize {
        self.invoke_count.load(Ordering::SeqCst)
    }
}

fn default_output_for_operation(operation: ClaimStageOperation) -> ClaimStageOutput {
    match operation {
        ClaimStageOperation::ClaimEscrow => {
            ClaimStageOutput::ClaimEscrow(Box::new(build_claim_escrow_output(Default::default())))
        }
        ClaimStageOperation::AddSidecar => {
            ClaimStageOutput::AddSidecar(Box::new(build_added_sidecar_output(Default::default())))
        }
        ClaimStageOperation::PublishSuccessor => ClaimStageOutput::PublishSuccessor(Box::new(
            build_successor_hash_card_output(Default::default()),
        )),
        ClaimStageOperation::ReplaceCredential => ClaimStageOutput::ReplaceCredential(Box::new(
            build_migrated_credential_output(Default::default()),
        )),
        ClaimStageOperation::RetireParameterSet => ClaimStageOutput::RetireParameterSet(Box::new(
            build_retired_parameter_set_output(Default::default()),
        )),
    }
}

impl IClaimStagePort for StubClaimStagePort {
    fn invoke<'a>(
        &'a self,
        params: ClaimStagePortParams,
        payload: ClaimStagePayload,
    ) -> ClaimStageCallFuture<'a> {
        let prior_count = self.invoke_count.fetch_add(1, Ordering::SeqCst);
        let behavior = self.behavior;
        let operation = params.plan_params.operation();
        Box::pin(async move {
            match behavior {
                StubPortBehavior::SucceedMatchingOperation => {
                    Ok(default_output_for_operation(operation))
                }
                StubPortBehavior::SucceedFirstThenPreEffectFailure if prior_count == 0 => {
                    Ok(default_output_for_operation(operation))
                }
                StubPortBehavior::SucceedFirstThenValueRefusalMember if prior_count == 0 => {
                    Ok(default_output_for_operation(operation))
                }
                StubPortBehavior::SucceedFirstThenValueRefusalDroppingUnconsumed
                    if prior_count == 0 =>
                {
                    Ok(default_output_for_operation(operation))
                }
                StubPortBehavior::SucceedWrongOperation => {
                    let wrong = match operation {
                        ClaimStageOperation::ClaimEscrow => ClaimStageOperation::RetireParameterSet,
                        ClaimStageOperation::AddSidecar
                        | ClaimStageOperation::PublishSuccessor
                        | ClaimStageOperation::ReplaceCredential
                        | ClaimStageOperation::RetireParameterSet => {
                            ClaimStageOperation::ClaimEscrow
                        }
                    };
                    Ok(default_output_for_operation(wrong))
                }
                StubPortBehavior::SucceedWrongOutputForm => {
                    let output = crate::port::build_claim_escrow_output(
                        crate::port::ClaimEscrowOutputOverrides {
                            handover_acceptance: Some(Some(
                                crate::port::build_claim_handover_acceptance_output(
                                    Default::default(),
                                ),
                            )),
                            ..Default::default()
                        },
                    );
                    Ok(ClaimStageOutput::ClaimEscrow(Box::new(output)))
                }
                StubPortBehavior::PreEffectMemberFailure
                | StubPortBehavior::SucceedFirstThenPreEffectFailure => {
                    Err(ClaimStageError::from_pre_effect_member_source(
                        ClaimStagePreEffectMemberErrorParams {
                            disposition: ClaimStagePreEffectDisposition::PreEffectFailure,
                            failed_capability: ClaimStageFailedCapability::ClaimVoucherVerification,
                            recovery_action:
                                ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher,
                            member_source: Box::new(build_stub_claim_stage_member_error(
                                StubClaimStageMemberErrorParamsOverrides {
                                    label: Some("member_pre_effect_failure".to_owned()),
                                    detail_code: Some(401_u16),
                                },
                            )),
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    ))
                }
                StubPortBehavior::SucceedFirstThenValueRefusalMember => {
                    Err(ClaimStageError::from_pre_effect_member_source(
                        ClaimStagePreEffectMemberErrorParams {
                            disposition: ClaimStagePreEffectDisposition::ValueRefusal,
                            failed_capability: ClaimStageFailedCapability::ClaimVoucherVerification,
                            recovery_action:
                                ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher,
                            member_source: Box::new(build_stub_claim_stage_member_error(
                                StubClaimStageMemberErrorParamsOverrides {
                                    label: Some("malformed_voucher_signature".to_owned()),
                                    detail_code: Some(402_u16),
                                },
                            )),
                            unconsumed_inputs: payload.into_unconsumed_inputs(),
                        },
                    ))
                }
                StubPortBehavior::SucceedFirstThenValueRefusalDroppingUnconsumed => {
                    Err(ClaimStageError::from_pre_effect_member_source(
                        ClaimStagePreEffectMemberErrorParams {
                            disposition: ClaimStagePreEffectDisposition::ValueRefusal,
                            failed_capability: ClaimStageFailedCapability::ClaimVoucherVerification,
                            recovery_action:
                                ClaimStagePreEffectRecoveryAction::RequestFreshClaimVoucher,
                            member_source: Box::new(build_stub_claim_stage_member_error(
                                Default::default(),
                            )),
                            unconsumed_inputs: ClaimStageUnconsumedInputs::None,
                        },
                    ))
                }
                StubPortBehavior::SettledReplayedFailure => {
                    Err(ClaimStageError::settled_or_in_flight_refusal(
                        ClaimStageSettledOrInFlightRefusalParams {
                            detail: ClaimStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                                outcome: build_observed_settlement_outcome(Default::default()),
                            },
                            failed_capability: ClaimStageFailedCapability::from_operation(
                                operation,
                            ),
                        },
                    ))
                }
                StubPortBehavior::SettledAlreadyClaimed => {
                    Err(ClaimStageError::settled_or_in_flight_refusal(
                        ClaimStageSettledOrInFlightRefusalParams {
                            detail: ClaimStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
                            failed_capability: ClaimStageFailedCapability::from_operation(
                                operation,
                            ),
                        },
                    ))
                }
                StubPortBehavior::AmbiguousLiveLeaseConflict => {
                    Err(ClaimStageError::settled_or_in_flight_refusal(
                        ClaimStageSettledOrInFlightRefusalParams {
                            detail:
                                ClaimStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                            failed_capability: ClaimStageFailedCapability::IdempotencyCustody,
                        },
                    ))
                }
                StubPortBehavior::PreEffectLiveLeaseConflictWithUnconsumed => {
                    Err(ClaimStageError::pre_effect_refusal(
                        ClaimStagePreEffectRefusalParams {
                            detail: ClaimStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody,
                            unconsumed_inputs: ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(
                                build_claim_escrow_unconsumed_inputs(Default::default()),
                            )),
                        },
                    ))
                }
                StubPortBehavior::PostEffectMemberError => {
                    Err(ClaimStageError::from_post_effect_member_source(
                        ClaimStagePostEffectMemberErrorParams {
                            outcome: ClaimStagePostEffectMemberOutcome::SettledPostEffect {
                                recovery_action:
                                    ClaimStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
                            },
                            failed_capability: ClaimStageFailedCapability::from_operation(
                                operation,
                            ),
                            member_source: Box::new(build_stub_claim_stage_member_error(
                                StubClaimStageMemberErrorParamsOverrides {
                                    label: Some("member_settled_post_effect".to_owned()),
                                    detail_code: Some(501_u16),
                                },
                            )),
                        },
                    ))
                }
            }
        })
    }

    fn observe_settlement<'a>(
        &'a self,
        _params: ClaimStageObservationParams,
        _payload: ClaimStageObservationPayload,
    ) -> ClaimStageObservationFuture<'a> {
        Box::pin(async { Ok(ClaimStageSettlementObservation::Unrecorded) })
    }
}

pub(super) fn deps_with_stub(stub: &Arc<StubClaimStagePort>) -> ClaimStageCallDeps {
    let cloned: Arc<StubClaimStagePort> = Arc::clone(stub);
    let port: Arc<dyn IClaimStagePort> = cloned;
    build_claim_stage_call_deps(
        BTreeMap::from([(ClaimStageIdentifier::EscrowClaim, port)]),
        ClaimStageCallDepsOverrides::default(),
    )
}

pub(super) fn call_params_for_operation(operation: ClaimStageOperation) -> ClaimStageCallParams {
    let (
        finality_mode,
        sidecar_policy,
        lifecycle_action,
        declared_sidecar_count,
        finalizer_wired,
        compensation_wired,
    ) = match operation {
        ClaimStageOperation::ClaimEscrow => (
            ClaimStageFinalityMode::Compensable,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::RegisterAndMarkLive,
            None,
            true,
            true,
        ),
        ClaimStageOperation::AddSidecar => (
            ClaimStageFinalityMode::Resumable,
            SidecarMutationPolicy::AppendForNewlyLiveSet,
            ParameterSetLifecycleAction::PreserveLive,
            None,
            false,
            false,
        ),
        ClaimStageOperation::PublishSuccessor => (
            ClaimStageFinalityMode::Resumable,
            SidecarMutationPolicy::FullLiveSetCoverage,
            ParameterSetLifecycleAction::PreserveLive,
            Some(MIN_LIVE_PARAMETER_SETS_AT_CLAIM),
            false,
            false,
        ),
        ClaimStageOperation::ReplaceCredential => (
            ClaimStageFinalityMode::Resumable,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::PreserveLive,
            None,
            false,
            false,
        ),
        ClaimStageOperation::RetireParameterSet => (
            ClaimStageFinalityMode::Terminal,
            SidecarMutationPolicy::Unchanged,
            ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements,
            None,
            false,
            false,
        ),
    };
    let member_declaration = ClaimStageMemberDeclaration::escrow_claim_for_operation(
        build_escrow_claim_operation_declaration_params(
            EscrowClaimOperationDeclarationParamsOverrides {
                operation: Some(operation),
                caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                finality_mode: Some(finality_mode),
            },
        ),
    )
    .expect("canonical declaration for operation is valid");
    let wired_inner_capabilities = member_declaration.inner_capabilities().clone();
    let plan_parameters = build_claim_stage_plan_parameters(ClaimStagePlanParametersOverrides {
        operation: Some(operation),
        finality_mode: Some(finality_mode),
        sidecar_mutation_policy: Some(sidecar_policy),
        parameter_set_lifecycle_action: Some(lifecycle_action),
        execution_scope: Some(ExecutionIdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let acceptance_plan_params =
        build_claim_stage_acceptance_plan_params(ClaimStageAcceptancePlanParamsOverrides {
            plan_parameters: Some(plan_parameters),
            wired_inner_capabilities: Some(wired_inner_capabilities),
            finality_ordering: Some(build_claim_stage_finality_ordering_context(
                ClaimStageFinalityOrderingContextOverrides {
                    finalizer_wired_in_plan: Some(finalizer_wired),
                    compensation_wired_in_plan: Some(compensation_wired),
                    ..Default::default()
                },
            )),
            declared_sidecar_count: Some(declared_sidecar_count),
            ..Default::default()
        });
    build_claim_stage_call_params(ClaimStageCallParamsOverrides {
        identifier: Some(ClaimStageIdentifier::EscrowClaim),
        member_declaration: Some(member_declaration),
        acceptance_plan_params: Some(acceptance_plan_params),
    })
}

fn pq_sidecar_bundle(
    digest_byte: u8,
    mutation_policy: SidecarMutationPolicy,
) -> ClaimStageSidecarBundle {
    let digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([digest_byte; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let entry = build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
        form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        view: None,
    });
    build_claim_stage_sidecar_bundle(ClaimStageSidecarBundleConstructorParamsOverrides {
        parameter_set_digest: Some(digest),
        sidecar_entries: Some(vec![entry]),
        mutation_policy: Some(mutation_policy),
        ..Default::default()
    })
}

pub(super) fn pq_add_sidecar_input() -> AddSidecarInput {
    build_add_sidecar_input(AddSidecarInputConstructorParamsOverrides {
        sidecar_bundle: Some(pq_sidecar_bundle(
            0x41_u8,
            SidecarMutationPolicy::AppendForNewlyLiveSet,
        )),
        ..Default::default()
    })
}

pub(super) fn pq_publish_successor_input() -> PublishSuccessorInput {
    build_publish_successor_input(PublishSuccessorInputConstructorParamsOverrides {
        sidecar_bundles: Some(vec![
            pq_sidecar_bundle(0x41_u8, SidecarMutationPolicy::FullLiveSetCoverage),
            pq_sidecar_bundle(0x42_u8, SidecarMutationPolicy::FullLiveSetCoverage),
        ]),
        ..Default::default()
    })
}
