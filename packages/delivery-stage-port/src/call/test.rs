//! Shared deterministic test helpers, scripted [`IDeliveryStagePort`] test doubles, and conformant output builders for [`super`].

use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::{
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, SettlementTierIdentifier,
    build_interval_index,
};

use crate::declaration::{ClaimLineageMode, DeliveryStageFormDescriptor, DeliveryStageIdentifier};
use crate::error::{DeliveryStageRecoveredInputs, DeliveryStageRecoveredInputsParams};
use crate::port::{
    ArchiveEnvelopePickupOutputOverrides, ClaimLineageInput, ClaimLineageOutput,
    DeliveryStageFreshInput, DeliveryStageInvocationEnvelope, DeliveryStageOutput,
    DeliveryStagePortFuture, DeliveryStagePortParams, DeliveryStagePortPayload,
    DeliveryStagePortReturn, DeliveryStageSagaHookReceiptOverrides, DeliveryStageSettlementQuery,
    DeliveryStageSettlementQueryFuture, DeliveryStageSettlementSnapshot, IDeliveryStagePort,
    IssuanceSecretHandoverOutputOverrides, build_archive_envelope_pickup_output,
    build_asset_scope_grant_output, build_delivery_stage_absent_status,
    build_delivery_stage_saga_hook_receipt, build_issuance_secret_handover_output,
    build_mint_delivery_output, build_parameter_set_retirement_output,
    build_resale_transfer_output, build_sidecar_addition_output,
    build_voluntary_replacement_output,
};

use super::interface::DeliveryStageCallDeps;
use super::mock::{DeliveryStageCallDepsOverrides, build_delivery_stage_call_deps};
use super::test_fixtures::handover_outcome_envelope;

/// Concrete member error used to verify opaque `member_source` preservation and downcasting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SampleConcreteMemberError {
    pub detail: String,
}

impl Display for SampleConcreteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for SampleConcreteMemberError {}

/// Polls a future deterministically to completion without sleeping or spinning on real time.
pub(super) fn poll_to_ready<F: Future>(future: F) -> F::Output {
    let mut boxed = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..8 {
        if let Poll::Ready(output) = boxed.as_mut().poll(&mut cx) {
            return output;
        }
    }
    panic!("test future remained Pending past 8 synchronous polls");
}

/// Future that yields `Poll::Pending` `pending_polls` times before returning `value`.
pub(super) struct DelayedReadyFuture<T> {
    remaining_pending: usize,
    value: Option<T>,
}

impl<T> DelayedReadyFuture<T> {
    pub(super) fn new(pending_polls: usize, value: T) -> Self {
        Self {
            remaining_pending: pending_polls,
            value: Some(value),
        }
    }
}

impl<T: Unpin> Future for DelayedReadyFuture<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.remaining_pending > 0 {
            self.remaining_pending = self.remaining_pending.saturating_sub(1);
            return Poll::Pending;
        }
        Poll::Ready(self.value.take().expect("future polled after completion"))
    }
}

type InvokeHandler = Box<
    dyn FnMut(DeliveryStagePortParams, DeliveryStagePortPayload) -> DeliveryStagePortReturn
        + Send
        + 'static,
>;

/// Configurable in-process test double for [`IDeliveryStagePort`].
pub(super) struct ScriptedDeliveryStagePort {
    pub secret_label: String,
    pending_polls: usize,
    handler: Mutex<InvokeHandler>,
}

impl ScriptedDeliveryStagePort {
    pub(super) fn new<F>(handler: F) -> Self
    where
        F: FnMut(DeliveryStagePortParams, DeliveryStagePortPayload) -> DeliveryStagePortReturn
            + Send
            + 'static,
    {
        Self {
            secret_label: String::from("SECRET-CONCRETE-PORT-INTERNAL-DO-NOT-PRINT"),
            pending_polls: 0,
            handler: Mutex::new(Box::new(handler)),
        }
    }

    pub(super) fn with_pending_polls(mut self, pending_polls: usize) -> Self {
        self.pending_polls = pending_polls;
        self
    }
}

impl IDeliveryStagePort for ScriptedDeliveryStagePort {
    fn invoke<'a>(
        &'a self,
        params: DeliveryStagePortParams,
        payload: DeliveryStagePortPayload,
    ) -> DeliveryStagePortFuture<'a> {
        let outcome = {
            let mut guard = self.handler.lock().expect("scripted handler lock");
            (guard)(params, payload)
        };
        let polls = self.pending_polls;
        Box::pin(DelayedReadyFuture::new(polls, outcome))
    }

    fn inspect_settlement<'a>(
        &'a self,
        _params: DeliveryStagePortParams,
        _payload: DeliveryStageSettlementQuery,
    ) -> DeliveryStageSettlementQueryFuture<'a> {
        Box::pin(async {
            Ok(DeliveryStageSettlementSnapshot::Absent(
                build_delivery_stage_absent_status(Default::default()),
            ))
        })
    }
}

/// Builds `DeliveryStageCallDeps` with `SettlementDelivery` registered to `port`.
pub(super) fn deps_with_port(port: ScriptedDeliveryStagePort) -> DeliveryStageCallDeps {
    let mut members: BTreeMap<DeliveryStageIdentifier, Box<dyn IDeliveryStagePort>> =
        BTreeMap::new();
    members.insert(DeliveryStageIdentifier::SettlementDelivery, Box::new(port));
    build_delivery_stage_call_deps(DeliveryStageCallDepsOverrides {
        members: Some(members),
    })
}

/// Builds a conformant scripted port that returns valid outputs for all five operations, all four claim-lineage modes, and saga hooks.
pub(super) fn conformant_delivery_port() -> ScriptedDeliveryStagePort {
    ScriptedDeliveryStagePort::new(|params, payload| match payload.envelope {
        DeliveryStageInvocationEnvelope::ResumeByKey(req) => {
            match payload.idempotency_key.execution_scope_kind() {
                ExecutionIdempotencyScopeKind::SagaFinalizer => Ok(DeliveryStageOutput::Finalized(
                    Box::new(build_delivery_stage_saga_hook_receipt(
                        DeliveryStageSagaHookReceiptOverrides {
                            operation_kind: Some(req.operation_kind),
                            ..Default::default()
                        },
                    )),
                )),
                ExecutionIdempotencyScopeKind::SagaCompensation => {
                    Ok(DeliveryStageOutput::Compensated(Box::new(
                        build_delivery_stage_saga_hook_receipt(
                            DeliveryStageSagaHookReceiptOverrides {
                                operation_kind: Some(req.operation_kind),
                                ..Default::default()
                            },
                        ),
                    )))
                }
                ExecutionIdempotencyScopeKind::StageExecution
                | ExecutionIdempotencyScopeKind::InnerFamilyCall => {
                    output_for_selected_form(params.selected_form)
                }
            }
        }
        DeliveryStageInvocationEnvelope::Fresh(_) => output_for_selected_form(params.selected_form),
    })
}

/// Produces a conformant [`DeliveryStageOutput`] matching `selected_form` on default `ChainPq` fixtures.
pub(super) fn output_for_selected_form(
    selected_form: DeliveryStageFormDescriptor,
) -> DeliveryStagePortReturn {
    match selected_form {
        DeliveryStageFormDescriptor::Mint(_) => Ok(DeliveryStageOutput::Mint(Box::new(
            build_mint_delivery_output(Default::default()),
        ))),
        DeliveryStageFormDescriptor::ResaleTransfer(_) => Ok(DeliveryStageOutput::ResaleTransfer(
            Box::new(build_resale_transfer_output(Default::default())),
        )),
        DeliveryStageFormDescriptor::AssetScopeGrant(_) => {
            Ok(DeliveryStageOutput::AssetScopeGrant(Box::new(
                build_asset_scope_grant_output(Default::default()),
            )))
        }
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_) => {
            Ok(DeliveryStageOutput::ArchiveEnvelopePickup(Box::new(
                build_archive_envelope_pickup_output(ArchiveEnvelopePickupOutputOverrides {
                    settled_interval: Some(build_interval_index(
                        IntervalIndexConstructorParamsOverrides {
                            form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                            view: None,
                        },
                    )),
                    observed_tier: Some(SettlementTierIdentifier::Hard),
                    ..Default::default()
                }),
            )))
        }
        DeliveryStageFormDescriptor::ClaimLineage(claim_form) => match claim_form.lineage_mode() {
            ClaimLineageMode::SidecarAddition => Ok(DeliveryStageOutput::ClaimLineage(Box::new(
                ClaimLineageOutput::SidecarAddition(build_sidecar_addition_output(
                    Default::default(),
                )),
            ))),
            ClaimLineageMode::IssuanceSecretHandover => Ok(DeliveryStageOutput::ClaimLineage(
                Box::new(ClaimLineageOutput::IssuanceSecretHandover(
                    build_issuance_secret_handover_output(IssuanceSecretHandoverOutputOverrides {
                        outcome_envelope: Some(handover_outcome_envelope()),
                        ..Default::default()
                    }),
                )),
            )),
            ClaimLineageMode::VoluntaryReplacement => Ok(DeliveryStageOutput::ClaimLineage(
                Box::new(ClaimLineageOutput::VoluntaryReplacement(
                    build_voluntary_replacement_output(Default::default()),
                )),
            )),
            ClaimLineageMode::ParameterSetRetirement => Ok(DeliveryStageOutput::ClaimLineage(
                Box::new(ClaimLineageOutput::ParameterSetRetirement(
                    build_parameter_set_retirement_output(Default::default()),
                )),
            )),
        },
    }
}

/// Moves every single-use product out of a `Fresh` envelope into [`DeliveryStageRecoveredInputs`].
pub(super) fn recover_from_fresh(
    fresh: DeliveryStageFreshInput,
) -> Option<DeliveryStageRecoveredInputs> {
    match fresh {
        DeliveryStageFreshInput::Mint(input) => Some(DeliveryStageRecoveredInputs::from_params(
            DeliveryStageRecoveredInputsParams {
                issuance_secret: Some(input.issuance_secret),
                holder_credential: None,
                reissue_witness: Some(input.reissue_witness),
                wrap_coins: Some(input.wrap_coins),
                signed_intent: Some(input.signed_intent),
                claim_voucher: None,
            },
        )),
        DeliveryStageFreshInput::ResaleTransfer(input) => Some(
            DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                issuance_secret: None,
                holder_credential: Some(input.holder_credential),
                reissue_witness: Some(input.reissue_witness),
                wrap_coins: Some(input.wrap_coins),
                signed_intent: Some(input.signed_intent),
                claim_voucher: None,
            }),
        ),
        DeliveryStageFreshInput::AssetScopeGrant(input) => Some(
            DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                issuance_secret: None,
                holder_credential: Some(input.holder_credential),
                reissue_witness: Some(input.reissue_witness),
                wrap_coins: Some(input.wrap_coins),
                signed_intent: Some(input.signed_intent),
                claim_voucher: None,
            }),
        ),
        DeliveryStageFreshInput::ArchiveEnvelopePickup(_) => None,
        DeliveryStageFreshInput::ClaimLineage(claim) => match *claim {
            ClaimLineageInput::SidecarAddition(input) => Some(
                DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                    issuance_secret: None,
                    holder_credential: None,
                    reissue_witness: None,
                    wrap_coins: None,
                    signed_intent: Some(input.signed_intent),
                    claim_voucher: Some(input.claim_voucher),
                }),
            ),
            ClaimLineageInput::IssuanceSecretHandover(input) => Some(
                DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                    issuance_secret: Some(input.issuance_secret),
                    holder_credential: None,
                    reissue_witness: None,
                    wrap_coins: Some(input.wrap_coins),
                    signed_intent: Some(input.signed_intent),
                    claim_voucher: Some(input.claim_voucher),
                }),
            ),
            ClaimLineageInput::VoluntaryReplacement(input) => Some(
                DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                    issuance_secret: Some(input.issuance_secret),
                    holder_credential: None,
                    reissue_witness: Some(input.reissue_witness),
                    wrap_coins: Some(input.wrap_coins),
                    signed_intent: Some(input.signed_intent),
                    claim_voucher: Some(input.claim_voucher),
                }),
            ),
            ClaimLineageInput::ParameterSetRetirement(input) => Some(
                DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                    issuance_secret: None,
                    holder_credential: None,
                    reissue_witness: None,
                    wrap_coins: None,
                    signed_intent: Some(input.signed_intent),
                    claim_voucher: Some(input.claim_voucher),
                }),
            ),
        },
    }
}
