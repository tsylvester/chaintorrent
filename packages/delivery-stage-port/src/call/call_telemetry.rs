//! Production secret-free `Debug` for [`DeliveryStageCallDeps`], `tracing` outcome telemetry, and cancel-safe polling wrapper for [`super::call_dispatch::call_delivery_stage`].

use std::fmt::{self, Debug, Formatter};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::error::{DeliveryStageError, DeliveryStageRefusalDetail, DeliveryStageRefusalKind};
use crate::port::{
    ClaimLineageOutput, DeliveryStageInvocationEnvelope, DeliveryStageOutput,
    DeliveryStagePortFuture,
};

use super::interface::{DeliveryStageCallDeps, DeliveryStageCallReturn};

const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

impl Debug for DeliveryStageCallDeps {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let member_names: Vec<&'static str> = self.members.keys().map(|id| id.name()).collect();
        f.debug_struct("DeliveryStageCallDeps")
            .field("members", &member_names)
            .finish()
    }
}

pub(super) fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        out.push(char::from(HEX_LOWER[hi]));
        out.push(char::from(HEX_LOWER[lo]));
    }
    out
}

pub(super) const fn envelope_kind_name(envelope: &DeliveryStageInvocationEnvelope) -> &'static str {
    match envelope {
        DeliveryStageInvocationEnvelope::Fresh(_) => "fresh",
        DeliveryStageInvocationEnvelope::ResumeByKey(_) => "resume_by_key",
    }
}

fn output_kind_name(output: &DeliveryStageOutput) -> &'static str {
    match output {
        DeliveryStageOutput::Mint(_) => "mint",
        DeliveryStageOutput::ResaleTransfer(_) => "resale_transfer",
        DeliveryStageOutput::AssetScopeGrant(_) => "asset_scope_grant",
        DeliveryStageOutput::ArchiveEnvelopePickup(_) => "archive_envelope_pickup",
        DeliveryStageOutput::ClaimLineage(claim) => match claim.as_ref() {
            ClaimLineageOutput::SidecarAddition(_) => "claim_lineage_sidecar_addition",
            ClaimLineageOutput::IssuanceSecretHandover(_) => {
                "claim_lineage_issuance_secret_handover"
            }
            ClaimLineageOutput::VoluntaryReplacement(_) => "claim_lineage_voluntary_replacement",
            ClaimLineageOutput::ParameterSetRetirement(_) => {
                "claim_lineage_parameter_set_retirement"
            }
        },
        DeliveryStageOutput::Finalized(_) => "finalized",
        DeliveryStageOutput::Compensated(_) => "compensated",
    }
}

fn output_observed_tier(output: &DeliveryStageOutput) -> Option<SettlementTierIdentifier> {
    match output {
        DeliveryStageOutput::Mint(out) => Some(out.observed_tier),
        DeliveryStageOutput::ResaleTransfer(out) => Some(out.observed_tier),
        DeliveryStageOutput::AssetScopeGrant(out) => Some(out.observed_tier),
        DeliveryStageOutput::ArchiveEnvelopePickup(out) => Some(out.observed_tier),
        DeliveryStageOutput::ClaimLineage(claim) => match claim.as_ref() {
            ClaimLineageOutput::SidecarAddition(out) => Some(out.observed_tier),
            ClaimLineageOutput::IssuanceSecretHandover(out) => Some(out.observed_tier),
            ClaimLineageOutput::VoluntaryReplacement(out) => Some(out.observed_tier),
            ClaimLineageOutput::ParameterSetRetirement(out) => Some(out.observed_tier),
        },
        DeliveryStageOutput::Finalized(receipt) | DeliveryStageOutput::Compensated(receipt) => {
            receipt.observed_tier
        }
    }
}

struct RefusalTelemetryFields {
    expected_slot: Option<&'static str>,
    rejected_form: Option<&'static str>,
    credential_form: Option<&'static str>,
    unselected_identifier: Option<&'static str>,
    observed_fact_kind: Option<&'static str>,
    claimed_output_slot: Option<&'static str>,
}

fn project_refusal_telemetry(
    detail: Option<&DeliveryStageRefusalDetail>,
) -> RefusalTelemetryFields {
    let mut fields = RefusalTelemetryFields {
        expected_slot: None,
        rejected_form: None,
        credential_form: None,
        unselected_identifier: None,
        observed_fact_kind: None,
        claimed_output_slot: None,
    };
    if let Some(detail) = detail {
        match detail {
            DeliveryStageRefusalDetail::ReceiptFormRefusal {
                expected_slot,
                rejected_form,
                ..
            } => {
                fields.expected_slot = Some(expected_slot.name());
                fields.rejected_form = rejected_form.map(|form| form.operation_kind().name());
            }
            DeliveryStageRefusalDetail::HolderAssistedGrantEntitlementScopeRefusal {
                credential_form,
            } => {
                fields.credential_form = Some(credential_form.name());
            }
            DeliveryStageRefusalDetail::UnselectedIdentifier { identifier } => {
                fields.unselected_identifier = Some(identifier.name());
            }
            DeliveryStageRefusalDetail::ReplayedFailure { outcome } => {
                fields.observed_fact_kind = Some(outcome.observation().fact_kind().name());
            }
            DeliveryStageRefusalDetail::LiveLeaseConflict
            | DeliveryStageRefusalDetail::KeyPayloadMismatch => {}
            DeliveryStageRefusalDetail::AlreadyClaimedSingleUseOutput { output_slot } => {
                fields.claimed_output_slot = Some(output_slot.name());
            }
        }
    }
    fields
}

fn emit_call_outcome_event(
    duration_micros: u64,
    member_id: &'static str,
    operation_kind: &'static str,
    envelope_kind: &'static str,
    outcome: &DeliveryStageCallReturn,
) {
    match outcome {
        Ok(output) => {
            let output_kind = output_kind_name(output);
            let observed_tier = output_observed_tier(output).map(SettlementTierIdentifier::name);
            tracing::info!(
                duration_micros,
                member_id,
                operation_kind,
                envelope_kind,
                outcome = "ok",
                output_kind,
                observed_tier,
                "delivery_stage_call_completed"
            );
        }
        Err(error) => {
            let refusal_fields = project_refusal_telemetry(error.refusal_detail());
            tracing::warn!(
                duration_micros,
                member_id,
                operation_kind,
                envelope_kind,
                outcome = "err",
                disposition = error.disposition().name(),
                failed_capability = error.failed_capability().name(),
                recovery_action = error.recovery_action().name(),
                refusal_kind = error.refusal_kind().map(DeliveryStageRefusalKind::name),
                expected_slot = refusal_fields.expected_slot,
                rejected_form = refusal_fields.rejected_form,
                credential_form = refusal_fields.credential_form,
                unselected_identifier = refusal_fields.unselected_identifier,
                observed_fact_kind = refusal_fields.observed_fact_kind,
                claimed_output_slot = refusal_fields.claimed_output_slot,
                has_member_source = error.member_source().is_some(),
                has_unconsumed_inputs = error.has_unconsumed_inputs(),
                "delivery_stage_call_failed"
            );
        }
    }
}

pub(super) enum CallFutureInner<'a> {
    ImmediateErr(Option<DeliveryStageError>),
    MemberFuture(DeliveryStagePortFuture<'a>),
    Completed,
}

pub(super) struct InstrumentedDeliveryStageCallFuture<'a> {
    pub(super) span: tracing::Span,
    pub(super) started_at: Instant,
    pub(super) member_id: &'static str,
    pub(super) operation_kind: &'static str,
    pub(super) envelope_kind: &'static str,
    pub(super) inner: CallFutureInner<'a>,
}

impl Future for InstrumentedDeliveryStageCallFuture<'_> {
    type Output = DeliveryStageCallReturn;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let _entered = this.span.enter();
        match &mut this.inner {
            CallFutureInner::ImmediateErr(err_opt) => {
                let Some(error) = err_opt.take() else {
                    return Poll::Pending;
                };
                this.inner = CallFutureInner::Completed;
                let outcome = Err(error);
                let duration_micros =
                    u64::try_from(this.started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
                emit_call_outcome_event(
                    duration_micros,
                    this.member_id,
                    this.operation_kind,
                    this.envelope_kind,
                    &outcome,
                );
                Poll::Ready(outcome)
            }
            CallFutureInner::MemberFuture(member_future) => match member_future.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(outcome) => {
                    this.inner = CallFutureInner::Completed;
                    let duration_micros =
                        u64::try_from(this.started_at.elapsed().as_micros()).unwrap_or(u64::MAX);
                    emit_call_outcome_event(
                        duration_micros,
                        this.member_id,
                        this.operation_kind,
                        this.envelope_kind,
                        &outcome,
                    );
                    Poll::Ready(outcome)
                }
            },
            CallFutureInner::Completed => Poll::Pending,
        }
    }
}
