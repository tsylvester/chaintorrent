//! Shared `IOperatorEscalationPort` trait dispatch, error construction, monotonic fencing, lease deadline, observed rejection, and alert fingerprinting helpers for [`super::OperatorEscalationPortSubstitute`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, InputFingerprintConstructorParams, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use protocol_products::deployment_identity::ProductKeyedDigestParams;

use crate::declaration::{
    EscalatedCapabilityKind, EscalationRecordDisposition, OperatorEscalationAlertProduct,
    OperatorEscalationReceiptProduct, OperatorEscalationReceiptProductConstructorParams,
};
use crate::error::{
    OperatorEscalationDisposition, OperatorEscalationError, OperatorEscalationErrorParams,
    OperatorEscalationTypedFailure,
};
use crate::port::{
    EscalateIncidentFuture, EscalateIncidentParams, EscalateIncidentPayload,
    IOperatorEscalationPort, OperatorEscalationOutput, ReconcileIncidentFuture,
    ReconcileIncidentParams, ReconcileIncidentPayload,
};

use super::escalate_incident::escalate_incident_sync;
use super::interface::{
    OperatorEscalationPortSubstitute, OperatorEscalationSubstituteMemberError,
    RecordedEscalatedIncident,
};
use super::interface_substitute::{
    BoxedEscalationError, InternalDeadlineResult, InternalEscalateReturn, InternalFencingResult,
    InternalFingerprintResult, InternalObservedOutcomeResult,
};
use super::reconcile_incident::reconcile_incident_sync;

impl IOperatorEscalationPort for OperatorEscalationPortSubstitute {
    fn escalate_incident<'a>(
        &'a self,
        params: EscalateIncidentParams,
        payload: EscalateIncidentPayload,
    ) -> EscalateIncidentFuture<'a> {
        let result = escalate_incident_sync(self, params, payload).map_err(|err| *err);
        Box::pin(std::future::ready(result))
    }

    fn reconcile_incident<'a>(
        &'a self,
        params: ReconcileIncidentParams,
        payload: ReconcileIncidentPayload,
    ) -> ReconcileIncidentFuture<'a> {
        let result = reconcile_incident_sync(self, params, payload).map_err(|err| *err);
        Box::pin(std::future::ready(result))
    }
}

pub(super) struct MemberErrorContext {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) escalated_capability: Option<EscalatedCapabilityKind>,
}

pub(super) fn build_substitute_error(
    sub: &OperatorEscalationPortSubstitute,
    failure: OperatorEscalationTypedFailure,
    ctx: MemberErrorContext,
) -> BoxedEscalationError {
    Box::new(OperatorEscalationError::new(
        OperatorEscalationErrorParams {
            failure,
            degraded_dependency: sub.degraded_dependency,
            recovery_action: sub.recovery_action,
            idempotency_key: Some(ctx.idempotency_key),
            escalated_capability: ctx.escalated_capability,
        },
    ))
}

pub(super) fn next_monotonic_fencing_token(
    sub: &OperatorEscalationPortSubstitute,
    last_issued: Option<FencingToken>,
    ctx: MemberErrorContext,
) -> InternalFencingResult {
    match last_issued {
        None => Ok(FencingToken::initial()),
        Some(prev) => prev.advance().map_err(|_| {
            build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::PreEffectFailure,
                    source: Box::new(
                        OperatorEscalationSubstituteMemberError::FencingSequenceExhausted {
                            last_issued_token: prev,
                        },
                    ),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                ctx,
            )
        }),
    }
}

pub(super) fn compute_lease_deadline(
    sub: &OperatorEscalationPortSubstitute,
    granted_at_unix_millis: u64,
    ctx: MemberErrorContext,
) -> InternalDeadlineResult {
    sub.timing_policy
        .lease_expires_at_unix_millis(granted_at_unix_millis)
        .map_err(|_| {
            build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::PreEffectFailure,
                    source: Box::new(
                        OperatorEscalationSubstituteMemberError::LeaseDeadlineArithmeticOverflow {
                            granted_at_unix_millis,
                            lease_duration_millis: sub.timing_policy.lease_duration_millis(),
                        },
                    ),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                ctx,
            )
        })
}

pub(super) fn build_observed_rejection_outcome(
    sub: &OperatorEscalationPortSubstitute,
    fencing_token: FencingToken,
    settled_at_unix_millis: u64,
    ctx: MemberErrorContext,
) -> InternalObservedOutcomeResult {
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::CounterpartyStateOccupied,
            observed_at_unix_millis: settled_at_unix_millis,
            observed_fact_bytes: Vec::new(),
        })
        .map_err(|err| {
            build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::PreEffectFailure,
                    source: Box::new(err),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: ctx.idempotency_key,
                    escalated_capability: ctx.escalated_capability,
                },
            )
        })?;
    ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token,
        settled_at_unix_millis,
        observation,
    })
    .map_err(|err| {
        build_substitute_error(
            sub,
            OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::PreEffectFailure,
                source: Box::new(err),
                member_identifier: Some(sub.declaration.identifier()),
            },
            ctx,
        )
    })
}

pub(super) fn compute_alert_fingerprint(
    sub: &OperatorEscalationPortSubstitute,
    alert: &OperatorEscalationAlertProduct,
    ctx: MemberErrorContext,
) -> InternalFingerprintResult {
    let digest = alert
        .keyed_digest(ProductKeyedDigestParams {
            secret: &sub.digest_witness.key_secret,
            digest_key: &sub.digest_witness.digest_key,
            context: &sub.digest_witness.transcript_context,
        })
        .map_err(|err| {
            build_substitute_error(
                sub,
                OperatorEscalationTypedFailure::MemberSource {
                    disposition: OperatorEscalationDisposition::ValueRefusal,
                    source: Box::new(err),
                    member_identifier: Some(sub.declaration.identifier()),
                },
                MemberErrorContext {
                    idempotency_key: ctx.idempotency_key,
                    escalated_capability: ctx.escalated_capability,
                },
            )
        })?;
    InputFingerprint::try_new(InputFingerprintConstructorParams { digest }).map_err(|err| {
        build_substitute_error(
            sub,
            OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::ValueRefusal,
                source: Box::new(err),
                member_identifier: Some(sub.declaration.identifier()),
            },
            ctx,
        )
    })
}

pub(super) fn serve_recorded_replay(
    sub: &OperatorEscalationPortSubstitute,
    recorded: &mut RecordedEscalatedIncident,
    idempotency_key: StageIdempotencyKey,
) -> InternalEscalateReturn {
    recorded.replay_count = recorded.replay_count.saturating_add(1_u32);
    let mut replay_view = recorded.initial_receipt_view;
    replay_view.record_disposition = EscalationRecordDisposition::DeduplicatedReplay;
    let receipt = OperatorEscalationReceiptProduct::try_new(
        OperatorEscalationReceiptProductConstructorParams {
            form_descriptor: recorded.receipt_form,
            view: replay_view,
        },
    )
    .map_err(|err| {
        build_substitute_error(
            sub,
            OperatorEscalationTypedFailure::MemberSource {
                disposition: OperatorEscalationDisposition::ValueRefusal,
                source: Box::new(err),
                member_identifier: Some(sub.declaration.identifier()),
            },
            MemberErrorContext {
                idempotency_key,
                escalated_capability: Some(recorded.initial_receipt_view.failed_capability),
            },
        )
    })?;
    Ok(OperatorEscalationOutput {
        acknowledgement_receipt: receipt,
    })
}
