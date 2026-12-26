//! Direct workspace `tracing` instrumentation helpers and injected `clock-port/call` sampling helpers for [`super`] (`XA-03`, `XA-04`, `RO-05`).

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::call::{CallClockDeps, CallClockParams, CallClockPayload, read_clock};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockRequestForm, ClockRequestProduct, ClockRequestView,
    ClockStagePlanParams, ClockTimestampForm, ClockTimestampView, EncodeClockRequestParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port::ClockInvocationEnvelope;
use operator_escalation_port::declaration::{
    EscalatedCapabilityKind, EscalatedDurableJobState, EscalationRecordDisposition,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationReceiptFormDescriptor,
};
use operator_escalation_port::error::{OperatorEscalationError, OperatorEscalationRefusalKind};

use crate::error::{
    IpcEscalationCallPhase, IpcEscalationClockOperation, IpcOperatorEscalationError,
    IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorParams,
};

use super::interface::InternalClockSampleReturn;

pub(super) struct ClockSampleContext {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) phase: IpcEscalationCallPhase,
    pub(super) escalated_capability: Option<EscalatedCapabilityKind>,
    pub(super) durable_job_state: Option<EscalatedDurableJobState>,
}

pub(super) struct OutcomeEventContext {
    pub(super) alert_form: OperatorEscalationAlertFormDescriptor,
    pub(super) receipt_form: OperatorEscalationReceiptFormDescriptor,
}

pub(super) fn emit_setting_event(setting: &'static str, observed_value: u64) {
    tracing::warn!(
        setting = setting,
        observed_value = observed_value,
        "adapter_operator_escalation_ipc_setting_bound_observed"
    );
}

pub(super) fn emit_success_outcome_event(
    ctx: OutcomeEventContext,
    record_disposition: Option<EscalationRecordDisposition>,
) {
    let disposition_name = record_disposition.map_or("absent", EscalationRecordDisposition::name);
    tracing::info!(
        outcome = "ok",
        alert_form = ctx.alert_form.name(),
        receipt_form = ctx.receipt_form.name(),
        record_disposition = disposition_name,
        "adapter_operator_escalation_ipc_completed"
    );
}

pub(super) fn emit_error_outcome_event(ctx: OutcomeEventContext, err: &OperatorEscalationError) {
    let refusal_kind_name = err
        .refusal_kind()
        .map_or("none", OperatorEscalationRefusalKind::name);
    tracing::warn!(
        outcome = "error",
        disposition = err.disposition().name(),
        refusal_kind = refusal_kind_name,
        degraded_dependency = err.degraded_dependency().name(),
        recovery_action = err.recovery_action().name(),
        alert_form = ctx.alert_form.name(),
        receipt_form = ctx.receipt_form.name(),
        "adapter_operator_escalation_ipc_failed"
    );
}

pub(super) fn wrap_adapter_error(
    cause: IpcOperatorEscalationErrorCause,
    idempotency_key: StageIdempotencyKey,
    escalated_capability: Option<EscalatedCapabilityKind>,
    durable_job_state: Option<EscalatedDurableJobState>,
) -> Box<OperatorEscalationError> {
    let member_error = IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
        cause,
        escalated_capability,
        durable_job_state,
    });
    let degraded_dependency = member_error.degraded_dependency();
    let recovery_action = member_error.recovery_action();
    let capability = member_error.escalated_capability();
    let failure = member_error.into_typed_failure();
    Box::new(
        operator_escalation_port::error::OperatorEscalationError::new(
            operator_escalation_port::error::OperatorEscalationErrorParams {
                failure,
                degraded_dependency,
                recovery_action,
                idempotency_key: Some(idempotency_key),
                escalated_capability: capability,
            },
        ),
    )
}

fn wrap_clock_error(
    ctx: &ClockSampleContext,
    operation: IpcEscalationClockOperation,
    source: ClockError,
) -> Box<OperatorEscalationError> {
    wrap_adapter_error(
        IpcOperatorEscalationErrorCause::Clock {
            phase: ctx.phase,
            operation,
            source: Box::new(source),
        },
        ctx.idempotency_key,
        ctx.escalated_capability,
        ctx.durable_job_state,
    )
}

pub(super) fn sample_wall_clock_millis(
    clock: &CallClockDeps,
    ctx: &ClockSampleContext,
) -> InternalClockSampleReturn {
    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::WallClockSample,
        view: ClockRequestView::WallClockSample,
    })
    .map_err(|err| {
        wrap_clock_error(
            ctx,
            IpcEscalationClockOperation::WallClock,
            ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::from_member_error(err),
            }),
        )
    })?;
    let timestamp = read_clock(
        clock,
        CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                requested_form: ClockRequestForm::WallClockSample,
            },
        },
        CallClockPayload {
            idempotency_key: ctx.idempotency_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .map_err(|err| wrap_clock_error(ctx, IpcEscalationClockOperation::WallClock, err))?;

    let decoded = timestamp
        .decode_receipt(ClockTimestampForm::WallClock)
        .map_err(|err| {
            wrap_clock_error(
                ctx,
                IpcEscalationClockOperation::WallClock,
                ClockError::new(ClockErrorConstructorParams {
                    disposition: ClockDisposition::ValueRefusal,
                    cause: ClockErrorCause::from_member_error(err),
                }),
            )
        })?;
    match decoded {
        ClockTimestampView::WallClock { unix_millis } => Ok(unix_millis),
        ClockTimestampView::Monotonic { .. }
        | ClockTimestampView::FreshnessEvaluated { .. }
        | ClockTimestampView::RetryWindowCompleted { .. } => Err(wrap_clock_error(
            ctx,
            IpcEscalationClockOperation::WallClock,
            ClockError::new(ClockErrorConstructorParams {
                disposition: ClockDisposition::ValueRefusal,
                cause: ClockErrorCause::from_member_error(
                    clock_port::declaration::ClockDeclarationError::EncodedFormBoundsMismatch,
                ),
            }),
        )),
    }
}

pub(super) fn build_replayed_observed_failure(
    idempotency_key: StageIdempotencyKey,
    fencing_token: boundary_wrappers::idempotency_primitives::FencingToken,
    fact_kind: boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind,
    observed_ts: u64,
    phase: IpcEscalationCallPhase,
    escalated_capability: Option<EscalatedCapabilityKind>,
    durable_job_state: Option<EscalatedDurableJobState>,
) -> Box<OperatorEscalationError> {
    let observation =
        match boundary_wrappers::idempotency_primitives::ObservedServiceSettlement::try_new(
            boundary_wrappers::idempotency_primitives::ObservedServiceSettlementConstructorParams {
                fact_kind,
                observed_at_unix_millis: observed_ts,
                observed_fact_bytes: Vec::new(),
            },
        ) {
            Ok(obs) => obs,
            Err(err) => {
                return wrap_adapter_error(
                IpcOperatorEscalationErrorCause::ProductCodec {
                    phase,
                    source: Box::new(
                        operator_escalation_port::declaration::OperatorEscalationDeclarationError::IdempotencyPrimitive(err),
                    ),
                },
                idempotency_key,
                escalated_capability,
                durable_job_state,
            );
            }
        };
    let outcome =
        match boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome::try_new(
            boundary_wrappers::idempotency_primitives::ObservedSettlementOutcomeConstructorParams {
                record_version:
                    boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion::V1,
                fencing_token,
                settled_at_unix_millis: observed_ts,
                observation,
            },
        ) {
            Ok(out) => out,
            Err(err) => {
                return wrap_adapter_error(
                IpcOperatorEscalationErrorCause::ProductCodec {
                    phase,
                    source: Box::new(
                        operator_escalation_port::declaration::OperatorEscalationDeclarationError::IdempotencyPrimitive(err),
                    ),
                },
                idempotency_key,
                escalated_capability,
                durable_job_state,
            );
            }
        };
    Box::new(OperatorEscalationError::new(
        operator_escalation_port::error::OperatorEscalationErrorParams {
            failure: operator_escalation_port::error::OperatorEscalationTypedFailure::ReplayedFailure {
                disposition:
                    operator_escalation_port::error::OperatorEscalationReplayDisposition::ValueRefusal,
                outcome,
                member_identifier: Some(
                    operator_escalation_port::declaration::OperatorEscalationIdentifier::Ipc,
                ),
            },
            degraded_dependency:
                operator_escalation_port::declaration::DegradedDependencyKind::LocalIpcChannel,
            recovery_action:
                operator_escalation_port::declaration::OperatorRecoveryAction::RunGuidedRepair,
            idempotency_key: Some(idempotency_key),
            escalated_capability,
        },
    ))
}
