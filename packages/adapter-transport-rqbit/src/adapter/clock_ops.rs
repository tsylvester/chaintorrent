//! Private split `clock-port/call` monotonic deadline reads (`read_clock`) and deadlined
//! exponential-backoff retry waits (`wait_clock_retry`) for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::call::{
    CallClockDeps, CallClockParams, CallClockPayload, read_clock, wait_clock_retry,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockRequestProduct, ClockRequestView, ClockStagePlanParams, ClockTimestampForm,
    ClockTimestampView, EncodeClockRequestParams, RetryBackoffBounds, RetryBackoffDelayParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port::ClockInvocationEnvelope;
use tracing::Instrument;
use transport_port::declaration::TransportOperationKind;
use transport_port::error::TransportError;

use crate::error::{RqbitClockErrorParams, RqbitTransportError};

use super::interface::InternalAdapterReturn;
use super::telemetry;

fn clock_receipt_refusal(
    transport_operation: TransportOperationKind,
    clock_operation: ClockOperationKind,
    expected_slot: ClockProductSlot,
) -> Box<TransportError> {
    let source = ClockError::new(ClockErrorConstructorParams {
        disposition: ClockDisposition::ValueRefusal,
        cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot,
        }),
    });
    Box::new(
        RqbitTransportError::from_clock_error(RqbitClockErrorParams {
            transport_operation: Some(transport_operation),
            clock_operation,
            source,
        })
        .into_transport_error(),
    )
}

pub(super) fn read_monotonic_millis(
    clock_deps: &CallClockDeps,
    transport_operation: TransportOperationKind,
    idempotency_key: StageIdempotencyKey,
) -> InternalAdapterReturn<u64> {
    let clock_op = ClockOperationKind::MonotonicSample;
    let span = telemetry::clock_call_span(transport_operation, clock_op);
    span.in_scope(|| {
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .map_err(|_| {
            clock_receipt_refusal(
                transport_operation,
                clock_op,
                ClockProductSlot::RequestInput,
            )
        })?;

        let timestamp = read_clock(
            clock_deps,
            CallClockParams {
                identifier: ClockIdentifier::OsClock,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
                    requested_form: ClockRequestForm::MonotonicSample,
                },
            },
            CallClockPayload {
                idempotency_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        )
        .map_err(|source| {
            Box::new(
                RqbitTransportError::from_clock_error(RqbitClockErrorParams {
                    transport_operation: Some(transport_operation),
                    clock_operation: clock_op,
                    source,
                })
                .into_transport_error(),
            )
        })?;

        let decoded = timestamp
            .decode_receipt(ClockTimestampForm::Monotonic)
            .map_err(|_| {
                clock_receipt_refusal(
                    transport_operation,
                    clock_op,
                    ClockProductSlot::TimestampOutput,
                )
            })?;

        match decoded {
            ClockTimestampView::Monotonic { monotonic_millis } => Ok(monotonic_millis),
            ClockTimestampView::WallClock { .. }
            | ClockTimestampView::FreshnessEvaluated { .. }
            | ClockTimestampView::RetryWindowCompleted { .. } => Err(clock_receipt_refusal(
                transport_operation,
                clock_op,
                ClockProductSlot::TimestampOutput,
            )),
        }
    })
}

pub(super) async fn wait_backoff_retry(
    clock_deps: &CallClockDeps,
    transport_operation: TransportOperationKind,
    idempotency_key: StageIdempotencyKey,
    bounds: RetryBackoffBounds,
    attempt_index: u32,
) -> InternalAdapterReturn<u64> {
    let clock_op = ClockOperationKind::RetryBackoffWait;
    let computed_wait_millis = bounds
        .compute_backoff_delay(RetryBackoffDelayParams {
            attempt_index,
            jitter_millis: 0_u64,
        })
        .map_err(|_| {
            clock_receipt_refusal(
                transport_operation,
                clock_op,
                ClockProductSlot::RequestInput,
            )
        })?;

    let request = ClockRequestProduct::encode(EncodeClockRequestParams {
        form: ClockRequestForm::RetryBackoffWait(bounds),
        view: ClockRequestView::RetryBackoffWait {
            attempt_index,
            jitter_millis: 0_u64,
            computed_wait_millis,
        },
    })
    .map_err(|_| {
        clock_receipt_refusal(
            transport_operation,
            clock_op,
            ClockProductSlot::RequestInput,
        )
    })?;

    let span = telemetry::clock_call_span(transport_operation, clock_op);
    wait_clock_retry(
        clock_deps,
        CallClockParams {
            identifier: ClockIdentifier::OsClock,
            plan_params: ClockStagePlanParams {
                required_authority_scope: ClockAuthorityScope::MonotonicReadAndWait,
                requested_form: ClockRequestForm::RetryBackoffWait(bounds),
            },
        },
        CallClockPayload {
            idempotency_key,
            envelope: ClockInvocationEnvelope::Fresh(request),
        },
    )
    .instrument(span)
    .await
    .map_err(|source| {
        Box::new(
            RqbitTransportError::from_clock_error(RqbitClockErrorParams {
                transport_operation: Some(transport_operation),
                clock_operation: clock_op,
                source,
            })
            .into_transport_error(),
        )
    })?;

    Ok(computed_wait_millis)
}
