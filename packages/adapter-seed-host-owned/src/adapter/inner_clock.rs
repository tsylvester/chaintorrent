//! Split `clock-port/call` synchronous no-deadline reads (`MonotonicSample`, `WallClockSample`) vs.
//! separate future-returning deadlined `wait_clock_retry` waits (`XA-10@v3`), plus UTC weekday/minute
//! projection for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use clock_port::call::{CallClockParams, CallClockPayload, read_clock, wait_clock_retry};
use clock_port::declaration::{
    ClockAuthorityScope, ClockOperationKind, ClockRequestForm, ClockRequestProduct,
    ClockRequestView, ClockStagePlanParams, ClockTimestampForm, ClockTimestampView,
    EncodeClockRequestParams, RetryBackoffBounds, RetryBackoffBoundsParams,
};
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use clock_port::port::ClockInvocationEnvelope;
use seed_host_port::declaration::SeedHostOperationKind;
use tracing::Span;

use crate::error::{
    OwnedCallDeadlineExpiredErrorParams, OwnedClockDependencyErrorParams, OwnedDeadlinePhase,
    OwnedSeedHostError,
};
use crate::settings::ScheduleDayOfWeek;

use super::interface::OwnedSeedHostAdapter;
use super::telemetry::{create_inner_call_span, emit_deadline_expired, emit_inner_call_outcome};

const MILLIS_PER_MINUTE: u64 = 60_000_u64;
const MINUTES_PER_DAY_U64: u64 = 1_440_u64;
const DAYS_PER_WEEK: u64 = 7_u64;

/// Projects Unix milliseconds (where `1970-01-01` is Thursday) onto `(ScheduleDayOfWeek, utc_minute_of_day)`.
pub(super) fn unix_millis_to_utc_day_and_minute(unix_millis: u64) -> (ScheduleDayOfWeek, u16) {
    let total_minutes = unix_millis / MILLIS_PER_MINUTE;
    let minute_of_day = u16::try_from(total_minutes % MINUTES_PER_DAY_U64).unwrap_or(0_u16);
    let days_since_epoch = total_minutes / MINUTES_PER_DAY_U64;
    let weekday_index = days_since_epoch.wrapping_add(3_u64) % DAYS_PER_WEEK;
    let day = match weekday_index {
        0 => ScheduleDayOfWeek::Monday,
        1 => ScheduleDayOfWeek::Tuesday,
        2 => ScheduleDayOfWeek::Wednesday,
        3 => ScheduleDayOfWeek::Thursday,
        4 => ScheduleDayOfWeek::Friday,
        5 => ScheduleDayOfWeek::Saturday,
        _ => ScheduleDayOfWeek::Sunday,
    };
    (day, minute_of_day)
}

fn clock_receipt_error(
    operation: SeedHostOperationKind,
    clock_operation: ClockOperationKind,
    expected_slot: ClockProductSlot,
) -> OwnedSeedHostError {
    OwnedSeedHostError::from_clock_error(OwnedClockDependencyErrorParams {
        operation: Some(operation),
        clock_operation,
        source: ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
                expected_slot,
            }),
        }),
    })
}

impl OwnedSeedHostAdapter {
    pub(super) fn read_monotonic_millis(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
    ) -> Result<u64, OwnedSeedHostError> {
        let inner_span = create_inner_call_span(invoke_span, "clock", "monotonic_sample");
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::MonotonicSample,
            view: ClockRequestView::MonotonicSample,
        })
        .map_err(|_| {
            emit_inner_call_outcome(&inner_span, "clock", "monotonic_sample", false);
            clock_receipt_error(
                operation,
                ClockOperationKind::MonotonicSample,
                ClockProductSlot::RequestInput,
            )
        })?;
        let result = read_clock(
            &self.inner_deps.clock_deps,
            CallClockParams {
                identifier: self.inner_deps.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
                    requested_form: ClockRequestForm::MonotonicSample,
                },
            },
            CallClockPayload {
                idempotency_key: stage_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        );
        match result {
            Ok(ts_product) => match ts_product.decode_receipt(ClockTimestampForm::Monotonic) {
                Ok(ClockTimestampView::Monotonic { monotonic_millis }) => {
                    emit_inner_call_outcome(&inner_span, "clock", "monotonic_sample", true);
                    Ok(monotonic_millis)
                }
                _ => {
                    emit_inner_call_outcome(&inner_span, "clock", "monotonic_sample", false);
                    Err(clock_receipt_error(
                        operation,
                        ClockOperationKind::MonotonicSample,
                        ClockProductSlot::TimestampOutput,
                    ))
                }
            },
            Err(clock_err) => {
                emit_inner_call_outcome(&inner_span, "clock", "monotonic_sample", false);
                Err(OwnedSeedHostError::from_clock_error(
                    OwnedClockDependencyErrorParams {
                        operation: Some(operation),
                        clock_operation: ClockOperationKind::MonotonicSample,
                        source: clock_err,
                    },
                ))
            }
        }
    }

    pub(super) fn read_wall_clock_millis(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
    ) -> Result<u64, OwnedSeedHostError> {
        let inner_span = create_inner_call_span(invoke_span, "clock", "wall_clock_sample");
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::WallClockSample,
            view: ClockRequestView::WallClockSample,
        })
        .map_err(|_| {
            emit_inner_call_outcome(&inner_span, "clock", "wall_clock_sample", false);
            clock_receipt_error(
                operation,
                ClockOperationKind::WallClockSample,
                ClockProductSlot::RequestInput,
            )
        })?;
        let result = read_clock(
            &self.inner_deps.clock_deps,
            CallClockParams {
                identifier: self.inner_deps.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::WallClockReadOnly,
                    requested_form: ClockRequestForm::WallClockSample,
                },
            },
            CallClockPayload {
                idempotency_key: stage_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        );
        match result {
            Ok(ts_product) => match ts_product.decode_receipt(ClockTimestampForm::WallClock) {
                Ok(ClockTimestampView::WallClock { unix_millis }) => {
                    emit_inner_call_outcome(&inner_span, "clock", "wall_clock_sample", true);
                    Ok(unix_millis)
                }
                _ => {
                    emit_inner_call_outcome(&inner_span, "clock", "wall_clock_sample", false);
                    Err(clock_receipt_error(
                        operation,
                        ClockOperationKind::WallClockSample,
                        ClockProductSlot::TimestampOutput,
                    ))
                }
            },
            Err(clock_err) => {
                emit_inner_call_outcome(&inner_span, "clock", "wall_clock_sample", false);
                Err(OwnedSeedHostError::from_clock_error(
                    OwnedClockDependencyErrorParams {
                        operation: Some(operation),
                        clock_operation: ClockOperationKind::WallClockSample,
                        source: clock_err,
                    },
                ))
            }
        }
    }

    pub(super) fn check_deadline(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        deadline_monotonic_millis: u64,
        in_flight: bool,
    ) -> Result<u64, OwnedSeedHostError> {
        let now_mono = self.read_monotonic_millis(invoke_span, operation, stage_key)?;
        if now_mono >= deadline_monotonic_millis {
            let ceiling = self.settings.call_deadline_millis();
            emit_deadline_expired(invoke_span, ceiling);
            let phase = if in_flight {
                OwnedDeadlinePhase::AmbiguousInFlight
            } else {
                OwnedDeadlinePhase::PreEffect {
                    unconsumed_single_use_ticket: None,
                }
            };
            return Err(OwnedSeedHostError::from_call_deadline_expired(
                OwnedCallDeadlineExpiredErrorParams {
                    operation: Some(operation),
                    deadline_millis: ceiling,
                    phase,
                },
            ));
        }
        Ok(deadline_monotonic_millis.saturating_sub(now_mono))
    }

    pub(super) async fn wait_retry_backoff(
        &self,
        invoke_span: &Span,
        operation: SeedHostOperationKind,
        stage_key: StageIdempotencyKey,
        attempt_index: u32,
        wait_millis: u64,
    ) -> Result<(), OwnedSeedHostError> {
        let inner_span = create_inner_call_span(invoke_span, "clock", "retry_backoff_wait");
        let member_bounds = self
            .inner_deps
            .clock_deps
            .members
            .get(&self.inner_deps.clock_identifier)
            .and_then(|m| {
                m.declaration.accepted_request_forms().iter().find_map(|f| {
                    if let ClockRequestForm::RetryBackoffWait(b) = f {
                        Some(*b)
                    } else {
                        None
                    }
                })
            });
        let bounds = match member_bounds {
            Some(b) => b,
            None => RetryBackoffBounds::try_new(RetryBackoffBoundsParams {
                base_delay_millis: wait_millis.max(1_u64),
                max_ceiling_millis: self
                    .settings
                    .call_deadline_millis()
                    .max(wait_millis.max(1_u64)),
                max_attempts: 4_u32,
            })
            .map_err(|_| {
                emit_inner_call_outcome(&inner_span, "clock", "retry_backoff_wait", false);
                clock_receipt_error(
                    operation,
                    ClockOperationKind::RetryBackoffWait,
                    ClockProductSlot::RequestInput,
                )
            })?,
        };
        let bounded_attempt = attempt_index.min(bounds.max_attempts().saturating_sub(1_u32));
        let shift = bounded_attempt.min(62_u32);
        let computed_wait_millis = bounds
            .base_delay_millis()
            .saturating_mul(1_u64 << shift)
            .min(bounds.max_ceiling_millis());
        let request = ClockRequestProduct::encode(EncodeClockRequestParams {
            form: ClockRequestForm::RetryBackoffWait(bounds),
            view: ClockRequestView::RetryBackoffWait {
                attempt_index: bounded_attempt,
                computed_wait_millis,
                jitter_millis: 0_u64,
            },
        })
        .map_err(|_| {
            emit_inner_call_outcome(&inner_span, "clock", "retry_backoff_wait", false);
            clock_receipt_error(
                operation,
                ClockOperationKind::RetryBackoffWait,
                ClockProductSlot::RequestInput,
            )
        })?;
        let result = wait_clock_retry(
            &self.inner_deps.clock_deps,
            CallClockParams {
                identifier: self.inner_deps.clock_identifier,
                plan_params: ClockStagePlanParams {
                    required_authority_scope: ClockAuthorityScope::WallAndMonotonicReadAndWait,
                    requested_form: ClockRequestForm::RetryBackoffWait(bounds),
                },
            },
            CallClockPayload {
                idempotency_key: stage_key,
                envelope: ClockInvocationEnvelope::Fresh(request),
            },
        )
        .await;
        match result {
            Ok(_) => {
                emit_inner_call_outcome(&inner_span, "clock", "retry_backoff_wait", true);
                Ok(())
            }
            Err(clock_err) => {
                emit_inner_call_outcome(&inner_span, "clock", "retry_backoff_wait", false);
                Err(OwnedSeedHostError::from_clock_error(
                    OwnedClockDependencyErrorParams {
                        operation: Some(operation),
                        clock_operation: ClockOperationKind::RetryBackoffWait,
                        source: clock_err,
                    },
                ))
            }
        }
    }
}
