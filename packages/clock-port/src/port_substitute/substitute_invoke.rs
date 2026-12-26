//! Secret-free `Debug`, `Display`, `std::error::Error`, and split [`IClockPort::read`] / [`IClockPort::wait_retry`] implementations for [`ClockPortSubstitute`] and [`ClockSubstituteError`].

use std::error::Error;
use std::fmt;
use std::sync::PoisonError;

use crate::acceptance::{
    AcceptClockFormsDeps, AcceptClockFormsParams, AcceptClockFormsPayload, AcceptedClockForms,
    accept_clock_forms,
};
use crate::declaration::{
    ClockDeclarationError, ClockFreshnessVerdict, ClockRequestView, ClockTimestampForm,
    ClockTimestampProduct, ClockTimestampView, EncodeClockTimestampParams, EvaluateFreshnessParams,
    FreshnessEvaluation, MIN_WALL_CLOCK_UNIX_MILLIS,
};
use crate::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams, ClockProductSlot,
    ClockRefusalDetail,
};
use crate::port::{
    ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, ClockPortReturn,
    IClockPort,
};

use super::checked_clock_add;
use super::interface::{
    ClockPortSubstitute, ClockSubstituteError, ClockSubstituteFault, ClockSubstituteServiceState,
    ClockSubstituteStateCore,
};

impl fmt::Debug for ClockPortSubstitute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClockPortSubstitute")
            .field("declaration", &self.declaration)
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl fmt::Display for ClockSubstituteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroInitialWallClock => write!(
                f,
                "clock substitute initial wall-clock timestamp must be at least {MIN_WALL_CLOCK_UNIX_MILLIS} ms"
            ),
            Self::TimestampOutOfBounds {
                actual_millis,
                max_millis,
            } => write!(
                f,
                "clock substitute timestamp or step {actual_millis} ms exceeds maximum {max_millis} ms"
            ),
            Self::FaultQueueOverflow {
                actual_count,
                max_count,
            } => write!(
                f,
                "clock substitute fault queue count {actual_count} exceeds maximum {max_count}"
            ),
            Self::ClockStepOverflow {
                base_millis,
                delta_millis,
                max_millis,
            } => write!(
                f,
                "clock substitute step {base_millis} ms + {delta_millis} ms overflows maximum {max_millis} ms"
            ),
            Self::ZeroWallRegressionDelta => {
                write!(
                    f,
                    "clock substitute wall-clock regression delta must be at least 1 ms"
                )
            }
            Self::WallRegressionBelowFloor {
                current_wall_unix_millis,
                backward_delta_millis,
                min_wall_unix_millis,
            } => write!(
                f,
                "clock substitute wall-clock regression {current_wall_unix_millis} ms - {backward_delta_millis} ms falls below minimum {min_wall_unix_millis} ms"
            ),
            Self::MalformedRequestReceipt { source } => {
                write!(
                    f,
                    "clock substitute rejected malformed request receipt: {source}"
                )
            }
            Self::TimestampEncodingRejected { source } => write!(
                f,
                "clock substitute rejected post-sample timestamp encoding: {source}"
            ),
            Self::InjectedFaultTriggered { fault, operation } => write!(
                f,
                "clock substitute injected fault {} ({}) triggered on {}",
                fault.name(),
                fault.disposition().name(),
                operation.name()
            ),
        }
    }
}

impl Error for ClockSubstituteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MalformedRequestReceipt { source }
            | Self::TimestampEncodingRejected { source } => Some(source),
            Self::ZeroInitialWallClock
            | Self::TimestampOutOfBounds { .. }
            | Self::FaultQueueOverflow { .. }
            | Self::ClockStepOverflow { .. }
            | Self::ZeroWallRegressionDelta
            | Self::WallRegressionBelowFloor { .. }
            | Self::InjectedFaultTriggered { .. } => None,
        }
    }
}

fn request_input_receipt_refusal() -> ClockError {
    ClockError::new(ClockErrorConstructorParams {
        disposition: ClockDisposition::ValueRefusal,
        cause: ClockErrorCause::RefusalDetail(ClockRefusalDetail::ReceiptFormRefusal {
            expected_slot: ClockProductSlot::RequestInput,
        }),
    })
}

fn value_refusal_member_error(error: ClockSubstituteError) -> ClockError {
    ClockError::new(ClockErrorConstructorParams {
        disposition: ClockDisposition::ValueRefusal,
        cause: ClockErrorCause::from_member_error(error),
    })
}

fn timestamp_encoding_rejected_error(source: ClockDeclarationError) -> ClockError {
    value_refusal_member_error(ClockSubstituteError::TimestampEncodingRejected { source })
}

fn execute_corrupted_reading(
    emitted_form: ClockTimestampForm,
    decoded_view: ClockRequestView,
    current_monotonic_millis: u64,
    fault: ClockSubstituteFault,
) -> ClockPortReturn {
    let corrupted_view = match decoded_view {
        ClockRequestView::WallClockSample => ClockTimestampView::WallClock { unix_millis: 0_u64 },
        ClockRequestView::MonotonicSample => ClockTimestampView::Monotonic {
            monotonic_millis: u64::MAX,
        },
        ClockRequestView::FreshnessWindowCheck {
            anchor_millis,
            require_nonzero_unix_anchor,
        } => ClockTimestampView::FreshnessEvaluated {
            anchor_millis,
            evaluated_unix_millis: 0_u64,
            evaluated_monotonic_millis: current_monotonic_millis,
            require_nonzero_unix_anchor,
            evaluation: FreshnessEvaluation {
                verdict: ClockFreshnessVerdict::FreshWithinWindow,
                delta_millis: 0_u64,
            },
        },
        ClockRequestView::RetryBackoffWait {
            computed_wait_millis,
            ..
        } => ClockTimestampView::RetryWindowCompleted {
            started_monotonic_millis: current_monotonic_millis,
            completed_monotonic_millis: current_monotonic_millis,
            waited_millis: computed_wait_millis,
        },
    };
    let source = match ClockTimestampProduct::encode(EncodeClockTimestampParams {
        form: emitted_form,
        view: corrupted_view,
    }) {
        Err(err) => err,
        Ok(_) => ClockDeclarationError::ZeroWallClockTimestamp,
    };
    Err(ClockError::new(ClockErrorConstructorParams {
        disposition: fault.disposition(),
        cause: ClockErrorCause::from_member_error(
            ClockSubstituteError::TimestampEncodingRejected { source },
        ),
    }))
}

fn execute_healthy_operation(
    core: &mut ClockSubstituteStateCore,
    accepted_forms: AcceptedClockForms,
    decoded_view: ClockRequestView,
) -> ClockPortReturn {
    let emitted_form = accepted_forms.emitted_timestamp_form;
    match decoded_view {
        ClockRequestView::WallClockSample => {
            let sampled_wall = core.current_wall_unix_millis;
            let next_wall = checked_clock_add(core.current_wall_unix_millis, core.auto_step_millis)
                .map_err(value_refusal_member_error)?;
            let next_monotonic =
                checked_clock_add(core.current_monotonic_millis, core.auto_step_millis)
                    .map_err(value_refusal_member_error)?;
            let product = ClockTimestampProduct::encode(EncodeClockTimestampParams {
                form: emitted_form,
                view: ClockTimestampView::WallClock {
                    unix_millis: sampled_wall,
                },
            })
            .map_err(timestamp_encoding_rejected_error)?;
            core.current_wall_unix_millis = next_wall;
            core.current_monotonic_millis = next_monotonic;
            Ok(product)
        }
        ClockRequestView::MonotonicSample => {
            let sampled_monotonic = core.current_monotonic_millis;
            let next_wall = checked_clock_add(core.current_wall_unix_millis, core.auto_step_millis)
                .map_err(value_refusal_member_error)?;
            let next_monotonic =
                checked_clock_add(core.current_monotonic_millis, core.auto_step_millis)
                    .map_err(value_refusal_member_error)?;
            let product = ClockTimestampProduct::encode(EncodeClockTimestampParams {
                form: emitted_form,
                view: ClockTimestampView::Monotonic {
                    monotonic_millis: sampled_monotonic,
                },
            })
            .map_err(timestamp_encoding_rejected_error)?;
            core.current_wall_unix_millis = next_wall;
            core.current_monotonic_millis = next_monotonic;
            Ok(product)
        }
        ClockRequestView::FreshnessWindowCheck {
            anchor_millis,
            require_nonzero_unix_anchor,
        } => {
            let next_wall = checked_clock_add(core.current_wall_unix_millis, core.auto_step_millis)
                .map_err(value_refusal_member_error)?;
            let next_monotonic =
                checked_clock_add(core.current_monotonic_millis, core.auto_step_millis)
                    .map_err(value_refusal_member_error)?;
            let ClockTimestampForm::FreshnessEvaluated(bounds) = emitted_form else {
                return Err(request_input_receipt_refusal());
            };
            let evaluated_millis = if require_nonzero_unix_anchor {
                core.current_wall_unix_millis
            } else {
                core.current_monotonic_millis
            };
            let evaluation = bounds
                .evaluate_freshness(EvaluateFreshnessParams {
                    anchor_millis,
                    evaluated_millis,
                    require_nonzero_unix_anchor,
                })
                .map_err(timestamp_encoding_rejected_error)?;
            let product = ClockTimestampProduct::encode(EncodeClockTimestampParams {
                form: emitted_form,
                view: ClockTimestampView::FreshnessEvaluated {
                    anchor_millis,
                    evaluated_unix_millis: core.current_wall_unix_millis,
                    evaluated_monotonic_millis: core.current_monotonic_millis,
                    require_nonzero_unix_anchor,
                    evaluation,
                },
            })
            .map_err(timestamp_encoding_rejected_error)?;
            core.current_wall_unix_millis = next_wall;
            core.current_monotonic_millis = next_monotonic;
            Ok(product)
        }
        ClockRequestView::RetryBackoffWait {
            computed_wait_millis,
            ..
        } => {
            let started_monotonic_millis = core.current_monotonic_millis;
            let completed_monotonic_millis =
                checked_clock_add(started_monotonic_millis, computed_wait_millis)
                    .map_err(value_refusal_member_error)?;
            let next_monotonic =
                checked_clock_add(completed_monotonic_millis, core.auto_step_millis)
                    .map_err(value_refusal_member_error)?;
            let wall_wait_delta = if core.couple_retry_wait_to_wall_clock {
                computed_wait_millis
            } else {
                0_u64
            };
            let wall_after_wait = checked_clock_add(core.current_wall_unix_millis, wall_wait_delta)
                .map_err(value_refusal_member_error)?;
            let next_wall = checked_clock_add(wall_after_wait, core.auto_step_millis)
                .map_err(value_refusal_member_error)?;
            let product = ClockTimestampProduct::encode(EncodeClockTimestampParams {
                form: emitted_form,
                view: ClockTimestampView::RetryWindowCompleted {
                    started_monotonic_millis,
                    completed_monotonic_millis,
                    waited_millis: computed_wait_millis,
                },
            })
            .map_err(timestamp_encoding_rejected_error)?;
            core.current_wall_unix_millis = next_wall;
            core.current_monotonic_millis = next_monotonic;
            core.accumulated_retry_wait_millis = core
                .accumulated_retry_wait_millis
                .saturating_add(computed_wait_millis);
            Ok(product)
        }
    }
}

impl ClockPortSubstitute {
    fn execute_operation(
        &self,
        params: ClockPortParams,
        payload: ClockPortPayload,
        expect_read: bool,
    ) -> ClockPortReturn {
        match payload.envelope {
            ClockInvocationEnvelope::ResumeByKey => {
                let mut core = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                core.invocation_count = core.invocation_count.saturating_add(1_u64);
                Err(request_input_receipt_refusal())
            }
            ClockInvocationEnvelope::Fresh(request_product) => {
                if params.plan_params.requested_form.is_read() != expect_read {
                    let mut core = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    core.invocation_count = core.invocation_count.saturating_add(1_u64);
                    return Err(request_input_receipt_refusal());
                }
                let accept_deps = AcceptClockFormsDeps {};
                match accept_clock_forms(
                    &accept_deps,
                    AcceptClockFormsParams {
                        declaration: self.declaration.clone(),
                        plan_params: params.plan_params,
                    },
                    AcceptClockFormsPayload {
                        request_form: request_product.form(),
                    },
                ) {
                    Err(_composition_refusal) => {
                        let mut core = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                        core.invocation_count = core.invocation_count.saturating_add(1_u64);
                        Err(request_input_receipt_refusal())
                    }
                    Ok(accepted_forms) => {
                        match request_product.decode_receipt(accepted_forms.accepted_request_form) {
                            Err(source) => {
                                let mut core =
                                    self.state.lock().unwrap_or_else(PoisonError::into_inner);
                                core.invocation_count = core.invocation_count.saturating_add(1_u64);
                                Err(value_refusal_member_error(
                                    ClockSubstituteError::MalformedRequestReceipt { source },
                                ))
                            }
                            Ok(decoded_view) => {
                                let mut core =
                                    self.state.lock().unwrap_or_else(PoisonError::into_inner);
                                core.invocation_count = core.invocation_count.saturating_add(1_u64);
                                let active_fault = match core.service_state {
                                    ClockSubstituteServiceState::FaultLatch(fault) => Some(fault),
                                    ClockSubstituteServiceState::Operational => {
                                        core.queued_faults.pop_front()
                                    }
                                };
                                match active_fault {
                                    Some(
                                        fault @ (ClockSubstituteFault::SourceUnavailable
                                        | ClockSubstituteFault::DeadlineElapsed),
                                    ) => Err(ClockError::new(ClockErrorConstructorParams {
                                        disposition: fault.disposition(),
                                        cause: ClockErrorCause::from_member_error(
                                            ClockSubstituteError::InjectedFaultTriggered {
                                                fault,
                                                operation: accepted_forms
                                                    .accepted_request_form
                                                    .operation_kind(),
                                            },
                                        ),
                                    })),
                                    Some(fault @ ClockSubstituteFault::ReadingCorrupted) => {
                                        execute_corrupted_reading(
                                            accepted_forms.emitted_timestamp_form,
                                            decoded_view,
                                            core.current_monotonic_millis,
                                            fault,
                                        )
                                    }
                                    None => execute_healthy_operation(
                                        &mut core,
                                        accepted_forms,
                                        decoded_view,
                                    ),
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

impl IClockPort for ClockPortSubstitute {
    fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
        self.execute_operation(params, payload, true)
    }

    fn wait_retry<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        Box::pin(async move { self.execute_operation(params, payload, false) })
    }
}
