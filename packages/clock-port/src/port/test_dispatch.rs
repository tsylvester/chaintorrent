//! Unit tests proving `&dyn IClockPort` and `Box<dyn IClockPort>` cohesive dynamic dispatch across all four `ClockRequestForm` arms.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationError, ClockDeclarationOverrides,
    ClockFreshnessVerdict, ClockOperationKind, ClockRequestForm, ClockRequestProductOverrides,
    ClockRequestView, ClockStagePlanParamsOverrides, ClockTimestampForm, ClockTimestampProduct,
    ClockTimestampView, EncodeClockTimestampParams, EvaluateFreshnessParams,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_clock_request_product, build_clock_stage_plan_params, build_freshness_window_bounds,
    build_retry_backoff_bounds,
};
use crate::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
    ClockErrorConstructorParamsOverrides, ClockProductSlot, ClockRefusalDetail,
    SyntheticClockMemberErrorOverrides, build_clock_error, build_synthetic_clock_member_error,
};

use super::interface::{
    ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, ClockPortReturn,
    IClockPort,
};
use super::mock::{
    ClockPortParamsOverrides, ClockPortPayloadOverrides, build_clock_port_params,
    build_clock_port_payload,
};

struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

pub(super) struct TestCohesiveClockPort {
    pub(super) declaration: ClockDeclaration,
    pub(super) sampled_unix_millis: u64,
    pub(super) sampled_monotonic_millis: u64,
    pub(super) operational_deadline_millis: u64,
}

impl TestCohesiveClockPort {
    fn receipt_refusal() -> ClockError {
        build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: Some(ClockErrorCause::RefusalDetail(
                ClockRefusalDetail::ReceiptFormRefusal {
                    expected_slot: ClockProductSlot::RequestInput,
                },
            )),
        })
    }

    fn value_refusal_from_declaration(err: ClockDeclarationError) -> ClockError {
        ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::ValueRefusal,
            cause: ClockErrorCause::from_member_error(err),
        })
    }
}

impl IClockPort for TestCohesiveClockPort {
    fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
        let _scope = payload.idempotency_key.scope_kind();
        let requested_form = params.plan_params.requested_form;
        if !requested_form.is_read()
            || !params
                .plan_params
                .required_authority_scope
                .permits_operation(requested_form.operation_kind())
            || !self
                .declaration
                .granted_authority_scope()
                .permits_scope(params.plan_params.required_authority_scope)
            || !self.declaration.accepts_request_form(requested_form)
        {
            return Err(Self::receipt_refusal());
        }
        let request = match payload.envelope {
            ClockInvocationEnvelope::Fresh(product) => product,
            ClockInvocationEnvelope::ResumeByKey => return Err(Self::receipt_refusal()),
        };
        if !self.declaration.accepts_request_form(request.form())
            || request.form() != requested_form
        {
            return Err(Self::receipt_refusal());
        }
        let decoded_view = request
            .decode_receipt(requested_form)
            .map_err(Self::value_refusal_from_declaration)?;
        let output_form = requested_form.expected_output_form();
        let output_view = match decoded_view {
            ClockRequestView::WallClockSample => ClockTimestampView::WallClock {
                unix_millis: self.sampled_unix_millis,
            },
            ClockRequestView::MonotonicSample => ClockTimestampView::Monotonic {
                monotonic_millis: self.sampled_monotonic_millis,
            },
            ClockRequestView::FreshnessWindowCheck {
                anchor_millis,
                require_nonzero_unix_anchor,
            } => {
                let bounds = match output_form {
                    ClockTimestampForm::FreshnessEvaluated(bounds) => bounds,
                    ClockTimestampForm::WallClock
                    | ClockTimestampForm::Monotonic
                    | ClockTimestampForm::RetryWindowCompleted(_) => {
                        return Err(Self::receipt_refusal());
                    }
                };
                let evaluated_millis = if require_nonzero_unix_anchor {
                    self.sampled_unix_millis
                } else {
                    self.sampled_monotonic_millis
                };
                let evaluation = bounds
                    .evaluate_freshness(EvaluateFreshnessParams {
                        anchor_millis,
                        evaluated_millis,
                        require_nonzero_unix_anchor,
                    })
                    .map_err(Self::value_refusal_from_declaration)?;
                ClockTimestampView::FreshnessEvaluated {
                    anchor_millis,
                    evaluated_unix_millis: self.sampled_unix_millis,
                    evaluated_monotonic_millis: self.sampled_monotonic_millis,
                    require_nonzero_unix_anchor,
                    evaluation,
                }
            }
            ClockRequestView::RetryBackoffWait { .. } => return Err(Self::receipt_refusal()),
        };
        ClockTimestampProduct::encode(EncodeClockTimestampParams {
            form: output_form,
            view: output_view,
        })
        .map_err(Self::value_refusal_from_declaration)
    }

    fn wait_retry<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        Box::pin(async move {
            let _scope = payload.idempotency_key.scope_kind();
            let requested_form = params.plan_params.requested_form;
            if requested_form.is_read()
                || !params
                    .plan_params
                    .required_authority_scope
                    .permits_operation(requested_form.operation_kind())
                || !self
                    .declaration
                    .granted_authority_scope()
                    .permits_scope(params.plan_params.required_authority_scope)
                || !self.declaration.accepts_request_form(requested_form)
            {
                return Err(Self::receipt_refusal());
            }
            let request = match payload.envelope {
                ClockInvocationEnvelope::Fresh(product) => product,
                ClockInvocationEnvelope::ResumeByKey => return Err(Self::receipt_refusal()),
            };
            if !self.declaration.accepts_request_form(request.form())
                || request.form() != requested_form
            {
                return Err(Self::receipt_refusal());
            }
            let decoded_view = request
                .decode_receipt(requested_form)
                .map_err(Self::value_refusal_from_declaration)?;
            let output_form = requested_form.expected_output_form();
            let computed_wait_millis = match decoded_view {
                ClockRequestView::RetryBackoffWait {
                    computed_wait_millis,
                    ..
                } => computed_wait_millis,
                ClockRequestView::WallClockSample
                | ClockRequestView::MonotonicSample
                | ClockRequestView::FreshnessWindowCheck { .. } => {
                    return Err(Self::receipt_refusal());
                }
            };
            if computed_wait_millis > self.operational_deadline_millis {
                return Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                    disposition: Some(ClockDisposition::PreEffectFailure),
                    cause: Some(ClockErrorCause::from_member_error(
                        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides {
                            operation: Some(ClockOperationKind::RetryBackoffWait),
                            diagnostic_code: Some(504_u32),
                        }),
                    )),
                }));
            }
            YieldOnce { yielded: false }.await;
            let completed_monotonic_millis = self
                .sampled_monotonic_millis
                .checked_add(computed_wait_millis)
                .ok_or_else(|| {
                    Self::value_refusal_from_declaration(
                        ClockDeclarationError::TimestampArithmeticOverflow,
                    )
                })?;
            ClockTimestampProduct::encode(EncodeClockTimestampParams {
                form: output_form,
                view: ClockTimestampView::RetryWindowCompleted {
                    started_monotonic_millis: self.sampled_monotonic_millis,
                    completed_monotonic_millis,
                    waited_millis: computed_wait_millis,
                },
            })
            .map_err(Self::value_refusal_from_declaration)
        })
    }
}

/// Covers: XA-06@v3, XA-10@v3
/// Contract: &dyn IClockPort shares safely across OS threads and dispatches direct synchronous read invocations emitting WallClock and Monotonic timestamp products.
/// Arrange: TestCohesiveClockPort behind &dyn IClockPort at unix_millis 1_700_000_020_000 and monotonic_millis 50_000 accepting WallClockSample and MonotonicSample.
/// Act: invoke borrowed_port.read inside std::thread::scope for WallClockSample on one worker thread and MonotonicSample on another worker thread.
/// Assert: WallClockSample decodes to a 12-byte WallClock { unix_millis: 1_700_000_020_000 } frame and MonotonicSample decodes to a 12-byte Monotonic { monotonic_millis: 50_000 } frame.
#[test]
fn dyn_clock_port_dispatches_wall_and_monotonic_samples_across_threads() {
    // Arrange
    let clock = TestCohesiveClockPort {
        declaration: build_clock_declaration(ClockDeclarationOverrides {
            identifier: None,
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
            accepted_request_forms: Some(std::collections::BTreeSet::from([
                ClockRequestForm::WallClockSample,
                ClockRequestForm::MonotonicSample,
            ])),
            can_raise_post_admission_refusal_or_failure: Some(true),
        }),
        sampled_unix_millis: 1_700_000_020_000_u64,
        sampled_monotonic_millis: 50_000_u64,
        operational_deadline_millis: 5_000_u64,
    };
    let borrowed_port: &dyn IClockPort = &clock;

    // Act
    let (wall_decoded, monotonic_decoded) = std::thread::scope(|scope| {
        let wall_handle = scope.spawn(|| {
            match borrowed_port.read(
                build_clock_port_params(ClockPortParamsOverrides::default()),
                build_clock_port_payload(ClockPortPayloadOverrides::default()),
            ) {
                Ok(product) => Some((
                    product.encoded_byte_length(),
                    product.decode_receipt(ClockTimestampForm::WallClock),
                )),
                Err(_) => None,
            }
        });
        let monotonic_handle = scope.spawn(|| {
            match borrowed_port.read(
                build_clock_port_params(ClockPortParamsOverrides {
                    plan_params: Some(build_clock_stage_plan_params(
                        ClockStagePlanParamsOverrides {
                            required_authority_scope: None,
                            requested_form: Some(ClockRequestForm::MonotonicSample),
                        },
                    )),
                }),
                build_clock_port_payload(ClockPortPayloadOverrides {
                    idempotency_key: None,
                    envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                        ClockRequestProductOverrides {
                            form: Some(ClockRequestForm::MonotonicSample),
                            view: None,
                        },
                    ))),
                }),
            ) {
                Ok(product) => Some((
                    product.encoded_byte_length(),
                    product.decode_receipt(ClockTimestampForm::Monotonic),
                )),
                Err(_) => None,
            }
        });
        (wall_handle.join().ok(), monotonic_handle.join().ok())
    });

    // Assert
    assert_eq!(
        wall_decoded,
        Some(Some((
            12_usize,
            Ok(ClockTimestampView::WallClock {
                unix_millis: 1_700_000_020_000_u64,
            }),
        )))
    );
    assert_eq!(
        monotonic_decoded,
        Some(Some((
            12_usize,
            Ok(ClockTimestampView::Monotonic {
                monotonic_millis: 50_000_u64,
            }),
        )))
    );
} // dyn_clock_port_dispatches_wall_and_monotonic_samples_across_threads

/// Covers: XA-06@v3
/// Contract: &dyn IClockPort::read dispatches FreshnessWindowCheck requests synchronously and separates FreshWithinWindow, StalePastWindow, and ClockRegressionDetected fail-closed under a stricter local policy cap.
/// Arrange: TestCohesiveClockPort behind &dyn IClockPort at unix_millis 1_700_000_020_000 and monotonic_millis 50_000 with declared window 60_000 ms and stricter local cap 15_000 ms across a three-row anchor table (1_700_000_005_000, 1_700_000_004_999, and 1_700_000_025_000).
/// Act: invoke borrowed_port.read for each anchor row and decode the emitted 55-byte ClockTimestampProduct.
/// Assert: each row decodes to its exact independent expected 55-byte V1 frame, anchor, evaluated timestamps, verdict, and unsigned delta_millis (15_000, 15_001, and 5_000).
#[test]
fn dyn_clock_port_evaluates_freshness_verdicts_under_stricter_local_cap() {
    // Arrange
    let freshness_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(60_000_u64),
        stricter_local_cap_millis: Some(Some(15_000_u64)),
    });
    let freshness_form = ClockRequestForm::FreshnessWindowCheck(freshness_bounds);
    let clock = TestCohesiveClockPort {
        declaration: build_clock_declaration(ClockDeclarationOverrides {
            identifier: None,
            granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
            accepted_request_forms: Some(std::collections::BTreeSet::from([freshness_form])),
            can_raise_post_admission_refusal_or_failure: Some(true),
        }),
        sampled_unix_millis: 1_700_000_020_000_u64,
        sampled_monotonic_millis: 50_000_u64,
        operational_deadline_millis: 5_000_u64,
    };
    let borrowed_port: &dyn IClockPort = &clock;
    let cases = [
        (
            "XA-06 FreshWithinWindow at exact 15_000 ms stricter local cap boundary",
            1_700_000_005_000_u64,
            ClockFreshnessVerdict::FreshWithinWindow,
            15_000_u64,
        ),
        (
            "XA-06 StalePastWindow at 15_001 ms exceeding stricter local cap inside 60_000 ms declared window",
            1_700_000_004_999_u64,
            ClockFreshnessVerdict::StalePastWindow,
            15_001_u64,
        ),
        (
            "XA-06 ClockRegressionDetected when anchor exceeds evaluated unix_millis by 5_000 ms",
            1_700_000_025_000_u64,
            ClockFreshnessVerdict::ClockRegressionDetected,
            5_000_u64,
        ),
    ];

    for (case_name, anchor_millis, expected_verdict, expected_delta_millis) in cases {
        // Act
        let actual = match borrowed_port.read(
            build_clock_port_params(ClockPortParamsOverrides {
                plan_params: Some(build_clock_stage_plan_params(
                    ClockStagePlanParamsOverrides {
                        required_authority_scope: None,
                        requested_form: Some(freshness_form),
                    },
                )),
            }),
            build_clock_port_payload(ClockPortPayloadOverrides {
                idempotency_key: None,
                envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                    ClockRequestProductOverrides {
                        form: Some(freshness_form),
                        view: Some(ClockRequestView::FreshnessWindowCheck {
                            anchor_millis,
                            require_nonzero_unix_anchor: true,
                        }),
                    },
                ))),
            }),
        ) {
            Ok(product) => match product
                .decode_receipt(ClockTimestampForm::FreshnessEvaluated(freshness_bounds))
            {
                Ok(ClockTimestampView::FreshnessEvaluated {
                    anchor_millis: actual_anchor,
                    evaluated_unix_millis,
                    evaluated_monotonic_millis,
                    require_nonzero_unix_anchor,
                    evaluation,
                }) => Some((
                    product.encoded_byte_length(),
                    actual_anchor,
                    evaluated_unix_millis,
                    evaluated_monotonic_millis,
                    require_nonzero_unix_anchor,
                    evaluation.verdict,
                    evaluation.delta_millis,
                )),
                Ok(
                    ClockTimestampView::WallClock { .. }
                    | ClockTimestampView::Monotonic { .. }
                    | ClockTimestampView::RetryWindowCompleted { .. },
                )
                | Err(_) => None,
            },
            Err(_) => None,
        };

        // Assert
        assert_eq!(
            actual,
            Some((
                55_usize,
                anchor_millis,
                1_700_000_020_000_u64,
                50_000_u64,
                true,
                expected_verdict,
                expected_delta_millis,
            )),
            "{case_name}"
        );
    }
} // dyn_clock_port_evaluates_freshness_verdicts_under_stricter_local_cap

/// Covers: XA-10@v3
/// Contract: Box<dyn IClockPort>::wait_retry dispatches a non-blocking RetryBackoffWait across Pending and Ready polls on ClockCallFuture and emits a 48-byte RetryWindowCompleted product satisfying checked monotonic addition.
/// Arrange: TestCohesiveClockPort inside Box<dyn IClockPort> at monotonic_millis 50_000 with RetryBackoffBounds (base 250 ms, ceiling 10_000 ms, 6 attempts) and attempt 2 with 50 ms jitter (computed_wait_millis 1_050).
/// Act: invoke boxed_port.wait_retry, poll ClockCallFuture once expecting Poll::Pending, and poll a second time to decode the completed product.
/// Assert: first poll returns Poll::Pending and second poll decodes to a 48-byte RetryWindowCompleted { started_monotonic_millis: 50_000, completed_monotonic_millis: 51_050, waited_millis: 1_050 }.
#[test]
fn boxed_dyn_clock_port_completes_multi_poll_retry_backoff_wait() {
    // Arrange
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(250_u64),
        max_ceiling_millis: Some(10_000_u64),
        max_attempts: Some(6_u32),
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let boxed_port: Box<dyn IClockPort> = Box::new(TestCohesiveClockPort {
        declaration: build_clock_declaration(ClockDeclarationOverrides {
            identifier: None,
            granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
            accepted_request_forms: Some(std::collections::BTreeSet::from([retry_form])),
            can_raise_post_admission_refusal_or_failure: Some(true),
        }),
        sampled_unix_millis: 1_700_000_020_000_u64,
        sampled_monotonic_millis: 50_000_u64,
        operational_deadline_millis: 5_000_u64,
    });
    let mut retry_future = boxed_port.wait_retry(
        build_clock_port_params(ClockPortParamsOverrides {
            plan_params: Some(build_clock_stage_plan_params(
                ClockStagePlanParamsOverrides {
                    required_authority_scope: None,
                    requested_form: Some(retry_form),
                },
            )),
        }),
        build_clock_port_payload(ClockPortPayloadOverrides {
            idempotency_key: None,
            envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides {
                    form: Some(retry_form),
                    view: Some(ClockRequestView::RetryBackoffWait {
                        attempt_index: 2_u32,
                        jitter_millis: 50_u64,
                        computed_wait_millis: 1_050_u64,
                    }),
                },
            ))),
        }),
    );
    let mut context = Context::from_waker(Waker::noop());

    // Act
    let first_poll_is_pending = matches!(retry_future.as_mut().poll(&mut context), Poll::Pending);
    let second_poll_decoded = match retry_future.as_mut().poll(&mut context) {
        Poll::Ready(Ok(product)) => Some((
            product.encoded_byte_length(),
            product.decode_receipt(ClockTimestampForm::RetryWindowCompleted(retry_bounds)),
        )),
        Poll::Ready(Err(_)) | Poll::Pending => None,
    };

    // Assert
    assert!(first_poll_is_pending);
    assert_eq!(
        second_poll_decoded,
        Some((
            48_usize,
            Ok(ClockTimestampView::RetryWindowCompleted {
                started_monotonic_millis: 50_000_u64,
                completed_monotonic_millis: 51_050_u64,
                waited_millis: 1_050_u64,
            }),
        ))
    );
} // boxed_dyn_clock_port_completes_multi_poll_retry_backoff_wait
