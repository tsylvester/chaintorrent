//! Unit tests proving `read_clock` and `wait_clock_retry` dispatch, fail-closed receipt refusals, error propagation, output-form verification, and `WiredClockMember` diagnostics.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::mpsc::SyncSender;
use std::task::{Context, Poll, Waker};

use crate::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationError, ClockDeclarationOverrides,
    ClockFreshnessVerdict, ClockIdentifier, ClockOperationKind, ClockRequestForm,
    ClockRequestProductOverrides, ClockRequestView, ClockStagePlanParamsOverrides,
    ClockTimestampForm, ClockTimestampProduct, ClockTimestampProductOverrides, ClockTimestampView,
    EncodeClockTimestampParamsOverrides, EvaluateFreshnessParamsOverrides,
    FreshnessWindowBoundsOverrides, RetryBackoffBoundsOverrides, build_clock_declaration,
    build_clock_request_product, build_clock_stage_plan_params, build_clock_timestamp_product,
    build_encode_clock_timestamp_params, build_evaluate_freshness_params,
    build_freshness_window_bounds, build_retry_backoff_bounds,
};
use crate::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    ClockProductSlot, ClockRefusalDetail, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use crate::port::{
    ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, ClockPortReturn,
    IClockPort,
};

use super::interface::{
    CallClockDeps, CallClockFuture, CallClockParams, CallClockPayload, CallClockReturn,
    ClockPortHandle, ClockPortMemberTable, ReadClockFn, WaitClockRetryFn, WiredClockMember,
};
use super::mock::{
    CallClockDepsOverrides, CallClockParamsOverrides, CallClockPayloadOverrides,
    WiredClockMemberOverrides, build_call_clock_deps, build_call_clock_params,
    build_call_clock_payload, build_wired_clock_member, mock_read_clock, mock_wait_clock_retry,
};
use super::{read_clock, wait_clock_retry};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
const fn assert_send<T: Send>() {}

pub(super) struct YieldOnce {
    pub(super) yielded: bool,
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

pub(super) fn poll_future_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let mut context = Context::from_waker(Waker::noop());
    for _ in 0_usize..4_096_usize {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
    }
    panic!("test future exceeded 4096 synchronous polls without resolving");
}

pub(super) struct TestCohesiveClockPort {
    declaration: ClockDeclaration,
    sampled_unix_millis: u64,
    sampled_monotonic_millis: u64,
    operational_deadline_millis: u64,
    observer: Option<SyncSender<ClockPortParams>>,
    private_diagnostic_tag: &'static str,
}

impl TestCohesiveClockPort {
    pub(super) fn new(
        declaration: ClockDeclaration,
        sampled_unix_millis: u64,
        sampled_monotonic_millis: u64,
        operational_deadline_millis: u64,
        observer: Option<SyncSender<ClockPortParams>>,
    ) -> Self {
        Self {
            declaration,
            sampled_unix_millis,
            sampled_monotonic_millis,
            operational_deadline_millis,
            observer,
            private_diagnostic_tag: "OPAQUE_ADAPTER_INTERNAL_STATE_SENTINEL",
        }
    }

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

    fn decode_value_refusal(error: ClockDeclarationError) -> ClockError {
        build_clock_error(ClockErrorConstructorParamsOverrides {
            disposition: Some(ClockDisposition::ValueRefusal),
            cause: Some(ClockErrorCause::from_member_error(error)),
        })
    }
}

impl IClockPort for TestCohesiveClockPort {
    fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
        let _tag = self.private_diagnostic_tag;
        if let Some(sender) = &self.observer {
            let _ = sender.try_send(params);
        }
        let _key_scope = payload.idempotency_key.scope_kind();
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
            .map_err(Self::decode_value_refusal)?;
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
                    .evaluate_freshness(build_evaluate_freshness_params(
                        EvaluateFreshnessParamsOverrides {
                            anchor_millis: Some(anchor_millis),
                            evaluated_millis: Some(evaluated_millis),
                            require_nonzero_unix_anchor: Some(require_nonzero_unix_anchor),
                        },
                    ))
                    .map_err(Self::decode_value_refusal)?;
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
        ClockTimestampProduct::encode(build_encode_clock_timestamp_params(
            EncodeClockTimestampParamsOverrides {
                form: Some(output_form),
                view: Some(output_view),
            },
        ))
        .map_err(Self::decode_value_refusal)
    }

    fn wait_retry<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        let _tag = self.private_diagnostic_tag;
        Box::pin(async move {
            if let Some(sender) = &self.observer {
                let _ = sender.try_send(params);
            }
            let _key_scope = payload.idempotency_key.scope_kind();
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
                .map_err(Self::decode_value_refusal)?;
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
                    Self::decode_value_refusal(ClockDeclarationError::TimestampArithmeticOverflow)
                })?;
            ClockTimestampProduct::encode(build_encode_clock_timestamp_params(
                EncodeClockTimestampParamsOverrides {
                    form: Some(output_form),
                    view: Some(ClockTimestampView::RetryWindowCompleted {
                        started_monotonic_millis: self.sampled_monotonic_millis,
                        completed_monotonic_millis,
                        waited_millis: computed_wait_millis,
                    }),
                },
            ))
            .map_err(Self::decode_value_refusal)
        })
    }
}

pub(super) struct ScriptedOutcomeClockPort {
    outcomes: Mutex<VecDeque<CallClockReturn>>,
    yield_before_return: bool,
}

impl ScriptedOutcomeClockPort {
    pub(super) fn once(outcome: CallClockReturn, yield_before_return: bool) -> Self {
        Self {
            outcomes: Mutex::new(VecDeque::from([outcome])),
            yield_before_return,
        }
    }
}

impl IClockPort for ScriptedOutcomeClockPort {
    fn read(&self, _params: ClockPortParams, _payload: ClockPortPayload) -> ClockPortReturn {
        self.outcomes
            .lock()
            .expect("scripted outcome mutex must not poison")
            .pop_front()
            .expect("scripted outcome queue exhausted")
    }

    fn wait_retry<'a>(
        &'a self,
        _params: ClockPortParams,
        _payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        let should_yield = self.yield_before_return;
        Box::pin(async move {
            let outcome = self
                .outcomes
                .lock()
                .expect("scripted outcome mutex must not poison")
                .pop_front()
                .expect("scripted outcome queue exhausted");
            if should_yield {
                YieldOnce { yielded: false }.await;
            }
            outcome
        })
    }
}

/// Covers: XA-06@v3, XA-10@v3, BRANCH-READ-CLOCK-SUCCESS, BRANCH-WAIT-CLOCK-RETRY-SUCCESS
/// Contract: read_clock/mock_read_clock satisfy ReadClockFn and wait_clock_retry/mock_wait_clock_retry satisfy WaitClockRetryFn over Send + Sync + 'static types, dispatching WallClockSample, MonotonicSample, and XA-06 FreshnessWindowCheck synchronously via read_clock and multi-poll XA-10 RetryBackoffWait via wait_clock_retry.
/// Arrange: compile-time Send + Sync + 'static / Send assertions, a cohesive OsClock member at unix_millis 1_700_000_020_000 and monotonic_millis 50_000 accepting WallClockSample, MonotonicSample, FreshnessWindowCheck(60_000, Some(15_000)), and RetryBackoffWait(250, 10_000, 6), and function pointers for read_clock, mock_read_clock, wait_clock_retry, and mock_wait_clock_retry.
/// Act: invoke read_clock across all three read forms, wait_clock_retry across Pending then Ready polls, and both standalone mocks.
/// Assert: WallClockSample emits a 12-byte WallClock(1_700_000_020_000) receipt, MonotonicSample emits a 12-byte Monotonic(50_000) receipt, FreshnessWindowCheck emits a 55-byte StalePastWindow(delta 16_000) receipt under the 15_000 ms local cap, RetryBackoffWait yields Poll::Pending on poll 1 and emits a 48-byte RetryWindowCompleted(50_000, 51_050, 1_050) receipt on poll 2, and both mocks return their expected default timestamp products.
#[test]
fn read_and_wait_clock_dispatch_all_four_admitted_forms_and_satisfy_function_pointer_surface() {
    // Arrange
    assert_send_sync_static::<ClockPortHandle>();
    assert_send_sync_static::<WiredClockMember>();
    assert_send_sync_static::<ClockPortMemberTable>();
    assert_send_sync_static::<CallClockDeps>();
    assert_send_sync_static::<CallClockParams>();
    assert_send_sync_static::<CallClockPayload>();
    assert_send_sync_static::<CallClockReturn>();
    assert_send::<CallClockFuture<'_>>();

    let fresh_bounds = build_freshness_window_bounds(FreshnessWindowBoundsOverrides {
        declared_window_millis: Some(60_000_u64),
        stricter_local_cap_millis: Some(Some(15_000_u64)),
    });
    let fresh_form = ClockRequestForm::FreshnessWindowCheck(fresh_bounds);
    let retry_bounds = build_retry_backoff_bounds(RetryBackoffBoundsOverrides {
        base_delay_millis: Some(250_u64),
        max_ceiling_millis: Some(10_000_u64),
        max_attempts: Some(6_u32),
    });
    let retry_form = ClockRequestForm::RetryBackoffWait(retry_bounds);
    let declaration = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            fresh_form,
            retry_form,
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let port = TestCohesiveClockPort::new(
        declaration.clone(),
        1_700_000_020_000_u64,
        50_000_u64,
        5_000_u64,
        None,
    );
    let deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(port),
                WiredClockMemberOverrides {
                    declaration: Some(declaration),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let prod_read_fn: ReadClockFn = read_clock;
    let mock_read_fn: ReadClockFn = mock_read_clock;
    let prod_wait_fn: WaitClockRetryFn = wait_clock_retry;
    let mock_wait_fn: WaitClockRetryFn = mock_wait_clock_retry;
    let default_wall_params = build_call_clock_params(CallClockParamsOverrides::default());

    // Act
    let wall_product = prod_read_fn(
        &deps,
        default_wall_params,
        build_call_clock_payload(CallClockPayloadOverrides::default()),
    )
    .expect("admitted WallClockSample invocation must succeed");

    let mono_product = prod_read_fn(
        &deps,
        build_call_clock_params(CallClockParamsOverrides {
            identifier: None,
            plan_params: Some(build_clock_stage_plan_params(
                ClockStagePlanParamsOverrides {
                    required_authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
                    requested_form: Some(ClockRequestForm::MonotonicSample),
                },
            )),
        }),
        build_call_clock_payload(CallClockPayloadOverrides {
            idempotency_key: None,
            envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides {
                    form: Some(ClockRequestForm::MonotonicSample),
                    view: Some(ClockRequestView::MonotonicSample),
                },
            ))),
        }),
    )
    .expect("admitted MonotonicSample invocation must succeed");

    let fresh_product = prod_read_fn(
        &deps,
        build_call_clock_params(CallClockParamsOverrides {
            identifier: None,
            plan_params: Some(build_clock_stage_plan_params(
                ClockStagePlanParamsOverrides {
                    required_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                    requested_form: Some(fresh_form),
                },
            )),
        }),
        build_call_clock_payload(CallClockPayloadOverrides {
            idempotency_key: None,
            envelope: Some(ClockInvocationEnvelope::Fresh(build_clock_request_product(
                ClockRequestProductOverrides {
                    form: Some(fresh_form),
                    view: Some(ClockRequestView::FreshnessWindowCheck {
                        anchor_millis: 1_700_000_004_000_u64,
                        require_nonzero_unix_anchor: true,
                    }),
                },
            ))),
        }),
    )
    .expect("admitted FreshnessWindowCheck invocation must succeed");

    let mut retry_future = prod_wait_fn(
        &deps,
        build_call_clock_params(CallClockParamsOverrides {
            identifier: None,
            plan_params: Some(build_clock_stage_plan_params(
                ClockStagePlanParamsOverrides {
                    required_authority_scope: Some(ClockAuthorityScope::MonotonicReadAndWait),
                    requested_form: Some(retry_form),
                },
            )),
        }),
        build_call_clock_payload(CallClockPayloadOverrides {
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
    let retry_first_pending = matches!(retry_future.as_mut().poll(&mut context), Poll::Pending);
    let retry_second_poll = retry_future.as_mut().poll(&mut context);

    let mock_read_outcome = mock_read_fn(
        &deps,
        default_wall_params,
        build_call_clock_payload(CallClockPayloadOverrides::default()),
    );
    let mock_wait_outcome = poll_future_ready(mock_wait_fn(
        &deps,
        default_wall_params,
        build_call_clock_payload(CallClockPayloadOverrides::default()),
    ));

    // Assert
    assert_eq!(wall_product.form(), ClockTimestampForm::WallClock);
    assert_eq!(wall_product.encoded_byte_length(), 12_usize);
    assert_eq!(
        wall_product.decode_receipt(ClockTimestampForm::WallClock),
        Ok(ClockTimestampView::WallClock {
            unix_millis: 1_700_000_020_000_u64,
        })
    );

    assert_eq!(mono_product.form(), ClockTimestampForm::Monotonic);
    assert_eq!(mono_product.encoded_byte_length(), 12_usize);
    assert_eq!(
        mono_product.decode_receipt(ClockTimestampForm::Monotonic),
        Ok(ClockTimestampView::Monotonic {
            monotonic_millis: 50_000_u64,
        })
    );

    assert_eq!(
        fresh_product.form(),
        ClockTimestampForm::FreshnessEvaluated(fresh_bounds)
    );
    assert_eq!(fresh_product.encoded_byte_length(), 55_usize);
    let fresh_decoded =
        fresh_product.decode_receipt(ClockTimestampForm::FreshnessEvaluated(fresh_bounds));
    assert!(matches!(
        fresh_decoded,
        Ok(ClockTimestampView::FreshnessEvaluated {
            anchor_millis: 1_700_000_004_000_u64,
            evaluated_unix_millis: 1_700_000_020_000_u64,
            evaluated_monotonic_millis: 50_000_u64,
            require_nonzero_unix_anchor: true,
            evaluation,
        }) if evaluation.verdict == ClockFreshnessVerdict::StalePastWindow
            && evaluation.delta_millis == 16_000_u64
    ));

    assert!(retry_first_pending);
    let retry_product = match retry_second_poll {
        Poll::Ready(Ok(product)) => product,
        Poll::Ready(Err(err)) => panic!("expected retry completion, got {err}"),
        Poll::Pending => panic!("expected Ready on second poll"),
    };
    assert_eq!(
        retry_product.form(),
        ClockTimestampForm::RetryWindowCompleted(retry_bounds)
    );
    assert_eq!(retry_product.encoded_byte_length(), 48_usize);
    assert_eq!(
        retry_product.decode_receipt(ClockTimestampForm::RetryWindowCompleted(retry_bounds)),
        Ok(ClockTimestampView::RetryWindowCompleted {
            started_monotonic_millis: 50_000_u64,
            completed_monotonic_millis: 51_050_u64,
            waited_millis: 1_050_u64,
        })
    );

    assert_eq!(
        mock_read_outcome,
        Ok(build_clock_timestamp_product(
            ClockTimestampProductOverrides::default()
        ))
    );
    assert_eq!(
        mock_wait_outcome,
        Ok(build_clock_timestamp_product(
            ClockTimestampProductOverrides {
                form: Some(ClockTimestampForm::RetryWindowCompleted(
                    build_retry_backoff_bounds(RetryBackoffBoundsOverrides::default()),
                )),
                view: None,
            }
        ))
    );
} // read_and_wait_clock_dispatch_all_four_admitted_forms_and_satisfy_function_pointer_surface

/// Covers: XA-06@v3, BRANCH-WIRED-CLOCK-MEMBER-DEBUG
/// Contract: WiredClockMember::fmt formats a secret-free Debug summary exposing declaration and non-exhaustive elision while omitting opaque adapter state.
/// Arrange: WiredClockMember and enclosing CallClockDeps built via build_wired_clock_member and build_call_clock_deps over TestCohesiveClockPort carrying a private sentinel tag.
/// Act: format WiredClockMember and CallClockDeps via std::fmt::Debug.
/// Assert: both formatted strings contain "WiredClockMember", "declaration", and "..", and neither contains "OPAQUE_ADAPTER_INTERNAL_STATE_SENTINEL".
#[test]
fn wired_clock_member_debug_formats_declaration_and_elides_opaque_port_handle() {
    // Arrange
    let declaration = build_clock_declaration(ClockDeclarationOverrides::default());
    let port = TestCohesiveClockPort::new(
        declaration.clone(),
        1_700_000_020_000_u64,
        50_000_u64,
        5_000_u64,
        None,
    );
    let member = build_wired_clock_member(
        Box::new(port),
        WiredClockMemberOverrides {
            declaration: Some(declaration),
        },
    );

    // Act
    let member_debug = format!("{member:?}");
    let deps = build_call_clock_deps(
        BTreeMap::from([(ClockIdentifier::OsClock, member)]),
        CallClockDepsOverrides::default(),
    );
    let deps_debug = format!("{deps:?}");

    // Assert
    assert!(member_debug.contains("WiredClockMember"));
    assert!(member_debug.contains("declaration"));
    assert!(member_debug.contains(".."));
    assert!(!member_debug.contains("OPAQUE_ADAPTER_INTERNAL_STATE_SENTINEL"));
    assert!(deps_debug.contains("WiredClockMember"));
    assert!(deps_debug.contains("declaration"));
    assert!(deps_debug.contains(".."));
    assert!(!deps_debug.contains("OPAQUE_ADAPTER_INTERNAL_STATE_SENTINEL"));
} // wired_clock_member_debug_formats_declaration_and_elides_opaque_port_handle
