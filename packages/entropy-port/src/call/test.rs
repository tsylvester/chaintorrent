//! Unit tests proving [`EntropyCallDeps`] secret-free registered-identifier `Debug` formatting, [`EntropyCallParams`] and `test-support` builders/mocks, and [`super::call_entropy`] dispatch and `tracing` span/event instrumentation across unselected-identifier, member-success, and member-error branches.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use crate::acceptance::{
    EntropyAcceptanceDepsOverrides, EntropyAcceptanceParamsOverrides,
    EntropyAcceptancePayloadOverrides, accept_entropy, build_entropy_acceptance_deps,
    build_entropy_acceptance_params, build_entropy_acceptance_payload,
};
use crate::declaration::{
    ENTROPY_DRAW_ENCODING_TAG, EncodeEntropyDrawParamsOverrides, EntropyDeclaration,
    EntropyDrawFormDescriptorOverrides, EntropyDrawViewOverrides, EntropyIdentifier,
    EntropyOutputOverrides, EntropyPlanParamsOverrides, EntropyRequestFormDescriptorOverrides,
    build_entropy_draw_form_descriptor, build_entropy_draw_product, build_entropy_draw_view,
    build_entropy_output, build_entropy_plan_params, build_entropy_request_form_descriptor,
    wrap_malformed_entropy_draw_product,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, EntropySlot, build_entropy_member_source_params,
    build_entropy_refusal_params,
};
use crate::port::{
    EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
    EntropyPortPayloadOverrides, EntropyPortReturn, IEntropyPort, build_entropy_port_payload,
};

use super::interface::{EntropyCallDeps, EntropyCallFn, EntropyCallParams, EntropyMemberMap};
use super::mock::{
    EntropyCallDepsOverrides, EntropyCallParamsOverrides, build_entropy_call_deps,
    build_entropy_call_params, mock_call_entropy,
};

const fn assert_send_sync<T: Send + Sync + ?Sized>() {}
const fn assert_send<T: Send>() {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TestMemberRngError {
    OsPoolNotSeeded,
    DeviceReadIoFailure,
}

impl std::fmt::Display for TestMemberRngError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OsPoolNotSeeded => f.write_str("os entropy pool not yet seeded"),
            Self::DeviceReadIoFailure => f.write_str("os entropy device read failed"),
        }
    }
}

impl std::error::Error for TestMemberRngError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TestMemberFault {
    None,
    FailOnWidthWithSource {
        trigger_width: usize,
        source: TestMemberRngError,
    },
    AlwaysFailWithRefusal {
        disposition: EntropyDisposition,
        detail: EntropyRefusalDetail,
    },
    MismatchedOutputFormWidth {
        actual_width: usize,
    },
    CorruptDrawReceiptHeader,
    AcceptOutOfBoundsBoundary,
    BoundaryErrorWithPreEffectDisposition,
    AcceptMalformedEncoding,
    MalformedErrorWithPreEffectDisposition,
}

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

pub(super) struct TestEntropyMemberPort {
    pub(super) declaration: EntropyDeclaration,
    pub(super) fill_byte: u8,
    pub(super) suspend_once: bool,
    pub(super) fault: TestMemberFault,
    pub(super) invocation_count: AtomicUsize,
    pub(super) last_port_params: Mutex<Option<EntropyPortParams>>,
}

impl TestEntropyMemberPort {
    pub(super) fn new(
        declaration: EntropyDeclaration,
        fill_byte: u8,
        suspend_once: bool,
        fault: TestMemberFault,
    ) -> Self {
        Self {
            declaration,
            fill_byte,
            suspend_once,
            fault,
            invocation_count: AtomicUsize::new(0),
            last_port_params: Mutex::new(None),
        }
    }

    fn build_valid_output(&self, width: usize) -> crate::declaration::EntropyOutput {
        let clamped_width = width.clamp(1, 4096);
        let draw_form = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(clamped_width),
        });
        let wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: clamped_width,
            }),
            secret_bytes: Some(vec![self.fill_byte; clamped_width]),
        });
        let product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
            form_descriptor: Some(draw_form),
            view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
                random_bytes: Some(wrapper),
            })),
        });
        build_entropy_output(EntropyOutputOverrides {
            random_bytes: Some(product),
        })
    }

    fn evaluate(
        &self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyPortReturn {
        self.invocation_count.fetch_add(1, Ordering::SeqCst);
        *self
            .last_port_params
            .lock()
            .expect("last_port_params mutex not poisoned") = Some(params);

        if let TestMemberFault::AlwaysFailWithRefusal {
            disposition,
            ref detail,
        } = self.fault
        {
            return Err(EntropyError::from_refusal_detail(
                build_entropy_refusal_params(EntropyRefusalParamsOverrides {
                    disposition: Some(disposition),
                    detail: Some(detail.clone()),
                }),
            ));
        }

        let EntropyInvocationEnvelope::Fresh(input) = payload.envelope;
        let acceptance = accept_entropy(
            &build_entropy_acceptance_deps(EntropyAcceptanceDepsOverrides::default()),
            build_entropy_acceptance_params(EntropyAcceptanceParamsOverrides {
                declaration: Some(self.declaration),
                plan_params: Some(params.plan_params),
            }),
            build_entropy_acceptance_payload(EntropyAcceptancePayloadOverrides {
                input_forms: Some(input.input_forms()),
            }),
        );
        if acceptance.is_err() {
            return match self.fault {
                TestMemberFault::AcceptOutOfBoundsBoundary => {
                    Ok(self.build_valid_output(params.plan_params.draw_byte_length))
                }
                TestMemberFault::BoundaryErrorWithPreEffectDisposition => {
                    Err(EntropyError::from_refusal_detail(
                        build_entropy_refusal_params(EntropyRefusalParamsOverrides {
                            disposition: Some(EntropyDisposition::PreEffectFailure),
                            detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: EntropySlot::Request,
                            }),
                        }),
                    ))
                }
                TestMemberFault::None
                | TestMemberFault::FailOnWidthWithSource { .. }
                | TestMemberFault::AlwaysFailWithRefusal { .. }
                | TestMemberFault::MismatchedOutputFormWidth { .. }
                | TestMemberFault::CorruptDrawReceiptHeader
                | TestMemberFault::AcceptMalformedEncoding
                | TestMemberFault::MalformedErrorWithPreEffectDisposition => {
                    Err(EntropyError::from_refusal_detail(
                        build_entropy_refusal_params(EntropyRefusalParamsOverrides {
                            disposition: Some(EntropyDisposition::ValueRefusal),
                            detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                                expected_slot: EntropySlot::Request,
                            }),
                        }),
                    ))
                }
            };
        }

        let accepted_request_form =
            build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
                draw_byte_length: Some(params.plan_params.draw_byte_length),
            });
        let decoded = match input.request.decode_receipt(accepted_request_form) {
            Ok(view) => view,
            Err(source) => {
                return match self.fault {
                    TestMemberFault::AcceptMalformedEncoding => {
                        Ok(self.build_valid_output(params.plan_params.draw_byte_length))
                    }
                    TestMemberFault::MalformedErrorWithPreEffectDisposition => Err(
                        EntropyError::from_member_source(build_entropy_member_source_params(
                            source,
                            EntropyMemberSourceParamsOverrides {
                                disposition: Some(EntropyDisposition::PreEffectFailure),
                            },
                        )),
                    ),
                    TestMemberFault::None
                    | TestMemberFault::FailOnWidthWithSource { .. }
                    | TestMemberFault::AlwaysFailWithRefusal { .. }
                    | TestMemberFault::MismatchedOutputFormWidth { .. }
                    | TestMemberFault::CorruptDrawReceiptHeader
                    | TestMemberFault::AcceptOutOfBoundsBoundary
                    | TestMemberFault::BoundaryErrorWithPreEffectDisposition => {
                        Err(EntropyError::from_refusal_detail(
                            build_entropy_refusal_params(EntropyRefusalParamsOverrides {
                                disposition: Some(EntropyDisposition::ValueRefusal),
                                detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                                    expected_slot: EntropySlot::Request,
                                }),
                            }),
                        ))
                    }
                };
            }
        };

        match self.fault {
            TestMemberFault::FailOnWidthWithSource {
                trigger_width,
                source,
            } if decoded.draw_byte_length == trigger_width => Err(
                EntropyError::from_member_source(build_entropy_member_source_params(
                    source,
                    EntropyMemberSourceParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                    },
                )),
            ),
            TestMemberFault::MismatchedOutputFormWidth { actual_width } => {
                Ok(self.build_valid_output(actual_width))
            }
            TestMemberFault::CorruptDrawReceiptHeader => {
                let draw_form =
                    build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(decoded.draw_byte_length),
                    });
                let truncated_wrapper =
                    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                            declared_byte_length: 3,
                        }),
                        secret_bytes: Some(vec![ENTROPY_DRAW_ENCODING_TAG, 1, 0]),
                    });
                let corrupt_product =
                    wrap_malformed_entropy_draw_product(draw_form, truncated_wrapper);
                Ok(build_entropy_output(EntropyOutputOverrides {
                    random_bytes: Some(corrupt_product),
                }))
            }
            TestMemberFault::None
            | TestMemberFault::FailOnWidthWithSource { .. }
            | TestMemberFault::AlwaysFailWithRefusal { .. }
            | TestMemberFault::AcceptOutOfBoundsBoundary
            | TestMemberFault::BoundaryErrorWithPreEffectDisposition
            | TestMemberFault::AcceptMalformedEncoding
            | TestMemberFault::MalformedErrorWithPreEffectDisposition => {
                Ok(self.build_valid_output(decoded.draw_byte_length))
            }
        }
    }
}

impl IEntropyPort for TestEntropyMemberPort {
    fn invoke<'a>(
        &'a self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        let suspend = self.suspend_once;
        Box::pin(async move {
            if suspend {
                YieldOnce { yielded: false }.await;
            }
            self.evaluate(params, payload)
        })
    }
}

pub(super) fn poll_future_to_completion<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> T {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..32 {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
    panic!("sendable test future did not resolve within 32 polls")
}

#[derive(Clone, Debug, Default)]
pub(super) struct FieldVisitor {
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) u64_fields: BTreeMap<String, u64>,
    pub(super) debug_fields: Vec<String>,
}

impl Visit for FieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.str_fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64_fields.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.debug_fields
            .push(format!("{}={value:?}", field.name()));
    }
}

#[derive(Clone, Debug)]
pub(super) struct RecordedSpan {
    pub(super) name: String,
    pub(super) level: Level,
    pub(super) fields: FieldVisitor,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct RecordedEvent {
    pub(super) level: Level,
    pub(super) parent_span_id: Option<u64>,
    pub(super) fields: FieldVisitor,
}

#[derive(Default)]
pub(super) struct CallTelemetrySubscriber {
    next_id: AtomicU64,
    pub(super) spans: Mutex<BTreeMap<u64, RecordedSpan>>,
    pub(super) active_stack: Mutex<Vec<u64>>,
    pub(super) events: Mutex<Vec<RecordedEvent>>,
}

impl CallTelemetrySubscriber {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(BTreeMap::new()),
            active_stack: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }
}

impl Subscriber for CallTelemetrySubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut visitor = FieldVisitor::default();
        span.record(&mut visitor);
        self.spans.lock().expect("spans mutex not poisoned").insert(
            id,
            RecordedSpan {
                name: span.metadata().name().to_owned(),
                level: *span.metadata().level(),
                fields: visitor,
                enter_count: 0,
                exit_count: 0,
            },
        );
        Id::from_u64(id)
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        if let Some(entry) = self
            .spans
            .lock()
            .expect("spans mutex not poisoned")
            .get_mut(&span.into_u64())
        {
            values.record(&mut entry.fields);
        }
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let parent_span_id = if let Some(explicit) = event.parent() {
            Some(explicit.into_u64())
        } else if event.is_contextual() {
            self.active_stack
                .lock()
                .expect("active_stack mutex not poisoned")
                .last()
                .copied()
        } else {
            None
        };
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);
        self.events
            .lock()
            .expect("events mutex not poisoned")
            .push(RecordedEvent {
                level: *event.metadata().level(),
                parent_span_id,
                fields: visitor,
            });
    }

    fn enter(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .expect("spans mutex not poisoned")
            .get_mut(&raw_id)
        {
            entry.enter_count = entry.enter_count.saturating_add(1);
        }
        self.active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .push(raw_id);
    }

    fn exit(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .expect("spans mutex not poisoned")
            .get_mut(&raw_id)
        {
            entry.exit_count = entry.exit_count.saturating_add(1);
        }
        let popped = self
            .active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .pop();
        assert_eq!(popped, Some(raw_id));
    }
}

/// Covers: CR-05, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS-ONLY
/// Contract: EntropyCallDeps renders sorted registered EntropyIdentifier keys alone via Debug without requiring Debug on IEntropyPort or exposing member internals, clones cleanly, and pairs with EntropyCallParams, build_entropy_call_deps, build_entropy_call_params, and mock_call_entropy satisfying EntropyCallFn.
/// Arrange: an IEntropyPort implementer without Debug registered under EntropyIdentifier::Os in populated EntropyCallDeps, empty EntropyCallDeps, default and 64-byte overridden EntropyCallParams, default EntropyPortPayload, and EntropyCallFn bound to mock_call_entropy.
/// Act: format cloned populated and empty EntropyCallDeps with Debug, insert default and overridden EntropyCallParams into a BTreeSet, and poll mock_call_entropy via EntropyCallFn.
/// Assert: populated and empty Debug outputs equal "EntropyCallDeps { registered_identifiers: [Os] }" and "EntropyCallDeps { registered_identifiers: [] }", EntropyCallParams deduplicates in BTreeSet and preserves Copy/Eq/Ord/Debug, Send/Sync bounds hold, and mock_call_entropy resolves to the built default 32-byte EntropyOutput.
#[test]
fn call_deps_debug_and_call_params_builders_preserve_registered_identifiers_and_mock_signature() {
    // Arrange
    assert_send_sync::<EntropyCallDeps>();
    assert_send_sync::<EntropyCallParams>();
    assert_send::<EntropyCallFuture<'_>>();

    struct NonDebugPort {
        hidden_token: &'static str,
    }

    impl IEntropyPort for NonDebugPort {
        fn invoke<'a>(
            &'a self,
            _params: EntropyPortParams,
            _payload: EntropyPortPayload,
        ) -> EntropyCallFuture<'a> {
            let _ = self.hidden_token;
            Box::pin(std::future::ready(Ok(build_entropy_output(
                EntropyOutputOverrides::default(),
            ))))
        }
    }

    let mut members = EntropyMemberMap::new();
    members.insert(
        EntropyIdentifier::Os,
        Arc::new(NonDebugPort {
            hidden_token: "TOP_SECRET_ADAPTER_TOKEN",
        }),
    );
    let populated_deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
    let empty_deps =
        build_entropy_call_deps(EntropyMemberMap::new(), EntropyCallDepsOverrides::default());
    let default_params = build_entropy_call_params(EntropyCallParamsOverrides::default());
    let overridden_params = build_entropy_call_params(EntropyCallParamsOverrides {
        identifier: Some(EntropyIdentifier::Os),
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(64),
        })),
    });
    let duplicate_overridden = build_entropy_call_params(EntropyCallParamsOverrides {
        plan_params: Some(build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(64),
        })),
        ..Default::default()
    });
    let payload = build_entropy_port_payload(EntropyPortPayloadOverrides::default());
    let mock_fn: EntropyCallFn = mock_call_entropy;

    // Act
    let cloned_populated = populated_deps.clone();
    let populated_debug = format!("{cloned_populated:?}");
    let empty_debug = format!("{empty_deps:?}");
    let copied_overridden = overridden_params;
    let mut seen_params = BTreeSet::new();
    seen_params.insert(default_params);
    seen_params.insert(copied_overridden);
    seen_params.insert(duplicate_overridden);
    let mock_outcome = poll_future_to_completion(mock_fn(&empty_deps, copied_overridden, payload));

    // Assert
    assert_eq!(
        populated_debug,
        "EntropyCallDeps { registered_identifiers: [Os] }"
    );
    assert_eq!(
        empty_debug,
        "EntropyCallDeps { registered_identifiers: [] }"
    );
    assert!(!populated_debug.contains("TOP_SECRET_ADAPTER_TOKEN"));
    assert_eq!(default_params.identifier, EntropyIdentifier::Os);
    assert_eq!(default_params.plan_params.draw_byte_length, 32);
    assert_eq!(copied_overridden.plan_params.draw_byte_length, 64);
    assert_eq!(seen_params.len(), 2);
    assert_eq!(
        format!("{copied_overridden:?}"),
        "EntropyCallParams { identifier: Os, plan_params: EntropyPlanParams { draw_byte_length: 64 } }"
    );
    assert_eq!(
        mock_outcome,
        Ok(build_entropy_output(EntropyOutputOverrides::default()))
    );
} // call_deps_debug_and_call_params_builders_preserve_registered_identifiers_and_mock_signature
