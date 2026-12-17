//! Thread-scoped `tracing` `CallTelemetrySubscriber` harness and multi-poll `.await` suspension unit test for [`super::call_kem`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Dispatch, Event, Level, Metadata, Subscriber};

use crate::declaration::{KemIdentifier, KemOperation};
use crate::error::KemError;
use crate::port::{
    IKemPort, KemDecapsulateCallFuture, KemDecapsulateParams, KemDecapsulatePayload,
    KemEncapsulateCallFuture, KemEncapsulateParams, KemEncapsulatePayload, KemIssueCallFuture,
    KemIssueParams, KemIssuePayload, KemPortCallFuture, KemPortOutput, KemReissueCallFuture,
    KemReissueParams, KemReissuePayload, KemSetupCallFuture, KemSetupOutputOverrides,
    KemSetupParams, KemSetupPayload, build_kem_setup_output,
};

use super::test::poll_ready;
use super::{
    KemCallDepsOverrides, KemCallParamsOverrides, KemCallPayloadOverrides, KemPortMember,
    build_kem_call_deps, build_kem_call_params, build_kem_call_payload, call_kem,
};

pub(super) const EXPECTED_KEM_CALL_SPAN_NAME: &str = "kem_port.call";

#[derive(Clone, Debug, Default)]
pub(super) struct TelemetryFieldVisitor {
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) u64_fields: BTreeMap<String, u64>,
    pub(super) bool_fields: BTreeMap<String, bool>,
    pub(super) debug_fields: Vec<String>,
}

impl Visit for TelemetryFieldVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.str_fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64_fields.insert(field.name().to_owned(), value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.bool_fields.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.debug_fields
            .push(format!("{}={value:?}", field.name()));
    }
}

impl TelemetryFieldVisitor {
    pub(super) fn str_field(&self, key: &str) -> Option<&str> {
        self.str_fields.get(key).map(String::as_str)
    }

    pub(super) fn u64_field(&self, key: &str) -> Option<u64> {
        self.u64_fields.get(key).copied()
    }

    pub(super) fn bool_field(&self, key: &str) -> Option<bool> {
        self.bool_fields.get(key).copied()
    }

    pub(super) fn contains_substring(&self, forbidden: &str) -> bool {
        self.str_fields.values().any(|v| v.contains(forbidden))
            || self.debug_fields.iter().any(|v| v.contains(forbidden))
    }
}

#[derive(Clone, Debug)]
pub(super) struct RecordedSpan {
    pub(super) name: String,
    pub(super) level: Level,
    pub(super) fields: TelemetryFieldVisitor,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct RecordedEvent {
    pub(super) level: Level,
    pub(super) parent_span_id: Option<u64>,
    pub(super) fields: TelemetryFieldVisitor,
}

struct FinalizedSingleCallTelemetry {
    span: RecordedSpan,
    event: RecordedEvent,
}

pub(super) struct CapturedCallTelemetry<T> {
    pub(super) outcome: T,
    pub(super) span: RecordedSpan,
    pub(super) event: RecordedEvent,
}

struct IdleInterestSubscriber;

impl Subscriber for IdleInterestSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, _event: &Event<'_>) {}

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn ensure_telemetry_dispatch_anchor() {
    static TELEMETRY_ANCHOR: OnceLock<Dispatch> = OnceLock::new();
    let _ = TELEMETRY_ANCHOR.get_or_init(|| {
        let dispatch = Dispatch::new(IdleInterestSubscriber);
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        let ok_deps = build_kem_call_deps(KemCallDepsOverrides::default());
        let empty_deps = build_kem_call_deps(KemCallDepsOverrides {
            members: Some(BTreeMap::new()),
        });
        for _ in 0_u8..64_u8 {
            let probe = CallTelemetrySubscriber::new_unanchored();
            let (span_count, event_count) =
                tracing::subscriber::with_default(probe.clone(), || {
                    tracing::callsite::rebuild_interest_cache();
                    let _ = poll_ready(call_kem(
                        &ok_deps,
                        build_kem_call_params(KemCallParamsOverrides::default()),
                        build_kem_call_payload(KemCallPayloadOverrides::default()),
                    ));
                    let _ = poll_ready(call_kem(
                        &empty_deps,
                        build_kem_call_params(KemCallParamsOverrides::default()),
                        build_kem_call_payload(KemCallPayloadOverrides::default()),
                    ));
                    let spans_len = probe.spans.lock().expect("spans mutex not poisoned").len();
                    let events_len = probe
                        .events
                        .lock()
                        .expect("events mutex not poisoned")
                        .len();
                    (spans_len, events_len)
                });
            if span_count == 2 && event_count == 2 {
                break;
            }
            std::thread::yield_now();
        }
        tracing::callsite::rebuild_interest_cache();
        dispatch
    });
}

#[derive(Default)]
pub(super) struct CallTelemetrySubscriber {
    next_id: AtomicU64,
    pub(super) spans: Mutex<BTreeMap<u64, RecordedSpan>>,
    pub(super) active_stack: Mutex<Vec<u64>>,
    pub(super) events: Mutex<Vec<RecordedEvent>>,
}

impl CallTelemetrySubscriber {
    fn new_unanchored() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(BTreeMap::new()),
            active_stack: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn new() -> Arc<Self> {
        ensure_telemetry_dispatch_anchor();
        Self::new_unanchored()
    }

    fn finalize_single_call(&self) -> FinalizedSingleCallTelemetry {
        let active_empty = self
            .active_stack
            .lock()
            .expect("active_stack mutex not poisoned")
            .is_empty();
        assert!(
            active_empty,
            "active span stack must be empty on completion"
        );
        let spans = self.spans.lock().expect("spans mutex not poisoned");
        assert_eq!(spans.len(), 1, "expected one kem_port.call boundary span");
        let (&span_id, span) = spans.iter().next().expect("recorded boundary span");
        assert_eq!(span.name, EXPECTED_KEM_CALL_SPAN_NAME);
        assert_eq!(span.level, Level::INFO);
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
        assert!(
            span.fields.debug_fields.is_empty(),
            "boundary span must emit zero Debug fields: {:?}",
            span.fields.debug_fields
        );
        let events = self.events.lock().expect("events mutex not poisoned");
        assert_eq!(events.len(), 1, "expected one outcome event inside span");
        let event = events[0].clone();
        assert_eq!(event.parent_span_id, Some(span_id));
        assert!(event.fields.u64_field("duration_micros").is_some());
        assert!(
            event.fields.debug_fields.is_empty(),
            "outcome event must emit zero Debug fields: {:?}",
            event.fields.debug_fields
        );
        FinalizedSingleCallTelemetry {
            span: span.clone(),
            event,
        }
    }

    pub(super) fn capture_ok_call<'a>(
        make_future: impl FnOnce() -> KemPortCallFuture<'a>,
    ) -> CapturedCallTelemetry<KemPortOutput> {
        let subscriber = Self::new();
        let outcome = tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            poll_ready(make_future()).expect("expected Ok(KemPortOutput)")
        });
        let finalized = subscriber.finalize_single_call();
        CapturedCallTelemetry {
            outcome,
            span: finalized.span,
            event: finalized.event,
        }
    }

    pub(super) fn capture_err_call<'a>(
        make_future: impl FnOnce() -> KemPortCallFuture<'a>,
    ) -> CapturedCallTelemetry<KemError> {
        let subscriber = Self::new();
        let outcome = tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            poll_ready(make_future()).expect_err("expected Err(KemError)")
        });
        let finalized = subscriber.finalize_single_call();
        CapturedCallTelemetry {
            outcome,
            span: finalized.span,
            event: finalized.event,
        }
    }
}

impl Subscriber for CallTelemetrySubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut fields = TelemetryFieldVisitor::default();
        span.record(&mut fields);
        self.spans.lock().expect("spans mutex not poisoned").insert(
            id,
            RecordedSpan {
                name: span.metadata().name().to_owned(),
                level: *span.metadata().level(),
                fields,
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
        let mut fields = TelemetryFieldVisitor::default();
        event.record(&mut fields);
        self.events
            .lock()
            .expect("events mutex not poisoned")
            .push(RecordedEvent {
                level: *event.metadata().level(),
                parent_span_id,
                fields,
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

struct YieldOnceFuture {
    yielded: bool,
}

impl Future for YieldOnceFuture {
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

struct YieldOnceSetupKemMember;

impl IKemPort for YieldOnceSetupKemMember {
    fn setup<'a>(&'a self, _p: KemSetupParams, _pl: KemSetupPayload) -> KemSetupCallFuture<'a> {
        Box::pin(async move {
            YieldOnceFuture { yielded: false }.await;
            Ok(build_kem_setup_output(KemSetupOutputOverrides::default()))
        })
    }

    fn issue<'a>(&'a self, _p: KemIssueParams, _pl: KemIssuePayload) -> KemIssueCallFuture<'a> {
        Box::pin(std::future::ready(Err(
            KemError::from_receipt_form_refusal(KemOperation::Issue, None, None),
        )))
    }

    fn reissue<'a>(
        &'a self,
        _p: KemReissueParams,
        _pl: KemReissuePayload,
    ) -> KemReissueCallFuture<'a> {
        Box::pin(std::future::ready(Err(
            KemError::from_receipt_form_refusal(KemOperation::Reissue, None, None),
        )))
    }

    fn encapsulate<'a>(
        &'a self,
        _p: KemEncapsulateParams,
        _pl: KemEncapsulatePayload,
    ) -> KemEncapsulateCallFuture<'a> {
        Box::pin(std::future::ready(Err(
            KemError::from_receipt_form_refusal(KemOperation::Encapsulate, None, None),
        )))
    }

    fn decapsulate<'a>(
        &'a self,
        _p: KemDecapsulateParams,
        _pl: KemDecapsulatePayload,
    ) -> KemDecapsulateCallFuture<'a> {
        Box::pin(std::future::ready(Err(
            KemError::from_receipt_form_refusal(KemOperation::Decapsulate, None, None),
        )))
    }
}

/// Covers: CR-08, BRANCH-CALL-DISPATCH-SETUP
/// Contract: call_kem attaches the kem_port.call boundary span across KemPortCallFuture via tracing::Instrument::instrument so zero span guard remains entered before polling or across a Poll::Pending .await suspension, emitting the INFO outcome event only upon Ready completion.
/// Arrange: wire C12MpCat5 with YieldOnceSetupKemMember, build default Asset Setup KemCallParams and KemCallPayload, and create a scoped CallTelemetrySubscriber.
/// Act: inside tracing::subscriber::with_default, construct the KemPortCallFuture, inspect pre-poll span state, poll once to Poll::Pending, inspect mid-suspension span and event state, and poll a second time to Poll::Ready(Ok(_)) before dropping the future.
/// Assert: pre-poll enter_count is 0 with empty active_stack; Poll::Pending suspension has enter_count == 1, exit_count == 1, empty active_stack, and zero events; Poll::Ready completion resolves to Ok(KemPortOutput::Setup), finishes with enter_count == exit_count and empty active_stack, and emits one child INFO outcome event.
#[test]
fn call_kem_releases_boundary_span_across_pending_await_suspension() {
    // Arrange
    let yielding_member: KemPortMember = Arc::new(YieldOnceSetupKemMember);
    let deps = build_kem_call_deps(KemCallDepsOverrides {
        members: Some(BTreeMap::from([(
            KemIdentifier::C12MpCat5,
            yielding_member,
        )])),
    });
    let params = build_kem_call_params(KemCallParamsOverrides::default());
    let payload = build_kem_call_payload(KemCallPayloadOverrides::default());
    let subscriber = CallTelemetrySubscriber::new();

    // Act
    let (pre_enter, pre_stack_empty, first_is_pending, mid_counts, second_ok) =
        tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            let mut fut = call_kem(&deps, params, payload);
            let pre_enter = subscriber
                .spans
                .lock()
                .expect("spans mutex not poisoned")
                .get(&1)
                .expect("span registered on call_kem")
                .enter_count;
            let pre_stack_empty = subscriber
                .active_stack
                .lock()
                .expect("active_stack mutex not poisoned")
                .is_empty();
            let mut cx = Context::from_waker(Waker::noop());
            let first = fut.as_mut().poll(&mut cx);
            let mid_span = subscriber
                .spans
                .lock()
                .expect("spans mutex not poisoned")
                .get(&1)
                .cloned()
                .expect("span present during suspension");
            let mid_stack_empty = subscriber
                .active_stack
                .lock()
                .expect("active_stack mutex not poisoned")
                .is_empty();
            let mid_events_empty = subscriber
                .events
                .lock()
                .expect("events mutex not poisoned")
                .is_empty();
            let second = fut.as_mut().poll(&mut cx);
            drop(fut);
            (
                pre_enter,
                pre_stack_empty,
                matches!(first, Poll::Pending),
                (
                    mid_span.enter_count,
                    mid_span.exit_count,
                    mid_stack_empty,
                    mid_events_empty,
                ),
                matches!(second, Poll::Ready(Ok(KemPortOutput::Setup(_)))),
            )
        });

    // Assert
    assert_eq!(pre_enter, 0);
    assert!(pre_stack_empty);
    assert!(first_is_pending);
    assert_eq!(mid_counts, (1, 1, true, true));
    assert!(second_ok);

    let final_stack_empty = subscriber
        .active_stack
        .lock()
        .expect("active_stack mutex not poisoned")
        .is_empty();
    assert!(final_stack_empty);
    let spans = subscriber.spans.lock().expect("spans mutex not poisoned");
    let final_span = spans.get(&1).expect("final span recorded");
    assert_eq!(final_span.name, EXPECTED_KEM_CALL_SPAN_NAME);
    assert!(final_span.enter_count >= 2);
    assert_eq!(final_span.enter_count, final_span.exit_count);
    let events = subscriber.events.lock().expect("events mutex not poisoned");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].level, Level::INFO);
    assert_eq!(events[0].parent_span_id, Some(1));
} // call_kem_releases_boundary_span_across_pending_await_suspension
