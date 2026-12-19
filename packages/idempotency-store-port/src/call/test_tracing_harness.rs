//! Thread-isolated `tracing` capture harness with a process-global `IdleInterestSubscriber` anchor for [`super::test_dispatch_and_tracing`].

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::IdempotencyStoreIdentifier;
use crate::port::{
    IIdempotencyStorePort, IdempotencyStoreCallFuture, IdempotencyStorePayload,
    IdempotencyStorePortParams,
};

use super::call_idempotency_store;
use super::mock::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreCallPayloadOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
    build_idempotency_store_call_payload, build_idempotency_store_registered_member,
    mock_call_idempotency_store,
};
use super::mock_contract_types::block_on_future;

#[derive(Clone, Debug)]
pub(super) struct CapturedSpan {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTelemetry {
    pub(super) spans: Vec<CapturedSpan>,
    pub(super) events: Vec<BTreeMap<String, String>>,
}

pub(super) struct TelemetryCapture<T> {
    pub(super) value: T,
    pub(super) telemetry: CapturedTelemetry,
}

#[derive(Default)]
struct FieldMapVisitor {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldMapVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct IdleInterestSubscriber;

impl Subscriber for IdleInterestSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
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

struct RecordingSubscriber {
    next_id: AtomicU64,
    captured: Arc<Mutex<CapturedTelemetry>>,
}

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut visitor = FieldMapVisitor::default();
        span.record(&mut visitor);
        self.captured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .spans
            .push(CapturedSpan {
                name: span.metadata().name().to_owned(),
                fields: visitor.fields,
            });
        Id::from_u64(self.next_id.fetch_add(1, Ordering::SeqCst))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldMapVisitor::default();
        event.record(&mut visitor);
        self.captured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .events
            .push(visitor.fields);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

struct ProbeOkPort;

impl IIdempotencyStorePort for ProbeOkPort {
    fn invoke<'a>(
        &'a self,
        params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        let mut call_params = build_idempotency_store_call_params(Default::default());
        call_params.plan_params = params.plan_params;
        let call_payload =
            build_idempotency_store_call_payload(IdempotencyStoreCallPayloadOverrides {
                execution_context: None,
                operation_slots: None,
                store_payload: Some(payload),
            });
        let deps = build_idempotency_store_call_deps(Default::default());
        let res = block_on_future(mock_call_idempotency_store(
            &deps,
            call_params,
            call_payload,
        ));
        Box::pin(std::future::ready(res))
    }
}

static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

fn ensure_telemetry_dispatch_anchor() {
    static TELEMETRY_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = TELEMETRY_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        let ok_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
            members: Some(BTreeMap::from([(
                IdempotencyStoreIdentifier::Redb,
                build_idempotency_store_registered_member(
                    Arc::new(ProbeOkPort),
                    Default::default(),
                ),
            )])),
        });
        let empty_deps = build_idempotency_store_call_deps(Default::default());
        for _ in 0_u8..64_u8 {
            let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
            let probe = RecordingSubscriber {
                next_id: AtomicU64::new(1),
                captured: captured.clone(),
            };
            let (span_count, event_count) = tracing::subscriber::with_default(probe, || {
                tracing::callsite::rebuild_interest_cache();
                let _ = block_on_future(call_idempotency_store(
                    &ok_deps,
                    build_idempotency_store_call_params(Default::default()),
                    build_idempotency_store_call_payload(Default::default()),
                ));
                let _ = block_on_future(call_idempotency_store(
                    &empty_deps,
                    build_idempotency_store_call_params(Default::default()),
                    build_idempotency_store_call_payload(Default::default()),
                ));
                let guard = captured.lock().unwrap_or_else(PoisonError::into_inner);
                (guard.spans.len(), guard.events.len())
            });
            if span_count == 2 && event_count >= 2 {
                break;
            }
            std::thread::yield_now();
        }
        tracing::callsite::rebuild_interest_cache();
    });
}

pub(super) fn with_captured_telemetry<T>(run: impl FnOnce() -> T) -> TelemetryCapture<T> {
    let _lock = TELEMETRY_CAPTURE_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    ensure_telemetry_dispatch_anchor();
    let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = RecordingSubscriber {
        next_id: AtomicU64::new(1),
        captured: captured.clone(),
    };
    let value = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        run()
    });
    tracing::callsite::rebuild_interest_cache();
    let telemetry = captured
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    TelemetryCapture { value, telemetry }
}
