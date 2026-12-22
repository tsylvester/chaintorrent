//! Test-only `tracing` telemetry capture, future polling, opaque member errors, and scripted [`IClaimVerifierPort`] helpers for [`super`].

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::future::{Future, pending, ready};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{ClaimVerifierPayload, ClaimVerifierPayloadBody};
use crate::error::ClaimVerifierUnconsumedInput;
use crate::port::{
    ClaimVerifierCallFuture, ClaimVerifierPortParams, ClaimVerifierPortReturn, IClaimVerifierPort,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CapturedSpan {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CapturedEvent {
    pub(super) level: tracing::Level,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CapturedTelemetry {
    pub(super) spans: Vec<CapturedSpan>,
    pub(super) events: Vec<CapturedEvent>,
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
    telemetry: Arc<Mutex<CapturedTelemetry>>,
}

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, attrs: &Attributes<'_>) -> Id {
        let mut visitor = FieldMapVisitor::default();
        attrs.record(&mut visitor);
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.spans.push(CapturedSpan {
            name: attrs.metadata().name().to_owned(),
            fields: visitor.fields,
        });
        let raw = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
        Id::from_u64(raw)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldMapVisitor::default();
        event.record(&mut visitor);
        let mut guard = self
            .telemetry
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.events.push(CapturedEvent {
            level: *event.metadata().level(),
            fields: visitor.fields,
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn ensure_global_idle_subscriber() {
    static GLOBAL_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = GLOBAL_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
    });
}

pub(super) fn capture_telemetry<T>(operation: impl FnOnce() -> T) -> TelemetryCapture<T> {
    ensure_global_idle_subscriber();
    let telemetry = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = RecordingSubscriber {
        next_id: AtomicU64::new(1),
        telemetry: Arc::clone(&telemetry),
    };
    let value = tracing::subscriber::with_default(subscriber, operation);
    let snapshot = telemetry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    TelemetryCapture {
        value,
        telemetry: snapshot,
    }
}

pub(super) fn poll_ready<T>(
    mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>,
) -> Result<T, &'static str> {
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err("ready test future unexpectedly returned Poll::Pending"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct OpaqueTestMemberError {
    pub(super) code: u16,
    pub(super) private_detail: String,
}

impl Display for OpaqueTestMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "opaque-member-error-{}: {}",
            self.code, self.private_detail
        )
    }
}

impl Error for OpaqueTestMemberError {}

pub(super) fn extract_unconsumed(body: ClaimVerifierPayloadBody) -> ClaimVerifierUnconsumedInput {
    match body {
        ClaimVerifierPayloadBody::VoucherRequest(req) => {
            ClaimVerifierUnconsumedInput::VoucherRequest(Some(req.into_parts().raw_proof_material))
        }
        ClaimVerifierPayloadBody::KeyQuery(_) => ClaimVerifierUnconsumedInput::KeyQuery,
        ClaimVerifierPayloadBody::VoucherVerification(verify) => {
            ClaimVerifierUnconsumedInput::VoucherVerification(Some(Box::new(
                verify.into_parts().voucher,
            )))
        }
    }
}

pub(super) struct DropTrackingPendingPort {
    pub(super) dropped: Arc<AtomicBool>,
}

struct DropGuardFuture {
    dropped: Arc<AtomicBool>,
}

impl Drop for DropGuardFuture {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl Future for DropGuardFuture {
    type Output = ClaimVerifierPortReturn;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut inner = Box::pin(pending::<ClaimVerifierPortReturn>());
        inner.as_mut().poll(cx)
    }
}

impl IClaimVerifierPort for DropTrackingPendingPort {
    fn invoke<'a>(
        &'a self,
        _params: ClaimVerifierPortParams,
        _payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        Box::pin(DropGuardFuture {
            dropped: Arc::clone(&self.dropped),
        })
    }
}

pub(super) struct ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    handler: F,
}

impl<F> ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    pub(super) fn shared(handler: F) -> Arc<dyn IClaimVerifierPort> {
        Arc::new(Self { handler })
    }
}

impl<F> IClaimVerifierPort for ScriptedPort<F>
where
    F: Fn(ClaimVerifierPortParams, ClaimVerifierPayload) -> ClaimVerifierPortReturn
        + Send
        + Sync
        + 'static,
{
    fn invoke<'a>(
        &'a self,
        params: ClaimVerifierPortParams,
        payload: ClaimVerifierPayload,
    ) -> ClaimVerifierCallFuture<'a> {
        Box::pin(ready((self.handler)(params, payload)))
    }
}
