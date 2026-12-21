//! Thread-isolated `tracing` capture subscriber and process-global `IdleInterestSubscriber` anchor for [`super::test_telemetry`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind,
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{
    RedirectExecutionPayloadOverrides, RedirectInvocationEnvelope,
    RedirectMemberDeclarationParamsOverrides, build_redirect_execution_payload,
    build_redirect_member_declaration,
};
use crate::error::RedirectError;

use super::call_redirect;
use super::interface::RedirectCallFuture;
use super::mock::{
    RedirectCallDepsOverrides, RedirectCallParamsOverrides, build_redirect_call_deps,
    build_redirect_call_params,
};
use super::test_harness::{TestPortBehavior, TestRedirectPort, poll_ready};

pub(super) const EXPECTED_SPAN_NAME: &str = "redirect_port.call";
pub(super) const TELEMETRY_CORRELATION_ID: [u8; CORRELATION_ID_BYTE_LENGTH] =
    [0xAB_u8; CORRELATION_ID_BYTE_LENGTH];
pub(super) const TELEMETRY_STAGE_DIGEST: [u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH] =
    [0xCD_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
pub(super) const SENTINEL_NONCE_BYTES: &[u8] = b"SENTINEL_REDIRECT_NONCE_SECRET!!";
pub(super) const SENTINEL_SECRET_SUBSTRING: &str = "SENTINEL_REDIRECT_NONCE";

static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default)]
pub(super) struct TelemetryFieldVisitor {
    pub(super) str_fields: BTreeMap<String, String>,
    pub(super) u64_fields: BTreeMap<String, u64>,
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

    pub(super) fn contains_substring(&self, forbidden: &str) -> bool {
        self.str_fields
            .values()
            .any(|value| value.contains(forbidden))
            || self
                .debug_fields
                .iter()
                .any(|value| value.contains(forbidden))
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

pub(super) struct CapturedCall<T> {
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

#[derive(Default)]
pub(super) struct CallTelemetrySubscriber {
    next_id: AtomicU64,
    spans: Mutex<BTreeMap<u64, RecordedSpan>>,
    active_stack: Mutex<Vec<u64>>,
    events: Mutex<Vec<RecordedEvent>>,
}

pub(super) fn ensure_telemetry_dispatch_anchor() {
    static TELEMETRY_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = TELEMETRY_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        let declaration =
            build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
        let ok_port = TestRedirectPort::new_handle(declaration, TestPortBehavior::Conformant);
        let ok_deps =
            build_redirect_call_deps(ok_port.clone(), RedirectCallDepsOverrides::default());
        let empty_deps = build_redirect_call_deps(
            ok_port,
            RedirectCallDepsOverrides {
                members: Some(BTreeMap::new()),
            },
        );
        let params = build_redirect_call_params(RedirectCallParamsOverrides::default());
        let key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                correlation_id: Some(TELEMETRY_CORRELATION_ID),
                stage_identity_digest: Some(TELEMETRY_STAGE_DIGEST),
                ..Default::default()
            },
        );
        for _ in 0_u8..64_u8 {
            let probe = CallTelemetrySubscriber::new_unanchored();
            let (span_count, event_count) =
                tracing::subscriber::with_default(probe.clone(), || {
                    tracing::callsite::rebuild_interest_cache();
                    let _ = poll_ready(call_redirect(
                        &ok_deps,
                        params,
                        build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
                            idempotency_key: Some(key),
                            ..Default::default()
                        }),
                    ));
                    let _ = poll_ready(call_redirect(
                        &empty_deps,
                        params,
                        build_redirect_execution_payload(RedirectExecutionPayloadOverrides {
                            idempotency_key: Some(key),
                            envelope: Some(RedirectInvocationEnvelope::ResumeByKey),
                        }),
                    ));
                    let spans_len = probe
                        .spans
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .len();
                    let events_len = probe
                        .events
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .len();
                    (spans_len, events_len)
                });
            if span_count == 2 && event_count == 2 {
                break;
            }
            std::thread::yield_now();
        }
        tracing::callsite::rebuild_interest_cache();
    });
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

    fn finalize_single_call(&self) -> Result<(RecordedSpan, RecordedEvent), String> {
        let active_empty = self
            .active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        if !active_empty {
            return Err("active span stack was not empty on completion".to_owned());
        }
        let spans = self.spans.lock().unwrap_or_else(PoisonError::into_inner);
        if spans.len() != 1 {
            return Err(format!(
                "expected 1 boundary span, observed {}",
                spans.len()
            ));
        }
        let Some((&span_id, span)) = spans.iter().next() else {
            return Err("missing boundary span entry".to_owned());
        };
        if span.name != EXPECTED_SPAN_NAME {
            return Err(format!(
                "unexpected span name {}, expected {EXPECTED_SPAN_NAME}",
                span.name
            ));
        }
        if span.level != Level::INFO {
            return Err(format!("unexpected span level {:?}", span.level));
        }
        if span.enter_count == 0 || span.enter_count != span.exit_count {
            return Err(format!(
                "unbalanced span enter/exit counts: enter={}, exit={}",
                span.enter_count, span.exit_count
            ));
        }
        if !span.fields.debug_fields.is_empty() {
            return Err(format!(
                "boundary span emitted Debug fields: {:?}",
                span.fields.debug_fields
            ));
        }
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if events.len() != 1 {
            return Err(format!(
                "expected 1 outcome event, observed {}",
                events.len()
            ));
        }
        let Some(event) = events.first().cloned() else {
            return Err("missing outcome event".to_owned());
        };
        if event.parent_span_id != Some(span_id) {
            return Err(format!(
                "event parent {:?} did not match boundary span {span_id}",
                event.parent_span_id
            ));
        }
        if event.fields.u64_field("duration_micros").is_none() {
            return Err("outcome event missing duration_micros u64 field".to_owned());
        }
        if !event.fields.debug_fields.is_empty() {
            return Err(format!(
                "outcome event emitted Debug fields: {:?}",
                event.fields.debug_fields
            ));
        }
        Ok((span.clone(), event))
    }

    pub(super) fn capture_ok<'a>(
        make_future: impl FnOnce() -> RedirectCallFuture<'a>,
    ) -> Result<CapturedCall<crate::declaration::RedirectOutput>, String> {
        let _lock = TELEMETRY_CAPTURE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ensure_telemetry_dispatch_anchor();
        let subscriber = Self::new_unanchored();
        let call_outcome = tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            poll_ready(make_future())
        })?;
        let output = call_outcome
            .map_err(|err| format!("expected Ok(RedirectOutput), observed Err({err})"))?;
        let (span, event) = subscriber.finalize_single_call()?;
        Ok(CapturedCall {
            outcome: output,
            span,
            event,
        })
    }

    pub(super) fn capture_err<'a>(
        make_future: impl FnOnce() -> RedirectCallFuture<'a>,
    ) -> Result<CapturedCall<RedirectError>, String> {
        let _lock = TELEMETRY_CAPTURE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ensure_telemetry_dispatch_anchor();
        let subscriber = Self::new_unanchored();
        let call_outcome = tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            poll_ready(make_future())
        })?;
        let error = match call_outcome {
            Ok(output) => {
                return Err(format!(
                    "expected Err(RedirectError), observed Ok({output:?})"
                ));
            }
            Err(err) => err,
        };
        let (span, event) = subscriber.finalize_single_call()?;
        Ok(CapturedCall {
            outcome: error,
            span,
            event,
        })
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
        self.spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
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
            .unwrap_or_else(PoisonError::into_inner)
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
                .unwrap_or_else(PoisonError::into_inner)
                .last()
                .copied()
        } else {
            None
        };
        let mut fields = TelemetryFieldVisitor::default();
        event.record(&mut fields);
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&raw_id)
        {
            entry.enter_count = entry.enter_count.saturating_add(1);
        }
        self.active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(raw_id);
    }

    fn exit(&self, span: &Id) {
        let raw_id = span.into_u64();
        if let Some(entry) = self
            .spans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&raw_id)
        {
            entry.exit_count = entry.exit_count.saturating_add(1);
        }
        let popped = self
            .active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        assert_eq!(popped, Some(raw_id));
    }
}
