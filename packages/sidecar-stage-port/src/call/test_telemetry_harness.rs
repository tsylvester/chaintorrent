//! Thread-isolated `tracing` capture subscriber, global `IdleInterestSubscriber` anchor, sentinel secret constants, and yielding port stub for [`super::test_telemetry`] and [`super::test_telemetry_refusals`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use protocol_products::capsule_and_key_forms::AES_256_PIECE_GROUP_KEY_BYTES;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{SidecarStageIdentifier, SidecarStageOperationKind};
use crate::error::{
    PreEffectRefusalErrorParamsOverrides, PreEffectSidecarRefusalDetail, SidecarStageError,
    build_pre_effect_refusal_error_params,
};
use crate::port::{
    BuildHeaderSidecarFuture, BuildHeaderSidecarParams, BuildHeaderSidecarPayload,
    ISidecarStagePort, SidecarStageOutput, UnwrapPieceGroupKeyFuture, UnwrapPieceGroupKeyParams,
    UnwrapPieceGroupKeyPayload, ValidateManifestAndSidecarFuture, ValidateManifestAndSidecarParams,
    ValidateManifestAndSidecarPayload, WrapPieceGroupKeyFuture, WrapPieceGroupKeyParams,
    WrapPieceGroupKeyPayload,
};

use super::call_sidecar_stage;
use super::interface::{SidecarStageCallFuture, SidecarStageInvocationEnvelope};
use super::mock::{
    SidecarStageCallDepsOverrides, SidecarStageCallPayloadOverrides, build_sidecar_stage_call_deps,
    build_sidecar_stage_call_params, build_sidecar_stage_call_payload,
    build_sidecar_stage_registered_member,
};
use super::test_harness::{FaultMode, ReferenceSidecarStagePort, poll_ready};

pub(super) const EXPECTED_SPAN_NAME: &str = "sidecar_stage_port.call";
pub(super) const TELEMETRY_TEST_CORRELATION_ID: [u8; 32] = [0xAB_u8; 32];
pub(super) const TELEMETRY_TEST_STAGE_DIGEST: [u8; 64] = [0xCD_u8; 64];
pub(super) const TELEMETRY_TEST_ISSUED_AT_MILLIS: u64 = 1_700_000_000_777;
pub(super) const SENTINEL_SECRET_KEY_BYTES: [u8; AES_256_PIECE_GROUP_KEY_BYTES] =
    *b"SENTINEL_SIDECAR_SECRET_KEY_32B!";
const SENTINEL_SECRET_SUBSTRING: &str = "SENTINEL_SIDECAR_SECRET";

pub(super) static TELEMETRY_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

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
    pub(super) spans: Mutex<BTreeMap<u64, RecordedSpan>>,
    pub(super) active_stack: Mutex<Vec<u64>>,
    pub(super) events: Mutex<Vec<RecordedEvent>>,
}

pub(super) fn ensure_telemetry_dispatch_anchor() {
    static TELEMETRY_ANCHOR: OnceLock<()> = OnceLock::new();
    let _ = TELEMETRY_ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        let ok_deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides {
            members: Some(BTreeMap::from([(
                SidecarStageIdentifier::SidecarStage,
                build_sidecar_stage_registered_member(
                    ReferenceSidecarStagePort::shared(FaultMode::Conformant),
                    Default::default(),
                ),
            )])),
        });
        let empty_deps = build_sidecar_stage_call_deps(SidecarStageCallDepsOverrides::default());
        let params = build_sidecar_stage_call_params(Default::default());
        let anchor_key = build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some(TELEMETRY_TEST_CORRELATION_ID),
                stage_identity_digest: Some(TELEMETRY_TEST_STAGE_DIGEST),
                issued_at_unix_millis: Some(TELEMETRY_TEST_ISSUED_AT_MILLIS),
                ..Default::default()
            },
        )
        .into_stage_idempotency_key();
        for _ in 0_u8..64_u8 {
            let probe = CallTelemetrySubscriber::new_unanchored();
            let (span_count, event_count) =
                tracing::subscriber::with_default(probe.clone(), || {
                    tracing::callsite::rebuild_interest_cache();
                    let _ = poll_ready(call_sidecar_stage(
                        &ok_deps,
                        params,
                        build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                            idempotency_key: Some(anchor_key),
                            ..Default::default()
                        }),
                    ));
                    let _ = poll_ready(call_sidecar_stage(
                        &empty_deps,
                        params,
                        build_sidecar_stage_call_payload(SidecarStageCallPayloadOverrides {
                            idempotency_key: Some(anchor_key),
                            envelope: Some(SidecarStageInvocationEnvelope::ResumeByKey),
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
    pub(super) fn new_unanchored() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            spans: Mutex::new(BTreeMap::new()),
            active_stack: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn finalize_single_call(&self) -> (RecordedSpan, RecordedEvent) {
        let active_empty = self
            .active_stack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        assert!(
            active_empty,
            "active span stack must be empty on completion"
        );
        let spans = self.spans.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(spans.len(), 1, "expected one sidecar_stage_port.call span");
        let (&span_id, span) = spans.iter().next().expect("recorded boundary span");
        assert_eq!(span.name, EXPECTED_SPAN_NAME);
        assert_eq!(span.level, Level::INFO);
        assert!(span.enter_count >= 1);
        assert_eq!(span.enter_count, span.exit_count);
        assert!(
            span.fields.debug_fields.is_empty(),
            "boundary span must emit zero Debug fields: {:?}",
            span.fields.debug_fields
        );
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(events.len(), 1, "expected one outcome event inside span");
        let event = events[0].clone();
        assert_eq!(event.parent_span_id, Some(span_id));
        assert!(event.fields.u64_field("duration_micros").is_some());
        assert!(
            event.fields.debug_fields.is_empty(),
            "outcome event must emit zero Debug fields: {:?}",
            event.fields.debug_fields
        );
        (span.clone(), event)
    }

    pub(super) fn capture_ok<'a>(
        make_future: impl FnOnce() -> SidecarStageCallFuture<'a>,
    ) -> CapturedCall<SidecarStageOutput> {
        let _lock = TELEMETRY_CAPTURE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ensure_telemetry_dispatch_anchor();
        let subscriber = Self::new_unanchored();
        let outcome = tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            poll_ready(make_future()).expect("expected Ok(SidecarStageOutput)")
        });
        let (span, event) = subscriber.finalize_single_call();
        CapturedCall {
            outcome,
            span,
            event,
        }
    }

    pub(super) fn capture_err<'a>(
        make_future: impl FnOnce() -> SidecarStageCallFuture<'a>,
    ) -> CapturedCall<SidecarStageError> {
        let _lock = TELEMETRY_CAPTURE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        ensure_telemetry_dispatch_anchor();
        let subscriber = Self::new_unanchored();
        let outcome = tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            poll_ready(make_future()).expect_err("expected Err(SidecarStageError)")
        });
        let (span, event) = subscriber.finalize_single_call();
        CapturedCall {
            outcome,
            span,
            event,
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

pub(super) fn assert_common_span_and_event_identity(
    span: &RecordedSpan,
    event: &RecordedEvent,
    expected_op_name: &'static str,
    expected_envelope_op_name: Option<&'static str>,
) {
    let expected_run_key = "ab".repeat(32);
    let expected_stage_id = "cd".repeat(64);
    assert_eq!(
        span.fields.str_field("run_key"),
        Some(expected_run_key.as_str())
    );
    assert_eq!(
        span.fields.str_field("stage_id"),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(span.fields.str_field("member_id"), Some("sidecar_stage"));
    assert_eq!(span.fields.str_field("operation"), Some(expected_op_name));
    assert_eq!(
        span.fields.str_field("envelope_operation"),
        expected_envelope_op_name
    );
    assert_eq!(
        span.fields.str_field("idempotency_scope"),
        Some("stage_execution")
    );
    assert_eq!(
        span.fields.u64_field("issued_at_unix_millis"),
        Some(1_700_000_000_777)
    );

    assert_eq!(
        event.fields.str_field("run_key"),
        Some(expected_run_key.as_str())
    );
    assert_eq!(
        event.fields.str_field("stage_id"),
        Some(expected_stage_id.as_str())
    );
    assert_eq!(event.fields.str_field("member_id"), Some("sidecar_stage"));
    assert_eq!(event.fields.str_field("operation"), Some(expected_op_name));
    assert_eq!(
        event.fields.str_field("envelope_operation"),
        expected_envelope_op_name
    );
    assert_eq!(
        event.fields.str_field("idempotency_scope"),
        Some("stage_execution")
    );
    assert_eq!(
        event.fields.u64_field("issued_at_unix_millis"),
        Some(1_700_000_000_777)
    );
    assert!(!span.fields.contains_substring(SENTINEL_SECRET_SUBSTRING));
    assert!(!event.fields.contains_substring(SENTINEL_SECRET_SUBSTRING));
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

pub(super) struct YieldOnceSidecarStagePort {
    pub(super) inner: ReferenceSidecarStagePort,
}

impl ISidecarStagePort for YieldOnceSidecarStagePort {
    fn wrap_piece_group_key<'a>(
        &'a self,
        params: WrapPieceGroupKeyParams,
        payload: WrapPieceGroupKeyPayload,
    ) -> WrapPieceGroupKeyFuture<'a> {
        let inner = self.inner;
        Box::pin(async move {
            YieldOnceFuture { yielded: false }.await;
            inner.wrap_piece_group_key(params, payload).await
        })
    }

    fn unwrap_piece_group_key<'a>(
        &'a self,
        _params: UnwrapPieceGroupKeyParams,
        payload: UnwrapPieceGroupKeyPayload,
    ) -> UnwrapPieceGroupKeyFuture<'a> {
        Box::pin(std::future::ready(Err(
            SidecarStageError::from_pre_effect_refusal(build_pre_effect_refusal_error_params(
                PreEffectRefusalErrorParamsOverrides {
                    operation: Some(Some(SidecarStageOperationKind::UnwrapPieceGroupKey)),
                    detail: Some(PreEffectSidecarRefusalDetail::LiveLeaseConflict),
                    unconsumed_single_use_inputs: Some(payload.into_unconsumed_single_use_items()),
                    ..Default::default()
                },
            )),
        )))
    }

    fn build_header_sidecar<'a>(
        &'a self,
        _params: BuildHeaderSidecarParams,
        payload: BuildHeaderSidecarPayload,
    ) -> BuildHeaderSidecarFuture<'a> {
        Box::pin(std::future::ready(Err(
            SidecarStageError::from_pre_effect_refusal(build_pre_effect_refusal_error_params(
                PreEffectRefusalErrorParamsOverrides {
                    operation: Some(Some(SidecarStageOperationKind::BuildHeaderSidecar)),
                    detail: Some(PreEffectSidecarRefusalDetail::LiveLeaseConflict),
                    unconsumed_single_use_inputs: Some(payload.into_unconsumed_single_use_items()),
                    ..Default::default()
                },
            )),
        )))
    }

    fn validate_manifest_and_sidecar<'a>(
        &'a self,
        _params: ValidateManifestAndSidecarParams,
        _payload: ValidateManifestAndSidecarPayload,
    ) -> ValidateManifestAndSidecarFuture<'a> {
        Box::pin(std::future::ready(Err(
            SidecarStageError::from_pre_effect_refusal(build_pre_effect_refusal_error_params(
                PreEffectRefusalErrorParamsOverrides {
                    detail: Some(PreEffectSidecarRefusalDetail::LiveLeaseConflict),
                    ..Default::default()
                },
            )),
        )))
    }
}
