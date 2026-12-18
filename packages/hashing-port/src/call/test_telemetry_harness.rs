//! Thread-scoped [`tracing::Subscriber`] capture harness and span/event assertion helpers for [`super::call_hashing`]
//! unit tests.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Dispatch, Event, Level, Metadata, Subscriber};

use crate::declaration::{
    HashingIdentifier, HashingOutputOverrides, HashingStagePlanParams, build_hashing_output,
};
use crate::port::{SharedHashingPort, build_hashing_port_payload};

use super::test_call_dispatch::FixedOutcomePort;
use super::{
    HashingCallDepsOverrides, HashingCallParamsOverrides, build_hashing_call_deps,
    build_hashing_call_member, build_hashing_call_params, call_hashing,
};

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

fn ensure_telemetry_dispatch_anchor() {
    static TELEMETRY_ANCHOR: OnceLock<Dispatch> = OnceLock::new();
    let _ = TELEMETRY_ANCHOR.get_or_init(|| {
        let dispatch = Dispatch::new(IdleInterestSubscriber);
        let _ = tracing::dispatcher::set_global_default(dispatch.clone());
        let ok_port: SharedHashingPort = Arc::new(FixedOutcomePort {
            output: Some(build_hashing_output(HashingOutputOverrides::default())),
            member_identifier: HashingIdentifier::CtMerkle,
            error_code: 0,
        });
        let ok_deps = build_hashing_call_deps(HashingCallDepsOverrides {
            members: Some(BTreeMap::from([(
                HashingIdentifier::CtMerkle,
                build_hashing_call_member(ok_port, Default::default()),
            )])),
        });
        let empty_deps = build_hashing_call_deps(Default::default());
        let warmup_params = build_hashing_call_params(HashingCallParamsOverrides {
            identifier: Some(HashingIdentifier::CtMerkle),
            plan_params: Some(HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                emit_outboard: false,
            }),
        });
        let mut warmed_up = false;
        for attempt in 0_u16..512_u16 {
            let probe = CallTelemetrySubscriber::new_unanchored();
            let (span_count, info_count, warn_count) =
                tracing::subscriber::with_default(Arc::clone(&probe), || {
                    tracing::callsite::rebuild_interest_cache();
                    let ok_res = call_hashing(
                        &ok_deps,
                        warmup_params.clone(),
                        build_hashing_port_payload(Default::default()),
                    );
                    assert!(ok_res.is_ok(), "warmup ok_deps call must succeed");
                    let err_res = call_hashing(
                        &empty_deps,
                        warmup_params.clone(),
                        build_hashing_port_payload(Default::default()),
                    );
                    assert!(err_res.is_err(), "warmup empty_deps call must fail");
                    let spans_len = probe.spans.lock().expect("spans mutex not poisoned").len();
                    let events = probe.events.lock().expect("events mutex not poisoned");
                    let infos = events.iter().filter(|ev| ev.level == Level::INFO).count();
                    let warns = events.iter().filter(|ev| ev.level == Level::WARN).count();
                    (spans_len, infos, warns)
                });
            if span_count == 2 && info_count == 1 && warn_count == 1 {
                warmed_up = true;
                break;
            }
            if attempt < 64_u16 {
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        tracing::callsite::rebuild_interest_cache();
        assert!(
            warmed_up,
            "hashing_port.call tracing callsites must complete registration warmup"
        );
        dispatch
    });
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

    pub(super) fn capture<T>(self: &Arc<Self>, operation: impl FnOnce() -> T) -> T {
        ensure_telemetry_dispatch_anchor();
        tracing::subscriber::with_default(Arc::clone(self), || {
            tracing::callsite::rebuild_interest_cache();
            operation()
        })
    }

    pub(super) fn take_single_span_and_event(
        &self,
        expected_span: &ExpectedSpanFields<'_>,
    ) -> RecordedEvent {
        assert!(
            self.active_stack
                .lock()
                .expect("active_stack mutex not poisoned")
                .is_empty(),
            "span guard must drop before call_hashing returns"
        );
        let spans = self.spans.lock().expect("spans mutex not poisoned");
        assert_eq!(spans.len(), 1);
        let (&span_id, span) = spans.iter().next().expect("single recorded span");
        assert_eq!(span.name, "hashing_port.call");
        assert_eq!(span.level, Level::INFO);
        assert_eq!(span.enter_count, 1);
        assert_eq!(span.exit_count, 1);
        assert!(span.fields.debug_fields.is_empty());
        assert!(span.fields.u64_fields.is_empty());
        for (key, expected_val) in [
            ("run_key", expected_span.run_key),
            ("stage_id", expected_span.stage_id),
            ("member_id", expected_span.member_id),
            ("operation_kind", expected_span.operation_kind),
            ("invocation_kind", expected_span.invocation_kind),
        ] {
            assert_eq!(
                span.fields.str_fields.get(key).map(String::as_str),
                Some(expected_val),
                "span field mismatch on {key}"
            );
        }
        assert_eq!(span.fields.str_fields.len(), 5);

        let events = self.events.lock().expect("events mutex not poisoned");
        assert_eq!(events.len(), 1);
        let event = events[0].clone();
        assert_eq!(event.parent_span_id, Some(span_id));
        assert!(event.fields.debug_fields.is_empty());
        assert!(event.fields.u64_fields.contains_key("duration_micros"));
        event
    }
}

pub(super) struct ExpectedSpanFields<'a> {
    pub(super) run_key: &'a str,
    pub(super) stage_id: &'a str,
    pub(super) member_id: &'a str,
    pub(super) operation_kind: &'a str,
    pub(super) invocation_kind: &'a str,
}

impl Subscriber for CallTelemetrySubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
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
