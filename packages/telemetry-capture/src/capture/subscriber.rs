//! Internal global `tracing::Subscriber` and per-thread bounded capture store for [`super`].

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;
use std::sync::OnceLock;

use tracing::field::{Field, Visit};
use tracing::metadata::LevelFilter;
use tracing::span;
use tracing::subscriber::Interest;

use super::interface::{
    ArmCaptureParams, CapturedTelemetry, RecordedEvent, RecordedSpan, RecordedSpanId,
};

const IGNORED_SPAN_ID: NonZeroU64 = NonZeroU64::MAX;

static GLOBAL_SUBSCRIBER: OnceLock<()> = OnceLock::new();

thread_local! {
    static CAPTURE_SLOT: RefCell<Option<CaptureStore>> = const { RefCell::new(None) };
}

struct CaptureStore {
    targets: Vec<String>,
    max_records: usize,
    next_span_id: NonZeroU64,
    spans: Vec<RecordedSpan>,
    span_index_by_id: BTreeMap<RecordedSpanId, usize>,
    active_span_stack: Vec<RecordedSpanId>,
    events: Vec<RecordedEvent>,
}

impl CaptureStore {
    fn new(params: ArmCaptureParams) -> Self {
        Self {
            targets: params.targets,
            max_records: params.max_records,
            next_span_id: NonZeroU64::MIN,
            spans: Vec::new(),
            span_index_by_id: BTreeMap::new(),
            active_span_stack: Vec::new(),
            events: Vec::new(),
        }
    }

    fn matches_target(&self, target: &str) -> bool {
        self.targets.iter().any(|filter| {
            target == filter.as_str()
                || (!filter.is_empty()
                    && target
                        .strip_prefix(filter.as_str())
                        .is_some_and(|rest| rest.starts_with("::")))
        })
    }

    fn enforce_record_limit(&self, kind: &str) {
        let current_total = self.spans.len().checked_add(self.events.len());
        let next_total = current_total.and_then(|total| total.checked_add(1_usize));
        let max_records = self.max_records;
        assert!(
            next_total.is_some_and(|count| count <= max_records),
            "telemetry capture record limit ({max_records}) exceeded while recording {kind}",
        );
    }

    fn allocate_span_id(&mut self) -> RecordedSpanId {
        let current_id = self.next_span_id;
        let next_id = current_id.checked_add(1_u64);
        assert!(
            current_id != IGNORED_SPAN_ID && next_id.is_some(),
            "telemetry capture span id counter overflowed",
        );
        if let Some(updated_next) = next_id {
            self.next_span_id = updated_next;
        }
        RecordedSpanId::new(current_id)
    }

    fn resolve_recorded_id(&self, id: &span::Id) -> Option<RecordedSpanId> {
        let candidate = RecordedSpanId::new(id.into_non_zero_u64());
        self.span_index_by_id
            .contains_key(&candidate)
            .then_some(candidate)
    }

    fn record_span(
        &mut self,
        attrs: &span::Attributes<'_>,
        fields: BTreeMap<String, String>,
    ) -> RecordedSpanId {
        self.enforce_record_limit("span");
        let parent_span_id = if attrs.is_root() {
            None
        } else if let Some(explicit_parent) = attrs.parent() {
            self.resolve_recorded_id(explicit_parent)
        } else {
            self.active_span_stack.last().copied()
        };
        let span_id = self.allocate_span_id();
        let metadata = attrs.metadata();
        let index = self.spans.len();
        self.spans.push(RecordedSpan {
            id: span_id,
            target: metadata.target().to_owned(),
            name: metadata.name().to_owned(),
            level: *metadata.level(),
            fields,
            parent_span_id,
            enter_count: 0_u64,
            exit_count: 0_u64,
        });
        let _ = self.span_index_by_id.insert(span_id, index);
        span_id
    }

    fn merge_span_fields(&mut self, span_id: RecordedSpanId, fields: BTreeMap<String, String>) {
        if let Some(&index) = self.span_index_by_id.get(&span_id)
            && let Some(recorded) = self.spans.get_mut(index)
        {
            recorded.fields.extend(fields);
        }
    }

    fn record_event(&mut self, event: &tracing::Event<'_>, fields: BTreeMap<String, String>) {
        self.enforce_record_limit("event");
        let parent_span_id = if event.is_root() {
            None
        } else if let Some(explicit_parent) = event.parent() {
            self.resolve_recorded_id(explicit_parent)
        } else {
            self.active_span_stack.last().copied()
        };
        let metadata = event.metadata();
        self.events.push(RecordedEvent {
            target: metadata.target().to_owned(),
            level: *metadata.level(),
            fields,
            parent_span_id,
        });
    }

    fn record_enter(&mut self, span_id: RecordedSpanId) {
        if let Some(&index) = self.span_index_by_id.get(&span_id)
            && let Some(recorded) = self.spans.get_mut(index)
        {
            let next_enters = recorded.enter_count.checked_add(1_u64);
            assert!(
                next_enters.is_some(),
                "telemetry capture span enter counter overflowed u64::MAX for span id {}",
                span_id.get(),
            );
            if let Some(updated) = next_enters {
                recorded.enter_count = updated;
            }
            self.active_span_stack.push(span_id);
        }
    }

    fn record_exit(&mut self, span_id: RecordedSpanId) {
        if let Some(&index) = self.span_index_by_id.get(&span_id)
            && let Some(recorded) = self.spans.get_mut(index)
        {
            let next_exits = recorded.exit_count.checked_add(1_u64);
            assert!(
                next_exits.is_some(),
                "telemetry capture span exit counter overflowed u64::MAX for span id {}",
                span_id.get(),
            );
            if let Some(updated) = next_exits {
                recorded.exit_count = updated;
            }
            if let Some(position) = self
                .active_span_stack
                .iter()
                .rposition(|active_id| *active_id == span_id)
            {
                let _ = self.active_span_stack.remove(position);
            }
        }
    }

    fn snapshot_spans(&self) -> Vec<RecordedSpan> {
        self.spans.clone()
    }

    fn snapshot_events(&self) -> Vec<RecordedEvent> {
        self.events.clone()
    }

    fn into_telemetry(self) -> CapturedTelemetry {
        CapturedTelemetry {
            spans: self.spans,
            events: self.events,
        }
    }
}

struct FieldVisitor {
    fields: BTreeMap<String, String>,
}

impl FieldVisitor {
    fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
        }
    }

    fn insert(&mut self, field: &Field, value: String) {
        let _ = self.fields.insert(field.name().to_owned(), value);
    }
}

impl Visit for FieldVisitor {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.insert(field, value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, value.to_string());
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        self.insert(field, value.to_string());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.insert(field, value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(field, value.to_owned());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.insert(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.insert(field, format!("{value:?}"));
    }
}

/// Process-wide `tracing::Subscriber` routing callbacks solely to the calling thread's armed capture slot.
pub(super) struct CaptureSubscriber;

impl tracing::Subscriber for CaptureSubscriber {
    fn register_callsite(&self, _metadata: &'static tracing::Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        None
    }

    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        CAPTURE_SLOT.with(|slot| slot.borrow().is_some())
    }

    fn new_span(&self, attrs: &span::Attributes<'_>) -> span::Id {
        let should_record = CAPTURE_SLOT.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|store| store.matches_target(attrs.metadata().target()))
        });
        if !should_record {
            return span::Id::from_non_zero_u64(IGNORED_SPAN_ID);
        }

        let mut visitor = FieldVisitor::new();
        attrs.record(&mut visitor);

        CAPTURE_SLOT.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                let span_id = store.record_span(attrs, visitor.fields);
                span::Id::from_non_zero_u64(span_id.as_non_zero())
            } else {
                span::Id::from_non_zero_u64(IGNORED_SPAN_ID)
            }
        })
    }

    fn record(&self, span: &span::Id, values: &span::Record<'_>) {
        let span_id = RecordedSpanId::new(span.into_non_zero_u64());
        let is_recorded = CAPTURE_SLOT.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|store| store.span_index_by_id.contains_key(&span_id))
        });
        if !is_recorded {
            return;
        }

        let mut visitor = FieldVisitor::new();
        values.record(&mut visitor);

        CAPTURE_SLOT.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                store.merge_span_fields(span_id, visitor.fields);
            }
        });
    }

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let should_record = CAPTURE_SLOT.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|store| store.matches_target(event.metadata().target()))
        });
        if !should_record {
            return;
        }

        let mut visitor = FieldVisitor::new();
        event.record(&mut visitor);

        CAPTURE_SLOT.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                store.record_event(event, visitor.fields);
            }
        });
    }

    fn enter(&self, span: &span::Id) {
        let span_id = RecordedSpanId::new(span.into_non_zero_u64());
        CAPTURE_SLOT.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                store.record_enter(span_id);
            }
        });
    }

    fn exit(&self, span: &span::Id) {
        let span_id = RecordedSpanId::new(span.into_non_zero_u64());
        CAPTURE_SLOT.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                store.record_exit(span_id);
            }
        });
    }
}

pub(super) fn install_global_subscriber_on(slot: &OnceLock<()>) {
    let _ = slot.get_or_init(|| {
        let install_error = tracing::subscriber::set_global_default(CaptureSubscriber).err();
        assert!(
            install_error.is_none(),
            "failed to install global telemetry-capture tracing subscriber: {}",
            install_error
                .as_ref()
                .map_or_else(String::new, ToString::to_string),
        );
    });
}

pub(super) fn ensure_global_subscriber_installed() {
    install_global_subscriber_on(&GLOBAL_SUBSCRIBER);
}

pub(super) fn arm_current_thread(params: ArmCaptureParams) {
    CAPTURE_SLOT.with(|slot| {
        let mut guard = slot.borrow_mut();
        assert!(
            guard.is_none(),
            "telemetry capture is already armed on this thread; drop the active CaptureGuard before arming again",
        );
        *guard = Some(CaptureStore::new(params));
    });
}

pub(super) fn snapshot_current_thread() -> CapturedTelemetry {
    CAPTURE_SLOT.with(|slot| {
        slot.borrow().as_ref().map_or_else(
            || CapturedTelemetry {
                spans: Vec::new(),
                events: Vec::new(),
            },
            |store| CapturedTelemetry {
                spans: store.snapshot_spans(),
                events: store.snapshot_events(),
            },
        )
    })
}

pub(super) fn snapshot_current_thread_spans() -> Vec<RecordedSpan> {
    CAPTURE_SLOT.with(|slot| {
        slot.borrow()
            .as_ref()
            .map_or_else(Vec::new, CaptureStore::snapshot_spans)
    })
}

pub(super) fn snapshot_current_thread_events() -> Vec<RecordedEvent> {
    CAPTURE_SLOT.with(|slot| {
        slot.borrow()
            .as_ref()
            .map_or_else(Vec::new, CaptureStore::snapshot_events)
    })
}

pub(super) fn take_current_thread_telemetry() -> CapturedTelemetry {
    CAPTURE_SLOT.with(|slot| {
        slot.take().map_or_else(
            || CapturedTelemetry {
                spans: Vec::new(),
                events: Vec::new(),
            },
            CaptureStore::into_telemetry,
        )
    })
}

pub(super) fn disarm_current_thread() {
    CAPTURE_SLOT.with(|slot| {
        let _ = slot.take();
    });
}

#[cfg(test)]
pub(super) fn is_current_thread_armed() -> bool {
    CAPTURE_SLOT.with(|slot| slot.borrow().is_some())
}

#[cfg(test)]
pub(super) fn set_span_counts_for_test(span_id: RecordedSpanId, enters: u64, exits: u64) {
    CAPTURE_SLOT.with(|slot| {
        if let Some(store) = slot.borrow_mut().as_mut()
            && let Some(&index) = store.span_index_by_id.get(&span_id)
            && let Some(recorded) = store.spans.get_mut(index)
        {
            recorded.enter_count = enters;
            recorded.exit_count = exits;
        }
    });
}
