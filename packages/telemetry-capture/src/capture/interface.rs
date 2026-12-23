//! Public data types and arming guard handle for [`super`].

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroU64;

/// Stable non-zero identifier assigned to a recorded span within an armed capture session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordedSpanId(NonZeroU64);

impl RecordedSpanId {
    /// Constructs a [`RecordedSpanId`] from its non-zero integer value.
    #[must_use]
    pub const fn new(value: NonZeroU64) -> Self {
        Self(value)
    }

    /// Returns the raw non-zero span identifier as a `u64`.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Returns the underlying [`NonZeroU64`] identifier.
    #[must_use]
    pub const fn as_non_zero(self) -> NonZeroU64 {
        self.0
    }
}

/// Caller-supplied target filter and bounded record limit for arming thread-local telemetry capture via [`super::arm`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArmCaptureParams {
    /// Target names or `::`-delimited module prefixes to record.
    ///
    /// A span or event matches an entry `target_filter` when its metadata target equals
    /// `target_filter` or, for a non-empty `target_filter`, begins with `"{target_filter}::"`.
    pub targets: Vec<String>,
    /// Maximum combined number of matching spans and events the thread-local store may hold before panicking to fail the test.
    pub max_records: usize,
}

/// Consumer-agnostic recorded `tracing` span data captured while armed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedSpan {
    /// Span identity assigned within the armed capture session.
    pub id: RecordedSpanId,
    /// Metadata target of the span.
    pub target: String,
    /// Static metadata name of the span.
    pub name: String,
    /// Severity level of the span.
    pub level: tracing::Level,
    /// Recorded field values keyed by field name in deterministic sorted order.
    pub fields: BTreeMap<String, String>,
    /// Optional parent span identity when the span's parent was also recorded in this session.
    pub parent_span_id: Option<RecordedSpanId>,
    /// Number of times the span was entered while armed.
    pub enter_count: u64,
    /// Number of times the span was exited while armed.
    pub exit_count: u64,
}

impl RecordedSpan {
    /// Returns the recorded string value of `name`, if present on this span.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }
}

/// Consumer-agnostic recorded `tracing` event data captured while armed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedEvent {
    /// Metadata target of the event.
    pub target: String,
    /// Severity level of the event.
    pub level: tracing::Level,
    /// Recorded field values keyed by field name in deterministic sorted order.
    pub fields: BTreeMap<String, String>,
    /// Optional parent span identity active or explicitly attached when the event was emitted.
    pub parent_span_id: Option<RecordedSpanId>,
}

impl RecordedEvent {
    /// Returns the recorded string value of `name`, if present on this event.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }
}

/// Snapshot of consumer-agnostic spans and events recorded on the armed thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedTelemetry {
    /// Recorded spans in creation order.
    pub spans: Vec<RecordedSpan>,
    /// Recorded events in emission order.
    pub events: Vec<RecordedEvent>,
}

/// Thread-affine RAII guard keeping per-thread telemetry capture armed until finished or dropped.
///
/// Dropping this guard — on normal scope exit or during panic unwinding — unconditionally removes
/// and empties the calling thread's thread-local capture slot. This type is intentionally `!Send`
/// and `!Sync` so capture can only be disarmed on the thread that armed it.
///
/// # Examples
///
/// ```
/// // Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-INSTALL-ONCE, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD, BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC
/// // Contract: arming capture records matching spans and events with parent links and enter/exit counts, ignores non-matching targets, and disarms and empties the slot on finish or drop.
/// // Arrange: ArmCaptureParams targeting "telemetry_capture::doc_example" with a bounded max_records of 8.
/// // Act: arm capture, emit a matching span and event alongside an ignored-target event, finish the guard, then arm and drop a second guard, emit while disarmed, and re-arm and finish.
/// // Assert: captured telemetry holds one INFO span "example_span" (stage == "ingest", enter_count == 1, exit_count == 1) and one INFO event on "telemetry_capture::doc_example" (outcome == "ok") linked to that span with the ignored target absent, and the follow-up capture after drop holds zero spans and zero events.
/// use telemetry_capture::capture::{ArmCaptureParams, arm};
///
/// // Arrange
/// let params = ArmCaptureParams {
///     targets: vec!["telemetry_capture::doc_example".to_owned()],
///     max_records: 8,
/// };
///
/// // Act
/// let guard = arm(params.clone());
/// let span = tracing::info_span!(
///     target: "telemetry_capture::doc_example",
///     "example_span",
///     stage = "ingest",
/// );
/// let _entered = span.enter();
/// tracing::info!(
///     target: "telemetry_capture::doc_example",
///     outcome = "ok",
///     "completed",
/// );
/// tracing::info!(
///     target: "telemetry_capture::ignored_example",
///     "ignored",
/// );
/// drop(_entered);
/// let captured = guard.finish();
/// {
///     let _dropped_guard = arm(params.clone());
///     tracing::info!(
///         target: "telemetry_capture::doc_example",
///         outcome = "dropped",
///         "discarded-on-drop",
///     );
/// }
/// tracing::info!(
///     target: "telemetry_capture::doc_example",
///     outcome = "unarmed",
///     "emitted-after-drop",
/// );
/// let after_drop = arm(params).finish();
///
/// // Assert
/// assert_eq!(captured.spans.len(), 1);
/// assert_eq!(captured.spans[0].name, "example_span");
/// assert_eq!(captured.spans[0].level, tracing::Level::INFO);
/// assert_eq!(captured.spans[0].field("stage"), Some("ingest"));
/// assert_eq!(captured.spans[0].enter_count, 1);
/// assert_eq!(captured.spans[0].exit_count, 1);
/// assert_eq!(captured.events.len(), 1);
/// assert_eq!(captured.events[0].target, "telemetry_capture::doc_example");
/// assert_eq!(captured.events[0].level, tracing::Level::INFO);
/// assert_eq!(captured.events[0].field("outcome"), Some("ok"));
/// assert_eq!(captured.events[0].parent_span_id, Some(captured.spans[0].id));
/// assert!(after_drop.spans.is_empty());
/// assert!(after_drop.events.is_empty());
/// ```
pub struct CaptureGuard {
    pub(super) disarmed: bool,
    pub(super) _not_send_or_sync: PhantomData<*const ()>,
}

impl fmt::Debug for CaptureGuard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CaptureGuard")
            .field("armed", &(!self.disarmed))
            .finish()
    }
}

/// Named function-pointer type for [`super::arm`].
pub type ArmCaptureFn = fn(ArmCaptureParams) -> CaptureGuard;
