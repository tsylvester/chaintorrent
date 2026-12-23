//! `Option`-override builders for [`super`] public data types.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use super::interface::{
    ArmCaptureParams, CapturedTelemetry, RecordedEvent, RecordedSpan, RecordedSpanId,
};

/// Default target filter used by [`build_arm_capture_params`], [`build_recorded_span`], and [`build_recorded_event`].
pub const DEFAULT_CAPTURE_TARGET: &str = "telemetry_capture::test_target";

/// Default bounded record limit used by [`build_arm_capture_params`].
pub const DEFAULT_CAPTURE_MAX_RECORDS: usize = 64_usize;

/// Field-level `Option` overrides for [`build_arm_capture_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArmCaptureParamsOverrides {
    /// Optional replacement target filter list.
    pub targets: Option<Vec<String>>,
    /// Optional replacement bounded maximum record limit.
    pub max_records: Option<usize>,
}

/// Builds a valid [`ArmCaptureParams`] applying any caller-supplied `overrides`.
#[must_use]
pub fn build_arm_capture_params(overrides: ArmCaptureParamsOverrides) -> ArmCaptureParams {
    ArmCaptureParams {
        targets: overrides
            .targets
            .unwrap_or_else(|| vec![DEFAULT_CAPTURE_TARGET.to_owned()]),
        max_records: overrides.max_records.unwrap_or(DEFAULT_CAPTURE_MAX_RECORDS),
    }
}

/// Field-level `Option` overrides for [`build_recorded_span_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordedSpanIdOverrides {
    /// Optional replacement non-zero raw span identifier.
    pub value: Option<NonZeroU64>,
}

/// Builds a valid [`RecordedSpanId`] applying any caller-supplied `overrides`.
#[must_use]
pub fn build_recorded_span_id(overrides: RecordedSpanIdOverrides) -> RecordedSpanId {
    RecordedSpanId::new(overrides.value.unwrap_or(NonZeroU64::MIN))
}

/// Field-level `Option` overrides for [`build_recorded_span`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordedSpanOverrides {
    /// Optional replacement span identity.
    pub id: Option<RecordedSpanId>,
    /// Optional replacement metadata target.
    pub target: Option<String>,
    /// Optional replacement static metadata name.
    pub name: Option<String>,
    /// Optional replacement severity level.
    pub level: Option<tracing::Level>,
    /// Optional replacement recorded fields map.
    pub fields: Option<BTreeMap<String, String>>,
    /// Optional replacement parent span identity (`Some(None)` clears parent; `None` keeps default `None`).
    pub parent_span_id: Option<Option<RecordedSpanId>>,
    /// Optional replacement enter counter.
    pub enter_count: Option<u64>,
    /// Optional replacement exit counter.
    pub exit_count: Option<u64>,
}

/// Builds a valid [`RecordedSpan`] applying any caller-supplied `overrides`.
#[must_use]
pub fn build_recorded_span(overrides: RecordedSpanOverrides) -> RecordedSpan {
    RecordedSpan {
        id: overrides
            .id
            .unwrap_or_else(|| build_recorded_span_id(RecordedSpanIdOverrides::default())),
        target: overrides
            .target
            .unwrap_or_else(|| DEFAULT_CAPTURE_TARGET.to_owned()),
        name: overrides.name.unwrap_or_else(|| "test_span".to_owned()),
        level: overrides.level.unwrap_or(tracing::Level::INFO),
        fields: overrides.fields.unwrap_or_default(),
        parent_span_id: overrides.parent_span_id.unwrap_or(None),
        enter_count: overrides.enter_count.unwrap_or(0_u64),
        exit_count: overrides.exit_count.unwrap_or(0_u64),
    }
}

/// Field-level `Option` overrides for [`build_recorded_event`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordedEventOverrides {
    /// Optional replacement metadata target.
    pub target: Option<String>,
    /// Optional replacement severity level.
    pub level: Option<tracing::Level>,
    /// Optional replacement recorded fields map.
    pub fields: Option<BTreeMap<String, String>>,
    /// Optional replacement parent span identity (`Some(None)` clears parent; `None` keeps default `None`).
    pub parent_span_id: Option<Option<RecordedSpanId>>,
}

/// Builds a valid [`RecordedEvent`] applying any caller-supplied `overrides`.
#[must_use]
pub fn build_recorded_event(overrides: RecordedEventOverrides) -> RecordedEvent {
    RecordedEvent {
        target: overrides
            .target
            .unwrap_or_else(|| DEFAULT_CAPTURE_TARGET.to_owned()),
        level: overrides.level.unwrap_or(tracing::Level::INFO),
        fields: overrides.fields.unwrap_or_default(),
        parent_span_id: overrides.parent_span_id.unwrap_or(None),
    }
}

/// Field-level `Option` overrides for [`build_captured_telemetry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapturedTelemetryOverrides {
    /// Optional replacement recorded spans vector.
    pub spans: Option<Vec<RecordedSpan>>,
    /// Optional replacement recorded events vector.
    pub events: Option<Vec<RecordedEvent>>,
}

/// Builds a valid [`CapturedTelemetry`] applying any caller-supplied `overrides`.
#[must_use]
pub fn build_captured_telemetry(overrides: CapturedTelemetryOverrides) -> CapturedTelemetry {
    CapturedTelemetry {
        spans: overrides.spans.unwrap_or_default(),
        events: overrides.events.unwrap_or_default(),
    }
}
