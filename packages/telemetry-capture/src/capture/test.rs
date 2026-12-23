#![allow(clippy::expect_used)]

//! Unit tests covering subscriber installation, callsite interest semantics, span/event recording, target filtering, and builders for [`super`].

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroU64;
use std::panic::catch_unwind;
use std::sync::OnceLock;

use tracing::Subscriber as _;

use super::{
    ArmCaptureFn, ArmCaptureParams, ArmCaptureParamsOverrides, CaptureSubscriber,
    CapturedTelemetryOverrides, DEFAULT_CAPTURE_MAX_RECORDS, DEFAULT_CAPTURE_TARGET,
    RecordedEventOverrides, RecordedSpanId, RecordedSpanIdOverrides, RecordedSpanOverrides, arm,
    build_arm_capture_params, build_captured_telemetry, build_recorded_event, build_recorded_span,
    build_recorded_span_id, install_global_subscriber_on,
};

#[derive(Debug)]
struct SampleLoggedError(&'static str);

impl fmt::Display for SampleLoggedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for SampleLoggedError {}

struct ReentrantDebugField {
    target: &'static str,
    inner_tag: &'static str,
    outer_text: &'static str,
}

impl fmt::Debug for ReentrantDebugField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        tracing::info!(
            target: "telemetry_capture::reentrant_inner",
            source_target = self.target,
            inner_tag = self.inner_tag,
            "inner-reentrant-event",
        );
        formatter.write_str(self.outer_text)
    }
}

struct ProbeCallsite;

impl tracing::Callsite for ProbeCallsite {
    fn set_interest(&self, _interest: tracing::subscriber::Interest) {}

    fn metadata(&self) -> &tracing::Metadata<'_> {
        probe_metadata()
    }
}

static PROBE_CALLSITE: ProbeCallsite = ProbeCallsite;
static PROBE_FIELDS: &[&str] = &[];
static PROBE_METADATA: tracing::Metadata<'static> = tracing::Metadata::new(
    "meta_probe",
    "telemetry_capture::probe_meta",
    tracing::Level::TRACE,
    None,
    None,
    None,
    tracing::field::FieldSet::new(PROBE_FIELDS, tracing::callsite::Identifier(&PROBE_CALLSITE)),
    tracing::metadata::Kind::SPAN,
);

pub(super) fn probe_metadata() -> &'static tracing::Metadata<'static> {
    &PROBE_METADATA
}

pub(super) fn extract_panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        String::new()
    }
}

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-INSTALL-ONCE
/// Contract: CaptureSubscriber returns Interest::sometimes() from register_callsite, None from max_level_hint, false from enabled when unarmed, and true from enabled when armed.
/// Arrange: a CaptureSubscriber instance and static callsite metadata from probe_metadata().
/// Act: query register_callsite, max_level_hint, and enabled before arming, while armed, and after finishing.
/// Assert: register_callsite is sometimes (neither never nor always), max_level_hint equals None, enabled is false while unarmed, true while armed, and false again after finish, with zero captured spans and events.
#[test]
fn subscriber_reports_interest_sometimes_no_max_level_hint_and_thread_arming_state() {
    // Arrange
    let subscriber = CaptureSubscriber;
    let metadata = probe_metadata();

    // Act
    let callsite_interest = subscriber.register_callsite(metadata);
    let max_level = subscriber.max_level_hint();
    let enabled_before_arm = subscriber.enabled(metadata);
    let guard = arm(build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::unrelated_filter".to_owned()]),
        max_records: Some(8),
    }));
    let enabled_while_armed = subscriber.enabled(metadata);
    let captured = guard.finish();
    let enabled_after_finish = subscriber.enabled(metadata);

    // Assert
    assert!(callsite_interest.is_sometimes());
    assert!(!callsite_interest.is_never());
    assert!(!callsite_interest.is_always());
    assert_eq!(max_level, None);
    assert!(!enabled_before_arm);
    assert!(enabled_while_armed);
    assert!(!enabled_after_finish);
    assert!(captured.spans.is_empty());
    assert!(captured.events.is_empty());
} // subscriber_reports_interest_sometimes_no_max_level_hint_and_thread_arming_state

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-INSTALL-ONCE
/// Contract: global subscriber installation succeeds once behind OnceLock, reuses the installed subscriber on subsequent arms, and panics with the set_global_default Err message if a second installation is attempted.
/// Arrange: two sequential armed captures and a fresh uninitialized OnceLock representing a conflicting installation attempt after the global subscriber is already installed.
/// Act: run two sequential arms and then invoke install_global_subscriber_on against the fresh OnceLock inside catch_unwind.
/// Assert: both sequential arms succeed cleanly and the conflicting installation panics with a message containing the tracing set_global_default error text.
#[test]
fn install_global_subscriber_reuses_single_subscriber_and_panics_with_err_message_on_duplicate_install()
 {
    // Arrange
    let first_params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::install_once".to_owned()]),
        max_records: Some(4),
    });
    let second_params = first_params.clone();
    let fresh_slot = OnceLock::new();

    // Act
    let first_guard = arm(first_params);
    tracing::info!(target: "telemetry_capture::install_once", step = "first");
    let first_captured = first_guard.finish();

    let second_guard = arm(second_params);
    tracing::info!(target: "telemetry_capture::install_once", step = "second");
    let second_captured = second_guard.finish();

    let duplicate_install = catch_unwind(|| install_global_subscriber_on(&fresh_slot));

    // Assert
    assert_eq!(first_captured.events.len(), 1);
    assert_eq!(first_captured.events[0].field("step"), Some("first"));
    assert_eq!(second_captured.events.len(), 1);
    assert_eq!(second_captured.events[0].field("step"), Some("second"));
    let panic_payload = duplicate_install.expect_err("duplicate set_global_default must panic");
    let panic_message = extract_panic_message(panic_payload.as_ref());
    assert!(
        panic_message.contains("failed to install global telemetry-capture tracing subscriber"),
        "expected installation failure prefix, got: {panic_message}",
    );
    assert!(
        panic_message.contains("global default"),
        "expected set_global_default Err text in panic message, got: {panic_message}",
    );
} // install_global_subscriber_reuses_single_subscriber_and_panics_with_err_message_on_duplicate_install

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD
/// Contract: arming records matching spans with stable ids, targets, names, levels, initial and late-recorded fields, contextual/explicit/root parent links, and accurate enter and exit counts across snapshot and finish.
/// Arrange: ArmCaptureParams targeting "telemetry_capture::span_tree" with max_records 16 and an ArmCaptureFn binding to arm.
/// Act: arm capture, create root, contextual child, explicit-parent, and explicit-root spans, enter/exit multiple times, record and overwrite fields via Span::record, inspect snapshot/spans/events/Debug while armed, and finish.
/// Assert: all four spans preserve creation order, exact names, levels, targets, fields, parent links, enter/exit counts, mid-capture snapshot state, and non-empty Debug output.
#[test]
fn arm_records_spans_fields_parent_links_and_enter_exit_counts() {
    // Arrange
    let arm_fn: ArmCaptureFn = arm;
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::span_tree".to_owned()]),
        max_records: Some(16),
    });

    // Act
    let guard = arm_fn(params);
    let armed_debug = format!("{guard:?}");

    let root_span = tracing::info_span!(
        target: "telemetry_capture::span_tree",
        "root_op",
        stage = "plan",
        late = tracing::field::Empty,
        updated = "initial_value",
    );
    root_span.record("late", "recorded_directly");

    let root_enter_one = root_span.enter();
    root_span.record("updated", "overwritten_value");
    let mid_spans = guard.spans();

    let child_span = tracing::debug_span!(
        target: "telemetry_capture::span_tree::nested",
        "child_op",
        attempt = 1_u64,
    );
    let child_enter = child_span.enter();
    let _explicit_parent_span = tracing::warn_span!(
        target: "telemetry_capture::span_tree",
        parent: &root_span,
        "explicit_parent_op",
    );
    let _explicit_root_span = tracing::error_span!(
        target: "telemetry_capture::span_tree",
        parent: None,
        "explicit_root_op",
    );
    drop(child_enter);
    drop(root_enter_one);

    let root_enter_two = root_span.enter();
    let mid_snapshot = guard.snapshot();
    let mid_events = guard.events();
    drop(root_enter_two);

    let captured = guard.finish();

    // Assert
    assert!(armed_debug.contains("CaptureGuard"));
    assert!(armed_debug.contains("armed: true"));
    assert_eq!(mid_spans.len(), 1);
    assert_eq!(mid_spans[0].enter_count, 1);
    assert_eq!(mid_spans[0].exit_count, 0);
    assert_eq!(mid_snapshot.spans.len(), 4);
    assert_eq!(mid_snapshot.spans[0].enter_count, 2);
    assert_eq!(mid_snapshot.spans[0].exit_count, 1);
    assert!(mid_events.is_empty());

    assert_eq!(captured.spans.len(), 4);
    assert_eq!(captured.events.len(), 0);

    let root = &captured.spans[0];
    let child = &captured.spans[1];
    let explicit_parent = &captured.spans[2];
    let explicit_root = &captured.spans[3];

    assert_eq!(root.target, "telemetry_capture::span_tree");
    assert_eq!(root.name, "root_op");
    assert_eq!(root.level, tracing::Level::INFO);
    assert_eq!(root.field("stage"), Some("plan"));
    assert_eq!(root.field("late"), Some("recorded_directly"));
    assert_eq!(root.field("updated"), Some("overwritten_value"));
    assert_eq!(root.parent_span_id, None);
    assert_eq!(root.enter_count, 2);
    assert_eq!(root.exit_count, 2);

    assert_eq!(child.target, "telemetry_capture::span_tree::nested");
    assert_eq!(child.name, "child_op");
    assert_eq!(child.level, tracing::Level::DEBUG);
    assert_eq!(child.field("attempt"), Some("1"));
    assert_eq!(child.parent_span_id, Some(root.id));
    assert_eq!(child.enter_count, 1);
    assert_eq!(child.exit_count, 1);

    assert_eq!(explicit_parent.name, "explicit_parent_op");
    assert_eq!(explicit_parent.level, tracing::Level::WARN);
    assert_eq!(explicit_parent.parent_span_id, Some(root.id));
    assert_eq!(explicit_parent.enter_count, 0);
    assert_eq!(explicit_parent.exit_count, 0);

    assert_eq!(explicit_root.name, "explicit_root_op");
    assert_eq!(explicit_root.level, tracing::Level::ERROR);
    assert_eq!(explicit_root.parent_span_id, None);
    assert_ne!(root.id, child.id);
    assert_ne!(child.id, explicit_parent.id);
} // arm_records_spans_fields_parent_links_and_enter_exit_counts

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD
/// Contract: arming records events across all five tracing levels with all visitor field types and contextual, explicit, and root parent links.
/// Arrange: ArmCaptureParams targeting "telemetry_capture::event_fields" with max_records 16 and a SampleLoggedError instance.
/// Act: arm capture, emit events at TRACE, DEBUG, INFO, WARN, and ERROR exercising str, Display, Debug, u64, i64, u128, i128, f64, bool, Error, message, contextual parent, explicit parent, and explicit root parent, then finish.
/// Assert: every event records its exact target, level, rendered field values, and expected parent_span_id.
#[test]
fn arm_records_events_across_levels_field_types_and_parent_links() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::event_fields".to_owned()]),
        max_records: Some(16),
    });
    let sample_err = SampleLoggedError("sample-error-detail");
    let sample_err_ref: &dyn std::error::Error = &sample_err;

    // Act
    let guard = arm(params);
    let outer_span = tracing::info_span!(target: "telemetry_capture::event_fields", "outer");
    let inner_span = tracing::info_span!(
        target: "telemetry_capture::event_fields",
        parent: &outer_span,
        "inner",
    );
    let _outer_entered = outer_span.enter();
    let _inner_entered = inner_span.enter();

    tracing::trace!(
        target: "telemetry_capture::event_fields",
        text = "plain",
        display_val = %"displayed",
        debug_val = ?42_u8,
        "trace-msg",
    );
    tracing::debug!(
        target: "telemetry_capture::event_fields",
        u64_val = 100_u64,
        i64_val = -7_i64,
        u128_val = 300_u128,
        i128_val = -900_i128,
        f64_val = 2.5_f64,
        flag = true,
    );
    tracing::info!(
        target: "telemetry_capture::event_fields",
        stage = "active",
        "info-msg",
    );
    tracing::warn!(
        target: "telemetry_capture::event_fields",
        parent: &outer_span,
        err = sample_err_ref,
        "explicit-parent-warn",
    );
    tracing::error!(
        target: "telemetry_capture::event_fields",
        parent: None,
        code = "refused",
        "root-error",
    );

    drop(_inner_entered);
    drop(_outer_entered);
    let captured = guard.finish();

    // Assert
    assert_eq!(captured.spans.len(), 2);
    let outer_id = captured.spans[0].id;
    let inner_id = captured.spans[1].id;
    assert_eq!(captured.events.len(), 5);

    assert_eq!(captured.events[0].target, "telemetry_capture::event_fields");
    assert_eq!(captured.events[0].level, tracing::Level::TRACE);
    assert_eq!(captured.events[0].field("text"), Some("plain"));
    assert_eq!(captured.events[0].field("display_val"), Some("displayed"));
    assert_eq!(captured.events[0].field("debug_val"), Some("42"));
    assert_eq!(captured.events[0].field("message"), Some("trace-msg"));
    assert_eq!(captured.events[0].parent_span_id, Some(inner_id));

    assert_eq!(captured.events[1].target, "telemetry_capture::event_fields");
    assert_eq!(captured.events[1].level, tracing::Level::DEBUG);
    assert_eq!(captured.events[1].field("u64_val"), Some("100"));
    assert_eq!(captured.events[1].field("i64_val"), Some("-7"));
    assert_eq!(captured.events[1].field("u128_val"), Some("300"));
    assert_eq!(captured.events[1].field("i128_val"), Some("-900"));
    assert_eq!(captured.events[1].field("f64_val"), Some("2.5"));
    assert_eq!(captured.events[1].field("flag"), Some("true"));
    assert_eq!(captured.events[1].parent_span_id, Some(inner_id));

    assert_eq!(captured.events[2].target, "telemetry_capture::event_fields");
    assert_eq!(captured.events[2].level, tracing::Level::INFO);
    assert_eq!(captured.events[2].field("stage"), Some("active"));
    assert_eq!(captured.events[2].field("message"), Some("info-msg"));
    assert_eq!(captured.events[2].parent_span_id, Some(inner_id));

    assert_eq!(captured.events[3].target, "telemetry_capture::event_fields");
    assert_eq!(captured.events[3].level, tracing::Level::WARN);
    assert_eq!(captured.events[3].field("err"), Some("sample-error-detail"));
    assert_eq!(
        captured.events[3].field("message"),
        Some("explicit-parent-warn"),
    );
    assert_eq!(captured.events[3].parent_span_id, Some(outer_id));

    assert_eq!(captured.events[4].target, "telemetry_capture::event_fields");
    assert_eq!(captured.events[4].level, tracing::Level::ERROR);
    assert_eq!(captured.events[4].field("code"), Some("refused"));
    assert_eq!(captured.events[4].field("message"), Some("root-error"));
    assert_eq!(captured.events[4].parent_span_id, None);
} // arm_records_events_across_levels_field_types_and_parent_links

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD
/// Contract: target filtering records exact and module-prefix matches, ignores non-matching and sibling-prefix targets without consuming max_records, and records nothing when targets is empty.
/// Arrange: ArmCaptureParams targeting ["telemetry_capture::alpha"] with max_records 2, followed by ArmCaptureParams with empty targets.
/// Act: emit matched exact and submodule events alongside lookalike-prefix and unrelated spans/events under max_records 2, then emit under empty targets.
/// Assert: only the two matched events are recorded (without overflowing max_records 2), and empty targets records zero spans and zero events.
#[test]
fn arm_filters_exact_and_module_prefix_targets_and_ignores_non_matching_targets() {
    // Arrange
    let filtered_params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::alpha".to_owned()]),
        max_records: Some(2),
    });
    let empty_target_params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(Vec::new()),
        max_records: Some(4),
    });

    // Act
    let guard = arm(filtered_params);
    let ignored_span = tracing::info_span!(target: "telemetry_capture::alpha_other", "ignored");
    let _ignored_enter = ignored_span.enter();
    tracing::info!(target: "telemetry_capture::alpha_other", tag = "lookalike");
    tracing::info!(target: "telemetry_capture::beta", tag = "unrelated");
    tracing::info!(target: "telemetry_capture::alpha", tag = "exact");
    tracing::info!(target: "telemetry_capture::alpha::child", tag = "submodule");
    drop(_ignored_enter);
    let filtered_captured = guard.finish();

    let empty_guard = arm(empty_target_params);
    tracing::info!(target: "telemetry_capture::alpha", tag = "ignored_by_empty");
    let empty_captured = empty_guard.finish();

    // Assert
    assert!(filtered_captured.spans.is_empty());
    assert_eq!(filtered_captured.events.len(), 2);
    assert_eq!(
        filtered_captured.events[0].target,
        "telemetry_capture::alpha",
    );
    assert_eq!(filtered_captured.events[0].field("tag"), Some("exact"));
    assert_eq!(filtered_captured.events[0].parent_span_id, None);
    assert_eq!(
        filtered_captured.events[1].target,
        "telemetry_capture::alpha::child",
    );
    assert_eq!(filtered_captured.events[1].field("tag"), Some("submodule"));
    assert_eq!(filtered_captured.events[1].parent_span_id, None);
    assert!(empty_captured.spans.is_empty());
    assert!(empty_captured.events.is_empty());
} // arm_filters_exact_and_module_prefix_targets_and_ignores_non_matching_targets

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD
/// Contract: field visitation executes outside the thread-local RefCell borrow so re-entrant tracing events inside a Debug implementation record cleanly without borrow conflicts.
/// Arrange: ArmCaptureParams matching both outer and inner re-entrant targets and a ReentrantDebugField whose Debug impl emits a tracing event.
/// Act: arm capture, emit an outer event formatting ReentrantDebugField via Debug, and finish.
/// Assert: both the inner re-entrant event and the outer event are recorded without panicking.
#[test]
fn arm_handles_reentrant_tracing_inside_debug_field_formatting() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![
            "telemetry_capture::reentrant_outer".to_owned(),
            "telemetry_capture::reentrant_inner".to_owned(),
        ]),
        max_records: Some(8),
    });
    let field = ReentrantDebugField {
        target: "telemetry_capture::reentrant_outer",
        inner_tag: "nested_debug",
        outer_text: "formatted_outer",
    };

    // Act
    let guard = arm(params);
    tracing::info!(
        target: "telemetry_capture::reentrant_outer",
        payload = ?field,
        "outer-reentrant-event",
    );
    let captured = guard.finish();

    // Assert
    assert_eq!(captured.events.len(), 2);
    assert_eq!(
        captured.events[0].target,
        "telemetry_capture::reentrant_inner",
    );
    assert_eq!(captured.events[0].field("inner_tag"), Some("nested_debug"),);
    assert_eq!(
        captured.events[1].target,
        "telemetry_capture::reentrant_outer",
    );
    assert_eq!(captured.events[1].field("payload"), Some("formatted_outer"),);
} // arm_handles_reentrant_tracing_inside_debug_field_formatting

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD
/// Contract: mock builders produce valid default values and honor field-level Option overrides across all public data types.
/// Arrange: default and overridden builder inputs for ArmCaptureParams, RecordedSpanId, RecordedSpan, RecordedEvent, and CapturedTelemetry.
/// Act: invoke every builder with defaults and explicit overrides and read accessors.
/// Assert: defaults match documented constants and overrides replace the targeted fields exactly.
#[test]
fn builders_construct_expected_defaults_and_apply_overrides() {
    // Arrange
    let custom_id_raw = NonZeroU64::new(7_u64).expect("7 is non-zero");
    let custom_id = build_recorded_span_id(RecordedSpanIdOverrides {
        value: Some(custom_id_raw),
    });
    let mut span_fields = BTreeMap::new();
    span_fields.insert("run_key".to_owned(), "rk-1".to_owned());
    let mut event_fields = BTreeMap::new();
    event_fields.insert("disposition".to_owned(), "value_refusal".to_owned());

    // Act
    let default_params = build_arm_capture_params(ArmCaptureParamsOverrides::default());
    let default_id = build_recorded_span_id(RecordedSpanIdOverrides::default());
    let default_span = build_recorded_span(RecordedSpanOverrides::default());
    let default_event = build_recorded_event(RecordedEventOverrides::default());
    let default_telemetry = build_captured_telemetry(CapturedTelemetryOverrides::default());

    let custom_params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["custom::target".to_owned()]),
        max_records: Some(12_usize),
    });
    let custom_span = build_recorded_span(RecordedSpanOverrides {
        id: Some(custom_id),
        target: Some("custom::target".to_owned()),
        name: Some("custom_span".to_owned()),
        level: Some(tracing::Level::WARN),
        fields: Some(span_fields),
        parent_span_id: Some(Some(default_id)),
        enter_count: Some(3_u64),
        exit_count: Some(2_u64),
    });
    let custom_event = build_recorded_event(RecordedEventOverrides {
        target: Some("custom::target".to_owned()),
        level: Some(tracing::Level::ERROR),
        fields: Some(event_fields),
        parent_span_id: Some(Some(custom_id)),
    });
    let custom_telemetry = build_captured_telemetry(CapturedTelemetryOverrides {
        spans: Some(vec![custom_span.clone()]),
        events: Some(vec![custom_event.clone()]),
    });

    // Assert
    assert_eq!(
        default_params,
        ArmCaptureParams {
            targets: vec![DEFAULT_CAPTURE_TARGET.to_owned()],
            max_records: DEFAULT_CAPTURE_MAX_RECORDS,
        },
    );
    assert_eq!(default_id, RecordedSpanId::new(NonZeroU64::MIN));
    assert_eq!(default_id.get(), 1_u64);
    assert_eq!(default_id.as_non_zero(), NonZeroU64::MIN);
    assert_eq!(default_span.target, DEFAULT_CAPTURE_TARGET);
    assert_eq!(default_span.field("missing"), None);
    assert_eq!(default_event.target, DEFAULT_CAPTURE_TARGET);
    assert_eq!(default_event.field("missing"), None);
    assert!(default_telemetry.spans.is_empty());
    assert!(default_telemetry.events.is_empty());

    assert_eq!(
        custom_params,
        ArmCaptureParams {
            targets: vec!["custom::target".to_owned()],
            max_records: 12_usize,
        },
    );
    assert_eq!(custom_id.get(), 7_u64);
    assert_eq!(custom_span.id, custom_id);
    assert_eq!(custom_span.target, "custom::target");
    assert_eq!(custom_span.name, "custom_span");
    assert_eq!(custom_span.level, tracing::Level::WARN);
    assert_eq!(custom_span.field("run_key"), Some("rk-1"));
    assert_eq!(custom_span.parent_span_id, Some(default_id));
    assert_eq!(custom_span.enter_count, 3_u64);
    assert_eq!(custom_span.exit_count, 2_u64);
    assert_eq!(custom_event.target, "custom::target");
    assert_eq!(custom_event.level, tracing::Level::ERROR);
    assert_eq!(custom_event.field("disposition"), Some("value_refusal"));
    assert_eq!(custom_event.parent_span_id, Some(custom_id));
    assert_eq!(custom_telemetry.spans, vec![custom_span]);
    assert_eq!(custom_telemetry.events, vec![custom_event]);
} // builders_construct_expected_defaults_and_apply_overrides
