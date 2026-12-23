#![allow(clippy::expect_used, clippy::panic)]

//! Unit tests covering bounded record overflow, counter overflow, drop/panic disarming, per-thread isolation, and deterministic unarmed-first-callsite regression for [`super`].

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Barrier};
use std::thread;

use tracing::Subscriber as _;

use super::test::{extract_panic_message, probe_metadata};
use super::{
    ArmCaptureParamsOverrides, CaptureSubscriber, arm, build_arm_capture_params,
    is_current_thread_armed, set_span_counts_for_test,
};

fn emit_unarmed_first_event_probe(phase: &str) {
    tracing::info!(
        target: "telemetry_capture::unarmed_first_event_probe",
        phase = phase,
        "deterministic-unarmed-first-event",
    );
}

fn run_unarmed_first_span_probe(phase: &str) {
    let span = tracing::info_span!(
        target: "telemetry_capture::unarmed_first_span_probe",
        "unarmed_first_span",
        phase = phase,
    );
    let _entered = span.enter();
}

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD, BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC
/// Contract: exceeding max_records on a matching event panics immediately to fail the test and unwinds through CaptureGuard::drop to disarm and empty the slot.
/// Arrange: ArmCaptureParams with max_records equal to 2 targeting "telemetry_capture::event_limit".
/// Act: emit three matching events inside catch_unwind, then re-arm on the same thread and finish.
/// Assert: the third event panics naming the record limit, the thread is disarmed after unwind, and a subsequent arm starts with zero records.
#[test]
fn arm_panics_immediately_when_event_exceeds_max_records_and_disarms_on_unwind() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::event_limit".to_owned()]),
        max_records: Some(2),
    });
    let rearm_params = params.clone();

    // Act
    let overflow_result = catch_unwind(|| {
        let _guard = arm(params);
        tracing::info!(target: "telemetry_capture::event_limit", idx = 1_u64);
        tracing::info!(target: "telemetry_capture::event_limit", idx = 2_u64);
        tracing::info!(target: "telemetry_capture::event_limit", idx = 3_u64);
    });
    let armed_after_unwind = is_current_thread_armed();
    let follow_up = arm(rearm_params).finish();

    // Assert
    let payload = overflow_result.expect_err("exceeding max_records on event must panic");
    let message = extract_panic_message(payload.as_ref());
    assert!(
        message.contains("record limit (2) exceeded"),
        "expected record limit message, got: {message}",
    );
    assert!(!armed_after_unwind);
    assert!(follow_up.spans.is_empty());
    assert!(follow_up.events.is_empty());
} // arm_panics_immediately_when_event_exceeds_max_records_and_disarms_on_unwind

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD, BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC
/// Contract: exceeding max_records on a matching span panics immediately to fail the test and unwinds through CaptureGuard::drop to disarm and empty the slot.
/// Arrange: ArmCaptureParams with max_records equal to 1 targeting "telemetry_capture::span_limit".
/// Act: create two matching spans inside catch_unwind, then inspect thread arming state.
/// Assert: the second span panics naming the record limit and the thread is disarmed after unwind.
#[test]
fn arm_panics_immediately_when_span_exceeds_max_records_and_disarms_on_unwind() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::span_limit".to_owned()]),
        max_records: Some(1),
    });

    // Act
    let overflow_result = catch_unwind(|| {
        let _guard = arm(params);
        let _first = tracing::info_span!(target: "telemetry_capture::span_limit", "first");
        let _second = tracing::info_span!(target: "telemetry_capture::span_limit", "second");
    });
    let armed_after_unwind = is_current_thread_armed();

    // Assert
    let payload = overflow_result.expect_err("exceeding max_records on span must panic");
    let message = extract_panic_message(payload.as_ref());
    assert!(
        message.contains("record limit (1) exceeded"),
        "expected record limit message, got: {message}",
    );
    assert!(!armed_after_unwind);
} // arm_panics_immediately_when_span_exceeds_max_records_and_disarms_on_unwind

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD
/// Contract: with max_records equal to 0, non-matching targets remain ignored without panicking while the first matching record panics immediately.
/// Arrange: ArmCaptureParams with max_records equal to 0 targeting "telemetry_capture::zero_limit".
/// Act: arm capture, emit a non-matching event, verify snapshot is empty, then emit a matching event inside catch_unwind.
/// Assert: the non-matching event succeeds with zero records and the first matching event panics naming limit 0.
#[test]
fn arm_with_zero_max_records_ignores_unmatched_targets_and_panics_on_first_matched_record() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::zero_limit".to_owned()]),
        max_records: Some(0),
    });

    // Act
    let guard = arm(params);
    tracing::info!(target: "telemetry_capture::other_zero_limit", "ignored");
    let before_matched = guard.snapshot();
    let matched_overflow = catch_unwind(AssertUnwindSafe(|| {
        tracing::info!(target: "telemetry_capture::zero_limit", "exceeds_zero");
    }));
    let after_caught_panic = guard.finish();

    // Assert
    assert!(before_matched.spans.is_empty());
    assert!(before_matched.events.is_empty());
    let payload = matched_overflow.expect_err("first matching record past limit 0 must panic");
    let message = extract_panic_message(payload.as_ref());
    assert!(
        message.contains("record limit (0) exceeded"),
        "expected limit 0 message, got: {message}",
    );
    assert!(after_caught_panic.events.is_empty());
} // arm_with_zero_max_records_ignores_unmatched_targets_and_panics_on_first_matched_record

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD
/// Contract: span enter and exit counters use checked arithmetic and panic immediately when incrementing past u64::MAX rather than wrapping.
/// Arrange: an armed span whose enter_count and exit_count are set to u64::MAX via the test-only counter fixture helper.
/// Act: invoke CaptureSubscriber::enter and CaptureSubscriber::exit for that span id inside catch_unwind.
/// Assert: both enter and exit overflow panics trigger with overflow diagnostics and the guard disarms cleanly afterwards.
#[test]
fn span_enter_and_exit_counters_panic_on_u64_max_overflow() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::counter_overflow".to_owned()]),
        max_records: Some(4),
    });
    let guard = arm(params);
    let span = tracing::info_span!(target: "telemetry_capture::counter_overflow", "overflow_span");
    let span_id = guard.spans()[0].id;
    let tracing_id = span.id().expect("recorded span carries a tracing span id");
    set_span_counts_for_test(span_id, u64::MAX, u64::MAX);

    // Act
    let enter_overflow = catch_unwind(|| {
        CaptureSubscriber.enter(&tracing_id);
    });
    let exit_overflow = catch_unwind(|| {
        CaptureSubscriber.exit(&tracing_id);
    });
    drop(guard);

    // Assert
    let enter_payload =
        enter_overflow.expect_err("enter_count at u64::MAX must panic on increment");
    let exit_payload = exit_overflow.expect_err("exit_count at u64::MAX must panic on increment");
    let enter_msg = extract_panic_message(enter_payload.as_ref());
    let exit_msg = extract_panic_message(exit_payload.as_ref());
    assert!(
        enter_msg.contains("enter counter overflowed"),
        "expected enter overflow message, got: {enter_msg}",
    );
    assert!(
        exit_msg.contains("exit counter overflowed"),
        "expected exit overflow message, got: {exit_msg}",
    );
    assert!(!is_current_thread_armed());
} // span_enter_and_exit_counters_panic_on_u64_max_overflow

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD
/// Contract: arming a thread that already holds an active CaptureGuard panics without overwriting or corrupting the active guard's store.
/// Arrange: an already armed CaptureGuard targeting "telemetry_capture::double_arm".
/// Act: attempt a second arm on the same thread inside catch_unwind, emit a follow-up event, and finish the original guard.
/// Assert: the nested arm panics and the original guard retains both prior and follow-up events before disarming cleanly.
#[test]
fn nested_arm_on_already_armed_thread_panics_without_corrupting_active_guard() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::double_arm".to_owned()]),
        max_records: Some(8),
    });
    let guard = arm(params.clone());
    tracing::info!(target: "telemetry_capture::double_arm", step = "before");

    // Act
    let nested_result = catch_unwind(|| {
        let _second_guard = arm(params);
    });
    tracing::info!(target: "telemetry_capture::double_arm", step = "after");
    let captured = guard.finish();

    // Assert
    let payload = nested_result.expect_err("nested arm on the same thread must panic");
    let message = extract_panic_message(payload.as_ref());
    assert!(
        message.contains("already armed on this thread"),
        "expected already-armed message, got: {message}",
    );
    assert_eq!(captured.events.len(), 2);
    assert_eq!(captured.events[0].field("step"), Some("before"));
    assert_eq!(captured.events[1].field("step"), Some("after"));
    assert!(!is_current_thread_armed());
} // nested_arm_on_already_armed_thread_panics_without_corrupting_active_guard

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC
/// Contract: dropping CaptureGuard on normal scope exit disarms the calling thread and empties its store so subsequent emissions are not captured and re-arming starts empty.
/// Arrange: ArmCaptureParams targeting "telemetry_capture::drop_disarm".
/// Act: arm inside a nested block, emit an event, drop the guard on block exit, emit an unarmed event, then re-arm and finish.
/// Assert: the thread is unarmed immediately after drop and the re-armed capture observes zero prior records.
#[test]
fn dropping_guard_on_normal_exit_disarms_and_empties_slot() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::drop_disarm".to_owned()]),
        max_records: Some(8),
    });

    // Act
    {
        let guard = arm(params.clone());
        tracing::info!(target: "telemetry_capture::drop_disarm", phase = "armed");
        assert_eq!(guard.events().len(), 1);
    }
    let armed_after_drop = is_current_thread_armed();
    tracing::info!(target: "telemetry_capture::drop_disarm", phase = "unarmed");
    let next_captured = arm(params).finish();

    // Assert
    assert!(!armed_after_drop);
    assert!(next_captured.spans.is_empty());
    assert!(next_captured.events.is_empty());
} // dropping_guard_on_normal_exit_disarms_and_empties_slot

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC
/// Contract: panic unwinding drops CaptureGuard unconditionally, disarming the thread and emptying its store for subsequent tests reusing that thread.
/// Arrange: ArmCaptureParams targeting "telemetry_capture::panic_disarm".
/// Act: arm capture inside catch_unwind, emit a span and event, trigger an intentional test panic, and then re-arm on the same thread.
/// Assert: the panic unwind is caught, the thread is disarmed after unwind, and the subsequent capture starts empty and records new events normally.
#[test]
fn panic_unwind_drops_guard_and_clears_slot_for_subsequent_use() {
    // Arrange
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec!["telemetry_capture::panic_disarm".to_owned()]),
        max_records: Some(8),
    });

    // Act
    let unwind_result = catch_unwind(|| {
        let _guard = arm(params.clone());
        let span = tracing::info_span!(target: "telemetry_capture::panic_disarm", "pre_panic");
        let _entered = span.enter();
        tracing::info!(target: "telemetry_capture::panic_disarm", phase = "before_panic");
        panic!("simulated test failure while capture is armed");
    });
    let armed_after_panic = is_current_thread_armed();
    let fresh_guard = arm(params);
    tracing::info!(target: "telemetry_capture::panic_disarm", phase = "after_recovery");
    let fresh_captured = fresh_guard.finish();

    // Assert
    assert!(unwind_result.is_err());
    assert!(!armed_after_panic);
    assert!(fresh_captured.spans.is_empty());
    assert_eq!(fresh_captured.events.len(), 1);
    assert_eq!(
        fresh_captured.events[0].field("phase"),
        Some("after_recovery")
    );
} // panic_unwind_drops_guard_and_clears_slot_for_subsequent_use

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC
/// Contract: an unarmed thread executing instrumented code observes enabled == false and retains zero thread-local capture state.
/// Arrange: a dedicated OS thread that never arms capture.
/// Act: emit spans and events on the unarmed thread and inspect is_current_thread_armed and CaptureSubscriber::enabled before and after emission.
/// Assert: the thread remains unarmed with enabled == false before and after executing instrumented code and joins cleanly.
#[test]
fn unarmed_thread_retains_zero_records_while_executing_instrumented_code() {
    // Arrange
    let metadata = probe_metadata();
    let handle = thread::spawn(move || {
        let armed_before = is_current_thread_armed();
        let enabled_before = CaptureSubscriber.enabled(metadata);

        // Act
        let probe_span = tracing::info_span!(target: "telemetry_capture::unarmed_only", "probe");
        let _entered = probe_span.enter();
        tracing::info!(target: "telemetry_capture::unarmed_only", "unarmed-work");
        drop(_entered);
        let armed_after = is_current_thread_armed();
        let enabled_after = CaptureSubscriber.enabled(metadata);

        (armed_before, enabled_before, armed_after, enabled_after)
    });

    // Act
    let (armed_before, enabled_before, armed_after, enabled_after) = handle
        .join()
        .expect("unarmed worker thread must complete cleanly");

    // Assert
    assert!(!armed_before);
    assert!(!enabled_before);
    assert!(!armed_after);
    assert!(!enabled_after);
} // unarmed_thread_retains_zero_records_while_executing_instrumented_code

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC
/// Contract: multiple parallel threads arming capture concurrently on the same target maintain completely isolated per-thread stores with zero cross-thread leakage.
/// Arrange: four worker threads synchronized with a Barrier so all four are armed simultaneously on the shared target "telemetry_capture::parallel_shared".
/// Act: each thread arms capture, synchronizes at the barrier, emits a span and two events tagged with its worker id, synchronizes again while armed, and finishes.
/// Assert: every thread captures exactly its own one span and two events with zero records from sibling threads and zero threads left running.
#[test]
fn concurrently_armed_parallel_threads_remain_isolated_without_cross_thread_leakage() {
    // Arrange
    const WORKER_COUNT: usize = 4_usize;
    let arm_barrier = Arc::new(Barrier::new(WORKER_COUNT));
    let emit_barrier = Arc::new(Barrier::new(WORKER_COUNT));
    let mut handles = Vec::with_capacity(WORKER_COUNT);

    for worker_index in 0_usize..WORKER_COUNT {
        let arm_sync = Arc::clone(&arm_barrier);
        let emit_sync = Arc::clone(&emit_barrier);
        let handle = thread::spawn(move || {
            let params = build_arm_capture_params(ArmCaptureParamsOverrides {
                targets: Some(vec!["telemetry_capture::parallel_shared".to_owned()]),
                max_records: Some(8),
            });
            let guard = arm(params);
            let _ = arm_sync.wait();

            let worker_tag = format!("worker-{worker_index}");
            let span = tracing::info_span!(
                target: "telemetry_capture::parallel_shared",
                "worker_span",
                worker = worker_tag.as_str(),
            );
            let _entered = span.enter();
            tracing::info!(
                target: "telemetry_capture::parallel_shared",
                worker = worker_tag.as_str(),
                seq = 1_u64,
            );
            tracing::info!(
                target: "telemetry_capture::parallel_shared",
                worker = worker_tag.as_str(),
                seq = 2_u64,
            );
            drop(_entered);

            let _ = emit_sync.wait();
            let captured = guard.finish();
            (worker_tag, captured, is_current_thread_armed())
        });
        handles.push(handle);
    }

    // Act
    let mut results = Vec::with_capacity(WORKER_COUNT);
    for handle in handles {
        results.push(
            handle
                .join()
                .expect("parallel worker thread must join cleanly"),
        );
    }

    // Assert
    assert_eq!(results.len(), WORKER_COUNT);
    for (worker_tag, captured, armed_after_finish) in results {
        assert!(!armed_after_finish);
        assert_eq!(captured.spans.len(), 1);
        assert_eq!(captured.spans[0].field("worker"), Some(worker_tag.as_str()));
        assert_eq!(captured.spans[0].enter_count, 1);
        assert_eq!(captured.spans[0].exit_count, 1);
        assert_eq!(captured.events.len(), 2);
        assert_eq!(
            captured.events[0].field("worker"),
            Some(worker_tag.as_str())
        );
        assert_eq!(captured.events[0].field("seq"), Some("1"));
        assert_eq!(
            captured.events[0].parent_span_id,
            Some(captured.spans[0].id),
        );
        assert_eq!(
            captured.events[1].field("worker"),
            Some(worker_tag.as_str())
        );
        assert_eq!(captured.events[1].field("seq"), Some("2"));
        assert_eq!(
            captured.events[1].parent_span_id,
            Some(captured.spans[0].id),
        );
    }
} // concurrently_armed_parallel_threads_remain_isolated_without_cross_thread_leakage

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-UNARMED-FIRST-CALLSITE
/// Contract: when an unarmed thread reaches a tracing event callsite first and joins to completion, arming on another thread and emitting from that exact callsite deterministically captures the event.
/// Arrange: an unarmed OS thread that calls emit_unarmed_first_event_probe("unarmed_first") and joins to completion before arming.
/// Act: arm capture targeting "telemetry_capture::unarmed_first_event_probe", call emit_unarmed_first_event_probe("armed_second"), and finish.
/// Assert: exactly one event is captured carrying phase == "armed_second" and the unarmed thread's emission is absent.
#[test]
fn unarmed_thread_reaching_event_callsite_first_still_captures_after_join_and_arm() {
    // Arrange
    let unarmed_handle = thread::spawn(|| {
        emit_unarmed_first_event_probe("unarmed_first");
    });
    unarmed_handle
        .join()
        .expect("unarmed first-callsite thread must join cleanly");
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![
            "telemetry_capture::unarmed_first_event_probe".to_owned(),
        ]),
        max_records: Some(8),
    });

    // Act
    let guard = arm(params);
    emit_unarmed_first_event_probe("armed_second");
    let captured = guard.finish();

    // Assert
    assert!(captured.spans.is_empty());
    assert_eq!(captured.events.len(), 1);
    assert_eq!(
        captured.events[0].target,
        "telemetry_capture::unarmed_first_event_probe",
    );
    assert_eq!(captured.events[0].level, tracing::Level::INFO);
    assert_eq!(captured.events[0].field("phase"), Some("armed_second"));
    assert_eq!(
        captured.events[0].field("message"),
        Some("deterministic-unarmed-first-event"),
    );
} // unarmed_thread_reaching_event_callsite_first_still_captures_after_join_and_arm

/// Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-UNARMED-FIRST-CALLSITE
/// Contract: when an unarmed thread reaches a tracing span callsite first and joins to completion, arming on another thread and entering that exact span callsite deterministically captures the span and its enter/exit counts.
/// Arrange: an unarmed OS thread that calls run_unarmed_first_span_probe("unarmed_first") and joins to completion before arming.
/// Act: arm capture targeting "telemetry_capture::unarmed_first_span_probe", call run_unarmed_first_span_probe("armed_second"), and finish.
/// Assert: exactly one span is captured carrying phase == "armed_second", enter_count == 1, and exit_count == 1.
#[test]
fn unarmed_thread_reaching_span_callsite_first_still_captures_after_join_and_arm() {
    // Arrange
    let unarmed_handle = thread::spawn(|| {
        run_unarmed_first_span_probe("unarmed_first");
    });
    unarmed_handle
        .join()
        .expect("unarmed first-span-callsite thread must join cleanly");
    let params = build_arm_capture_params(ArmCaptureParamsOverrides {
        targets: Some(vec![
            "telemetry_capture::unarmed_first_span_probe".to_owned(),
        ]),
        max_records: Some(8),
    });

    // Act
    let guard = arm(params);
    run_unarmed_first_span_probe("armed_second");
    let captured = guard.finish();

    // Assert
    assert_eq!(captured.spans.len(), 1);
    assert!(captured.events.is_empty());
    assert_eq!(
        captured.spans[0].target,
        "telemetry_capture::unarmed_first_span_probe",
    );
    assert_eq!(captured.spans[0].name, "unarmed_first_span");
    assert_eq!(captured.spans[0].level, tracing::Level::INFO);
    assert_eq!(captured.spans[0].field("phase"), Some("armed_second"));
    assert_eq!(captured.spans[0].enter_count, 1);
    assert_eq!(captured.spans[0].exit_count, 1);
} // unarmed_thread_reaching_span_callsite_first_still_captures_after_join_and_arm
