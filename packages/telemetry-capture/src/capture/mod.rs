//! Shared workspace test-support telemetry capture owning the single global `std::sync::OnceLock` `tracing::Subscriber` installed via `tracing::subscriber::set_global_default`, the drop- and panic-safe thread-local arming guard invoking `tracing::callsite::rebuild_interest_cache()` at every arm, caller target filtering, bounded record overflow failure, consumer-agnostic recorded span and event data types, and deterministic unarmed-first-callsite regression proof.
//!
//! Dependencies: none (zero upstream workspace folders).
//!
//! Ownership and boundary:
//! - Single workspace test-support owner exported strictly behind `feature = "test-support"`, built directly on lockfile-pinned `tracing` (`0.1`, minimal `std` feature) with zero workspace package dependencies and zero production consumers.
//! - Consuming packages declare `telemetry-capture` solely in `[dev-dependencies]` (or as an optional dependency enabled only by the consumer's own `test-support` feature) and never implement a local test `tracing::Subscriber`, call `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` in tests, or wrap this capture in a local harness.
//! - Consumer-agnostic data surface: returns recorded spans (span identity, name, `tracing::Level`, recorded fields, optional parent span identity, and enter and exit counts) and recorded events (target, `tracing::Level`, recorded fields, and optional parent span identity) as plain data. Expected span names, field names, and secret-redaction checks remain strictly inside each consuming test.
//!
//! Rationale:
//! - Direct `tracing::Subscriber` over lockfile-pinned `tracing` without an additional capture crate: no third-party Rust crate satisfies all required invariants (`tracing-test` buffers formatted text without structured span parent links or enter/exit counts and lacks `Interest::sometimes()`, `max_level_hint -> None`, `rebuild_interest_cache()`, and overflow failure; `tracing-mock` uses scoped `with_default` subject to the callsite-interest race; `tracing-capture` is a `tracing-subscriber` `Layer` without global `OnceLock` installation, drop/panic-safe thread-local disarming, `rebuild_interest_cache()`, or bounded overflow failure).
//! - Global `OnceLock` subscriber returning `Interest::sometimes()` and `max_level_hint -> None` paired with `tracing::callsite::rebuild_interest_cache()` on every arm: `tracing` caches callsite interest process-wide against the default subscriber of whichever thread reaches a callsite initially while only one subscriber exists; a scoped `with_default` or `set_default` subscriber allows an unarmed parallel thread to cache `Interest::never()`, causing scheduling-dependent missed spans and events under multi-threaded test runners. Panicking with the `set_global_default` `Err` message prevents silent execution with an uninstalled capture, and rebuilding the interest cache at every arm clears any `Interest::never()` cached while installation was racing with another thread.
//! - Per-thread thread-local store slot with RAII `Drop` disarming and a caller-bounded record limit: keeps parallel armed tests isolated without cross-thread serialization locks, guarantees cleanup across panic unwinds for subsequent tests reusing the thread, ensures unarmed tests retain zero records, and fails runaway instrumentation instead of exhausting memory.
//!
//! Requirements:
//! - `RO-04`
//! - `RO-05`
//! - `XA-07`
//!
//! Branches (`arm`, global `tracing::Subscriber`, and guard `Drop`):
//! - `BRANCH-TELEMETRY-CAPTURE-INSTALL-ONCE`:
//!   Condition: an arm call runs when the process-wide `std::sync::OnceLock` global subscriber slot is uninitialized or already initialized, or `tracing` queries `register_callsite`, `max_level_hint`, or `enabled` on the installed subscriber.
//!   Decision: initialize the sole global `tracing::Subscriber` once behind `std::sync::OnceLock` via `tracing::subscriber::set_global_default` without discarding `Err` and without falling back to `set_default` or `with_default`; return `tracing::subscriber::Interest::sometimes()` from `register_callsite`, `None` from `max_level_hint`, and whether the calling thread's thread-local capture slot is currently armed from `enabled`.
//!   Dependency called: `std::sync::OnceLock::get_or_init` and `tracing::subscriber::set_global_default` (zero workspace package dependencies).
//!   Outcome: installs the single global subscriber once and reuses it across subsequent arms, panicking with the `set_global_default` `Err` message if installation fails, and never marks any callsite permanently uninterested.
//! - `BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD`:
//!   Condition: a test arms capture on the calling thread with a caller-specified target filter and bounded maximum record limit, and emits `tracing` spans and events on that thread (directly or on a current-thread executor).
//!   Decision: ensure global subscriber installation, install a fresh target-filtered, bounded record store into the calling thread's thread-local slot, and call `tracing::callsite::rebuild_interest_cache()` before returning the guard; while armed, filter span and event callbacks against the caller's target set and enforce the caller's maximum record limit and span enter/exit counters with checked arithmetic before recording.
//!   Dependency called: `tracing::callsite::rebuild_interest_cache` (zero workspace package dependencies).
//!   Outcome: returns the scoped arming guard yielding consumer-agnostic recorded spans (span identity, name, `tracing::Level`, recorded fields, optional parent span identity, and enter and exit counts) and recorded events (target, `tracing::Level`, recorded fields, and optional parent span identity) for matching targets, ignores non-matching targets, and panics to fail the test immediately whenever an additional record would exceed the configured limit or a span enter/exit counter would overflow (never silently dropping records or fields).
//! - `BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC`:
//!   Condition: the arming guard drops on normal scope exit or during panic unwinding, an unarmed thread executes instrumented code, or multiple parallel threads arm capture concurrently.
//!   Decision: `Drop::drop` removes and empties the calling thread's thread-local capture slot unconditionally (including on panic unwind); `enabled` and recording callbacks inspect only the calling thread's thread-local slot without cross-thread serialization locks.
//!   Dependency called: none (thread-local slot state alone; zero workspace package dependencies).
//!   Outcome: disarms the calling thread and empties its store on both normal drop and panic unwind so subsequent tests reusing the thread observe an unarmed empty slot, unarmed threads record nothing and retain zero records, and concurrently armed threads maintain isolated per-thread stores with zero cross-thread leakage.
//! - `BRANCH-TELEMETRY-CAPTURE-UNARMED-FIRST-CALLSITE`:
//!   Condition: an unarmed thread reaches a `tracing` callsite prior to arming and joins to completion before an arming thread arms capture and emits an event from that same callsite.
//!   Decision: the global subscriber's `register_callsite -> Interest::sometimes()` and `max_level_hint -> None` paired with `tracing::callsite::rebuild_interest_cache()` at every arm re-evaluate callsite interest against the armed thread's active store in fixed deterministic order with zero retries, warm-up calls, yields, sleeps, or locks.
//!   Dependency called: `tracing::callsite::rebuild_interest_cache` (zero workspace package dependencies).
//!   Outcome: captures the event emitted on the armed thread from that previously unarmed callsite deterministically under both parallel multi-threaded and process-isolated test runners.

use std::marker::PhantomData;

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod subscriber;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_bounds_and_lifecycle;

pub use self::interface::{
    ArmCaptureFn, ArmCaptureParams, CaptureGuard, CapturedTelemetry, RecordedEvent, RecordedSpan,
    RecordedSpanId,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ArmCaptureParamsOverrides, CapturedTelemetryOverrides, DEFAULT_CAPTURE_MAX_RECORDS,
    DEFAULT_CAPTURE_TARGET, RecordedEventOverrides, RecordedSpanIdOverrides, RecordedSpanOverrides,
    build_arm_capture_params, build_captured_telemetry, build_recorded_event, build_recorded_span,
    build_recorded_span_id,
};

#[cfg(test)]
use self::subscriber::{
    CaptureSubscriber, install_global_subscriber_on, is_current_thread_armed,
    set_span_counts_for_test,
};

/// Arms per-thread `tracing` capture on the calling thread with caller-specified target filters and a bounded record limit.
///
/// Installs the process-wide [`tracing::Subscriber`] once behind [`std::sync::OnceLock`] via
/// [`tracing::subscriber::set_global_default`] (panicking with the error message on failure),
/// places a fresh bounded store into the calling thread's thread-local slot, and invokes
/// [`tracing::callsite::rebuild_interest_cache`] before returning the RAII [`CaptureGuard`].
///
/// # Panics
///
/// Panics if installing the process-wide global subscriber fails or if the calling thread already
/// holds an active [`CaptureGuard`]. While armed, recording a matching span or event beyond
/// `params.max_records` or overflowing a span's enter/exit counter panics immediately to fail the
/// test, and dropping [`CaptureGuard`] during unwinding disarms and empties the calling thread's
/// slot.
///
/// # Examples
///
/// ```
/// // Covers: RO-04, RO-05, XA-07, BRANCH-TELEMETRY-CAPTURE-INSTALL-ONCE, BRANCH-TELEMETRY-CAPTURE-ARM-REBUILD-AND-RECORD, BRANCH-TELEMETRY-CAPTURE-DISARM-ON-DROP-AND-PANIC, BRANCH-TELEMETRY-CAPTURE-UNARMED-FIRST-CALLSITE
/// // Contract: arm captures matching events even after an unarmed thread previously reached the same callsite and joined, and disarms and empties the slot on finish.
/// // Arrange: an unarmed thread emitting from "telemetry_capture::arm_doc_example" joined before arming, and ArmCaptureParams targeting that target.
/// // Act: arm capture on the main thread, emit from the same callsite, finish the guard, emit again while disarmed, and re-arm and finish.
/// // Assert: the armed capture holds zero spans and one event carrying phase == "armed" with the unarmed emission absent, and re-arming after finish holds zero spans and zero events.
/// use std::thread;
/// use telemetry_capture::capture::{ArmCaptureParams, arm};
///
/// fn emit_doc_probe(phase: &str) {
///     tracing::info!(
///         target: "telemetry_capture::arm_doc_example",
///         phase = phase,
///         "arm-doc-probe",
///     );
/// }
///
/// // Arrange
/// let unarmed = thread::spawn(|| emit_doc_probe("unarmed"));
/// assert!(unarmed.join().is_ok());
/// let params = ArmCaptureParams {
///     targets: vec!["telemetry_capture::arm_doc_example".to_owned()],
///     max_records: 4,
/// };
///
/// // Act
/// let guard = arm(params.clone());
/// emit_doc_probe("armed");
/// let captured = guard.finish();
/// emit_doc_probe("after_finish");
/// let after_finish = arm(params).finish();
///
/// // Assert
/// assert!(captured.spans.is_empty());
/// assert_eq!(captured.events.len(), 1);
/// assert_eq!(captured.events[0].field("phase"), Some("armed"));
/// assert!(after_finish.spans.is_empty());
/// assert!(after_finish.events.is_empty());
/// ```
#[must_use]
pub fn arm(params: ArmCaptureParams) -> CaptureGuard {
    subscriber::ensure_global_subscriber_installed();
    subscriber::arm_current_thread(params);
    tracing::callsite::rebuild_interest_cache();
    CaptureGuard {
        disarmed: false,
        _not_send_or_sync: PhantomData,
    }
}

impl CaptureGuard {
    /// Returns a cloned snapshot of all spans and events recorded on the calling thread while keeping capture armed.
    #[must_use]
    pub fn snapshot(&self) -> CapturedTelemetry {
        subscriber::snapshot_current_thread()
    }

    /// Returns a cloned vector of all spans recorded on the calling thread while keeping capture armed.
    #[must_use]
    pub fn spans(&self) -> Vec<RecordedSpan> {
        subscriber::snapshot_current_thread_spans()
    }

    /// Returns a cloned vector of all events recorded on the calling thread while keeping capture armed.
    #[must_use]
    pub fn events(&self) -> Vec<RecordedEvent> {
        subscriber::snapshot_current_thread_events()
    }

    /// Disarms capture on the calling thread, empties the thread-local store, and returns all recorded spans and events.
    #[must_use]
    pub fn finish(mut self) -> CapturedTelemetry {
        self.disarmed = true;
        subscriber::take_current_thread_telemetry()
    }
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            subscriber::disarm_current_thread();
        }
    }
}
