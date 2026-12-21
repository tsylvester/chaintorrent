//! Private `#[cfg(test)]` process-global thread-routed secret-free `tracing` subscriber recorder, concurrent telemetry regression test, and shared assertion helpers for `call` unit tests.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Barrier, OnceLock};
use std::task::{Context, Poll, Waker};

use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::IngestIdentifier;
use crate::error::IngestDisposition;

use super::call_ingest;
use super::mock::{
    IngestCallDepsOverrides, IngestCallParamsOverrides, IngestCallPayloadOverrides,
    IngestRegisteredMemberOverrides, build_ingest_call_deps, build_ingest_call_params,
    build_ingest_call_payload, build_ingest_registered_member,
};
use super::test_harness::TestIngestPort;

const MAX_POLL_STEPS: usize = 8;
const NON_RECORDING_SPAN_ID: u64 = u64::MAX;
const MAX_CALLSITE_WARMUP_ATTEMPTS: u16 = 256;

/// Polls a `Send` future synchronously with a bounded step cap and zero real-time waits.
pub(super) fn poll_send_future<F: Future + Send>(fut: F) -> Result<F::Output, String> {
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&fut);
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_POLL_STEPS {
        if let Poll::Ready(output) = Pin::as_mut(&mut pinned).poll(&mut cx) {
            return Ok(output);
        }
    }
    Err("future did not resolve within bounded poll steps".to_owned())
}

/// Captured structured `tracing` event record for secret-free telemetry verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordedTracingEvent {
    pub(super) fields: BTreeMap<String, String>,
}

struct FieldCollector {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }
}

/// Thread-isolated spans and structured events captured while armed via [`with_captured_call_telemetry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CapturedTelemetry {
    spans: Vec<String>,
    events: Vec<RecordedTracingEvent>,
}

impl CapturedTelemetry {
    pub(super) fn span_names(&self) -> &[String] {
        &self.spans
    }

    pub(super) fn events(&self) -> &[RecordedTracingEvent] {
        &self.events
    }

    pub(super) fn into_events(self) -> Vec<RecordedTracingEvent> {
        self.events
    }
}

#[derive(Clone, Debug, Default)]
struct CaptureState {
    next_span_id: u64,
    spans: Vec<String>,
    events: Vec<RecordedTracingEvent>,
}

thread_local! {
    static ACTIVE_THREAD_TELEMETRY: RefCell<Option<CaptureState>> = const { RefCell::new(None) };
}

struct ThreadTelemetryCaptureGuard;

impl ThreadTelemetryCaptureGuard {
    fn activate() -> Self {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut guard = slot.borrow_mut();
            assert!(
                guard.is_none(),
                "nested telemetry capture on the same thread is unsupported"
            );
            *guard = Some(CaptureState {
                next_span_id: 1_u64,
                spans: Vec::new(),
                events: Vec::new(),
            });
        });
        Self
    }

    fn take(self) -> CapturedTelemetry {
        let state = ACTIVE_THREAD_TELEMETRY
            .with(|slot| slot.borrow_mut().take())
            .unwrap_or_default();
        CapturedTelemetry {
            spans: state.spans,
            events: state.events,
        }
    }
}

impl Drop for ThreadTelemetryCaptureGuard {
    fn drop(&mut self) {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

struct RecordingSubscriber;

impl Subscriber for RecordingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let is_armed = ACTIVE_THREAD_TELEMETRY.with(|slot| slot.borrow().is_some());
        if !is_armed {
            return Id::from_u64(NON_RECORDING_SPAN_ID);
        }
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(store) = borrow.as_mut() else {
                return Id::from_u64(NON_RECORDING_SPAN_ID);
            };
            let id = store.next_span_id;
            store.next_span_id = store.next_span_id.saturating_add(1_u64);
            store.spans.push(span.metadata().name().to_owned());
            Id::from_u64(id)
        })
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let is_armed = ACTIVE_THREAD_TELEMETRY.with(|slot| slot.borrow().is_some());
        if !is_armed {
            return;
        }
        let mut collector = FieldCollector {
            fields: BTreeMap::new(),
        };
        event.record(&mut collector);
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                store.events.push(RecordedTracingEvent {
                    fields: collector.fields,
                });
            }
        });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

static GLOBAL_RECORDING_SUBSCRIBER: OnceLock<bool> = OnceLock::new();

fn install_global_recording_subscriber() -> bool {
    *GLOBAL_RECORDING_SUBSCRIBER.get_or_init(|| {
        let global_installed =
            tracing::dispatcher::set_global_default(Dispatch::new(RecordingSubscriber)).is_ok();
        let port = Arc::new(TestIngestPort::default_conformant());
        let member =
            build_ingest_registered_member(port, IngestRegisteredMemberOverrides::default());
        let ok_deps = build_ingest_call_deps(
            BTreeMap::from([(IngestIdentifier::Npm, member)]),
            IngestCallDepsOverrides::default(),
        );
        let empty_deps =
            build_ingest_call_deps(BTreeMap::new(), IngestCallDepsOverrides::default());
        let mut warmed_up = false;
        for _ in 0_u16..MAX_CALLSITE_WARMUP_ATTEMPTS {
            let _local_guard =
                (!global_installed).then(|| tracing::subscriber::set_default(RecordingSubscriber));
            let capture_guard = ThreadTelemetryCaptureGuard::activate();
            tracing::callsite::rebuild_interest_cache();
            let _ = poll_send_future(call_ingest(
                &ok_deps,
                build_ingest_call_params(IngestCallParamsOverrides::default()),
                build_ingest_call_payload(IngestCallPayloadOverrides::default()),
            ));
            let _ = poll_send_future(call_ingest(
                &empty_deps,
                build_ingest_call_params(IngestCallParamsOverrides::default()),
                build_ingest_call_payload(IngestCallPayloadOverrides::default()),
            ));
            let captured = capture_guard.take();
            if captured.spans.len() == 2 && captured.events.len() == 2 {
                warmed_up = true;
                break;
            }
            std::thread::yield_now();
        }
        tracing::callsite::rebuild_interest_cache();
        assert!(
            warmed_up,
            "ingest_family_call tracing callsites must finish registration warmup"
        );
        global_installed
    })
}

/// Captures `tracing` spans and structured events emitted on the current thread without poisoning concurrent callsites.
pub(super) fn with_captured_call_telemetry<T>(run: impl FnOnce() -> T) -> (T, CapturedTelemetry) {
    let global_installed = install_global_recording_subscriber();
    let _local_guard =
        (!global_installed).then(|| tracing::subscriber::set_default(RecordingSubscriber));
    tracing::callsite::rebuild_interest_cache();
    let capture_guard = ThreadTelemetryCaptureGuard::activate();
    let outcome = run();
    (outcome, capture_guard.take())
}

pub(super) fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_ok_and_refusal_telemetry(captured: &CapturedTelemetry) {
    assert_eq!(captured.span_names().len(), 2);
    for span_name in captured.span_names() {
        assert_eq!(span_name, "ingest_family_call");
    }
    assert_eq!(captured.events().len(), 2);
    assert_eq!(
        captured.events()[0]
            .fields
            .get("output_slot")
            .map(String::as_str),
        Some("verified_upstream_tarball")
    );
    assert_eq!(
        captured.events()[1]
            .fields
            .get("disposition")
            .map(String::as_str),
        Some(IngestDisposition::PreEffectFailure.name())
    );
    assert_eq!(
        captured.events()[1]
            .fields
            .get("refusal_detail")
            .map(String::as_str),
        Some("unselected_identifier")
    );
}

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CALL-DISPATCH-AND-OUTPUT-VERIFIED-SUCCESS, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: concurrent unarmed sibling threads and armed telemetry-capturing threads invoking `call_ingest` never lose `"ingest_family_call"` spans or structured completion/refusal events and never leak records across threads.
/// Arrange: a `Barrier` synchronizing 4 unarmed worker threads and 2 armed worker threads across 16 bounded iterations each against populated conformant `Npm` `IngestCallDeps` and empty `IngestCallDeps`.
/// Act: run all 6 threads simultaneously inside `std::thread::scope`, invoking `call_ingest` for both an `Ok` `FetchUpstreamTarball` dispatch and an `Err` `UnselectedIdentifier` refusal per iteration (bare on unarmed threads, under `with_captured_call_telemetry` on armed threads).
/// Assert: every thread joins without error, every armed iteration observes exactly 2 `"ingest_family_call"` spans and 2 structured events carrying `output_slot == "verified_upstream_tarball"`, `disposition == "pre_effect_failure"`, and `refusal_detail == "unselected_identifier"`, and total verified armed iterations equals `ARMED_THREADS * ITERATIONS_PER_THREAD`.
#[test]
fn call_ingest_telemetry_remains_complete_and_thread_isolated_under_concurrent_unarmed_and_armed_threads()
-> Result<(), String> {
    // Arrange
    const UNARMED_THREADS: usize = 4;
    const ARMED_THREADS: usize = 2;
    const TOTAL_THREADS: usize = 6;
    const ITERATIONS_PER_THREAD: usize = 16;

    let port = Arc::new(TestIngestPort::default_conformant());
    let member = build_ingest_registered_member(port, IngestRegisteredMemberOverrides::default());
    let ok_deps = build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, member)]),
        IngestCallDepsOverrides::default(),
    );
    let empty_deps = build_ingest_call_deps(BTreeMap::new(), IngestCallDepsOverrides::default());
    let barrier = Barrier::new(TOTAL_THREADS);

    // Act
    let completed_armed_iterations = std::thread::scope(|scope| -> Result<usize, String> {
        let mut unarmed_handles = Vec::with_capacity(UNARMED_THREADS);
        for _ in 0..UNARMED_THREADS {
            let ok_deps_ref = &ok_deps;
            let empty_deps_ref = &empty_deps;
            let barrier_ref = &barrier;
            unarmed_handles.push(scope.spawn(move || -> Result<(), String> {
                barrier_ref.wait();
                for _ in 0..ITERATIONS_PER_THREAD {
                    let ok = poll_send_future(call_ingest(
                        ok_deps_ref,
                        build_ingest_call_params(IngestCallParamsOverrides::default()),
                        build_ingest_call_payload(IngestCallPayloadOverrides::default()),
                    ))?;
                    assert!(ok.is_ok());
                    let err = poll_send_future(call_ingest(
                        empty_deps_ref,
                        build_ingest_call_params(IngestCallParamsOverrides::default()),
                        build_ingest_call_payload(IngestCallPayloadOverrides::default()),
                    ))?;
                    assert!(err.is_err());
                }
                Ok(())
            }));
        }

        let mut armed_handles = Vec::with_capacity(ARMED_THREADS);
        for _ in 0..ARMED_THREADS {
            let ok_deps_ref = &ok_deps;
            let empty_deps_ref = &empty_deps;
            let barrier_ref = &barrier;
            armed_handles.push(scope.spawn(move || -> Result<usize, String> {
                barrier_ref.wait();
                let mut verified_iterations = 0_usize;
                for _ in 0..ITERATIONS_PER_THREAD {
                    let ((ok_res, err_res), captured) = with_captured_call_telemetry(|| {
                        let first = poll_send_future(call_ingest(
                            ok_deps_ref,
                            build_ingest_call_params(IngestCallParamsOverrides::default()),
                            build_ingest_call_payload(IngestCallPayloadOverrides::default()),
                        ));
                        let second = poll_send_future(call_ingest(
                            empty_deps_ref,
                            build_ingest_call_params(IngestCallParamsOverrides::default()),
                            build_ingest_call_payload(IngestCallPayloadOverrides::default()),
                        ));
                        (first, second)
                    });
                    assert!(ok_res?.is_ok());
                    assert!(err_res?.is_err());
                    assert_ok_and_refusal_telemetry(&captured);
                    verified_iterations = verified_iterations.saturating_add(1);
                }
                Ok(verified_iterations)
            }));
        }

        for handle in unarmed_handles {
            handle
                .join()
                .map_err(|_| "unarmed sibling thread panicked".to_owned())??;
        }
        let mut total_armed_iterations = 0_usize;
        for handle in armed_handles {
            let count = handle
                .join()
                .map_err(|_| "armed telemetry thread panicked".to_owned())??;
            total_armed_iterations = total_armed_iterations.saturating_add(count);
        }
        Ok(total_armed_iterations)
    })?;

    // Assert
    assert_eq!(
        completed_armed_iterations,
        ARMED_THREADS.saturating_mul(ITERATIONS_PER_THREAD)
    );
    Ok(())
} // call_ingest_telemetry_remains_complete_and_thread_isolated_under_concurrent_unarmed_and_armed_threads
