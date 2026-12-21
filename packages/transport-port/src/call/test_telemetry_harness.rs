//! Process-global thread-routed `tracing::Subscriber` telemetry capture harness and concurrent structured telemetry regression test for [`super`] (`SW-01`).

#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Barrier, OnceLock};

use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{TransportIdentifier, build_transport_declaration};
use crate::port::SharedTransportPort;

use super::test::{ConformantTestTransportPort, TestPortBehavior, drive_bounded_future};
use super::{
    TransportCallDepsOverrides, TransportCallParamsOverrides, TransportCallPayloadOverrides,
    build_transport_call_deps, build_transport_call_params, build_transport_call_payload,
    call_transport,
};

const NON_RECORDING_SPAN_ID: u64 = u64::MAX;
const MAX_CALLSITE_WARMUP_ATTEMPTS: u16 = 256;

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedFields {
    pub(super) strings: BTreeMap<String, String>,
    pub(super) u64s: BTreeMap<String, u64>,
}

impl Visit for CapturedFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.strings
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64s.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.strings
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct CaptureState {
    next_span_id: u64,
    pub(super) spans: Vec<(String, CapturedFields)>,
    pub(super) events: Vec<CapturedFields>,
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

    fn take(self) -> CaptureState {
        ACTIVE_THREAD_TELEMETRY
            .with(|slot| slot.borrow_mut().take())
            .expect("telemetry capture must be armed on the current test thread")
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
        let mut fields = CapturedFields::default();
        span.record(&mut fields);
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(store) = borrow.as_mut() else {
                return Id::from_u64(NON_RECORDING_SPAN_ID);
            };
            let id = store.next_span_id;
            store.next_span_id = store.next_span_id.saturating_add(1_u64);
            store
                .spans
                .push((span.metadata().name().to_owned(), fields));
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
        let mut fields = CapturedFields::default();
        event.record(&mut fields);
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            if let Some(store) = slot.borrow_mut().as_mut() {
                store.events.push(fields);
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
        let port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
            build_transport_declaration(Default::default()),
            None,
            TestPortBehavior::Conformant,
        ));
        let ok_deps = build_transport_call_deps(
            BTreeMap::from([(TransportIdentifier::Rqbit, port)]),
            TransportCallDepsOverrides,
        );
        let empty_deps = build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides);
        let mut warmed_up = false;
        for _ in 0_u16..MAX_CALLSITE_WARMUP_ATTEMPTS {
            let _local_guard =
                (!global_installed).then(|| tracing::subscriber::set_default(RecordingSubscriber));
            let capture_guard = ThreadTelemetryCaptureGuard::activate();
            tracing::callsite::rebuild_interest_cache();
            let _ = drive_bounded_future(call_transport(
                &ok_deps,
                build_transport_call_params(TransportCallParamsOverrides::default()),
                build_transport_call_payload(TransportCallPayloadOverrides::default()),
            ));
            let _ = drive_bounded_future(call_transport(
                &empty_deps,
                build_transport_call_params(TransportCallParamsOverrides::default()),
                build_transport_call_payload(TransportCallPayloadOverrides::default()),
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
            "transport_port.call tracing callsites must finish registration warmup"
        );
        global_installed
    })
}

pub(super) fn with_captured_call_telemetry<T>(run: impl FnOnce() -> T) -> (T, CaptureState) {
    let global_installed = install_global_recording_subscriber();
    let _local_guard = (!global_installed).then(|| {
        let guard = tracing::subscriber::set_default(RecordingSubscriber);
        tracing::callsite::rebuild_interest_cache();
        guard
    });
    let capture_guard = ThreadTelemetryCaptureGuard::activate();
    let outcome = run();
    (outcome, capture_guard.take())
}

fn assert_ok_and_refusal_telemetry(captured: &CaptureState) {
    assert_eq!(captured.spans.len(), 2);
    for (span_name, fields) in &captured.spans {
        assert_eq!(span_name, "transport_port.call");
        assert_eq!(
            fields.strings.get("member_identifier").map(String::as_str),
            Some("rqbit")
        );
        assert_eq!(
            fields.strings.get("execution_scope").map(String::as_str),
            Some("stage_execution")
        );
        assert_eq!(
            fields.strings.get("operation_kind").map(String::as_str),
            Some("acquire_verified_pieces")
        );
        assert_eq!(
            fields.strings.get("correlation_id").map(String::len),
            Some(64)
        );
        assert_eq!(
            fields.strings.get("stage_identity_digest").map(String::len),
            Some(128)
        );
        for value in fields.strings.values() {
            assert!(!value.contains("PRIVATE_ADAPTER_SECRET_SENTINEL_DO_NOT_LOG"));
        }
    }
    assert_eq!(captured.events.len(), 2);
    assert!(captured.events[0].u64s.contains_key("elapsed_micros"));
    assert_eq!(
        captured.events[0]
            .strings
            .get("member_identifier")
            .map(String::as_str),
        Some("rqbit")
    );
    assert_eq!(
        captured.events[0]
            .strings
            .get("operation_kind")
            .map(String::as_str),
        Some("acquire_verified_pieces")
    );
    assert_eq!(
        captured.events[0]
            .strings
            .get("verified_output_operation")
            .map(String::as_str),
        Some("acquire_verified_pieces")
    );
    assert!(captured.events[1].u64s.contains_key("elapsed_micros"));
    assert_eq!(
        captured.events[1]
            .strings
            .get("member_identifier")
            .map(String::as_str),
        Some("rqbit")
    );
    assert_eq!(
        captured.events[1]
            .strings
            .get("operation_kind")
            .map(String::as_str),
        Some("acquire_verified_pieces")
    );
    assert_eq!(
        captured.events[1]
            .strings
            .get("disposition")
            .map(String::as_str),
        Some("value_refusal")
    );
    assert_eq!(
        captured.events[1]
            .strings
            .get("cause_kind")
            .map(String::as_str),
        Some("unselected_identifier")
    );
    for event in &captured.events {
        for value in event.strings.values() {
            assert!(!value.contains("PRIVATE_ADAPTER_SECRET_SENTINEL_DO_NOT_LOG"));
        }
    }
}

/// Covers: SW-01@v2, BRANCH-CALL-DISPATCH-SUCCESS, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// Contract: concurrent unarmed sibling threads and armed telemetry-capturing threads invoking `call_transport` never lose `"transport_port.call"` spans or structured completion/failure events and never leak records across threads or expose private adapter sentinels.
/// Arrange: a `Barrier` synchronizing 4 unarmed worker threads and 2 armed worker threads across 16 bounded iterations each against populated conformant `Rqbit` `TransportCallDeps` and empty `TransportCallDeps`.
/// Act: run all 6 threads simultaneously inside `std::thread::scope`, invoking `call_transport` for both an `Ok` `AcquireVerifiedPieces` dispatch and an `Err` `UnselectedIdentifier` refusal per iteration (bare on unarmed threads, under `with_captured_call_telemetry` on armed threads).
/// Assert: every thread joins without panic, every armed iteration observes exactly 2 `"transport_port.call"` spans and 2 secret-free outcome events carrying `elapsed_micros`, `member_identifier == "rqbit"`, `operation_kind == "acquire_verified_pieces"`, `verified_output_operation == "acquire_verified_pieces"`, `disposition == "value_refusal"`, and `cause_kind == "unselected_identifier"`, and total verified armed iterations equals `ARMED_THREADS * ITERATIONS_PER_THREAD`.
#[test]
fn call_transport_telemetry_remains_complete_and_thread_isolated_under_concurrent_unarmed_and_armed_threads()
 {
    // Arrange
    const UNARMED_THREADS: usize = 4;
    const ARMED_THREADS: usize = 2;
    const TOTAL_THREADS: usize = 6;
    const ITERATIONS_PER_THREAD: usize = 16;

    let port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        build_transport_declaration(Default::default()),
        None,
        TestPortBehavior::Conformant,
    ));
    let ok_deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, port)]),
        TransportCallDepsOverrides,
    );
    let empty_deps = build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides);
    let barrier = Barrier::new(TOTAL_THREADS);

    // Act
    let completed_armed_iterations = std::thread::scope(|scope| {
        let mut unarmed_handles = Vec::with_capacity(UNARMED_THREADS);
        for _ in 0..UNARMED_THREADS {
            let ok_deps_ref = &ok_deps;
            let empty_deps_ref = &empty_deps;
            let barrier_ref = &barrier;
            unarmed_handles.push(scope.spawn(move || {
                barrier_ref.wait();
                for _ in 0..ITERATIONS_PER_THREAD {
                    let ok = drive_bounded_future(call_transport(
                        ok_deps_ref,
                        build_transport_call_params(TransportCallParamsOverrides::default()),
                        build_transport_call_payload(TransportCallPayloadOverrides::default()),
                    ));
                    assert!(ok.is_ok());
                    let err = drive_bounded_future(call_transport(
                        empty_deps_ref,
                        build_transport_call_params(TransportCallParamsOverrides::default()),
                        build_transport_call_payload(TransportCallPayloadOverrides::default()),
                    ));
                    assert!(err.is_err());
                }
            }));
        }

        let mut armed_handles = Vec::with_capacity(ARMED_THREADS);
        for _ in 0..ARMED_THREADS {
            let ok_deps_ref = &ok_deps;
            let empty_deps_ref = &empty_deps;
            let barrier_ref = &barrier;
            armed_handles.push(scope.spawn(move || {
                barrier_ref.wait();
                let mut verified_iterations = 0_usize;
                for _ in 0..ITERATIONS_PER_THREAD {
                    let ((ok_res, err_res), captured) = with_captured_call_telemetry(|| {
                        let first = drive_bounded_future(call_transport(
                            ok_deps_ref,
                            build_transport_call_params(TransportCallParamsOverrides::default()),
                            build_transport_call_payload(TransportCallPayloadOverrides::default()),
                        ));
                        let second = drive_bounded_future(call_transport(
                            empty_deps_ref,
                            build_transport_call_params(TransportCallParamsOverrides::default()),
                            build_transport_call_payload(TransportCallPayloadOverrides::default()),
                        ));
                        (first, second)
                    });
                    assert!(ok_res.is_ok());
                    assert!(err_res.is_err());
                    assert_ok_and_refusal_telemetry(&captured);
                    verified_iterations = verified_iterations.saturating_add(1);
                }
                verified_iterations
            }));
        }

        for handle in unarmed_handles {
            assert!(
                handle.join().is_ok(),
                "unarmed sibling thread must complete without panic"
            );
        }
        let mut total_armed_iterations = 0_usize;
        for handle in armed_handles {
            let count = handle
                .join()
                .expect("armed telemetry thread must complete without panic");
            total_armed_iterations = total_armed_iterations.saturating_add(count);
        }
        total_armed_iterations
    });

    // Assert
    assert_eq!(
        completed_armed_iterations,
        ARMED_THREADS.saturating_mul(ITERATIONS_PER_THREAD)
    );
} // call_transport_telemetry_remains_complete_and_thread_isolated_under_concurrent_unarmed_and_armed_threads
