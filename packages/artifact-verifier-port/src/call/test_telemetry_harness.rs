//! Process-global thread-routed `tracing::Subscriber` telemetry capture harness and structured telemetry unit tests for [`super`].

#![allow(clippy::expect_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Barrier, OnceLock};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleFormDescriptor,
    SingleUseTicketRequirement, build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signed_artifact_bundle,
};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{ConfigurableTestPort, TestPortFault, poll_send_future};
use super::{
    ArtifactVerifierCallDepsConstructorParamsOverrides, ArtifactVerifierCallParamsOverrides,
    ArtifactVerifierCallPayloadOverrides, RegisteredArtifactVerifierMemberOverrides,
    build_artifact_verifier_call_deps, build_artifact_verifier_call_params,
    build_artifact_verifier_call_payload, build_registered_artifact_verifier_member,
    call_artifact_verifier,
};

const NON_RECORDING_SPAN_ID: u64 = u64::MAX;
const MAX_CALLSITE_WARMUP_ATTEMPTS: u16 = 256;

#[derive(Clone, Debug, Default)]
struct CapturedFields {
    strings: BTreeMap<String, String>,
    u64s: BTreeMap<String, u64>,
    bools: BTreeMap<String, bool>,
}

impl Visit for CapturedFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.strings
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.u64s.insert(field.name().to_owned(), value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.bools.insert(field.name().to_owned(), value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.strings
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

#[derive(Clone, Debug, Default)]
struct CaptureState {
    next_span_id: u64,
    spans: Vec<(String, CapturedFields)>,
    events: Vec<CapturedFields>,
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
        let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
            ArtifactVerifierIdentifier::Sigstore,
            TestPortFault::None,
        ));
        let ok_deps =
            build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
                members: Some(BTreeMap::from([(
                    ArtifactVerifierIdentifier::Sigstore,
                    build_registered_artifact_verifier_member(
                        port,
                        RegisteredArtifactVerifierMemberOverrides::default(),
                    ),
                )])),
            });
        let empty_deps = build_artifact_verifier_call_deps(
            ArtifactVerifierCallDepsConstructorParamsOverrides::default(),
        );
        let mut warmed_up = false;
        for _ in 0_u16..MAX_CALLSITE_WARMUP_ATTEMPTS {
            let _local_guard =
                (!global_installed).then(|| tracing::subscriber::set_default(RecordingSubscriber));
            let capture_guard = ThreadTelemetryCaptureGuard::activate();
            tracing::callsite::rebuild_interest_cache();
            let _ = poll_send_future(call_artifact_verifier(
                &ok_deps,
                build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides::default()),
                build_artifact_verifier_call_payload(
                    ArtifactVerifierCallPayloadOverrides::default(),
                ),
            ));
            let _ = poll_send_future(call_artifact_verifier(
                &empty_deps,
                build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides::default()),
                build_artifact_verifier_call_payload(
                    ArtifactVerifierCallPayloadOverrides::default(),
                ),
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
            "artifact_verifier_call tracing callsites must finish registration warmup"
        );
        global_installed
    })
}

fn with_captured_call_telemetry<T>(run: impl FnOnce() -> T) -> (T, CaptureState) {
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

fn assert_ok_and_refusal_telemetry(captured: &CaptureState, secret_marker: &str) {
    assert_eq!(captured.spans.len(), 2);
    for (span_name, fields) in &captured.spans {
        assert_eq!(span_name, "artifact_verifier_call");
        assert_eq!(
            fields.strings.get("verifier").map(String::as_str),
            Some("sigstore")
        );
        assert_eq!(
            fields.strings.get("execution_scope").map(String::as_str),
            Some("stage_execution")
        );
        assert_eq!(
            fields.strings.get("correlation_id").map(String::len),
            Some(64)
        );
        assert_eq!(
            fields.strings.get("stage_identity_digest").map(String::len),
            Some(128)
        );
        assert!(fields.u64s.contains_key("issued_at_unix_millis"));
    }
    assert_eq!(captured.events.len(), 2);
    assert!(captured.events[0].u64s.contains_key("duration_micros"));
    assert_eq!(
        captured.events[0]
            .strings
            .get("attestation_form")
            .map(String::as_str),
        Some("verified_artifact_fresh_install_activation")
    );
    assert!(captured.events[1].u64s.contains_key("duration_micros"));
    assert_eq!(
        captured.events[1]
            .strings
            .get("disposition")
            .map(String::as_str),
        Some("value_refusal")
    );
    let detail_text = captured.events[1]
        .strings
        .get("refusal_detail")
        .expect("refusal_detail recorded on error event");
    assert!(detail_text.contains("signed_bundle_authenticode_binary"));
    for event in &captured.events {
        for value in event.strings.values() {
            assert!(!value.contains(secret_marker));
        }
    }
}

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CALL-RECEIPT-SLOT-FORM-REFUSED, BRANCH-CALL-VERIFIED-ATTESTATION-EMITTED
/// Contract: `call_artifact_verifier` attaches the `artifact_verifier_call` span and emits structured `Ok` and `Err` outcome events carrying `duration_micros`, `disposition`, and secret-free `refusal_detail` identifiers/form descriptors.
/// Arrange: process-global thread-routed telemetry capture (`with_captured_call_telemetry`), conforming `Sigstore` deps, a valid `Sigstore` payload, and an incompatible `AuthenticodeSignedBinary` payload carrying secret ticket `"TELEM_SECRET_16!"`.
/// Act: execute `call_artifact_verifier` for both payloads under `with_captured_call_telemetry`.
/// Assert: both spans record `verifier == "sigstore"`, `execution_scope == "stage_execution"`, and correlation/stage digests; both events record `duration_micros`; the refusal event records `disposition == "value_refusal"` and `refusal_detail` naming `signed_bundle_authenticode_binary` without leaking `"TELEM_SECRET_16!"`.
#[test]
fn call_emits_secret_free_span_duration_and_refusal_detail_telemetry() {
    // Arrange
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                build_registered_artifact_verifier_member(
                    port,
                    RegisteredArtifactVerifierMemberOverrides::default(),
                ),
            )])),
        });
    let ok_params =
        build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides::default());
    let ok_payload =
        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides::default());
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: b"TELEM_SECRET_16!".len(),
    };
    let err_params = build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let err_payload = build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
        input: Some(build_artifact_verifier_input(
            ArtifactVerifierInputOverrides {
                signed_bundle: Some(build_signed_artifact_bundle(
                    SignedArtifactBundleConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                        ),
                        view: None,
                    },
                )),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"TELEM_SECRET_16!".to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let ((ok_res, err_res), captured) = with_captured_call_telemetry(|| {
        let first = poll_send_future(call_artifact_verifier(&deps, ok_params, ok_payload));
        let second = poll_send_future(call_artifact_verifier(&deps, err_params, err_payload));
        (first, second)
    });

    // Assert
    assert!(ok_res.is_ok());
    assert!(err_res.is_err());
    assert_ok_and_refusal_telemetry(&captured, "TELEM_SECRET_16!");
} // call_emits_secret_free_span_duration_and_refusal_detail_telemetry

/// Covers: SI-04, IC-02, XA-08, S30, BRANCH-CALL-RECEIPT-SLOT-FORM-REFUSED, BRANCH-CALL-VERIFIED-ATTESTATION-EMITTED
/// Contract: concurrent unarmed sibling threads and armed telemetry-capturing threads invoking `call_artifact_verifier` never lose `artifact_verifier_call` spans or `Ok`/`Err` outcome events and never leak records across threads or expose secret ticket bytes.
/// Arrange: a `Barrier` synchronizing 4 unarmed worker threads and 2 armed worker threads across 16 bounded iterations each against conforming `Sigstore` deps, valid payloads, and incompatible `AuthenticodeSignedBinary` payloads carrying `"CONCURRENT_SECRET!"`.
/// Act: run all 6 threads simultaneously inside `std::thread::scope`, executing both `Ok` and `Err` `call_artifact_verifier` calls per iteration (bare on unarmed threads, under `with_captured_call_telemetry` on armed threads).
/// Assert: every thread joins without panic, and every armed iteration observes exactly 2 `artifact_verifier_call` spans and 2 secret-free outcome events with `duration_micros`, `attestation_form`, `disposition == "value_refusal"`, and `signed_bundle_authenticode_binary`.
#[test]
fn call_telemetry_remains_complete_and_thread_isolated_under_concurrent_unarmed_and_armed_threads()
{
    // Arrange
    const UNARMED_THREADS: usize = 4;
    const ARMED_THREADS: usize = 2;
    const TOTAL_THREADS: usize = 6;
    const ITERATIONS_PER_THREAD: usize = 16;

    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                build_registered_artifact_verifier_member(
                    port,
                    RegisteredArtifactVerifierMemberOverrides::default(),
                ),
            )])),
        });
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: b"CONCURRENT_SECRET!".len(),
    };
    let err_params = build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let barrier = Barrier::new(TOTAL_THREADS);

    // Act
    let completed_armed_iterations = std::thread::scope(|scope| {
        let mut unarmed_handles = Vec::with_capacity(UNARMED_THREADS);
        for _ in 0..UNARMED_THREADS {
            let deps_ref = &deps;
            let err_params_ref = &err_params;
            let barrier_ref = &barrier;
            unarmed_handles.push(scope.spawn(move || {
                barrier_ref.wait();
                for _ in 0..ITERATIONS_PER_THREAD {
                    let ok = poll_send_future(call_artifact_verifier(
                        deps_ref,
                        build_artifact_verifier_call_params(
                            ArtifactVerifierCallParamsOverrides::default(),
                        ),
                        build_artifact_verifier_call_payload(
                            ArtifactVerifierCallPayloadOverrides::default(),
                        ),
                    ));
                    assert!(ok.is_ok());
                    let err_payload =
                        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
                            input: Some(build_artifact_verifier_input(
                                ArtifactVerifierInputOverrides {
                                    signed_bundle: Some(build_signed_artifact_bundle(
                                        SignedArtifactBundleConstructorParamsOverrides {
                                            form_descriptor: Some(
                                                SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                                            ),
                                            view: None,
                                        },
                                    )),
                                    single_use_ticket: Some(Some(build_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                                secret_form,
                                            }),
                                            material: Some(SingleUseMaterial::Secret(
                                                build_secret_wrapper(
                                                    SecretWrapperConstructorParamsOverrides {
                                                        form_descriptor: Some(secret_form),
                                                        secret_bytes: Some(
                                                            b"CONCURRENT_SECRET!".to_vec(),
                                                        ),
                                                    },
                                                ),
                                            )),
                                        },
                                    ))),
                                    ..Default::default()
                                },
                            )),
                            ..Default::default()
                        });
                    let err = poll_send_future(call_artifact_verifier(
                        deps_ref,
                        err_params_ref.clone(),
                        err_payload,
                    ));
                    assert!(err.is_err());
                }
            }));
        }

        let mut armed_handles = Vec::with_capacity(ARMED_THREADS);
        for _ in 0..ARMED_THREADS {
            let deps_ref = &deps;
            let err_params_ref = &err_params;
            let barrier_ref = &barrier;
            armed_handles.push(scope.spawn(move || {
                barrier_ref.wait();
                let mut verified_iterations = 0_usize;
                for _ in 0..ITERATIONS_PER_THREAD {
                    let ((ok_res, err_res), captured) = with_captured_call_telemetry(|| {
                        let first = poll_send_future(call_artifact_verifier(
                            deps_ref,
                            build_artifact_verifier_call_params(
                                ArtifactVerifierCallParamsOverrides::default(),
                            ),
                            build_artifact_verifier_call_payload(
                                ArtifactVerifierCallPayloadOverrides::default(),
                            ),
                        ));
                        let err_payload = build_artifact_verifier_call_payload(
                            ArtifactVerifierCallPayloadOverrides {
                                input: Some(build_artifact_verifier_input(
                                    ArtifactVerifierInputOverrides {
                                        signed_bundle: Some(build_signed_artifact_bundle(
                                            SignedArtifactBundleConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                                                ),
                                                view: None,
                                            },
                                        )),
                                        single_use_ticket: Some(Some(build_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SingleUseFormDescriptor::Unscoped { secret_form },
                                                ),
                                                material: Some(SingleUseMaterial::Secret(
                                                    build_secret_wrapper(
                                                        SecretWrapperConstructorParamsOverrides {
                                                            form_descriptor: Some(secret_form),
                                                            secret_bytes: Some(
                                                                b"CONCURRENT_SECRET!".to_vec(),
                                                            ),
                                                        },
                                                    ),
                                                )),
                                            },
                                        ))),
                                        ..Default::default()
                                    },
                                )),
                                ..Default::default()
                            },
                        );
                        let second = poll_send_future(call_artifact_verifier(
                            deps_ref,
                            err_params_ref.clone(),
                            err_payload,
                        ));
                        (first, second)
                    });
                    assert!(ok_res.is_ok());
                    assert!(err_res.is_err());
                    assert_ok_and_refusal_telemetry(&captured, "CONCURRENT_SECRET!");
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
} // call_telemetry_remains_complete_and_thread_isolated_under_concurrent_unarmed_and_armed_threads
