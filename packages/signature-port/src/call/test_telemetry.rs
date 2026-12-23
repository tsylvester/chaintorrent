//! Process-global thread-routing `tracing` telemetry capture harness (`tracing::dispatcher::set_global_default`) for [`super::call_signature`] unit tests (`CR-03`).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};

use crate::declaration::{
    DigitalSignatureConstructorParamsOverrides, DigitalSignatureFormDescriptor,
    SignatureIdentifier, SignatureMessageConstructorParamsOverrides,
    SignatureMessageFormDescriptor, SignatureOperationKind, SignatureStagePlanParamsInputOverrides,
    SignatureVerificationConstructorParamsOverrides, VerifyingKeyConstructorParamsOverrides,
    VerifyingKeyFormDescriptor, build_digital_signature_product, build_signature_message_product,
    build_signature_stage_plan_params, build_signature_verification_product,
    build_verifying_key_product,
};
use crate::port::{
    ISignaturePort, SignatureSignFuture, SignatureSignParams, SignatureSignPayload,
    SignatureVerifyFuture, SignatureVerifyInputOverrides, SignatureVerifyParams,
    SignatureVerifyPayload, build_signature_verify_input,
};

use super::test::poll_ready;
use super::{
    SignatureCallDepsOverrides, SignatureCallInput, SignatureCallParamsOverrides,
    SignatureCallPayloadOverrides, build_signature_call_deps, build_signature_call_params,
    build_signature_call_payload, call_signature,
};

const NON_RECORDING_SPAN_ID: u64 = u64::MAX;
const MAX_CALLSITE_WARMUP_ATTEMPTS: u16 = 256_u16;

static GLOBAL_CAPTURE_SUBSCRIBER: OnceLock<bool> = OnceLock::new();
static FALLBACK_CAPTURE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedSpanRecord {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug)]
pub(super) struct CapturedEventRecord {
    pub(super) level: Level,
    pub(super) active_span_name: Option<String>,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
pub(super) struct TelemetryStore {
    pub(super) spans: BTreeMap<u64, CapturedSpanRecord>,
    pub(super) entered_stack: Vec<u64>,
    pub(super) events: Vec<CapturedEventRecord>,
}

struct FieldMapVisitor<'a>(&'a mut BTreeMap<String, String>);

impl Visit for FieldMapVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct ThreadCaptureSlot {
    next_span_id: u64,
    store: Arc<Mutex<TelemetryStore>>,
}

thread_local! {
    static ACTIVE_THREAD_TELEMETRY: RefCell<Option<ThreadCaptureSlot>> =
        const { RefCell::new(None) };
}

fn is_current_thread_capturing() -> bool {
    ACTIVE_THREAD_TELEMETRY.with(|slot| slot.borrow().is_some())
}

struct ThreadTelemetryCaptureGuard;

impl ThreadTelemetryCaptureGuard {
    fn activate() -> (Self, Arc<Mutex<TelemetryStore>>) {
        let store = Arc::new(Mutex::new(TelemetryStore::default()));
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut guard = slot.borrow_mut();
            assert!(
                guard.is_none(),
                "nested with_captured_telemetry capture on the same thread is unsupported"
            );
            *guard = Some(ThreadCaptureSlot {
                next_span_id: 1_u64,
                store: Arc::clone(&store),
            });
        });
        (Self, store)
    }
}

impl Drop for ThreadTelemetryCaptureGuard {
    fn drop(&mut self) {
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

struct ThreadRoutingCaptureSubscriber;

impl Subscriber for ThreadRoutingCaptureSubscriber {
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
        if !is_current_thread_capturing() {
            return Id::from_u64(NON_RECORDING_SPAN_ID);
        }
        let mut fields = BTreeMap::new();
        span.record(&mut FieldMapVisitor(&mut fields));
        let name = span.metadata().name().to_owned();
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let mut borrow = slot.borrow_mut();
            let Some(state) = borrow.as_mut() else {
                return Id::from_u64(NON_RECORDING_SPAN_ID);
            };
            let raw_id = state.next_span_id;
            assert_ne!(
                raw_id, NON_RECORDING_SPAN_ID,
                "captured span counter reached reserved NON_RECORDING_SPAN_ID"
            );
            state.next_span_id = state.next_span_id.saturating_add(1_u64);
            state
                .store
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .spans
                .insert(
                    raw_id,
                    CapturedSpanRecord {
                        name,
                        fields,
                        enter_count: 0_usize,
                        exit_count: 0_usize,
                    },
                );
            Id::from_u64(raw_id)
        })
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        let id = span.into_u64();
        if id == NON_RECORDING_SPAN_ID || !is_current_thread_capturing() {
            return;
        }
        let mut recorded_fields = BTreeMap::new();
        values.record(&mut FieldMapVisitor(&mut recorded_fields));
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let borrow = slot.borrow();
            if let Some(state) = borrow.as_ref() {
                let mut guard = state.store.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.spans.get_mut(&id) {
                    entry.fields.extend(recorded_fields);
                }
            }
        });
    }

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !is_current_thread_capturing() {
            return;
        }
        let mut fields = BTreeMap::new();
        event.record(&mut FieldMapVisitor(&mut fields));
        let explicit_parent = event.parent().map(Id::into_u64);
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let borrow = slot.borrow();
            if let Some(state) = borrow.as_ref() {
                let mut guard = state.store.lock().unwrap_or_else(PoisonError::into_inner);
                let active_span_name = explicit_parent
                    .or_else(|| guard.entered_stack.last().copied())
                    .and_then(|id| guard.spans.get(&id))
                    .map(|record| record.name.clone());
                guard.events.push(CapturedEventRecord {
                    level: *event.metadata().level(),
                    active_span_name,
                    fields,
                });
            }
        });
    }

    fn enter(&self, span: &Id) {
        let id = span.into_u64();
        if id == NON_RECORDING_SPAN_ID {
            return;
        }
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let borrow = slot.borrow();
            if let Some(state) = borrow.as_ref() {
                let mut guard = state.store.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.spans.get_mut(&id) {
                    entry.enter_count = entry.enter_count.saturating_add(1_usize);
                }
                guard.entered_stack.push(id);
            }
        });
    }

    fn exit(&self, span: &Id) {
        let id = span.into_u64();
        if id == NON_RECORDING_SPAN_ID {
            return;
        }
        ACTIVE_THREAD_TELEMETRY.with(|slot| {
            let borrow = slot.borrow();
            if let Some(state) = borrow.as_ref() {
                let mut guard = state.store.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(entry) = guard.spans.get_mut(&id) {
                    entry.exit_count = entry.exit_count.saturating_add(1_usize);
                }
                let _popped = guard.entered_stack.pop();
            }
        });
    }
}

struct WarmupSignaturePort;

impl ISignaturePort for WarmupSignaturePort {
    fn sign<'a>(
        &'a self,
        _params: SignatureSignParams,
        _payload: SignatureSignPayload,
    ) -> SignatureSignFuture<'a> {
        Box::pin(future::ready(Ok(build_digital_signature_product(
            DigitalSignatureConstructorParamsOverrides::default(),
        ))))
    }

    fn verify<'a>(
        &'a self,
        _params: SignatureVerifyParams,
        _payload: SignatureVerifyPayload,
    ) -> SignatureVerifyFuture<'a> {
        Box::pin(future::ready(Ok(build_signature_verification_product(
            SignatureVerificationConstructorParamsOverrides::default(),
        ))))
    }
}

fn install_global_capture_subscriber() -> bool {
    *GLOBAL_CAPTURE_SUBSCRIBER.get_or_init(|| {
        let global_installed =
            tracing::dispatcher::set_global_default(Dispatch::new(ThreadRoutingCaptureSubscriber))
                .is_ok();
        let warmup_port: Arc<dyn ISignaturePort> = Arc::new(WarmupSignaturePort);
        let ok_deps = build_signature_call_deps(SignatureCallDepsOverrides {
            members: Some(BTreeMap::from([(
                SignatureIdentifier::MlDsa87,
                warmup_port,
            )])),
        });
        let empty_deps = build_signature_call_deps(SignatureCallDepsOverrides::default());
        let verify_params_template = build_signature_call_params(SignatureCallParamsOverrides {
            identifier: Some(SignatureIdentifier::MlDsa87),
            plan_params: Some(build_signature_stage_plan_params(
                SignatureStagePlanParamsInputOverrides {
                    operation: Some(SignatureOperationKind::Verify),
                    ..SignatureStagePlanParamsInputOverrides::default()
                },
            )),
        });
        let mut warmed_up = false;
        for _ in 0_u16..MAX_CALLSITE_WARMUP_ATTEMPTS {
            let _fallback_lock = (!global_installed).then(|| {
                FALLBACK_CAPTURE_LOCK
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
            });
            let _local_guard = (!global_installed)
                .then(|| tracing::subscriber::set_default(ThreadRoutingCaptureSubscriber));
            let (capture_guard, store) = ThreadTelemetryCaptureGuard::activate();
            tracing::callsite::rebuild_interest_cache();

            let _ = poll_ready(call_signature(
                &ok_deps,
                build_signature_call_params(SignatureCallParamsOverrides::default()),
                build_signature_call_payload(SignatureCallPayloadOverrides::default()),
            ));
            let verify_input = build_signature_verify_input(SignatureVerifyInputOverrides {
                verifying_key: Some(build_verifying_key_product(
                    VerifyingKeyConstructorParamsOverrides {
                        form_descriptor: Some(VerifyingKeyFormDescriptor::MlDsa87),
                        view: None,
                    },
                )),
                message: Some(build_signature_message_product(
                    SignatureMessageConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
                        ),
                        view: None,
                    },
                )),
                signature: Some(build_digital_signature_product(
                    DigitalSignatureConstructorParamsOverrides {
                        form_descriptor: Some(DigitalSignatureFormDescriptor::MlDsa87),
                        view: None,
                    },
                )),
            });
            let _ = poll_ready(call_signature(
                &ok_deps,
                verify_params_template.clone(),
                build_signature_call_payload(SignatureCallPayloadOverrides {
                    idempotency_key: None,
                    input: Some(SignatureCallInput::Verify(verify_input)),
                }),
            ));
            let _ = poll_ready(call_signature(
                &empty_deps,
                build_signature_call_params(SignatureCallParamsOverrides::default()),
                build_signature_call_payload(SignatureCallPayloadOverrides::default()),
            ));

            drop(capture_guard);
            let captured = store.lock().unwrap_or_else(PoisonError::into_inner);
            let saw_sign_info = captured
                .events
                .iter()
                .any(|ev| ev.level == Level::INFO && ev.fields.contains_key("usage_isolation"));
            let saw_verify_info = captured
                .events
                .iter()
                .any(|ev| ev.level == Level::INFO && !ev.fields.contains_key("usage_isolation"));
            let saw_warn = captured.events.iter().any(|ev| ev.level == Level::WARN);
            if captured.spans.len() == 3_usize
                && captured.events.len() == 3_usize
                && saw_sign_info
                && saw_verify_info
                && saw_warn
            {
                warmed_up = true;
                break;
            }
            std::thread::yield_now();
        }
        tracing::callsite::rebuild_interest_cache();
        assert!(
            warmed_up,
            "signature_port.call tracing callsites must finish registration warmup"
        );
        global_installed
    })
}

pub(super) fn with_captured_telemetry<T>(f: impl FnOnce() -> T) -> (T, Arc<Mutex<TelemetryStore>>) {
    let global_installed = install_global_capture_subscriber();
    let _fallback_lock = (!global_installed).then(|| {
        FALLBACK_CAPTURE_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    });
    let _local_guard = (!global_installed).then(|| {
        let guard = tracing::subscriber::set_default(ThreadRoutingCaptureSubscriber);
        tracing::callsite::rebuild_interest_cache();
        guard
    });
    let (capture_guard, store) = ThreadTelemetryCaptureGuard::activate();
    let out = f();
    drop(capture_guard);
    (out, store)
}
