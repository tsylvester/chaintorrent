//! Shared synchronous polling, thread-routed `tracing` telemetry capture, lock-poisoning, and fault-injecting harness helpers for [`super`] unit tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread::ThreadId;

use crate::declaration::{DiscoveryDeclaration, DiscoveryInvocationPayload};
use crate::error::{
    DiscoveryDisposition, DiscoveryError, DiscoveryRefusalDetail, DiscoveryRefusalDetailErrorParams,
};
use crate::port::{
    DiscoveryPortCallFuture, DiscoveryPortParams, DiscoveryPortReturn, IDiscoveryPort,
};

use super::{
    ApplyDiscoveryPortContractScenarioParams, ApplyDiscoveryPortContractScenarioPayload,
    ApplyDiscoveryPortContractScenarioReturn, ApplyDiscoveryPortContractScenarioSuccessReturn,
    DiscoveryPortContractFuture, DiscoveryPortContractReturn, DiscoveryPortContractScenario,
    DiscoveryPortSubstitute, IDiscoveryPortContractHarness,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CapturedEvent {
    pub(super) level: tracing::Level,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CapturedTelemetry {
    pub(super) span_names: Vec<&'static str>,
    pub(super) events: Vec<CapturedEvent>,
}

struct FieldVisitor<'a> {
    fields: &'a mut BTreeMap<String, String>,
}

impl tracing::field::Visit for FieldVisitor<'_> {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct ThreadRouteEntry {
    thread_id: ThreadId,
    buffer: Arc<Mutex<CapturedTelemetry>>,
}

struct TelemetryRouter {
    entries: Mutex<Vec<ThreadRouteEntry>>,
}

struct RouterSubscriber {
    router: Arc<TelemetryRouter>,
}

static NEXT_SUB_SPAN_ID: AtomicU64 = AtomicU64::new(1);

impl RouterSubscriber {
    fn current_buffer(&self) -> Option<Arc<Mutex<CapturedTelemetry>>> {
        let tid = std::thread::current().id();
        let guard = self
            .router
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .iter()
            .find(|e| e.thread_id == tid)
            .map(|e| Arc::clone(&e.buffer))
    }
}

impl tracing::Subscriber for RouterSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn register_callsite(
        &self,
        _metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::always()
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let raw_id = NEXT_SUB_SPAN_ID.fetch_add(1, Ordering::Relaxed);
        if let Some(buffer) = self.current_buffer() {
            let mut captured = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            captured.span_names.push(span.metadata().name());
        }
        tracing::span::Id::from_u64(raw_id)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if let Some(buffer) = self.current_buffer() {
            let mut fields = BTreeMap::new();
            event.record(&mut FieldVisitor {
                fields: &mut fields,
            });
            let mut captured = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            captured.events.push(CapturedEvent {
                level: *event.metadata().level(),
                fields,
            });
        }
    }
}

struct GlobalRouter {
    router: Arc<TelemetryRouter>,
    global_installed: bool,
}

static SUB_TELEMETRY_ROUTER: OnceLock<GlobalRouter> = OnceLock::new();

pub(super) struct TelemetryCaptureGuard {
    thread_id: ThreadId,
    router: Arc<TelemetryRouter>,
    buffer: Arc<Mutex<CapturedTelemetry>>,
    _local_guard: Option<tracing::subscriber::DefaultGuard>,
}

impl TelemetryCaptureGuard {
    pub(super) fn install() -> Self {
        let global = SUB_TELEMETRY_ROUTER.get_or_init(|| {
            let router = Arc::new(TelemetryRouter {
                entries: Mutex::new(Vec::new()),
            });
            let global_installed = tracing::subscriber::set_global_default(RouterSubscriber {
                router: Arc::clone(&router),
            })
            .is_ok();
            GlobalRouter {
                router,
                global_installed,
            }
        });
        let thread_id = std::thread::current().id();
        let buffer = Arc::new(Mutex::new(CapturedTelemetry::default()));
        {
            let mut guard = global
                .router
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.retain(|e| e.thread_id != thread_id);
            guard.push(ThreadRouteEntry {
                thread_id,
                buffer: Arc::clone(&buffer),
            });
        }
        let local_guard = if global.global_installed {
            None
        } else {
            Some(tracing::subscriber::set_default(RouterSubscriber {
                router: Arc::clone(&global.router),
            }))
        };
        Self {
            thread_id,
            router: Arc::clone(&global.router),
            buffer,
            _local_guard: local_guard,
        }
    }

    pub(super) fn snapshot(&self) -> CapturedTelemetry {
        self.buffer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for TelemetryCaptureGuard {
    fn drop(&mut self) {
        let mut guard = self
            .router
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|e| e.thread_id != self.thread_id);
    }
}

pub(super) fn poll_port_future(mut fut: DiscoveryPortCallFuture<'_>) -> DiscoveryPortReturn {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..64_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            return outcome;
        }
    }
    panic!("DiscoveryPortCallFuture did not resolve within 64 synchronous poll passes");
}

pub(super) fn poll_port_contract_future(
    mut fut: DiscoveryPortContractFuture<'_>,
) -> DiscoveryPortContractReturn {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..512_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            return outcome;
        }
    }
    panic!("DiscoveryPortContractFuture did not resolve within 512 synchronous poll passes");
}

pub(super) fn poison_substitute_lock(substitute: &Arc<DiscoveryPortSubstitute>) {
    let cloned = Arc::clone(substitute);
    let handle = std::thread::spawn(move || {
        let _guard = cloned.state.lock().expect("unpoisoned mutex");
        panic!("intentional test panic to poison DiscoveryPortSubstitute mutex");
    });
    assert!(handle.join().is_err());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FaultyHarnessMode {
    RefuseAnnouncedSwarm,
    IgnoreOuterEdgeFault,
    FailFinalResetAfterAllFaults,
}

pub(super) struct FaultyContractHarness {
    pub(super) inner: Arc<DiscoveryPortSubstitute>,
    pub(super) mode: FaultyHarnessMode,
    pub(super) reset_calls: AtomicUsize,
}

impl IDiscoveryPortContractHarness for FaultyContractHarness {
    fn apply_scenario(
        &self,
        params: ApplyDiscoveryPortContractScenarioParams,
        payload: ApplyDiscoveryPortContractScenarioPayload,
    ) -> ApplyDiscoveryPortContractScenarioReturn {
        match self.mode {
            FaultyHarnessMode::RefuseAnnouncedSwarm => match &payload.scenario {
                DiscoveryPortContractScenario::AnnouncedSwarm { .. } => {
                    Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: false })
                }
                DiscoveryPortContractScenario::ResetAvailable
                | DiscoveryPortContractScenario::EmptySwarm { .. }
                | DiscoveryPortContractScenario::OuterEdgeFault(_) => {
                    self.inner.apply_scenario(params, payload)
                }
            },
            FaultyHarnessMode::IgnoreOuterEdgeFault => match &payload.scenario {
                DiscoveryPortContractScenario::OuterEdgeFault(_) => {
                    Ok(ApplyDiscoveryPortContractScenarioSuccessReturn { applied: true })
                }
                DiscoveryPortContractScenario::ResetAvailable
                | DiscoveryPortContractScenario::EmptySwarm { .. }
                | DiscoveryPortContractScenario::AnnouncedSwarm { .. } => {
                    self.inner.apply_scenario(params, payload)
                }
            },
            FaultyHarnessMode::FailFinalResetAfterAllFaults => match &payload.scenario {
                DiscoveryPortContractScenario::ResetAvailable => {
                    let count = self.reset_calls.fetch_add(1, Ordering::SeqCst);
                    if count >= 1 {
                        Err(DiscoveryError::from_refusal_detail(
                            DiscoveryRefusalDetailErrorParams {
                                disposition: DiscoveryDisposition::ValueRefusal,
                                member: Some(params.declaration.identifier()),
                                detail: DiscoveryRefusalDetail::UnselectedIdentifier {
                                    identifier: params.declaration.identifier(),
                                },
                            },
                        ))
                    } else {
                        self.inner.apply_scenario(params, payload)
                    }
                }
                DiscoveryPortContractScenario::EmptySwarm { .. }
                | DiscoveryPortContractScenario::AnnouncedSwarm { .. }
                | DiscoveryPortContractScenario::OuterEdgeFault(_) => {
                    self.inner.apply_scenario(params, payload)
                }
            },
        }
    }
}

pub(super) struct AlwaysAcceptingConsumerBrokenPort {
    pub(super) inner: Arc<DiscoveryPortSubstitute>,
    pub(super) declaration: DiscoveryDeclaration,
}

impl IDiscoveryPort for AlwaysAcceptingConsumerBrokenPort {
    fn invoke<'a>(
        &'a self,
        params: DiscoveryPortParams,
        payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        let member = self.declaration.identifier();
        if !params.plan_params.includes_source(member) {
            let output_form = crate::declaration::DiscoveryMemberOutputForm::from_member_policy(
                member,
                self.declaration.emission_policy(),
                protocol_products::merkle_commitment::CommitmentSchemeId::CtMerkle512_4kV1,
                params.plan_params.output_codec_kind(),
            );
            let empty_batch = crate::declaration::DiscoveryMemberCandidateBatch::empty(
                crate::declaration::EmptyDiscoveryMemberCandidateBatchParams { output_form },
            );
            return Box::pin(std::future::ready(Ok(empty_batch)));
        }
        self.inner.invoke(params, payload)
    }
}
