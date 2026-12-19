//! Parallel-safe thread-routed `tracing` telemetry subscriber guard and scripted `IDiscoveryPort` test doubles for [`super`] unit and contract-runner tests.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::thread::ThreadId;

use crate::declaration::DiscoveryInvocationPayload;
use crate::port::{
    DiscoveryPortCallFuture, DiscoveryPortParams, DiscoveryPortReturn, IDiscoveryPort,
};

use super::{
    DiscoveryCallFuture, DiscoveryCallReturn, DiscoveryConsumerContractFuture,
    DiscoveryConsumerContractReturn, DiscoveryProducerContractFuture,
    DiscoveryProducerContractReturn,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CapturedSpanRecord {
    pub(super) id: u64,
    pub(super) name: &'static str,
    pub(super) fields: BTreeMap<String, String>,
    pub(super) enter_count: usize,
    pub(super) exit_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CapturedEventRecord {
    pub(super) level: tracing::Level,
    pub(super) active_span_id: Option<u64>,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ThreadCapturedTelemetry {
    pub(super) spans: Vec<CapturedSpanRecord>,
    pub(super) events: Vec<CapturedEventRecord>,
    active_span_stack: Vec<u64>,
}

struct FieldMapVisitor<'a> {
    fields: &'a mut BTreeMap<String, String>,
}

impl tracing::field::Visit for FieldMapVisitor<'_> {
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
    buffer: Arc<Mutex<ThreadCapturedTelemetry>>,
}

struct ThreadRouteRegistry {
    entries: Mutex<Vec<ThreadRouteEntry>>,
}

struct ThreadRouterSubscriber {
    registry: Arc<ThreadRouteRegistry>,
}

static NEXT_SPAN_ID: AtomicU64 = AtomicU64::new(1);

impl ThreadRouterSubscriber {
    fn current_thread_buffer(&self) -> Option<Arc<Mutex<ThreadCapturedTelemetry>>> {
        let current_id = std::thread::current().id();
        let guard = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .iter()
            .find(|entry| entry.thread_id == current_id)
            .map(|entry| Arc::clone(&entry.buffer))
    }
}

impl tracing::Subscriber for ThreadRouterSubscriber {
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
        let raw_id = NEXT_SPAN_ID.fetch_add(1, Ordering::Relaxed);
        if let Some(buffer) = self.current_thread_buffer() {
            let mut fields = BTreeMap::new();
            span.record(&mut FieldMapVisitor {
                fields: &mut fields,
            });
            let mut captured = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            captured.spans.push(CapturedSpanRecord {
                id: raw_id,
                name: span.metadata().name(),
                fields,
                enter_count: 0,
                exit_count: 0,
            });
        }
        tracing::span::Id::from_u64(raw_id)
    }

    fn record(&self, span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        if let Some(buffer) = self.current_thread_buffer() {
            let raw_id = span.into_u64();
            let mut captured = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = captured.spans.iter_mut().find(|entry| entry.id == raw_id) {
                values.record(&mut FieldMapVisitor {
                    fields: &mut existing.fields,
                });
            }
        }
    }

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn enter(&self, span: &tracing::span::Id) {
        if let Some(buffer) = self.current_thread_buffer() {
            let raw_id = span.into_u64();
            let mut captured = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = captured.spans.iter_mut().find(|entry| entry.id == raw_id) {
                existing.enter_count = existing.enter_count.saturating_add(1);
            }
            captured.active_span_stack.push(raw_id);
        }
    }

    fn exit(&self, span: &tracing::span::Id) {
        if let Some(buffer) = self.current_thread_buffer() {
            let raw_id = span.into_u64();
            let mut captured = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = captured.spans.iter_mut().find(|entry| entry.id == raw_id) {
                existing.exit_count = existing.exit_count.saturating_add(1);
            }
            if captured.active_span_stack.last().copied() == Some(raw_id) {
                captured.active_span_stack.pop();
            }
        }
    }

    fn event(&self, event: &tracing::Event<'_>) {
        if let Some(buffer) = self.current_thread_buffer() {
            let mut fields = BTreeMap::new();
            event.record(&mut FieldMapVisitor {
                fields: &mut fields,
            });
            let mut captured = buffer.lock().unwrap_or_else(PoisonError::into_inner);
            let active_span_id = captured.active_span_stack.last().copied();
            captured.events.push(CapturedEventRecord {
                level: *event.metadata().level(),
                active_span_id,
                fields,
            });
        }
    }
}

struct GlobalTelemetryRouter {
    registry: Arc<ThreadRouteRegistry>,
    global_installed: bool,
}

static TELEMETRY_ROUTER: OnceLock<GlobalTelemetryRouter> = OnceLock::new();

pub(super) struct ThreadRoutedTelemetryGuard {
    thread_id: ThreadId,
    registry: Arc<ThreadRouteRegistry>,
    buffer: Arc<Mutex<ThreadCapturedTelemetry>>,
    _local_guard: Option<tracing::subscriber::DefaultGuard>,
}

impl ThreadRoutedTelemetryGuard {
    pub(super) fn install() -> Self {
        let router = TELEMETRY_ROUTER.get_or_init(|| {
            let registry = Arc::new(ThreadRouteRegistry {
                entries: Mutex::new(Vec::new()),
            });
            let global_installed =
                tracing::subscriber::set_global_default(ThreadRouterSubscriber {
                    registry: Arc::clone(&registry),
                })
                .is_ok();
            GlobalTelemetryRouter {
                registry,
                global_installed,
            }
        });
        let thread_id = std::thread::current().id();
        let buffer = Arc::new(Mutex::new(ThreadCapturedTelemetry::default()));
        {
            let mut guard = router
                .registry
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.retain(|entry| entry.thread_id != thread_id);
            guard.push(ThreadRouteEntry {
                thread_id,
                buffer: Arc::clone(&buffer),
            });
        }
        let local_guard = if router.global_installed {
            None
        } else {
            Some(tracing::subscriber::set_default(ThreadRouterSubscriber {
                registry: Arc::clone(&router.registry),
            }))
        };
        Self {
            thread_id,
            registry: Arc::clone(&router.registry),
            buffer,
            _local_guard: local_guard,
        }
    }

    pub(super) fn snapshot(&self) -> ThreadCapturedTelemetry {
        self.buffer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for ThreadRoutedTelemetryGuard {
    fn drop(&mut self) {
        let mut guard = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|entry| entry.thread_id != self.thread_id);
    }
}

pub(super) struct ScriptedPortCallFuture {
    remaining_pending_polls: usize,
    completed: bool,
    dropped_before_completion: Arc<AtomicBool>,
    outcome: Option<DiscoveryPortReturn>,
}

impl Future for ScriptedPortCallFuture {
    type Output = DiscoveryPortReturn;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.remaining_pending_polls > 0 {
            self.remaining_pending_polls = self.remaining_pending_polls.saturating_sub(1);
            return Poll::Pending;
        }
        self.completed = true;
        Poll::Ready(
            self.outcome
                .take()
                .expect("ScriptedPortCallFuture resolves Poll::Ready at most once"),
        )
    }
}

impl Drop for ScriptedPortCallFuture {
    fn drop(&mut self) {
        if !self.completed {
            self.dropped_before_completion.store(true, Ordering::SeqCst);
        }
    }
}

pub(super) struct ScriptedDiscoveryPortParams {
    pub(super) pending_polls: usize,
    pub(super) outcome_factory: Box<dyn Fn() -> DiscoveryPortReturn + Send + Sync>,
}

pub(super) struct ScriptedDiscoveryPort {
    pending_polls: usize,
    invocation_count: Arc<AtomicUsize>,
    dropped_before_completion: Arc<AtomicBool>,
    outcome_factory: Box<dyn Fn() -> DiscoveryPortReturn + Send + Sync>,
}

impl ScriptedDiscoveryPort {
    pub(super) fn new(params: ScriptedDiscoveryPortParams) -> Self {
        Self {
            pending_polls: params.pending_polls,
            invocation_count: Arc::new(AtomicUsize::new(0)),
            dropped_before_completion: Arc::new(AtomicBool::new(false)),
            outcome_factory: params.outcome_factory,
        }
    }

    pub(super) fn invocation_count(&self) -> usize {
        self.invocation_count.load(Ordering::SeqCst)
    }

    pub(super) fn was_dropped_before_completion(&self) -> bool {
        self.dropped_before_completion.load(Ordering::SeqCst)
    }

    pub(super) fn as_dyn_port(self: &Arc<Self>) -> Arc<dyn IDiscoveryPort> {
        let cloned: Arc<Self> = Arc::clone(self);
        cloned
    }
}

impl IDiscoveryPort for ScriptedDiscoveryPort {
    fn invoke<'a>(
        &'a self,
        _params: DiscoveryPortParams,
        _payload: DiscoveryInvocationPayload,
    ) -> DiscoveryPortCallFuture<'a> {
        self.invocation_count.fetch_add(1, Ordering::SeqCst);
        let outcome = (self.outcome_factory)();
        Box::pin(ScriptedPortCallFuture {
            remaining_pending_polls: self.pending_polls,
            completed: false,
            dropped_before_completion: Arc::clone(&self.dropped_before_completion),
            outcome: Some(outcome),
        })
    }
}

pub(super) struct PolledCallCompletion {
    pub(super) outcome: DiscoveryCallReturn,
    pub(super) poll_passes: usize,
}

pub(super) fn poll_call_future(mut fut: DiscoveryCallFuture<'_>) -> PolledCallCompletion {
    let mut cx = Context::from_waker(Waker::noop());
    let mut resolved = None;
    for pass in 1..=64_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            resolved = Some(PolledCallCompletion {
                outcome,
                poll_passes: pass,
            });
            break;
        }
    }
    resolved.expect("DiscoveryCallFuture resolves within 64 synchronous poll passes")
}

pub(super) fn poll_producer_contract_future(
    mut fut: DiscoveryProducerContractFuture<'_>,
) -> DiscoveryProducerContractReturn {
    let mut cx = Context::from_waker(Waker::noop());
    let mut resolved = None;
    for _ in 1..=256_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            resolved = Some(outcome);
            break;
        }
    }
    resolved.expect("DiscoveryProducerContractFuture resolves within 256 poll passes")
}

pub(super) fn poll_consumer_contract_future(
    mut fut: DiscoveryConsumerContractFuture<'_>,
) -> DiscoveryConsumerContractReturn {
    let mut cx = Context::from_waker(Waker::noop());
    let mut resolved = None;
    for _ in 1..=256_usize {
        if let Poll::Ready(outcome) = fut.as_mut().poll(&mut cx) {
            resolved = Some(outcome);
            break;
        }
    }
    resolved.expect("DiscoveryConsumerContractFuture resolves within 256 poll passes")
}
