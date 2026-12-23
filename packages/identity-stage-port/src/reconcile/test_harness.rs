//! Shared in-test fixtures, deterministic sync future polling, scripted `IIdentityStagePort` and `IIdempotencyStorePort` stubs, stateful `IdempotencyStorePortSubstitute` helpers, and direct `tracing` capture for [`super`].

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionStageIdempotencyKey, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use idempotency_store_port::acceptance::IdempotencyStoreOperationSlotForms;
use idempotency_store_port::call::{
    IdempotencyCallExecutionContext, IdempotencyStoreCallDeps, IdempotencyStoreCallParams,
    IdempotencyStoreCallPayload, IdempotencyStoreRegisteredMember, call_idempotency_store,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclaration, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    ServiceDeduplicationIdentity, build_idempotency_outcome_record_form,
    build_idempotency_store_declaration, build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequest, IIdempotencyStorePort, IdempotencyStoreCallFuture,
    IdempotencyStoreInput, IdempotencyStorePayload, IdempotencyStorePortParams,
    IdempotencyStorePortReturn, LapsedRecordFilter, ListLapsedRecordsRequest,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInvocationEnvelope, IdentityStageMemberDeclaration,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStagePayload, IdentityStagePortParams, build_identity_stage_member_declaration,
};
use crate::port::{IIdentityStagePort, IdentityStageCallFuture, IdentityStageCallReturn};

use super::interface::{
    IdentityStageReconcileDeps, IdentityStageReconcileMember, IdentityStageReconcileParams,
    SharedIdentityStagePort,
};

pub(super) const INITIAL_VIRTUAL_CLOCK_MILLIS: u64 = 1_700_000_000_000;
pub(super) const LEASE_EXPIRY_ADVANCE_MILLIS: u64 = 10_000;

/// Deterministically polls an immediately ready future without spawning tasks or waiting on real time.
pub(super) fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut pinned: Pin<Box<F>> = Box::pin(future);
    let mut cx = Context::from_waker(Waker::noop());
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory test future unexpectedly yielded Pending"),
    }
}

/// Constructs a distinct `StageExecution` [`StageIdempotencyKey`] ordered deterministically by `seed`.
pub(super) fn make_stage_key(seed: u8, issued_at_unix_millis: u64) -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        correlation_id: Some([seed; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some([seed; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        issued_at_unix_millis: Some(issued_at_unix_millis),
    })
}

/// Non-`Debug` opaque port holding a private sentinel string to prove `Debug` omits port internals.
pub(super) struct SentinelIdentityStagePort {
    pub(super) private_sentinel: &'static str,
}

impl IIdentityStagePort for SentinelIdentityStagePort {
    fn invoke<'a>(
        &'a self,
        _params: IdentityStagePortParams,
        _payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        let _ = self.private_sentinel;
        panic!("SentinelIdentityStagePort::invoke must not be called in Debug tests")
    }
}

/// Observed invocation summary captured by [`ScriptedIdentityStagePort`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RecordedStageCall {
    pub(super) operation: IdentityStageOperationKind,
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) was_resume_by_key: bool,
}

/// Scripted in-test `IIdentityStagePort` returning queued responses while recording every invocation.
pub(super) struct ScriptedIdentityStagePort {
    responses: Mutex<VecDeque<IdentityStageCallReturn>>,
    calls: Mutex<Vec<RecordedStageCall>>,
}

impl ScriptedIdentityStagePort {
    pub(super) fn new(responses: Vec<IdentityStageCallReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into()),
            calls: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn recorded_calls(&self) -> Vec<RecordedStageCall> {
        self.calls
            .lock()
            .expect("scripted stage port call log mutex is unpoisoned")
            .clone()
    }
}

impl IIdentityStagePort for ScriptedIdentityStagePort {
    fn invoke<'a>(
        &'a self,
        params: IdentityStagePortParams,
        payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        let was_resume_by_key = match payload.envelope {
            IdentityStageInvocationEnvelope::ResumeByKey => true,
            IdentityStageInvocationEnvelope::Fresh(_) => false,
        };
        self.calls
            .lock()
            .expect("scripted stage port call log mutex is unpoisoned")
            .push(RecordedStageCall {
                operation: params.plan_params.operation_kind(),
                idempotency_key: payload.idempotency_key,
                was_resume_by_key,
            });
        let next = self
            .responses
            .lock()
            .expect("scripted stage port response queue mutex is unpoisoned")
            .pop_front()
            .expect("scripted stage port ran out of queued responses");
        Box::pin(std::future::ready(next))
    }
}

/// Scripted in-test `IIdempotencyStorePort` capturing `ListLapsedRecords` requests and returning a scripted response.
pub(super) struct ScriptedStorePort {
    responses: Mutex<VecDeque<IdempotencyStorePortReturn>>,
    captured_filters: Mutex<Vec<Option<LapsedRecordFilter>>>,
    captured_requests: Mutex<Vec<ListLapsedRecordsRequest>>,
}

impl ScriptedStorePort {
    pub(super) fn new(responses: Vec<IdempotencyStorePortReturn>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses.into()),
            captured_filters: Mutex::new(Vec::new()),
            captured_requests: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn captured_filters(&self) -> Vec<Option<LapsedRecordFilter>> {
        self.captured_filters
            .lock()
            .expect("scripted store filters mutex is unpoisoned")
            .clone()
    }

    pub(super) fn captured_requests(&self) -> Vec<ListLapsedRecordsRequest> {
        self.captured_requests
            .lock()
            .expect("scripted store requests mutex is unpoisoned")
            .clone()
    }
}

impl IIdempotencyStorePort for ScriptedStorePort {
    fn invoke<'a>(
        &'a self,
        _params: IdempotencyStorePortParams,
        payload: IdempotencyStorePayload,
    ) -> IdempotencyStoreCallFuture<'a> {
        if let IdempotencyStoreInput::ListLapsedRecords(req) = payload.input {
            self.captured_filters
                .lock()
                .expect("scripted store filters mutex is unpoisoned")
                .push(req.filter);
            self.captured_requests
                .lock()
                .expect("scripted store requests mutex is unpoisoned")
                .push(*req);
        }
        let next = self
            .responses
            .lock()
            .expect("scripted store responses mutex is unpoisoned")
            .pop_front()
            .expect("scripted store port ran out of queued responses");
        Box::pin(std::future::ready(next))
    }
}

/// Wires an `IIdempotencyStorePort` and an `IIdentityStagePort` into [`IdentityStageReconcileDeps`].
pub(super) fn wire_reconcile_deps(
    store_port: Arc<dyn IIdempotencyStorePort>,
    store_declaration: Option<IdempotencyStoreDeclaration>,
    stage_port: SharedIdentityStagePort,
    stage_declaration: Option<IdentityStageMemberDeclaration>,
) -> IdentityStageReconcileDeps {
    let store_decl = store_declaration
        .unwrap_or_else(|| build_idempotency_store_declaration(Default::default()));
    let stage_decl = stage_declaration.unwrap_or_else(|| {
        build_identity_stage_member_declaration(
            IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
        )
    });
    let mut store_members = BTreeMap::new();
    store_members.insert(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: store_decl,
            port: store_port,
        },
    );
    let mut stage_members = BTreeMap::new();
    stage_members.insert(
        IdentityStageIdentifier::AccountLifecycle,
        IdentityStageReconcileMember {
            declaration: stage_decl,
            port: stage_port,
        },
    );
    IdentityStageReconcileDeps {
        idempotency_store: IdempotencyStoreCallDeps {
            members: store_members,
        },
        identity_stage_members: stage_members,
    }
}

/// Builds a healthy stateful [`IdempotencyStorePortSubstitute`] initialized at [`INITIAL_VIRTUAL_CLOCK_MILLIS`].
pub(super) fn build_healthy_store_substitute() -> IdempotencyStorePortSubstitute {
    build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(INITIAL_VIRTUAL_CLOCK_MILLIS),
            ..Default::default()
        },
    )
}

/// Acquires an unsettled in-flight stage lease inside `substitute` for `stage_key` and optional `deduplication_identity`.
pub(super) fn seed_in_flight_stage_lease(
    substitute: &IdempotencyStorePortSubstitute,
    store_plan_params: &IdempotencyStorePlanParams,
    run_key: StageIdempotencyKey,
    stage_key: StageIdempotencyKey,
    deduplication_identity: Option<ServiceDeduplicationIdentity>,
) {
    let store_decl = build_idempotency_store_declaration(Default::default());
    let mut store_members = BTreeMap::new();
    store_members.insert(
        IdempotencyStoreIdentifier::Redb,
        IdempotencyStoreRegisteredMember {
            declaration: store_decl,
            port: Arc::new(substitute.clone()),
        },
    );
    let store_deps = IdempotencyStoreCallDeps {
        members: store_members,
    };
    let fingerprint = build_input_fingerprint_record(Default::default());
    let expected_outcome_form = build_idempotency_outcome_record_form(Default::default());
    let dedup_form = deduplication_identity
        .as_ref()
        .map(ServiceDeduplicationIdentity::form_descriptor);
    let op_slots = IdempotencyStoreOperationSlotForms::AcquireStageLease {
        scope_kind: stage_key.scope_kind(),
        fingerprint_slots: fingerprint
            .slots()
            .iter()
            .map(|slot| slot.slot_form())
            .collect(),
        custody_slots: Vec::new(),
        deduplication_form: dedup_form,
        expected_outcome_form: expected_outcome_form.clone(),
        expected_issuance_scope: None,
        expected_artifact_commitment_scheme: None,
        expected_replay_keying_mode: None,
        required_minimum_settlement_tier: None,
    };
    let input_form = op_slots.to_input_form();
    let res = poll_ready(call_idempotency_store(
        &store_deps,
        IdempotencyStoreCallParams {
            identifier: IdempotencyStoreIdentifier::Redb,
            plan_params: store_plan_params.clone(),
        },
        IdempotencyStoreCallPayload {
            execution_context: IdempotencyCallExecutionContext {
                run_key,
                call_started_at_unix_millis: INITIAL_VIRTUAL_CLOCK_MILLIS,
            },
            operation_slots: op_slots,
            store_payload: IdempotencyStorePayload {
                input_form,
                input: IdempotencyStoreInput::AcquireStageLease(Box::new(
                    AcquireStageLeaseRequest {
                        stage_key,
                        input_fingerprint: fingerprint,
                        single_use_custody_inputs: Vec::new(),
                        deduplication_identity,
                        expected_outcome_form,
                    },
                )),
            },
        },
    ));
    assert!(
        res.is_ok(),
        "seeding in-flight stage lease failed: {:?}",
        res.err()
    );
}

/// Advances the substitute's virtual clock by `delta_millis` with zero wall-clock sleep.
pub(super) fn advance_substitute_clock(
    substitute: &IdempotencyStorePortSubstitute,
    delta_millis: u64,
) {
    let advanced = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(delta_millis),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    );
    assert!(
        advanced.is_ok(),
        "advancing virtual clock failed: {:?}",
        advanced.err()
    );
}

/// Captured structured `tracing` event or span record for telemetry assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CapturedTracingRecord {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

struct FieldCollector(BTreeMap<String, String>);

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }
}

/// Minimal in-process `tracing::Subscriber` recording span names and event fields without external dependencies.
#[derive(Clone)]
pub(super) struct CapturingTracingSubscriber {
    next_id: Arc<AtomicUsize>,
    spans: Arc<Mutex<Vec<CapturedTracingRecord>>>,
    events: Arc<Mutex<Vec<CapturedTracingRecord>>>,
}

impl CapturingTracingSubscriber {
    pub(super) fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicUsize::new(1)),
            spans: Arc::new(Mutex::new(Vec::new())),
            events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(super) fn spans(&self) -> Vec<CapturedTracingRecord> {
        self.spans
            .lock()
            .expect("tracing spans mutex is unpoisoned")
            .clone()
    }

    pub(super) fn events(&self) -> Vec<CapturedTracingRecord> {
        self.events
            .lock()
            .expect("tracing events mutex is unpoisoned")
            .clone()
    }
}

impl Subscriber for CapturingTracingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut collector = FieldCollector(BTreeMap::new());
        span.record(&mut collector);
        self.spans
            .lock()
            .expect("tracing spans mutex is unpoisoned")
            .push(CapturedTracingRecord {
                name: span.metadata().name().to_owned(),
                fields: collector.0,
            });
        let raw = self.next_id.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(u64::try_from(raw).expect("span id fits in u64"))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector(BTreeMap::new());
        event.record(&mut collector);
        self.events
            .lock()
            .expect("tracing events mutex is unpoisoned")
            .push(CapturedTracingRecord {
                name: event.metadata().name().to_owned(),
                fields: collector.0,
            });
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

thread_local! {
    static ACTIVE_CAPTURE: RefCell<Option<CapturingTracingSubscriber>> = const { RefCell::new(None) };
}

struct ThreadRoutingTracingSubscriber {
    fallback_next_id: AtomicU64,
}

impl ThreadRoutingTracingSubscriber {
    const fn new() -> Self {
        Self {
            fallback_next_id: AtomicU64::new(1),
        }
    }

    fn current_capture() -> Option<CapturingTracingSubscriber> {
        ACTIVE_CAPTURE.with(|slot| slot.borrow().clone())
    }
}

impl Subscriber for ThreadRoutingTracingSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::always()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &Attributes<'_>) -> Id {
        if let Some(active) = Self::current_capture() {
            active.new_span(span)
        } else {
            let raw = self.fallback_next_id.fetch_add(1, Ordering::Relaxed);
            Id::from_u64(raw)
        }
    }

    fn record(&self, span: &Id, values: &Record<'_>) {
        if let Some(active) = Self::current_capture() {
            active.record(span, values);
        }
    }

    fn record_follows_from(&self, span: &Id, follows: &Id) {
        if let Some(active) = Self::current_capture() {
            active.record_follows_from(span, follows);
        }
    }

    fn event(&self, event: &Event<'_>) {
        if let Some(active) = Self::current_capture() {
            active.event(event);
        }
    }

    fn enter(&self, span: &Id) {
        if let Some(active) = Self::current_capture() {
            active.enter(span);
        }
    }

    fn exit(&self, span: &Id) {
        if let Some(active) = Self::current_capture() {
            active.exit(span);
        }
    }
}

struct ActiveCaptureGuard {
    previous: Option<CapturingTracingSubscriber>,
}

impl ActiveCaptureGuard {
    fn arm(subscriber: CapturingTracingSubscriber) -> Self {
        let previous = ACTIVE_CAPTURE.with(|slot| slot.borrow_mut().replace(subscriber));
        Self { previous }
    }
}

impl Drop for ActiveCaptureGuard {
    fn drop(&mut self) {
        ACTIVE_CAPTURE.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

static GLOBAL_TRACING_ROUTER_INSTALLED: OnceLock<bool> = OnceLock::new();

fn ensure_global_tracing_router() -> bool {
    *GLOBAL_TRACING_ROUTER_INSTALLED.get_or_init(|| {
        let installed =
            tracing::subscriber::set_global_default(ThreadRoutingTracingSubscriber::new()).is_ok();
        tracing::callsite::rebuild_interest_cache();
        installed
    })
}

/// Runs `action` under a thread-isolated [`CapturingTracingSubscriber`] backed by a process-global `Interest::always()` router and returns `(result, spans, events)`.
pub(super) fn capture_tracing<T>(
    action: impl FnOnce() -> T,
) -> (T, Vec<CapturedTracingRecord>, Vec<CapturedTracingRecord>) {
    let router_installed = ensure_global_tracing_router();
    let subscriber = CapturingTracingSubscriber::new();
    let result = if router_installed {
        let _guard = ActiveCaptureGuard::arm(subscriber.clone());
        tracing::callsite::rebuild_interest_cache();
        action()
    } else {
        tracing::subscriber::with_default(subscriber.clone(), || {
            tracing::callsite::rebuild_interest_cache();
            action()
        })
    };
    (result, subscriber.spans(), subscriber.events())
}

/// Helper keeping unused imports warning-free when building parameterized fixtures.
pub(super) fn assert_params_compatible(params: &IdentityStageReconcileParams) {
    assert_eq!(
        params.expected_input_forms.operation_kind(),
        params.identity_stage_plan_params.operation_kind()
    );
}

/// Exhaustively extracts the [`super::interface::IdentityStageEscalationCandidate`] from an expected `EscalationRequired` outcome.
pub(super) fn expect_escalation(
    outcome: &super::interface::IdentityStageReconcileEntryOutcome,
) -> &super::interface::IdentityStageEscalationCandidate {
    match outcome {
        super::interface::IdentityStageReconcileEntryOutcome::EscalationRequired(candidate) => {
            candidate.as_ref()
        }
        other @ (super::interface::IdentityStageReconcileEntryOutcome::SettledOutput(_)
        | super::interface::IdentityStageReconcileEntryOutcome::SettledObservedFailure { .. }
        | super::interface::IdentityStageReconcileEntryOutcome::SettledAlreadyClaimed { .. }
        | super::interface::IdentityStageReconcileEntryOutcome::DeferredLiveLeaseConflict) => {
            panic!("expected EscalationRequired outcome, got {other:?}")
        }
    }
}
