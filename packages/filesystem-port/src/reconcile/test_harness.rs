//! Thread-isolated `tracing` capture harness and `IdempotencyStorePortSubstitute` fixture helpers for [`super`] unit tests.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides,
    IdempotencyStoreRegisteredMemberOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    SingleUseCustodySlot, build_idempotency_store_declaration, build_idempotency_store_plan_params,
    build_input_fingerprint_record,
};
use idempotency_store_port::port::{
    AcquireStageLeaseRequestOverrides, IIdempotencyStorePort, IdempotencyStoreInput,
    IdempotencyStorePayloadOverrides, IdempotencyStorePortParams,
    build_acquire_stage_lease_request, build_idempotency_store_payload,
};
use idempotency_store_port::port_substitute::{
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute,
};
use tracing::dispatcher::Dispatch;
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::declaration::{FilesystemDeclaration, FilesystemIdentifier};
use crate::port::IFilesystemPort;

use super::test::poll_ready;
use super::{
    FilesystemReconcileRegisteredMember, FilesystemReconcileRegisteredMemberOverrides,
    ReconcileFilesystemStageDeps, ReconcileFilesystemStageDepsOverrides,
    build_filesystem_reconcile_registered_member, build_reconcile_filesystem_stage_deps,
};

pub(super) struct SeededStoreFixture {
    pub(super) substitute: IdempotencyStorePortSubstitute,
    pub(super) store_plan_params: IdempotencyStorePlanParams,
    pub(super) store_deps: IdempotencyStoreCallDeps,
    pub(super) input_fingerprint: InputFingerprint,
}

pub(super) fn seed_lapsed_stage_on_substitute(
    stage_key: StageIdempotencyKey,
    expected_outcome_form: IdempotencyOutcomeRecordForm,
    custody_inputs: Vec<SingleUseCustodySlot>,
    advance_past_lease: bool,
) -> SeededStoreFixture {
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store_plan_params = build_idempotency_store_plan_params(Default::default());
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(stage_key.issued_at_unix_millis()),
            ..Default::default()
        },
    );
    let fp_record = build_input_fingerprint_record(Default::default());
    let composite_fp = fp_record.composite_fingerprint();
    let acq_req = build_acquire_stage_lease_request(AcquireStageLeaseRequestOverrides {
        stage_key: Some(stage_key),
        input_fingerprint: Some(fp_record),
        single_use_custody_inputs: Some(custody_inputs),
        expected_outcome_form: Some(expected_outcome_form),
        ..Default::default()
    });
    let _ = poll_ready(substitute.invoke(
        IdempotencyStorePortParams {
            plan_params: store_plan_params.clone(),
        },
        build_idempotency_store_payload(IdempotencyStorePayloadOverrides {
            input_form: None,
            input: Some(IdempotencyStoreInput::AcquireStageLease(Box::new(acq_req))),
        }),
    ))
    .expect("seeding in-flight stage lease succeeds");

    if advance_past_lease {
        let delta = store_plan_params
            .timing_policy()
            .lease_duration_millis()
            .saturating_add(1_000_u64);
        let _ = substitute
            .advance_virtual_clock(
                build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
                    delta_millis: Some(delta),
                }),
                build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
            )
            .expect("advancing substitute virtual clock succeeds");
    }

    let store_member = build_idempotency_store_registered_member(
        Arc::new(substitute.clone()),
        IdempotencyStoreRegisteredMemberOverrides {
            declaration: Some(store_decl),
        },
    );
    let store_deps = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            store_member,
        )])),
    });

    SeededStoreFixture {
        substitute,
        store_plan_params,
        store_deps,
        input_fingerprint: composite_fp,
    }
}

pub(super) fn build_deps_with_port(
    declaration: FilesystemDeclaration,
    port: Arc<dyn IFilesystemPort>,
    store_deps: IdempotencyStoreCallDeps,
) -> ReconcileFilesystemStageDeps {
    let member: FilesystemReconcileRegisteredMember = build_filesystem_reconcile_registered_member(
        port,
        FilesystemReconcileRegisteredMemberOverrides {
            declaration: Some(declaration),
        },
    );
    build_reconcile_filesystem_stage_deps(ReconcileFilesystemStageDepsOverrides {
        filesystem_members: Some(BTreeMap::from([(FilesystemIdentifier::Os, member)])),
        idempotency_store: Some(store_deps),
    })
}

#[derive(Clone, Debug)]
pub(super) struct CapturedSpan {
    pub(super) name: String,
    pub(super) fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct CapturedTelemetry {
    pub(super) spans: Vec<CapturedSpan>,
    pub(super) events: Vec<BTreeMap<String, String>>,
}

#[derive(Default)]
struct FieldMapVisitor {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldMapVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }
}

struct IdleSubscriber;

impl Subscriber for IdleSubscriber {
    fn register_callsite(&self, _metadata: &'static Metadata<'static>) -> Interest {
        Interest::sometimes()
    }

    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        false
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::TRACE)
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
    fn event(&self, _event: &Event<'_>) {}
    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

struct ThreadCaptureSubscriber {
    next_id: AtomicU64,
    captured: Arc<Mutex<CapturedTelemetry>>,
}

impl Subscriber for ThreadCaptureSubscriber {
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
        let mut visitor = FieldMapVisitor::default();
        span.record(&mut visitor);
        self.captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .spans
            .push(CapturedSpan {
                name: span.metadata().name().to_owned(),
                fields: visitor.fields,
            });
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        Id::from_u64(id)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldMapVisitor::default();
        event.record(&mut visitor);
        self.captured
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .events
            .push(visitor.fields);
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

static GLOBAL_ANCHOR: OnceLock<()> = OnceLock::new();

pub(super) fn capture_telemetry<T, F: FnOnce() -> T>(f: F) -> (T, CapturedTelemetry) {
    let _ = GLOBAL_ANCHOR.get_or_init(|| {
        let _ = tracing::dispatcher::set_global_default(Dispatch::new(IdleSubscriber));
    });
    let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = ThreadCaptureSubscriber {
        next_id: AtomicU64::new(1),
        captured: Arc::clone(&captured),
    };
    let value = tracing::dispatcher::with_default(&Dispatch::new(subscriber), || {
        tracing::callsite::rebuild_interest_cache();
        f()
    });
    let telemetry = captured.lock().unwrap_or_else(|e| e.into_inner()).clone();
    (value, telemetry)
}
