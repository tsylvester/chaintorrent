//! Thread-isolated `tracing` span, outcome-event, and governing-setting bound-event tests for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, build_idempotency_call_execution_context,
};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Event, Metadata, Subscriber};

use crate::acceptance::build_install_stage_input_forms;
use crate::declaration::InstallStageIdentifier;
use crate::error::{
    InstallStageError, InstallStageMemberRecoveryErrorParamsOverrides,
    UnconsumedInstallStageInputs, build_install_stage_member_recovery_error_params,
};

use super::dispatch::reconcile_install_stage;
use super::interface::{InstallStageReconcileError, InstallStageReconcileTarget};
use super::mock::{
    InstallStageReconcilePayloadOverrides, build_install_stage_reconcile_deps,
    build_install_stage_reconcile_params, build_install_stage_reconcile_payload,
};
use super::test_harness::{
    INITIAL_TEST_UNIX_MILLIS, ScriptedInstallStagePort, advance_substitute_clock,
    make_conformant_output, make_execution_key, make_onboarding_custody_slot, make_reconcile_deps,
    make_substitute_store, poll_ready, seed_in_flight_stage,
};
use super::test_stage_errors_and_telemetry::run_stage_error_case;

#[derive(Clone, Debug)]
struct CapturedSpan {
    name: String,
    fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
struct CapturedTelemetry {
    spans: Vec<CapturedSpan>,
    events: Vec<BTreeMap<String, String>>,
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

struct IdleInterestSubscriber;

impl Subscriber for IdleInterestSubscriber {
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

struct RecordingSubscriber {
    next_id: AtomicU64,
    captured: Arc<Mutex<CapturedTelemetry>>,
}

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
        let mut visitor = FieldMapVisitor::default();
        span.record(&mut visitor);
        self.captured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .spans
            .push(CapturedSpan {
                name: span.metadata().name().to_owned(),
                fields: visitor.fields,
            });
        Id::from_u64(self.next_id.fetch_add(1, Ordering::SeqCst))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut visitor = FieldMapVisitor::default();
        event.record(&mut visitor);
        self.captured
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .events
            .push(visitor.fields);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn with_captured_telemetry<T>(run: impl FnOnce() -> T) -> (T, CapturedTelemetry) {
    static LOCK: Mutex<()> = Mutex::new(());
    static ANCHOR: OnceLock<()> = OnceLock::new();
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = ANCHOR.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(IdleInterestSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
    let captured = Arc::new(Mutex::new(CapturedTelemetry::default()));
    let subscriber = RecordingSubscriber {
        next_id: AtomicU64::new(1),
        captured: captured.clone(),
    };
    let value = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        run()
    });
    tracing::callsite::rebuild_interest_cache();
    let telemetry = captured
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    (value, telemetry)
}

/// Covers: XA-03, SI-15, IC-07, BRANCH-RECONCILE-INSTRUMENTATION-AND-BOUND-EVENTS
/// Contract: reconcile_install_stage attaches the "install_stage_reconcile" span with run-key, namespace, operation, member, and mode fields, emits structured outcome events carrying duration_millis on ok and err exits, emits "checkpoint_lease_ttl_millis" on lease reclamation and retryable failures, and emits "max_scan_batch_records" when a LapsedBatch hits batch_limit or next_cursor.
/// Arrange: (1) IdempotencyStorePortSubstitute seeded with two lapsed CleanInstall leases scanned with batch_limit=1, (2) a scripted retryable PreEffectFailure case, and (3) empty deps triggering UnselectedMember.
/// Act: execute all three reconcile_install_stage calls inside a thread-isolated tracing RecordingSubscriber.
/// Assert: captured spans include "install_stage_reconcile" with all six attribution fields, and captured events include "ok" and "err" outcomes with duration_millis plus "checkpoint_lease_ttl_millis" (reclaimed + retryable) and "max_scan_batch_records" setting events.
#[test]
fn reconcile_instrumentation_emits_span_outcomes_and_setting_bound_events() {
    // Arrange
    let params = build_install_stage_reconcile_params(Default::default());
    let input_forms = build_install_stage_input_forms(Default::default());
    let (substitute, store_deps) = make_substitute_store(INITIAL_TEST_UNIX_MILLIS);
    let key1 = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0xD1_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let key2 = make_execution_key(
        ExecutionIdempotencyScopeKind::StageExecution,
        0xD2_u8,
        INITIAL_TEST_UNIX_MILLIS,
    );
    let _ = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        key1,
        INITIAL_TEST_UNIX_MILLIS,
        vec![make_onboarding_custody_slot(0x51_u8, &input_forms)],
    );
    let _ = seed_in_flight_stage(
        &store_deps,
        &params.store_call_params,
        key2,
        INITIAL_TEST_UNIX_MILLIS,
        vec![make_onboarding_custody_slot(0x52_u8, &input_forms)],
    );
    let lease_ttl = params
        .stage_acceptance_params
        .stage_params
        .checkpoint_lease_ttl_millis();
    let now = advance_substitute_clock(&substitute, lease_ttl.saturating_add(1_000_u64));
    let token2 = FencingToken::initial().advance().expect("token 2");
    let out1 = make_conformant_output(&params, &input_forms, key1, token2, now, None);
    let batch_deps = make_reconcile_deps(store_deps, ScriptedInstallStagePort::new(vec![Ok(out1)]));
    let batch_payload =
        build_install_stage_reconcile_payload(InstallStageReconcilePayloadOverrides {
            execution_context: Some(build_idempotency_call_execution_context(
                IdempotencyCallExecutionContextOverrides {
                    call_started_at_unix_millis: Some(now.saturating_sub(25_u64)),
                    ..Default::default()
                },
            )),
            stage_input_forms: Some(input_forms),
            target: Some(InstallStageReconcileTarget::LapsedBatch {
                batch_limit: 1_u16,
                resume_after_key: None,
                filter: None,
            }),
        });
    let retry_err =
        InstallStageError::pre_effect_member(build_install_stage_member_recovery_error_params(
            InstallStageMemberRecoveryErrorParamsOverrides {
                checkpoint: Some(None),
                unconsumed_inputs: Some(UnconsumedInstallStageInputs::empty()),
                ..Default::default()
            },
        ));
    let empty_deps = build_install_stage_reconcile_deps(Default::default());
    let unselected_payload = build_install_stage_reconcile_payload(Default::default());

    let expected_namespace = params
        .store_call_params
        .plan_params
        .namespace()
        .as_str()
        .to_owned();
    let expected_run_key_scope = batch_payload.execution_context.run_key.scope_kind().name();
    let expected_run_key_issued_at = batch_payload
        .execution_context
        .run_key
        .issued_at_unix_millis()
        .to_string();

    // Act
    let (batch_res, batch_tel) = with_captured_telemetry(|| {
        poll_ready(reconcile_install_stage(
            &batch_deps,
            params.clone(),
            batch_payload,
        ))
    });
    let ((retry_out, _, _, _), retry_tel) =
        with_captured_telemetry(|| run_stage_error_case(retry_err));
    let (err_res, err_tel) = with_captured_telemetry(|| {
        poll_ready(reconcile_install_stage(
            &empty_deps,
            params,
            unselected_payload,
        ))
    });

    // Assert
    assert!(batch_res.is_ok());
    assert_eq!(retry_out.retryable_failure_count(), 1_usize);
    assert_eq!(
        err_res,
        Err(InstallStageReconcileError::UnselectedMember {
            member_id: InstallStageIdentifier::Coordinator,
        })
    );
    let batch_span = batch_tel
        .spans
        .iter()
        .find(|s| s.name == "install_stage_reconcile")
        .expect("install_stage_reconcile span must be recorded");
    assert_eq!(
        batch_span
            .fields
            .get("member_identifier")
            .map(String::as_str),
        Some("coordinator")
    );
    assert_eq!(
        batch_span.fields.get("stage_operation").map(String::as_str),
        Some("clean_install")
    );
    assert_eq!(
        batch_span.fields.get("reconcile_mode").map(String::as_str),
        Some("lapsed_batch")
    );
    assert_eq!(
        batch_span.fields.get("run_key_scope").map(String::as_str),
        Some(expected_run_key_scope)
    );
    assert_eq!(
        batch_span
            .fields
            .get("run_key_issued_at_unix_millis")
            .map(String::as_str),
        Some(expected_run_key_issued_at.as_str())
    );
    assert_eq!(
        batch_span.fields.get("stage_namespace").map(String::as_str),
        Some(expected_namespace.as_str())
    );
    assert!(batch_tel.events.iter().any(|e| {
        e.get("setting").map(String::as_str) == Some("max_scan_batch_records")
            && e.get("has_next_cursor").map(String::as_str) == Some("true")
    }));
    assert!(batch_tel.events.iter().any(|e| {
        e.get("setting").map(String::as_str) == Some("checkpoint_lease_ttl_millis")
            && e.get("active_fencing_token").map(String::as_str) == Some("2")
    }));
    assert!(batch_tel.events.iter().any(|e| {
        e.get("outcome").map(String::as_str) == Some("ok")
            && e.get("duration_millis").map(String::as_str) == Some("25")
    }));
    assert!(retry_tel.events.iter().any(|e| {
        e.get("setting").map(String::as_str) == Some("checkpoint_lease_ttl_millis")
            && e.get("stage_disposition").map(String::as_str) == Some("pre_effect_failure")
    }));
    assert!(err_tel.events.iter().any(|e| {
        e.get("outcome").map(String::as_str) == Some("err")
            && e.get("error_kind").map(String::as_str) == Some("unselected_member")
            && e.get("duration_millis").map(String::as_str) == Some("0")
    }));
} // reconcile_instrumentation_emits_span_outcomes_and_setting_bound_events
