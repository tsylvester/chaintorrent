//! Shared test fixtures, deterministic current-thread runtime helpers, and `telemetry_capture::capture::arm` helpers for [`super`] unit tests (`XA-03`, `XA-04`, `RO-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind,
    InputFingerprint, InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
    DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use operator_escalation_port::declaration::{
    EscalatedDurableJobState, EscalationDiagnosticContextOverrides, EscalationProtocolProfile,
    HostUnresolvableLeaseAlertViewOverrides, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProduct, OperatorEscalationAlertProductConstructorParams,
    OperatorEscalationAlertView, OperatorEscalationIncidentKind, OperatorEscalationPlanParams,
    build_escalation_diagnostic_context, build_host_unresolvable_lease_alert_view,
};
use operator_escalation_port::reconcile::{
    EscalationDigestKeyMaterial, EscalationDigestKeyMaterialOverrides,
    build_escalation_digest_key_material,
};
use protocol_products::deployment_identity::ProductKeyedDigestParams;
use telemetry_capture::capture::{ArmCaptureParams, CaptureGuard, arm};

use crate::declaration::{
    IpcOperatorEscalationDeclaration, IpcOperatorEscalationDeclarationOverrides,
    build_ipc_operator_escalation_declaration,
};
use crate::settings::{
    IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
};

use super::interface::{
    IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterConstructorParams,
};
use super::mock_sink::LocalIpcEscalationSinkFixture;

pub(super) const TEST_INITIAL_UNIX_MILLIS: u64 = DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS;

pub(super) fn run_async<F: Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread tokio runtime builds");
    runtime.block_on(future)
}

pub(super) fn run_async_paused<F: Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused current-thread tokio runtime builds");
    runtime.block_on(future)
}

pub(super) fn arm_adapter_telemetry() -> CaptureGuard {
    arm(ArmCaptureParams {
        targets: vec!["adapter_operator_escalation_ipc".to_owned()],
        max_records: 256,
    })
}

pub(super) struct WiredAdapterFixture {
    pub(super) sink: LocalIpcEscalationSinkFixture,
    pub(super) clock: ClockPortSubstitute,
    pub(super) store: Arc<IdempotencyStorePortSubstitute>,
    pub(super) digest_witness: EscalationDigestKeyMaterial,
    pub(super) declaration: IpcOperatorEscalationDeclaration,
    pub(super) adapter: IpcOperatorEscalationAdapter,
}

pub(super) fn build_wired_fixture(
    call_deadline_millis: Option<u64>,
    max_receipt_frame_bytes: Option<usize>,
    clock_auto_step_millis: u64,
) -> WiredAdapterFixture {
    let sink = LocalIpcEscalationSinkFixture::start(TEST_INITIAL_UNIX_MILLIS)
        .expect("local IPC sink starts");
    let settings = build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
        sink_endpoint: Some(sink.endpoint().clone()),
        call_deadline_millis,
        max_receipt_frame_bytes,
        ..Default::default()
    });
    let declaration =
        build_ipc_operator_escalation_declaration(IpcOperatorEscalationDeclarationOverrides {
            settings: Some(settings),
            ..Default::default()
        });
    let digest_witness =
        build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides::default());
    let store_decl = build_idempotency_store_declaration(Default::default());
    let store = Arc::new(build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(store_decl.clone()),
            initial_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS),
            ..Default::default()
        },
    ));
    let store_cloned = Arc::clone(&store);
    let store_port: Arc<dyn IIdempotencyStorePort> = store_cloned;
    let idempotency_store = IdempotencyStoreCallDeps {
        members: BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            IdempotencyStoreRegisteredMember {
                declaration: store_decl,
                port: store_port,
            },
        )]),
    };
    let clock_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
        accepted_request_forms: BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("read-only clock declaration valid");
    let clock = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
        declaration: clock_decl.clone(),
        initial_service_state: ClockSubstituteServiceState::Operational,
        initial_wall_unix_millis: TEST_INITIAL_UNIX_MILLIS,
        initial_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
        auto_step_millis: clock_auto_step_millis,
        couple_retry_wait_to_wall_clock: false,
        queued_faults: Vec::new(),
    })
    .expect("clock substitute valid");
    let clock_deps = CallClockDeps {
        members: BTreeMap::from([(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_decl,
                port: Box::new(clock.clone()),
            },
        )]),
    };
    let adapter =
        IpcOperatorEscalationAdapter::try_new(IpcOperatorEscalationAdapterConstructorParams {
            declaration: declaration.clone(),
            member_declaration_override: None,
            digest_witness: digest_witness.clone(),
            idempotency_store,
            clock: clock_deps,
        })
        .expect("wired adapter valid");
    WiredAdapterFixture {
        sink,
        clock,
        store,
        digest_witness,
        declaration,
        adapter,
    }
}

pub(super) fn make_stage_key(scope_kind: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    let nz = tag.max(1_u8);
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [nz; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [nz.wrapping_add(0x10_u8).max(1_u8);
            STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: TEST_INITIAL_UNIX_MILLIS,
    })
    .expect("stage key valid")
}

pub(super) fn make_host_unresolvable_alert(
    key: StageIdempotencyKey,
    attempt_count: u32,
) -> OperatorEscalationAlertProduct {
    let diagnostic = build_escalation_diagnostic_context(EscalationDiagnosticContextOverrides {
        idempotency_key: Some(key),
        escalated_at_unix_millis: Some(key.issued_at_unix_millis().saturating_add(10_u64)),
        attempt_count: Some(attempt_count),
        durable_job_state: Some(EscalatedDurableJobState::LapsedInFlightUnresolvable),
        ..Default::default()
    });
    OperatorEscalationAlertProduct::try_new(OperatorEscalationAlertProductConstructorParams {
        form_descriptor: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
        view: OperatorEscalationAlertView::HostProcessUnresolvableLease(
            build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                diagnostic: Some(diagnostic),
            }),
        ),
    })
    .expect("host unresolvable alert valid")
}

pub(super) fn host_unresolvable_plan() -> OperatorEscalationPlanParams {
    OperatorEscalationPlanParams {
        expected_incident_kind: OperatorEscalationIncidentKind::UnresolvableLease,
        expected_protocol_profile: EscalationProtocolProfile::HostOnly,
    }
}

pub(super) fn compute_fingerprint(
    alert: &OperatorEscalationAlertProduct,
    witness: &EscalationDigestKeyMaterial,
) -> InputFingerprint {
    let digest = alert
        .keyed_digest(ProductKeyedDigestParams {
            secret: &witness.key_secret,
            digest_key: &witness.digest_key,
            context: &witness.transcript_context,
        })
        .expect("alert keyed_digest valid");
    InputFingerprint::try_new(InputFingerprintConstructorParams { digest })
        .expect("input fingerprint valid")
}

pub(super) fn make_token(sequence: u64) -> FencingToken {
    FencingToken::try_new(FencingTokenConstructorParams { sequence }).expect("fencing token valid")
}
