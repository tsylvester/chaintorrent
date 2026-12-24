//! Shared test fixtures, deterministic current-thread runtime helpers, and `telemetry_capture::capture::arm` helpers for [`super`] unit tests (`XA-03`, `XA-04`, `RO-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, FencingTokenConstructorParamsOverrides,
    IdempotencyScopeKind, InputFingerprint, InputFingerprintConstructorParams,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParamsOverrides,
    DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS, build_clock_port_substitute,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, build_idempotency_store_declaration,
};
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstitute, IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use operator_escalation_port::declaration::{
    DegradedDependencyKind, EscalatedDurableJobState, EscalationDiagnosticContextOverrides,
    HostUnresolvableLeaseAlertViewOverrides, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProduct, OperatorEscalationAlertProductConstructorParamsOverrides,
    OperatorEscalationAlertView, OperatorEscalationDeclarationError, OperatorEscalationIdentifier,
    OperatorEscalationPlanParams, OperatorEscalationPlanParamsOverrides, OperatorRecoveryAction,
    build_escalation_diagnostic_context, build_host_unresolvable_lease_alert_view,
    build_operator_escalation_alert_product, build_operator_escalation_plan_params,
};
use operator_escalation_port::error::{
    OperatorEscalationError, OperatorEscalationErrorParams, OperatorEscalationTypedFailure,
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
use crate::error::{
    IpcOperatorEscalationError, IpcOperatorEscalationErrorCause, IpcOperatorEscalationErrorParams,
};
use crate::settings::{
    IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
};

use super::interface::IpcOperatorEscalationAdapter;
use super::mock::{
    IpcOperatorEscalationAdapterConstructorParamsOverrides, build_ipc_operator_escalation_adapter,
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
    let idempotency_store = build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides {
        members: Some(BTreeMap::from([(
            IdempotencyStoreIdentifier::Redb,
            build_idempotency_store_registered_member(
                store_port,
                IdempotencyStoreRegisteredMemberOverrides {
                    declaration: Some(store_decl),
                },
            ),
        )])),
    });
    let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
        ])),
        ..Default::default()
    });
    let clock = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        initial_wall_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS),
        auto_step_millis: Some(clock_auto_step_millis),
        couple_retry_wait_to_wall_clock: Some(false),
        ..Default::default()
    });
    let clock_deps = build_call_clock_deps(
        BTreeMap::from([(
            ClockIdentifier::OsClock,
            build_wired_clock_member(
                Box::new(clock.clone()),
                WiredClockMemberOverrides {
                    declaration: Some(clock_decl),
                },
            ),
        )]),
        CallClockDepsOverrides::default(),
    );
    let adapter = build_ipc_operator_escalation_adapter(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            digest_witness: Some(digest_witness.clone()),
            idempotency_store: Some(idempotency_store),
            clock: Some(clock_deps),
            ..Default::default()
        },
    );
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
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        correlation_id: Some([nz; CORRELATION_ID_BYTE_LENGTH]),
        stage_identity_digest: Some(
            [nz.wrapping_add(0x10_u8).max(1_u8); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        ),
        issued_at_unix_millis: Some(TEST_INITIAL_UNIX_MILLIS),
    })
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
    build_operator_escalation_alert_product(
        OperatorEscalationAlertProductConstructorParamsOverrides {
            form_descriptor: Some(
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ),
            view: Some(OperatorEscalationAlertView::HostProcessUnresolvableLease(
                build_host_unresolvable_lease_alert_view(HostUnresolvableLeaseAlertViewOverrides {
                    diagnostic: Some(diagnostic),
                }),
            )),
        },
    )
}

pub(super) fn host_unresolvable_plan() -> OperatorEscalationPlanParams {
    build_operator_escalation_plan_params(OperatorEscalationPlanParamsOverrides::default())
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
    build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(sequence),
    })
}

pub(super) fn assert_member_cause_error(
    actual: &OperatorEscalationError,
    idempotency_key: Option<StageIdempotencyKey>,
    cause: IpcOperatorEscalationErrorCause,
    escalated_capability: Option<operator_escalation_port::declaration::EscalatedCapabilityKind>,
    durable_job_state: Option<EscalatedDurableJobState>,
) {
    let expected_member = IpcOperatorEscalationError::new(IpcOperatorEscalationErrorParams {
        cause,
        escalated_capability,
        durable_job_state,
    });
    assert_member_escalation_error(actual, idempotency_key, &expected_member);
}

pub(super) fn assert_member_escalation_error(
    actual: &OperatorEscalationError,
    idempotency_key: Option<StageIdempotencyKey>,
    expected_member: &IpcOperatorEscalationError,
) {
    let expected_outer = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure: OperatorEscalationTypedFailure::MemberSource {
            disposition: expected_member.disposition(),
            member_identifier: Some(OperatorEscalationIdentifier::Ipc),
            source: Box::new(OperatorEscalationDeclarationError::EmptyProductEncoding),
        },
        degraded_dependency: expected_member.degraded_dependency(),
        recovery_action: expected_member.recovery_action(),
        idempotency_key,
        escalated_capability: expected_member.escalated_capability(),
    });
    assert_eq!(actual, &expected_outer);
    assert_eq!(
        actual.downcast_member_source_ref::<IpcOperatorEscalationError>(),
        Some(expected_member),
    );
}

pub(super) fn assert_refusal_escalation_error(
    actual: &OperatorEscalationError,
    failure: OperatorEscalationTypedFailure,
    degraded_dependency: DegradedDependencyKind,
    idempotency_key: Option<StageIdempotencyKey>,
    escalated_capability: Option<operator_escalation_port::declaration::EscalatedCapabilityKind>,
) {
    let expected_outer = OperatorEscalationError::new(OperatorEscalationErrorParams {
        failure,
        degraded_dependency,
        recovery_action: OperatorRecoveryAction::RunGuidedRepair,
        idempotency_key,
        escalated_capability,
    });
    assert_eq!(actual, &expected_outer);
}
