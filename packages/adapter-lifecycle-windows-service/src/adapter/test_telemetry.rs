//! Instrumentation (`telemetry_capture::capture`), bounded inspection retry, filesystem/Event Log failure preservation, and shutdown-grace timeout tests for [`super`] (`RO-04`, `RO-05@v2`, `XA-04`, `SI-06@v2`, `IC-03@v2`).

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use filesystem_port::error::FilesystemError;
use filesystem_port::port_substitute::{
    FilesystemPortSubstituteConstructorParamsOverrides, FilesystemSubstituteState,
    build_filesystem_port_substitute,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind, LifecycleAuthorizationView,
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
    LifecycleFamilyInput, LifecycleHostPlatform, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleLockCommandView, LifecycleLockScope,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
    LifecycleRestartPolicy, LifecycleServiceCommandView, LifecycleSlotRelation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec, LifecycleStagePlanParams,
    LifecycleStagePlanVerifiedParams, LifecycleUnitName, LifecycleUnitNameConstructorParams,
    MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::LifecycleDisposition;
use lifecycle_port::port::{ILifecyclePort, LifecyclePayload, LifecyclePortParams};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};
use telemetry_capture::capture::{ArmCaptureParams, CapturedTelemetry, arm};

use crate::error::{WindowsServiceLifecycleError, WindowsServiceSupervisorFailureKind};
use crate::settings::{
    WindowsServiceLifecycleSettingsOverrides, WindowsServiceSettingsField,
    build_windows_service_lifecycle_settings,
};

use super::interface::{WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET, WindowsServiceLifecycleAdapter};
use super::mock::{
    WindowsServiceLifecycleAdapterDepsOverrides, WindowsServiceLifecycleAdapterParamsOverrides,
    build_windows_service_lifecycle_adapter, build_windows_service_lifecycle_adapter_deps,
    build_windows_service_lifecycle_adapter_params,
};
use super::scm_backend::{LocalScmFaultMode, LocalWindowsScmSupervisor};

fn make_principal(fill: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .unwrap_or_else(|e| panic!("valid principal: {e}"))
}

fn make_unit(name: &str) -> LifecycleUnitName {
    LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: name.to_owned(),
    })
    .unwrap_or_else(|e| panic!("valid unit name: {e}"))
}

fn make_key(tag: u8) -> ExecutionStageIdempotencyKey {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
    })
    .unwrap_or_else(|e| panic!("valid key: {e}"))
}

fn make_service_command(
    op: LifecycleOperationKind,
    unit: LifecycleUnitName,
    principal: PrincipalId,
) -> LifecycleCommandProduct {
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .unwrap_or_else(|e| panic!("valid suite id: {e}"));
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .unwrap_or_else(|e| panic!("valid root: {e}"));
    let binary_commitment = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::PlaintextPublic { root },
    })
    .unwrap_or_else(|e| panic!("valid binary commitment: {e}"));
    let view = LifecycleCommandView::DaemonService(LifecycleServiceCommandView {
        operation: op,
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        owner_principal: principal,
        service_unit_id: unit,
        compatibility_suite_id: suite_id,
        binary_commitment,
        restart_policy: LifecycleRestartPolicy::OnFailure,
        enable_on_boot: true,
        fencing_token: FencingToken::initial(),
        operation_deadline_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
    });
    LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: view.form_descriptor(),
        view,
    })
    .unwrap_or_else(|e| panic!("valid service command: {e}"))
}

fn assert_zero_duration_fields_and_no_secret(captured: &CapturedTelemetry, forbidden_secret: &str) {
    for span in &captured.spans {
        for (key, val) in &span.fields {
            assert!(
                !key.contains("duration") && !key.contains("elapsed") && !key.contains("latency"),
                "unexpected duration field `{key}` on span `{}`",
                span.name
            );
            assert!(
                !val.contains(forbidden_secret),
                "raw secret leaked in span field `{key}`"
            );
        }
    }
    for event in &captured.events {
        for (key, val) in &event.fields {
            assert!(
                !key.contains("duration") && !key.contains("elapsed") && !key.contains("latency"),
                "unexpected duration field `{key}` on event"
            );
            assert!(
                !val.contains(forbidden_secret),
                "raw secret leaked in event field `{key}`"
            );
        }
    }
}

fn block_on_rt<F: std::future::Future>(start_paused: bool, fut: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(start_paused)
        .build()
        .unwrap_or_else(|e| panic!("current_thread tokio runtime: {e}"));
    rt.block_on(fut)
}

/// Covers: RO-04, RO-05@v2, XA-04, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSAL, BRANCH-INVOKE-CUSTODY-COMMITTED-SERVICE-MUTATION
/// Contract: invoke emits lifecycle.windows_service.invoke span with closed fields, parent-linked ok/error outcome events, zero duration fields, and descriptor-only authorization telemetry omitting raw nonce bytes.
/// Arrange: a default WindowsServiceLifecycleAdapter, one valid Compensable InstallService call, and one pre-decode platform-mismatched refusal carrying a recognizable ASCII nonce marker.
/// Act: arm telemetry_capture::capture on WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET and invoke both calls.
/// Assert: captured spans and events carry exact closed identifiers, parent linkage, outcome="ok"/"error", zero duration fields, and zero occurrences of the raw nonce marker.
#[test]
fn invoke_emits_required_span_outcome_and_secret_free_refusal_telemetry() {
    // Arrange
    let adapter = build_windows_service_lifecycle_adapter(Default::default(), Default::default());
    let principal = make_principal(0x21_u8);
    let unit = make_unit("telemetry-svc");
    let nonce_marker = "SECRET_NONCE_SENTINEL_1234567890";
    let nonce_bytes: [u8; 32] = nonce_marker
        .as_bytes()
        .try_into()
        .unwrap_or_else(|_| panic!("32-byte nonce marker"));

    let ok_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec: LifecycleStageEffectSpec::CompensableMutation {
            operation: LifecyclePrimaryMutationOperation::InstallService,
            authorization: LifecycleStageAuthorizationSpec::Required {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
            },
            crash_repetition_admitted: false,
        },
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    });
    let auth_form = LifecycleAuthorizationFormDescriptor {
        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let make_auth = || {
        SingleUseLifecycleAuthorizationProduct::try_new(
            SingleUseLifecycleAuthorizationConstructorParams {
                form_descriptor: auth_form,
                view: LifecycleAuthorizationView {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    privilege_scope: LifecyclePrivilegeScope::SystemElevated,
                    lock_scope: LifecycleLockScope::MachineSingleInstance,
                    owner_principal: principal.clone(),
                    service_unit_id: unit.clone(),
                    confirmation_nonce: nonce_bytes,
                    minimum_fencing_token: FencingToken::initial(),
                    issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
                },
            },
        )
        .unwrap_or_else(|e| panic!("valid auth: {e}"))
    };
    let ok_payload = LifecyclePayload {
        idempotency_key: make_key(0x11_u8),
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: make_service_command(
                LifecycleOperationKind::InstallService,
                unit.clone(),
                principal.clone(),
            ),
            authorization: Some(make_auth()),
        }),
    };
    let bad_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec: LifecycleStageEffectSpec::CompensableMutation {
            operation: LifecyclePrimaryMutationOperation::InstallService,
            authorization: LifecycleStageAuthorizationSpec::Required {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
            },
            crash_repetition_admitted: false,
        },
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    });
    let bad_payload = LifecyclePayload {
        idempotency_key: make_key(0x22_u8),
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: make_service_command(
                LifecycleOperationKind::InstallService,
                unit.clone(),
                principal.clone(),
            ),
            authorization: Some(make_auth()),
        }),
    };

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET.to_owned()],
        max_records: 32,
    });
    let (ok_res, err_res) = block_on_rt(false, async {
        let ok_res = adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: ok_plan,
                },
                ok_payload,
            )
            .await;
        let err_res = adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: bad_plan,
                },
                bad_payload,
            )
            .await;
        (ok_res, err_res)
    });
    let captured = guard.finish();

    // Assert
    assert!(ok_res.is_ok());
    let refusal = err_res.expect_err("Linux platform plan must fail pre-decode acceptance");
    assert_eq!(refusal.disposition(), LifecycleDisposition::ValueRefusal);
    assert!(refusal.into_unconsumed_authorization().is_some());

    assert_zero_duration_fields_and_no_secret(&captured, nonce_marker);
    assert_eq!(captured.spans.len(), 2);
    assert_eq!(captured.spans[0].name, "lifecycle.windows_service.invoke");
    assert_eq!(captured.spans[0].field("member"), Some("windows_service"));
    assert_eq!(
        captured.spans[0].field("operation"),
        Some("install_service")
    );
    assert_eq!(captured.events.len(), 2);
    assert_eq!(
        captured.events[0].parent_span_id,
        Some(captured.spans[0].id)
    );
    assert_eq!(captured.events[0].field("outcome"), Some("ok"));
    assert_eq!(captured.events[0].field("provisional"), Some("true"));
    assert_eq!(
        captured.events[1].parent_span_id,
        Some(captured.spans[1].id)
    );
    assert_eq!(captured.events[1].field("outcome"), Some("error"));
    assert_eq!(
        captured.events[1].field("disposition"),
        Some("value_refusal")
    );
    assert_eq!(
        captured.events[1].field("refusal_kind"),
        Some("receipt_form_refusal")
    );
    assert!(
        captured.events[1]
            .field("unconsumed_authorization_form")
            .is_some_and(|v| v.contains("presence_confirmed_mutation"))
    );
}

/// Covers: RO-04, RO-05@v2, SI-06@v2, BRANCH-INVOKE-INSPECT-SERVICE-SUCCESS, BRANCH-INVOKE-INSPECT-FAILURE-OR-DEADLINE
/// Contract: InspectService retries transient ScmDatabaseLocked faults up to max_retry_attempts emitting max_retry_attempts setting events, and fails closed on EventLogUnavailable or ControlDispatchTimedOut naming supervisor_deadline_millis.
/// Arrange: an adapter configured with max_retry_attempts = 2 and a LocalWindowsScmSupervisor seeded with 2 transient inspect failures, then EventLogUnavailable, then PreCustodyDeadlineTimeout.
/// Act: invoke InspectService under telemetry_capture::capture with paused Tokio time.
/// Assert: first call succeeds after 2 retry events naming max_retry_attempts; second returns EventLogUnavailable; third returns ControlDispatchTimedOut naming supervisor_deadline_millis.
#[test]
fn inspect_service_retries_bounded_and_emits_retry_setting_events() {
    // Arrange
    let settings =
        build_windows_service_lifecycle_settings(WindowsServiceLifecycleSettingsOverrides {
            max_retry_attempts: Some(2),
            retry_base_backoff_millis: Some(Some(50)),
            retry_max_backoff_millis: Some(Some(100)),
            ..Default::default()
        });
    let supervisor = Arc::new(LocalWindowsScmSupervisor::new(settings.clone()));
    supervisor.set_transient_inspect_failures(2);
    let sup_trait: Arc<dyn super::scm_backend::WindowsScmSupervisor> = supervisor.clone();
    let adapter = WindowsServiceLifecycleAdapter::try_new_with_supervisor(
        build_windows_service_lifecycle_adapter_deps(Default::default()),
        build_windows_service_lifecycle_adapter_params(
            WindowsServiceLifecycleAdapterParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            },
        ),
        sup_trait,
        1,
    )
    .unwrap_or_else(|e| panic!("valid adapter: {e}"));

    let plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec: LifecycleStageEffectSpec::Inspection {
            operation: LifecycleInspectionOperation::InspectService,
        },
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    });
    let make_payload = |tag: u8| LifecyclePayload {
        idempotency_key: make_key(tag),
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command: make_service_command(
                LifecycleOperationKind::InspectService,
                make_unit("retry-svc"),
                make_principal(0x31_u8),
            ),
            authorization: None,
        }),
    };

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET.to_owned()],
        max_records: 32,
    });
    let (ok_after_retries, event_log_err, timeout_err) = block_on_rt(true, async {
        let ok_after_retries = adapter
            .invoke(
                LifecyclePortParams { plan_params: plan },
                make_payload(0x31),
            )
            .await;
        supervisor.set_event_log_unavailable(true);
        let event_log_err = adapter
            .invoke(
                LifecyclePortParams { plan_params: plan },
                make_payload(0x32),
            )
            .await
            .expect_err("EventLogUnavailable must fail");
        supervisor.set_event_log_unavailable(false);
        supervisor.set_fault_mode(LocalScmFaultMode::PreCustodyDeadlineTimeout, None, false);
        let timeout_err = adapter
            .invoke(
                LifecyclePortParams { plan_params: plan },
                make_payload(0x33),
            )
            .await
            .expect_err("PreCustodyDeadlineTimeout must fail");
        (ok_after_retries, event_log_err, timeout_err)
    });
    let captured = guard.finish();

    // Assert
    assert!(ok_after_retries.is_ok());
    let event_log_member = event_log_err
        .downcast_member_source::<WindowsServiceLifecycleError>()
        .expect("downcast WindowsServiceLifecycleError");
    assert_eq!(
        event_log_member.supervisor_failure_kind(),
        Some(WindowsServiceSupervisorFailureKind::EventLogUnavailable)
    );
    let timeout_member = timeout_err
        .downcast_member_source::<WindowsServiceLifecycleError>()
        .expect("downcast WindowsServiceLifecycleError");
    assert_eq!(
        timeout_member.supervisor_failure_kind(),
        Some(WindowsServiceSupervisorFailureKind::ControlDispatchTimedOut)
    );

    let retry_events: Vec<_> = captured
        .events
        .iter()
        .filter(|e| {
            e.field("setting") == Some(WindowsServiceSettingsField::MaxRetryAttempts.name())
        })
        .collect();
    assert_eq!(retry_events.len(), 2);
    assert!(captured.events.iter().any(|e| {
        e.field("setting") == Some(WindowsServiceSettingsField::SupervisorDeadlineMillis.name())
    }));
    assert_zero_duration_fields_and_no_secret(&captured, "NEVER_SEEN");
}

/// Covers: IC-03@v2, SI-06@v2, RO-05@v2, BRANCH-INVOKE-INSPECT-FAILURE-OR-DEADLINE, BRANCH-INVOKE-POST-CUSTODY-AMBIGUOUS-OR-SETTLED-FAILURE
/// Contract: InspectLock preserves inner FilesystemError via Error::source inside WindowsServiceLifecycleError, and StopService shutdown-grace timeout emits scm_shutdown_grace_millis with AmbiguousInFlightFailure and zero unconsumed authorization.
/// Arrange: one adapter with a failing FilesystemPortSubstitute for InspectLock, and one adapter with StopShutdownGraceTimeout for StopService.
/// Act: invoke InspectLock on the first adapter and StopService under telemetry_capture::capture on the second adapter.
/// Assert: InspectLock error downcasts to WindowsServiceLifecycleError whose Error::source downcasts to FilesystemError; StopService returns AmbiguousInFlightFailure with scm_shutdown_grace_millis event.
#[test]
fn inspect_lock_preserves_inner_filesystem_error_and_stop_grace_timeout_emits_setting() {
    // Arrange
    let base_deps = build_windows_service_lifecycle_adapter_deps(Default::default());
    let failing_fs = Arc::new(build_filesystem_port_substitute(
        FilesystemPortSubstituteConstructorParamsOverrides {
            declaration: Some(base_deps.filesystem_declaration.clone()),
            initial_state: Some(FilesystemSubstituteState::DeadlineElapsedBeforeEffect),
            ..Default::default()
        },
    ));
    let fs_fail_adapter = build_windows_service_lifecycle_adapter(
        WindowsServiceLifecycleAdapterDepsOverrides {
            filesystem_declaration: Some(base_deps.filesystem_declaration),
            filesystem_port: Some(failing_fs),
            ..Default::default()
        },
        Default::default(),
    );
    let inspect_lock_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec: LifecycleStageEffectSpec::Inspection {
            operation: LifecycleInspectionOperation::InspectLock,
        },
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    });
    let lock_cmd_view = LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
        operation: LifecycleOperationKind::InspectLock,
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        owner_principal: make_principal(0x41_u8),
        service_unit_id: make_unit("lock-fail"),
        fencing_token: FencingToken::initial(),
        lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
    });
    let lock_cmd = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: lock_cmd_view.form_descriptor(),
        view: lock_cmd_view,
    })
    .unwrap_or_else(|e| panic!("valid lock cmd: {e}"));
    let settings = build_windows_service_lifecycle_settings(Default::default());
    let supervisor = Arc::new(LocalWindowsScmSupervisor::new(settings.clone()));
    supervisor.set_fault_mode(LocalScmFaultMode::StopShutdownGraceTimeout, None, false);
    let stop_sup: Arc<dyn super::scm_backend::WindowsScmSupervisor> = supervisor.clone();
    let stop_adapter = WindowsServiceLifecycleAdapter::try_new_with_supervisor(
        build_windows_service_lifecycle_adapter_deps(Default::default()),
        build_windows_service_lifecycle_adapter_params(
            WindowsServiceLifecycleAdapterParamsOverrides {
                settings: Some(settings),
                ..Default::default()
            },
        ),
        stop_sup,
        1,
    )
    .unwrap_or_else(|e| panic!("valid stop adapter: {e}"));
    let stop_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec: LifecycleStageEffectSpec::CompensableMutation {
            operation: LifecyclePrimaryMutationOperation::StopService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        },
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    });

    // Act
    let lock_err = block_on_rt(false, async {
        fs_fail_adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: inspect_lock_plan,
                },
                LifecyclePayload {
                    idempotency_key: make_key(0x41),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: lock_cmd,
                        authorization: None,
                    }),
                },
            )
            .await
    })
    .expect_err("failing filesystem port must fail InspectLock");
    let guard = arm(ArmCaptureParams {
        targets: vec![WINDOWS_SERVICE_LIFECYCLE_TRACING_TARGET.to_owned()],
        max_records: 16,
    });
    let stop_err = block_on_rt(false, async {
        stop_adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: stop_plan,
                },
                LifecyclePayload {
                    idempotency_key: make_key(0x51),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_service_command(
                            LifecycleOperationKind::StopService,
                            make_unit("stop-grace"),
                            make_principal(0x51_u8),
                        ),
                        authorization: None,
                    }),
                },
            )
            .await
    })
    .expect_err("StopShutdownGraceTimeout must fail");
    let captured = guard.finish();

    // Assert
    let ws_err = lock_err
        .downcast_member_source::<WindowsServiceLifecycleError>()
        .expect("downcast WindowsServiceLifecycleError");
    assert!(ws_err.filesystem_error().is_some());
    assert!(
        ws_err
            .source()
            .and_then(|s| s.downcast_ref::<FilesystemError>())
            .is_some()
    );
    assert_eq!(
        stop_err.disposition(),
        LifecycleDisposition::AmbiguousInFlightFailure
    );
    assert!(!stop_err.has_unconsumed_authorization());
    assert!(captured.events.iter().any(|e| {
        e.field("setting") == Some(WindowsServiceSettingsField::ShutdownGraceMillis.name())
    }));
}
