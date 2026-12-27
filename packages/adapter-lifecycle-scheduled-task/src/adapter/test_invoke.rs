//! Focused unit and `telemetry-capture` tests for `InspectLock`/`InspectService` retries, deadline expiry, inner filesystem/idempotency-store child spans, and inner `FilesystemError` source preservation in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use filesystem_port::error::FilesystemError;
use filesystem_port::port_substitute::FilesystemSubstituteState;
use lifecycle_port::declaration::{
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
    LifecycleFamilyInput, LifecycleHostPlatform, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleLockCommandView, LifecycleLockScope,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
    LifecycleRestartPolicy, LifecycleServiceCommandView, LifecycleStageAuthorizationSpec,
    LifecycleStageEffectSpec, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams,
    LifecycleUnitName, LifecycleUnitNameConstructorParams, MIN_LIFECYCLE_DEADLINE_MILLIS,
    MIN_LIFECYCLE_LEASE_TTL_MILLIS,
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
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::error::{ScheduledTaskLifecycleError, ScheduledTaskSupervisorFailureKind};
use crate::settings::{ScheduledTaskSettingsDocumentOverrides, ScheduledTaskSettingsField};

use super::interface::SCHEDULED_TASK_TRACING_TARGET;
use super::mock::build_fixture_adapter_for_test;

fn run_paused_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("paused current-thread tokio runtime builds")
        .block_on(future)
}

fn make_principal(fill: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("principal is valid")
}

fn make_unit(name: &str) -> LifecycleUnitName {
    LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: name.to_owned(),
    })
    .expect("unit name is valid")
}

fn make_key(tag: u8) -> ExecutionStageIdempotencyKey {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag.wrapping_add(3); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
    })
    .expect("idempotency key is valid")
}

fn make_service_inspect_command(
    principal: PrincipalId,
    unit: LifecycleUnitName,
) -> LifecycleCommandProduct {
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("suite id is valid");
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("merkle root is valid");
    let binary_commitment = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::PlaintextPublic { root },
    })
    .expect("merkle root product is valid");
    let view = LifecycleCommandView::DaemonService(LifecycleServiceCommandView {
        operation: LifecycleOperationKind::InspectService,
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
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
    .expect("service inspect command is valid")
}

fn make_inspect_service_plan() -> LifecycleStagePlanParams {
    LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
        effect_spec: LifecycleStageEffectSpec::Inspection {
            operation: LifecycleInspectionOperation::InspectService,
        },
        host_platform: LifecycleHostPlatform::Windows,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::FieldFrame,
    })
}

/// Covers: SI-06@v2, IC-03@v2, RO-04, RO-05@v2, XA-04, BRANCH-INVOKE-INSPECT-SERVICE-SUCCESS, BRANCH-INVOKE-INSPECT-FAILURE-OR-DEADLINE-ELAPSED
/// Contract: InspectService retries transient supervisor faults up to max_retry_attempts emitting governing retry setting events, fails with SupervisorUnavailable when retries are exhausted, and fails with SupervisorDeadlineElapsed when the deadline expires, with zero measured duration fields.
/// Arrange: fixture adapter configured with max_retry_attempts = 2, initial_retry_backoff_millis = 50, max_retry_backoff_millis = 100, and supervisor_deadline_millis = 500.
/// Act: run InspectService under (1) 2 transient faults (succeeds on attempt 3), (2) 3 transient faults (exhausts retries), and (3) stalled inspect (expires deadline) on a paused tokio clock while telemetry_capture::capture::arm is active.
/// Assert: (1) succeeds with 2 retry events + outcome="ok", (2) returns PreEffectFailure(SupervisorUnavailable) with retry ceiling event naming "max_retry_attempts", (3) returns PreEffectFailure(SupervisorDeadlineElapsed) with deadline event naming "supervisor_deadline_millis", and zero events carry duration fields.
#[test]
fn inspect_service_retries_exhaustion_and_deadline_emit_governing_setting_events() {
    run_paused_async(async {
        // Arrange
        let (adapter, host) = build_fixture_adapter_for_test(
            ScheduledTaskSettingsDocumentOverrides {
                supervisor_deadline_millis: Some(500),
                max_retry_attempts: Some(2),
                initial_retry_backoff_millis: Some(50),
                max_retry_backoff_millis: Some(100),
                ..Default::default()
            },
            FilesystemSubstituteState::Healthy,
        );
        let plan = make_inspect_service_plan();
        let principal = make_principal(0x71);
        let unit = make_unit("chaintorrent.retry.svc");
        let guard = arm(ArmCaptureParams {
            targets: vec![SCHEDULED_TASK_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        // 1: 2 transient faults -> succeeds on retry
        host.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .transient_inspect_failures_remaining = 2;
        let ok_res = adapter
            .invoke(
                LifecyclePortParams { plan_params: plan },
                LifecyclePayload {
                    idempotency_key: make_key(1),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_service_inspect_command(principal.clone(), unit.clone()),
                        authorization: None,
                    }),
                },
            )
            .await;

        // Act 2: 3 transient faults -> retry ceiling reached
        host.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .transient_inspect_failures_remaining = 3;
        let exhausted_err = adapter
            .invoke(
                LifecyclePortParams { plan_params: plan },
                LifecyclePayload {
                    idempotency_key: make_key(2),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_service_inspect_command(principal.clone(), unit.clone()),
                        authorization: None,
                    }),
                },
            )
            .await
            .expect_err("3 transient faults must exhaust max_retry_attempts=2");

        // Act 3: stalled inspect -> deadline elapsed
        host.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stall_inspect_for_deadline = true;
        let deadline_err = adapter
            .invoke(
                LifecyclePortParams { plan_params: plan },
                LifecyclePayload {
                    idempotency_key: make_key(3),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_service_inspect_command(principal, unit),
                        authorization: None,
                    }),
                },
            )
            .await
            .expect_err("stalled inspect must expire supervisor_deadline_millis");

        let captured = guard.finish();

        // Assert
        assert!(ok_res.is_ok());
        assert_eq!(
            exhausted_err.disposition(),
            LifecycleDisposition::PreEffectFailure
        );
        assert_eq!(
            exhausted_err
                .downcast_member_source::<ScheduledTaskLifecycleError>()
                .and_then(ScheduledTaskLifecycleError::supervisor_failure_kind),
            Some(ScheduledTaskSupervisorFailureKind::SupervisorUnavailable)
        );
        assert_eq!(
            deadline_err.disposition(),
            LifecycleDisposition::PreEffectFailure
        );
        assert_eq!(
            deadline_err
                .downcast_member_source::<ScheduledTaskLifecycleError>()
                .and_then(ScheduledTaskLifecycleError::supervisor_failure_kind),
            Some(ScheduledTaskSupervisorFailureKind::SupervisorDeadlineElapsed)
        );

        let retry_events: Vec<_> = captured
            .events
            .iter()
            .filter(|e| e.field("event_kind") == Some("supervisor_transient_retry"))
            .collect();
        assert_eq!(retry_events.len(), 4);
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok"))
        );
        assert!(captured.events.iter().any(|e| {
            e.field("event_kind") == Some("supervisor_retry_ceiling_reached")
                && e.field("governing_setting")
                    == Some(ScheduledTaskSettingsField::MaxRetryAttempts.name())
        }));
        assert!(captured.events.iter().any(|e| {
            e.field("event_kind") == Some("supervisor_deadline_elapsed")
                && e.field("governing_setting")
                    == Some(ScheduledTaskSettingsField::SupervisorDeadlineMillis.name())
        }));
        for event in &captured.events {
            assert!(event.field("duration_millis").is_none());
            assert!(event.field("duration_micros").is_none());
        }
    });
}

/// Covers: IC-03@v2, RO-04, RO-05@v2, XA-04, BRANCH-INVOKE-INSPECT-FAILURE-OR-DEADLINE-ELAPSED, BRANCH-INVOKE-LOCK-MUTATION-SETTLED
/// Contract: InspectLock preserves inner FilesystemError unchanged in Error::source on PreCustodyFilesystem failures, and AcquireLock emits child spans for both inner "filesystem" and "idempotency_store" port families.
/// Arrange: one fixture adapter over PreEffectIoUnavailable FilesystemPortSubstitute and one healthy fixture adapter.
/// Act: invoke InspectLock on the unavailable filesystem adapter and AcquireLock on the healthy adapter while telemetry_capture::capture::arm is active.
/// Assert: InspectLock returns PreEffectFailure whose ScheduledTaskLifecycleError::source() downcasts to FilesystemError, and AcquireLock records outer invoke span plus child "filesystem" and "idempotency_store" spans with outcome="ok".
#[test]
fn inspect_lock_preserves_filesystem_error_and_acquire_lock_emits_inner_child_spans() {
    run_paused_async(async {
        // Arrange
        let (failing_fs_adapter, _) = build_fixture_adapter_for_test(
            ScheduledTaskSettingsDocumentOverrides::default(),
            FilesystemSubstituteState::PreEffectIoUnavailable,
        );
        let (healthy_adapter, _) = build_fixture_adapter_for_test(
            ScheduledTaskSettingsDocumentOverrides::default(),
            FilesystemSubstituteState::Healthy,
        );
        let principal = make_principal(0x88);
        let unit = make_unit("chaintorrent.lock.span");
        let inspect_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectLock,
            },
            host_platform: LifecycleHostPlatform::Windows,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });
        let acquire_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::ResumableMutation {
                operation: LifecyclePrimaryMutationOperation::AcquireLock,
                authorization: LifecycleStageAuthorizationSpec::Absent,
                crash_repetition_admitted: true,
            },
            host_platform: LifecycleHostPlatform::Windows,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });
        let make_lock_cmd = |op| {
            let view = LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
                operation: op,
                host_platform: LifecycleHostPlatform::Windows,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                owner_principal: principal.clone(),
                service_unit_id: unit.clone(),
                fencing_token: FencingToken::initial(),
                lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
            });
            LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
                form_descriptor: view.form_descriptor(),
                view,
            })
            .expect("lock command is valid")
        };

        let guard = arm(ArmCaptureParams {
            targets: vec![SCHEDULED_TASK_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let fs_err = failing_fs_adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: inspect_plan,
                },
                LifecyclePayload {
                    idempotency_key: make_key(10),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_lock_cmd(LifecycleOperationKind::InspectLock),
                        authorization: None,
                    }),
                },
            )
            .await
            .expect_err("unavailable filesystem must fail InspectLock");

        let ok_lock = healthy_adapter
            .invoke(
                LifecyclePortParams {
                    plan_params: acquire_plan,
                },
                LifecyclePayload {
                    idempotency_key: make_key(11),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_lock_cmd(LifecycleOperationKind::AcquireLock),
                        authorization: None,
                    }),
                },
            )
            .await;

        let captured = guard.finish();

        // Assert
        assert_eq!(fs_err.disposition(), LifecycleDisposition::PreEffectFailure);
        let member_err = fs_err
            .downcast_member_source::<ScheduledTaskLifecycleError>()
            .expect("member source is ScheduledTaskLifecycleError");
        assert!(member_err.filesystem_error().is_some());
        assert!(
            member_err
                .source()
                .and_then(|s| s.downcast_ref::<FilesystemError>())
                .is_some()
        );
        assert!(ok_lock.is_ok());

        assert!(captured.spans.iter().any(|s| {
            s.name == "scheduled_task_lifecycle_invoke"
                && s.field("member") == Some("scheduled_task")
        }));
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.field("inner_port_family") == Some("filesystem"))
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.field("inner_port_family") == Some("idempotency_store"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok"))
        );
    });
}
