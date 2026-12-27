//! Unit tests for `ILifecyclePort::invoke` branches, bounded retries, elapsed deadlines, unit hardening, and `telemetry_capture::capture::arm` spans/events (zero measured durations).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
    ExecutionStageIdempotencyKeyConstructorParams, FencingToken, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind, LifecycleAuthorizationView,
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
    LifecycleFamilyInput, LifecycleHostPlatform, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleLockScope, LifecycleOperationKind,
    LifecycleOutcomeProductReceiptParams, LifecycleOutcomeView, LifecyclePrimaryMutationOperation,
    LifecyclePrivilegeScope, LifecycleRestartPolicy, LifecycleServiceCommandView,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState, LifecycleSlotRelation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec, LifecycleStagePlanParams,
    LifecycleStagePlanVerifiedParams, LifecycleUnitName, LifecycleUnitNameConstructorParams,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::{LifecycleDisposition, LifecycleReceiptSlot, LifecycleRefusalDetail};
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

use crate::error::{
    SystemdLifecycleCauseKind, SystemdLifecycleError, SystemdSupervisorFailureKind,
};
use crate::settings::{SystemdLifecycleSettingsOverrides, build_systemd_lifecycle_settings};

fn block_on_test<F: std::future::Future>(start_paused: bool, future: F) -> F::Output {
    let mut builder = tokio::runtime::Builder::new_current_thread();
    builder.enable_time();
    if start_paused {
        builder.start_paused(true);
    }
    builder
        .build()
        .expect("current-thread tokio test runtime")
        .block_on(future)
}

use super::interface::SYSTEMD_ADAPTER_TRACING_TARGET;
use super::supervisor::render_systemd_unit_file;
use super::test_fixture::build_test_adapter_bundle;

fn make_principal(fill: u8) -> PrincipalId {
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid EvmBytes20 principal")
}

fn make_service_cmd(
    operation: LifecycleOperationKind,
    unit_name: &str,
    deadline_millis: u64,
) -> LifecycleCommandProduct {
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid suite id");
    let root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x55_u8; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid merkle root");
    let binary_commitment = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::FieldFrame,
        },
        view: MerkleRootView::PlaintextPublic { root },
    })
    .expect("valid binary commitment");
    let view = LifecycleCommandView::DaemonService(LifecycleServiceCommandView {
        operation,
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        owner_principal: make_principal(0x21),
        service_unit_id: LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
            name: unit_name.to_owned(),
        })
        .expect("valid unit name"),
        compatibility_suite_id: suite_id,
        binary_commitment,
        restart_policy: LifecycleRestartPolicy::OnFailure,
        enable_on_boot: true,
        fencing_token: FencingToken::initial(),
        operation_deadline_millis: deadline_millis,
    });
    LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
        form_descriptor: view.form_descriptor(),
        view,
    })
    .expect("valid service command")
}

fn make_auth(unit_name: &str, nonce: [u8; 32]) -> SingleUseLifecycleAuthorizationProduct {
    let form = LifecycleAuthorizationFormDescriptor {
        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor: form,
            view: LifecycleAuthorizationView {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                owner_principal: make_principal(0x21),
                service_unit_id: LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
                    name: unit_name.to_owned(),
                })
                .expect("valid unit name"),
                confirmation_nonce: nonce,
                minimum_fencing_token: FencingToken::initial(),
                issued_at_unix_millis: 1_700_000_000_000,
            },
        },
    )
    .expect("valid authorization")
}

fn make_key(scope: ExecutionIdempotencyScopeKind, tag: u8) -> ExecutionStageIdempotencyKey {
    ExecutionStageIdempotencyKey::try_new(ExecutionStageIdempotencyKeyConstructorParams {
        scope_kind: scope,
        correlation_id: [tag; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [tag; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    })
    .expect("valid key")
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-INVOKE-SERVICE-MUTATION-AND-SAGA-SETTLED
/// Contract: render_systemd_unit_file enforces PrivateTmp=yes, NoNewPrivileges=yes, direct ExecStart without shell wrapping, Restart mapping, and TimeoutStopSec clamping.
/// Arrange: settings with systemctl_shutdown_grace_millis=5_000 and unit name "daemon.v1".
/// Act: render unit file with deadline 10_000 (clamped) and deadline 2_000 (unclamped).
/// Assert: rendered unit contains PrivateTmp=yes, NoNewPrivileges=yes, direct ExecStart=, Restart=on-failure, zero sh -c, and exact clamped flag.
#[test]
fn rendered_systemd_unit_enforces_hardening_and_shutdown_grace_clamping() {
    // Arrange
    let settings = build_systemd_lifecycle_settings(Default::default());
    let unit = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
        name: "daemon.v1".to_owned(),
    })
    .expect("valid unit name");

    // Act
    let (clamped_bytes, was_clamped) =
        render_systemd_unit_file(&settings, &unit, LifecycleRestartPolicy::OnFailure, 10_000);
    let clamped_text = String::from_utf8(clamped_bytes.to_vec()).expect("utf8");
    let (unclamped_bytes, not_clamped) =
        render_systemd_unit_file(&settings, &unit, LifecycleRestartPolicy::Always, 2_000);
    let unclamped_text = String::from_utf8(unclamped_bytes.to_vec()).expect("utf8");

    // Assert
    assert!(was_clamped);
    assert!(clamped_text.contains("PrivateTmp=yes"));
    assert!(clamped_text.contains("NoNewPrivileges=yes"));
    assert!(clamped_text.contains("ExecStart=/usr/bin/chaintorrent-daemon"));
    assert!(!clamped_text.contains("/bin/sh"));
    assert!(clamped_text.contains("Restart=on-failure"));
    assert!(clamped_text.contains("TimeoutStopSec=5000ms"));
    assert!(!not_clamped);
    assert!(unclamped_text.contains("Restart=always"));
    assert!(unclamped_text.contains("TimeoutStopSec=2000ms"));
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-ACCEPTANCE-REFUSAL, BRANCH-INVOKE-EXECUTION-SCOPE-OR-INSPECTION-RESUME-REFUSAL
/// Contract: ILifecyclePort::invoke refuses wrong-platform plans and wrong execution scopes pre-custody, recovers single-use authorization by move, and emits secret-free spans/events with zero duration fields.
/// Arrange: UserPersistent-only adapter, MacOs plan (acceptance refusal), SagaFinalizer key on InstallService (scope refusal), and recognizable nonce bytes.
/// Act: arm telemetry_capture::capture::arm and invoke both refused calls.
/// Assert: both return ValueRefusal with unconsumed authorization intact, telemetry records systemd_lifecycle_invoke spans and err events without nonce bytes or duration fields.
#[test]
fn invoke_refuses_acceptance_and_scope_violations_with_single_use_recovery_and_telemetry() {
    block_on_test(false, async {
        // Arrange
        let settings = build_systemd_lifecycle_settings(Default::default());
        let bundle = build_test_adapter_bundle(settings, 1_700_000_000_000);
        let nonce = *b"SECRET_NONCE_MARKER_DO_NOT_LEAK!";

        let macos_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: false,
            },
            host_platform: LifecycleHostPlatform::MacOs,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });
        let linux_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: false,
            },
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });

        let guard = arm(ArmCaptureParams {
            targets: vec![SYSTEMD_ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let err_accept = bundle
            .primary
            .invoke(
                LifecyclePortParams {
                    plan_params: macos_plan,
                },
                LifecyclePayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x11),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_service_cmd(
                            LifecycleOperationKind::InstallService,
                            "unit.accept",
                            5_000,
                        ),
                        authorization: Some(make_auth("unit.accept", nonce)),
                    }),
                },
            )
            .await
            .expect_err("MacOs plan must be refused");
        let err_scope = bundle
            .primary
            .invoke(
                LifecyclePortParams {
                    plan_params: linux_plan,
                },
                LifecyclePayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::SagaFinalizer, 0x12),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_service_cmd(
                            LifecycleOperationKind::InstallService,
                            "unit.scope",
                            5_000,
                        ),
                        authorization: Some(make_auth("unit.scope", nonce)),
                    }),
                },
            )
            .await
            .expect_err("SagaFinalizer scope on InstallService must be refused");
        let captured = guard.finish();

        // Assert
        assert_eq!(err_accept.disposition(), LifecycleDisposition::ValueRefusal);
        assert_eq!(
            err_accept.refusal_detail(),
            Some(&LifecycleRefusalDetail::ReceiptFormRefusal {
                expected_slot: LifecycleReceiptSlot::Command,
            })
        );
        assert!(err_accept.into_unconsumed_authorization().is_some());
        assert_eq!(err_scope.disposition(), LifecycleDisposition::ValueRefusal);
        let member_err = err_scope
            .downcast_member_source::<SystemdLifecycleError>()
            .expect("must downcast to SystemdLifecycleError");
        assert_eq!(
            member_err.cause_kind(),
            SystemdLifecycleCauseKind::Declaration
        );
        assert!(err_scope.into_unconsumed_authorization().is_some());
        assert_eq!(captured.spans.len(), 2);
        assert!(
            captured
                .spans
                .iter()
                .all(|s| s.name == "systemd_lifecycle_invoke"
                    && s.field("member") == Some("systemd"))
        );
        assert_eq!(captured.events.len(), 2);
        for event in &captured.events {
            assert_eq!(event.field("outcome"), Some("err"));
            for (k, v) in &event.fields {
                assert!(!k.contains("duration") && !k.contains("elapsed"));
                assert!(!v.contains("SECRET_NONCE_MARKER"));
            }
        }
    });
}

/// Covers: SI-06@v2, IC-03@v2, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-INSPECT-LOCK-OR-SERVICE-SUCCESS, BRANCH-INVOKE-INSPECT-FAILURE-OR-DEADLINE
/// Contract: InspectService retries transient SupervisorUnavailable within max_retry_attempts emitting setting="max_retry_attempts", and surfaces OperationTimedOut emitting setting="supervisor_deadline_millis" when deadline elapses.
/// Arrange: paused tokio virtual time, adapter with max_retry_attempts=2, retry_base_backoff_millis=50, retry_max_backoff_millis=200, supervisor_deadline_millis=500.
/// Act: run InspectService with 1 transient failure (succeeds on retry), then with 2_000ms simulated delay (times out across retries).
/// Assert: first call succeeds with NotInstalled/Stopped and emits max_retry_attempts event; second call returns PreEffectFailure OperationTimedOut and emits supervisor_deadline_millis event with zero duration fields.
#[test]
fn inspect_service_retries_transient_failure_and_handles_deadline_timeout_with_virtual_time() {
    block_on_test(true, async {
        // Arrange
        let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
            allowed_privilege_scopes: Some(BTreeSet::from([
                LifecyclePrivilegeScope::UserPersistent,
            ])),
            allowed_lock_scopes: Some(BTreeSet::from([
                LifecycleLockScope::UserPrincipalSingleInstance,
            ])),
            supervisor_deadline_millis: Some(500),
            systemctl_shutdown_grace_millis: Some(500),
            max_retry_attempts: Some(2),
            retry_base_backoff_millis: Some(Some(50)),
            retry_max_backoff_millis: Some(Some(200)),
            ..Default::default()
        });
        let bundle = build_test_adapter_bundle(settings, 1_700_000_000_000);
        let inspect_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectService,
            },
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });

        {
            let mut st = bundle.supervisor_state.lock().expect("lock state");
            st.inspect_transient_failures_remaining = 1;
        }

        let guard = arm(ArmCaptureParams {
            targets: vec![SYSTEMD_ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 64,
        });

        // Act
        let ok_out = bundle
            .primary
            .invoke(
                LifecyclePortParams {
                    plan_params: inspect_plan,
                },
                LifecyclePayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x21),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_service_cmd(
                            LifecycleOperationKind::InspectService,
                            "unit.retry",
                            500,
                        ),
                        authorization: None,
                    }),
                },
            )
            .await
            .expect("inspect should succeed after 1 bounded retry");

        {
            let mut st = bundle.supervisor_state.lock().expect("lock state");
            st.inspect_delay_millis = 2_000;
        }

        let timeout_err = bundle
            .primary
            .invoke(
                LifecyclePortParams {
                    plan_params: inspect_plan,
                },
                LifecyclePayload {
                    idempotency_key: make_key(ExecutionIdempotencyScopeKind::StageExecution, 0x22),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_service_cmd(
                            LifecycleOperationKind::InspectService,
                            "unit.timeout",
                            500,
                        ),
                        authorization: None,
                    }),
                },
            )
            .await
            .expect_err("delayed inspect must time out");

        let captured = guard.finish();

        // Assert
        let decoded = ok_out
            .outcome
            .decode_receipt(LifecycleOutcomeProductReceiptParams {
                accepted_form: inspect_plan.computed_outcome_form(),
            })
            .expect("valid outcome receipt");
        assert!(matches!(
            decoded,
            LifecycleOutcomeView::ServiceOutcome(ref v)
                if v.registration_state == LifecycleServiceRegistrationState::NotInstalled
                    && v.runtime_state == LifecycleServiceRuntimeState::Stopped
        ));
        assert_eq!(
            timeout_err.disposition(),
            LifecycleDisposition::PreEffectFailure
        );
        let sys_err = timeout_err
            .downcast_member_source::<SystemdLifecycleError>()
            .expect("must downcast to SystemdLifecycleError");
        assert_eq!(
            sys_err.supervisor_failure().map(|f| f.kind()),
            Some(SystemdSupervisorFailureKind::OperationTimedOut)
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("setting") == Some("max_retry_attempts"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("setting") == Some("supervisor_deadline_millis"))
        );
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "systemd_lifecycle_filesystem_call")
        );
        for event in &captured.events {
            for k in event.fields.keys() {
                assert!(!k.contains("duration") && !k.contains("elapsed"));
            }
        }
    });
}
