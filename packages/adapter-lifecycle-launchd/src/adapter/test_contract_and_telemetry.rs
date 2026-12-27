//! Full `run_lifecycle_port_contract` verification, pre-custody refusal tests, service-control commit tests, and `telemetry_capture` instrumentation tests for [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, MIN_ISSUED_AT_UNIX_MILLIS, build_execution_stage_idempotency_key,
};
use lifecycle_port::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind, LifecycleAuthorizationView,
    LifecycleCommandProduct, LifecycleCommandProductConstructorParams, LifecycleCommandView,
    LifecycleFamilyInput, LifecycleHostPlatform, LifecycleIdentifier, LifecycleInspectionOperation,
    LifecycleInvocationEnvelope, LifecycleLockCommandView, LifecycleLockScope,
    LifecycleOperationKind, LifecycleOutcomeProductReceiptParams, LifecycleOutcomeView,
    LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope, LifecycleRestartPolicy,
    LifecycleServiceCommandView, LifecycleServiceRuntimeState, LifecycleSlotRelation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec, LifecycleStagePlanParams,
    LifecycleStagePlanVerifiedParams, LifecycleUnitName, LifecycleUnitNameConstructorParams,
    MIN_LIFECYCLE_DEADLINE_MILLIS, MIN_LIFECYCLE_LEASE_TTL_MILLIS,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
};
use lifecycle_port::error::LifecycleDisposition;
use lifecycle_port::port::{LifecyclePayload, LifecyclePortParams};
use lifecycle_port::port_substitute::{
    ILifecyclePortContractSubjectFactory, LifecyclePortContractDeps,
    LifecyclePortContractParamsOverrides, PrepareLifecycleContractSubjectParams,
    PrepareLifecycleContractSubjectPayload, build_lifecycle_port_contract_params,
    build_lifecycle_port_contract_payload, run_lifecycle_port_contract,
};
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

use crate::error::{LaunchdFailureKind, LaunchdLifecycleError};
use crate::settings::LaunchdDomainTarget;

use super::LAUNCHD_ADAPTER_TRACING_TARGET;
use super::test_fixture::LaunchdAdapterSubjectFactory;

fn block_on_test<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio current_thread runtime")
        .block_on(fut)
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, XA-04, BRANCH-INVOKE-INSPECT-LOCK, BRANCH-INVOKE-INSPECT-SERVICE, BRANCH-INVOKE-STORE-REPLAY-OR-PRE-CUSTODY-REFUSAL, BRANCH-INVOKE-LOCK-MUTATION-COMMIT, BRANCH-INVOKE-INSTALL-FINALIZE-AND-COMPENSATE-SERVICE, BRANCH-INVOKE-POST-CUSTODY-SUPERVISOR-OR-STORE-FAILURE
/// Contract: LaunchdLifecycleAdapter satisfies run_lifecycle_port_contract across producer/consumer conformance, lock contention & TTL expiry, Compensable install/finalize/compensate, replay/mismatch/live-lease, pre-custody & strict-prerequisite single-use recovery, and all five reconcile_lifecycle paths.
/// Arrange: deterministic LaunchdAdapterSubjectFactory over FilesystemPortSubstitute and IdempotencyStorePortSubstitute.
/// Act: run run_lifecycle_port_contract with require_fault_injection = true and cases_per_form = 1.
/// Assert: resolves to Ok(report) with LifecycleIdentifier::Launchd, verified_check_count >= 9, and verified_case_count > 0.
#[test]
fn launchd_adapter_passes_full_lifecycle_port_contract_suite() {
    block_on_test(async {
        // Arrange
        let factory = Arc::new(LaunchdAdapterSubjectFactory {
            domain_target: LaunchdDomainTarget::SystemDaemonAndUserAgent,
        });
        let deps = LifecyclePortContractDeps {
            subject_factory: factory,
        };
        let params = build_lifecycle_port_contract_params(LifecyclePortContractParamsOverrides {
            cases_per_form: Some(1),
            require_fault_injection: Some(true),
            ..Default::default()
        });
        let payload = build_lifecycle_port_contract_payload(Default::default());

        // Act
        let report = run_lifecycle_port_contract(&deps, params, payload)
            .await
            .expect("launchd adapter must pass full lifecycle port contract suite");

        // Assert
        assert_eq!(report.member, LifecycleIdentifier::Launchd);
        assert!(report.verified_check_count >= 9);
        assert!(report.verified_case_count > 0);
    });
}

/// Covers: SI-06@v2, IC-03@v2, XA-03@v2, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-PRE-DECODE-ACCEPTANCE-REFUSED, BRANCH-INVOKE-EXECUTION-SCOPE-OR-INSPECTION-RESUME-REFUSED, BRANCH-INVOKE-RECEIPT-DECODE-OR-RELATION-REFUSED, BRANCH-INVOKE-SERVICE-CONTROL-COMMIT
/// Contract: LaunchdLifecycleAdapter refuses unaccepted forms, out-of-scope keys, inspection ResumeByKey, and cross-slot relation mismatches without consuming authorization, executes service control commits, and emits secret-free duration-free tracing spans and events on LAUNCHD_ADAPTER_TRACING_TARGET.
/// Arrange: prepared harness subject, telemetry capture armed on LAUNCHD_ADAPTER_TRACING_TARGET, and distinct secret/nonce markers.
/// Act: exercise pre-decode refusal, inspection ResumeByKey refusal, relation mismatch refusal, and Enable/Start/Restart/Stop/Remove service commits.
/// Assert: refusals preserve unconsumed authorization by move, service control commits produce expected states, and captured telemetry contains launchd_invoke spans, ok/err outcome events, zero secret/nonce markers, and zero duration/timer fields.
#[test]
fn launchd_adapter_pre_custody_refusals_and_service_control_and_telemetry() {
    block_on_test(async {
        // Arrange
        let factory = LaunchdAdapterSubjectFactory {
            domain_target: LaunchdDomainTarget::UserAgent,
        };
        let subject = factory
            .prepare_lifecycle_contract_subject(
                PrepareLifecycleContractSubjectParams {
                    initial_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
                },
                PrepareLifecycleContractSubjectPayload {},
            )
            .expect("prepare subject must succeed");
        let port = subject.call_port;

        let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
            }),
        })
        .expect("principal");
        let other_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: [0x29_u8; EVM_PRINCIPAL_ID_BYTES],
            }),
        })
        .expect("other principal");
        let unit = LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams {
            name: "ct.telemetry.svc".to_owned(),
        })
        .expect("unit");
        let suite = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
            form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            view: CompatibilitySuiteIdView {
                bytes: [0x31_u8; BYTES64_IDENTIFIER_BYTES],
            },
        })
        .expect("suite");
        let root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: [0x41_u8; MERKLE_ROOT_BYTE_LENGTH],
        })
        .expect("root");
        let binary_commitment = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            view: MerkleRootView::PlaintextPublic { root },
        })
        .expect("commitment");

        let nonce_marker = *b"NONCE_TELEMETRY_SECRET_012345678";
        let make_auth = |p: PrincipalId| {
            let auth_form = LifecycleAuthorizationFormDescriptor {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            };
            SingleUseLifecycleAuthorizationProduct::try_new(
                SingleUseLifecycleAuthorizationConstructorParams {
                    form_descriptor: auth_form,
                    view: LifecycleAuthorizationView {
                        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                        owner_principal: p,
                        service_unit_id: unit.clone(),
                        confirmation_nonce: nonce_marker,
                        minimum_fencing_token: FencingToken::initial(),
                        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
                    },
                },
            )
            .expect("auth")
        };
        let make_svc_cmd = |op: LifecycleOperationKind| {
            let view = LifecycleCommandView::DaemonService(LifecycleServiceCommandView {
                operation: op,
                host_platform: LifecycleHostPlatform::MacOs,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                owner_principal: principal.clone(),
                service_unit_id: unit.clone(),
                compatibility_suite_id: suite.clone(),
                binary_commitment: binary_commitment.clone(),
                restart_policy: LifecycleRestartPolicy::OnFailure,
                enable_on_boot: true,
                fencing_token: FencingToken::initial(),
                operation_deadline_millis: MIN_LIFECYCLE_DEADLINE_MILLIS,
            });
            LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
                form_descriptor: view.form_descriptor(),
                view,
            })
            .expect("svc cmd")
        };

        let guard = arm(ArmCaptureParams {
            targets: vec![LAUNCHD_ADAPTER_TRACING_TARGET.to_owned()],
            max_records: 512,
        });

        // Act
        // 1. Pre-decode acceptance refusal (Linux platform on MacOs Launchd adapter)
        let linux_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectLock,
            },
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });
        let lock_view = LifecycleCommandView::SingleInstanceLock(LifecycleLockCommandView {
            operation: LifecycleOperationKind::InspectLock,
            host_platform: LifecycleHostPlatform::Linux,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            owner_principal: principal.clone(),
            service_unit_id: unit.clone(),
            fencing_token: FencingToken::initial(),
            lease_ttl_millis: MIN_LIFECYCLE_LEASE_TTL_MILLIS,
        });
        let lock_cmd = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
            form_descriptor: lock_view.form_descriptor(),
            view: lock_view,
        })
        .expect("lock cmd");
        let err_accept = port
            .invoke(
                LifecyclePortParams {
                    plan_params: linux_plan,
                },
                LifecyclePayload {
                    idempotency_key: build_execution_stage_idempotency_key(Default::default()),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: lock_cmd,
                        authorization: None,
                    }),
                },
            )
            .await
            .expect_err("linux plan must be refused");
        assert_eq!(err_accept.disposition(), LifecycleDisposition::ValueRefusal);

        // 2. Inspection ResumeByKey refusal
        let inspect_plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
            effect_spec: LifecycleStageEffectSpec::Inspection {
                operation: LifecycleInspectionOperation::InspectLock,
            },
            host_platform: LifecycleHostPlatform::MacOs,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
            suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            binary_root_codec: MerkleCodecKind::FieldFrame,
        });
        let err_resume_inspect = port
            .invoke(
                LifecyclePortParams {
                    plan_params: inspect_plan,
                },
                LifecyclePayload {
                    idempotency_key: build_execution_stage_idempotency_key(Default::default()),
                    envelope: LifecycleInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .expect_err("ResumeByKey on inspection must be refused");
        assert_eq!(
            err_resume_inspect.disposition(),
            LifecycleDisposition::ValueRefusal
        );
        assert_eq!(
            err_resume_inspect
                .downcast_member_source::<LaunchdLifecycleError>()
                .map(LaunchdLifecycleError::failure_kind),
            Some(LaunchdFailureKind::SupervisorInvocation)
        );

        // 3. Cross-slot authorization principal mismatch -> preserves unconsumed authorization by move
        let start_with_auth_plan =
            LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
                effect_spec: LifecycleStageEffectSpec::CompensableMutation {
                    operation: LifecyclePrimaryMutationOperation::StartService,
                    authorization: LifecycleStageAuthorizationSpec::Required {
                        authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                        slot_relation: Some(
                            LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                        ),
                    },
                    crash_repetition_admitted: true,
                },
                host_platform: LifecycleHostPlatform::MacOs,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                binary_root_codec: MerkleCodecKind::FieldFrame,
            });
        let err_relation = port
            .invoke(
                LifecyclePortParams {
                    plan_params: start_with_auth_plan,
                },
                LifecyclePayload {
                    idempotency_key: build_execution_stage_idempotency_key(
                        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                            correlation_id: Some([0x51_u8; 32]),
                            ..Default::default()
                        },
                    ),
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: make_svc_cmd(LifecycleOperationKind::StartService),
                        authorization: Some(make_auth(other_principal)),
                    }),
                },
            )
            .await
            .expect_err("mismatched authorization principal must be refused");
        assert_eq!(
            err_relation.disposition(),
            LifecycleDisposition::ValueRefusal
        );
        assert!(err_relation.into_unconsumed_authorization().is_some());

        // 4. Service control commits: EnableService, StartService, RestartService, StopService, RemoveService
        let control_ops = [
            (
                LifecyclePrimaryMutationOperation::EnableService,
                LifecycleOperationKind::EnableService,
                0x61_u8,
                LifecycleServiceRuntimeState::Stopped,
            ),
            (
                LifecyclePrimaryMutationOperation::StartService,
                LifecycleOperationKind::StartService,
                0x62_u8,
                LifecycleServiceRuntimeState::Running,
            ),
            (
                LifecyclePrimaryMutationOperation::RestartService,
                LifecycleOperationKind::RestartService,
                0x63_u8,
                LifecycleServiceRuntimeState::Running,
            ),
            (
                LifecyclePrimaryMutationOperation::StopService,
                LifecycleOperationKind::StopService,
                0x64_u8,
                LifecycleServiceRuntimeState::Stopped,
            ),
            (
                LifecyclePrimaryMutationOperation::RemoveService,
                LifecycleOperationKind::RemoveService,
                0x65_u8,
                LifecycleServiceRuntimeState::Stopped,
            ),
        ];
        for (primary_op, op_kind, tag, expected_runtime) in control_ops {
            let plan = LifecycleStagePlanParams::new(LifecycleStagePlanVerifiedParams {
                effect_spec: LifecycleStageEffectSpec::CompensableMutation {
                    operation: primary_op,
                    authorization: LifecycleStageAuthorizationSpec::Absent,
                    crash_repetition_admitted: true,
                },
                host_platform: LifecycleHostPlatform::MacOs,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                binary_root_codec: MerkleCodecKind::FieldFrame,
            });
            let out = port
                .invoke(
                    LifecyclePortParams { plan_params: plan },
                    LifecyclePayload {
                        idempotency_key: build_execution_stage_idempotency_key(
                            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                                scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
                                correlation_id: Some([tag; 32]),
                                ..Default::default()
                            },
                        ),
                        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                            command: make_svc_cmd(op_kind),
                            authorization: None,
                        }),
                    },
                )
                .await
                .expect("service control commit must succeed");
            let decoded = out
                .outcome
                .decode_receipt(LifecycleOutcomeProductReceiptParams {
                    accepted_form: plan.computed_outcome_form(),
                })
                .expect("outcome decode");
            assert!(matches!(
                decoded,
                LifecycleOutcomeView::ServiceOutcome(ref svc)
                    if svc.runtime_state == expected_runtime
            ));
        }

        let captured = guard.finish();

        // Assert
        assert!(captured.spans.iter().any(|s| s.name == "launchd_invoke"));
        assert!(
            captured
                .spans
                .iter()
                .any(|s| s.name == "call_idempotency_store")
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("ok"))
        );
        assert!(
            captured
                .events
                .iter()
                .any(|e| e.field("outcome") == Some("err"))
        );
        for span in &captured.spans {
            for (k, v) in &span.fields {
                assert!(!k.contains("duration") && !k.contains("elapsed"));
                assert!(!v.contains("NONCE_TELEMETRY_SECRET"));
            }
        }
        for event in &captured.events {
            for (k, v) in &event.fields {
                assert!(!k.contains("duration") && !k.contains("elapsed"));
                assert!(!v.contains("NONCE_TELEMETRY_SECRET"));
            }
        }
    });
}
