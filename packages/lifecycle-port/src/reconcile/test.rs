//! Unit tests covering closed-set ordering, identifier spellings, resolution projections, secret-free diagnostics, error recovery, and `test-support` builders/mocks for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, IdempotencyPrimitiveError,
    InputFingerprintConstructorParamsOverrides, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, build_keyed_digest, build_secret_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
};

use crate::acceptance::LifecycleCompositionRefusal;
use crate::declaration::{
    LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleInspectionOperation, LifecycleOperationKind, LifecyclePrimaryMutationOperation,
    LifecycleServiceRuntimeState, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, LifecycleTargetKind,
    build_lifecycle_stage_plan_params, build_lifecycle_unit_name,
};
use crate::error::{
    LifecycleError, LifecycleErrorSpec, LifecycleErrorVerifiedParams,
    LifecyclePreCustodyDisposition, SampleLifecycleMemberError,
};
use crate::port::{ILifecyclePort, LifecycleCallFuture, LifecyclePayload, LifecyclePortParams};

use super::test_harness::poll_ready;
use super::test_port_harness::ScriptedLifecyclePort;
use super::{
    DEFAULT_RECONCILE_SCAN_BATCH_LIMIT, LifecycleFingerprintCheckOverrides,
    LifecycleHostObservationKind, LifecycleInspectTargetOverrides, LifecycleReconcileDepsOverrides,
    LifecycleReconcileError, LifecycleReconcileFn, LifecycleReconcileMember,
    LifecycleReconcileMemberOverrides, LifecycleReconcileParamsOverrides,
    LifecycleReconcilePayloadOverrides, LifecycleReconcileResolutionKind,
    LifecycleReconcileSuccessReturn, LifecycleReconcileSuccessReturnOverrides,
    LifecycleReconcileTarget, LifecycleReconcileTargetOverrides, LifecycleReconcileValidationError,
    LifecycleUnresolvableReason, OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH,
    RECONCILE_INSPECT_CHILD_LABEL_PREFIX, ReconcileEscalationNoticeOverrides,
    ReconciledConflictSettlementOverrides, ReconciledHostObservationOverrides,
    ReconciledPortExecutionOverrides, ReconciledSettledReplayOverrides,
    build_lifecycle_fingerprint_check, build_lifecycle_inspect_target,
    build_lifecycle_reconcile_deps, build_lifecycle_reconcile_member,
    build_lifecycle_reconcile_params, build_lifecycle_reconcile_payload,
    build_lifecycle_reconcile_success_return, build_lifecycle_reconcile_target,
    build_reconcile_escalation_notice, build_reconciled_conflict_settlement,
    build_reconciled_host_observation, build_reconciled_port_execution,
    build_reconciled_settled_replay, mock_reconcile_lifecycle,
};

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL slices on LifecycleHostObservationKind and LifecycleReconcileResolutionKind are strictly ascending under Ord and parameterized records order deterministically by variant then fields.
/// Arrange: reversed ALL slices, representative LifecycleUnresolvableReason variants and same-variant single-field pairs, and two LifecycleReconcileParams differing in lifecycle_member.
/// Act: collect reversed sets into BTreeSet and compare parameterized records under Ord.
/// Assert: BTreeSet iteration equals ALL verbatim and parameterized records sort deterministically in declared variant and field order.
#[test]
fn closed_sets_and_params_maintain_strict_total_order() {
    // Arrange
    let obs_rev: Vec<_> = LifecycleHostObservationKind::ALL
        .into_iter()
        .rev()
        .collect();
    let res_rev: Vec<_> = LifecycleReconcileResolutionKind::ALL
        .into_iter()
        .rev()
        .collect();
    let reason_a = LifecycleUnresolvableReason::FailedRuntimeState;
    let reason_b = LifecycleUnresolvableReason::TransitionalRuntime {
        runtime_state: LifecycleServiceRuntimeState::Starting,
    };
    let reason_b_stopping = LifecycleUnresolvableReason::TransitionalRuntime {
        runtime_state: LifecycleServiceRuntimeState::Stopping,
    };
    let reason_c = LifecycleUnresolvableReason::InspectionUnsupportedWithoutCrashRepetition {
        member: LifecycleIdentifier::Systemd,
        operation: LifecycleOperationKind::StartService,
    };
    let reason_c_stop = LifecycleUnresolvableReason::InspectionUnsupportedWithoutCrashRepetition {
        member: LifecycleIdentifier::Systemd,
        operation: LifecycleOperationKind::StopService,
    };
    let reason_c_launchd =
        LifecycleUnresolvableReason::InspectionUnsupportedWithoutCrashRepetition {
            member: LifecycleIdentifier::Launchd,
            operation: LifecycleOperationKind::StartService,
        };
    let params_systemd = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        lifecycle_member: Some(LifecycleIdentifier::Systemd),
        ..Default::default()
    });
    let params_launchd = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        lifecycle_member: Some(LifecycleIdentifier::Launchd),
        ..Default::default()
    });

    // Act
    let obs_sorted: Vec<_> = obs_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let res_sorted: Vec<_> = res_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reasons_sorted: Vec<_> = BTreeSet::from([
        reason_c_launchd,
        reason_c_stop,
        reason_c,
        reason_b_stopping,
        reason_b,
        reason_a,
    ])
    .into_iter()
    .collect();
    let params_sorted: Vec<_> = BTreeSet::from([params_launchd.clone(), params_systemd.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        obs_sorted.as_slice(),
        LifecycleHostObservationKind::ALL.as_slice()
    );
    assert_eq!(
        res_sorted.as_slice(),
        LifecycleReconcileResolutionKind::ALL.as_slice()
    );
    assert_eq!(
        reasons_sorted,
        vec![
            reason_a,
            reason_b,
            reason_b_stopping,
            reason_c,
            reason_c_stop,
            reason_c_launchd,
        ]
    );
    assert_eq!(params_sorted, vec![params_systemd, params_launchd]);
} // closed_sets_and_params_maintain_strict_total_order

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-IDENTIFIER-SPELLING-AND-PROJECTIONS
/// Contract: closed observation and resolution enums map to distinct lowercase snake-case spellings and Display, LifecycleUnresolvableReason formats canonical .name() spellings, and LifecycleReconcileSuccessReturn::resolution_kind projects every arm.
/// Arrange: all LifecycleHostObservationKind, LifecycleReconcileResolutionKind, LifecycleUnresolvableReason, and LifecycleReconcileSuccessReturn variants.
/// Act: evaluate name(), Display::to_string(), and resolution_kind().
/// Assert: all spellings are distinct and match Display, unresolvable reasons cite canonical names, all five success arms map to their matching LifecycleReconcileResolutionKind, and the framing, child-label, and default scan-batch constants match their declared values.
#[test]
fn identifiers_format_canonical_spellings_and_project_resolution_kinds() {
    // Arrange
    let reasons = [
        (
            LifecycleUnresolvableReason::FailedRuntimeState,
            "failed_runtime_state",
        ),
        (
            LifecycleUnresolvableReason::TransitionalRuntime {
                runtime_state: LifecycleServiceRuntimeState::Stopping,
            },
            "stopping",
        ),
        (
            LifecycleUnresolvableReason::InspectionUnsupportedWithoutCrashRepetition {
                member: LifecycleIdentifier::ScheduledTask,
                operation: LifecycleOperationKind::EnableService,
            },
            "scheduled_task",
        ),
    ];
    let outcomes = [
        (
            LifecycleReconcileSuccessReturn::AlreadySettled(Box::new(
                build_reconciled_settled_replay(ReconciledSettledReplayOverrides::default()),
            )),
            LifecycleReconcileResolutionKind::AlreadySettledReplay,
        ),
        (
            LifecycleReconcileSuccessReturn::SettledFromHost(Box::new(
                build_reconciled_host_observation(ReconciledHostObservationOverrides::default()),
            )),
            LifecycleReconcileResolutionKind::SettledFromHostObservation,
        ),
        (
            LifecycleReconcileSuccessReturn::ObservedConflict(Box::new(
                build_reconciled_conflict_settlement(
                    ReconciledConflictSettlementOverrides::default(),
                ),
            )),
            LifecycleReconcileResolutionKind::SettledObservedConflict,
        ),
        (
            LifecycleReconcileSuccessReturn::Resumed(Box::new(build_reconciled_port_execution(
                ReconciledPortExecutionOverrides::default(),
            ))),
            LifecycleReconcileResolutionKind::ResumedThroughPort,
        ),
        (
            LifecycleReconcileSuccessReturn::EscalationRequired(Box::new(
                build_reconcile_escalation_notice(ReconcileEscalationNoticeOverrides::default()),
            )),
            LifecycleReconcileResolutionKind::OperatorEscalationRequired,
        ),
    ];

    // Act
    let obs_names: BTreeSet<&str> = LifecycleHostObservationKind::ALL
        .iter()
        .map(|k| k.name())
        .collect();
    let res_names: BTreeSet<&str> = LifecycleReconcileResolutionKind::ALL
        .iter()
        .map(|k| k.name())
        .collect();

    // Assert
    assert_eq!(obs_names.len(), LifecycleHostObservationKind::ALL.len());
    assert_eq!(res_names.len(), LifecycleReconcileResolutionKind::ALL.len());
    for kind in LifecycleHostObservationKind::ALL {
        assert_eq!(kind.to_string(), kind.name());
    }
    for kind in LifecycleReconcileResolutionKind::ALL {
        assert_eq!(kind.to_string(), kind.name());
    }
    for (reason, expected_substring) in reasons {
        assert!(reason.to_string().contains(expected_substring));
    }
    for (outcome, expected_kind) in outcomes {
        assert_eq!(outcome.resolution_kind(), expected_kind);
    }
    assert_eq!(OBSERVED_LIFECYCLE_FACT_BYTE_LENGTH, 13);
    assert_eq!(
        RECONCILE_INSPECT_CHILD_LABEL_PREFIX,
        "chaintorrent.lifecycle-port.reconcile.inspect.v1"
    );
    assert_eq!(DEFAULT_RECONCILE_SCAN_BATCH_LIMIT, 64_u16);
} // identifiers_format_canonical_spellings_and_project_resolution_kinds

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-DEBUG-DISPLAY-AND-ERROR-RECOVERY
/// Contract: Debug redacts secret/key bytes and adapter private state, Display stays secret-free, Error::source delegates on inner errors and returns None on local validation variants, and error extractors recover IdempotencyStoreError and LifecycleError unchanged.
/// Arrange: a non-Debug ILifecyclePort with private sentinel, LifecycleFingerprintCheck with sentinel secret/key bytes, all validation error source/non-source variants, and all four LifecycleReconcileError arms.
/// Act: format Debug and Display, inspect Error::source and borrowing extractors, and move inner errors via consuming extractors.
/// Assert: private adapter sentinel and raw secret/key bytes never appear in Debug/Display, Error::source matches delegation rules, and consuming extractors recover downcastable inner errors intact.
#[test]
fn debug_display_error_source_and_recovery_stay_secret_free_and_intact() {
    // Arrange
    struct SecretStatePort {
        private_token: &'static str,
    }
    impl ILifecyclePort for SecretStatePort {
        fn invoke<'a>(
            &'a self,
            _params: LifecyclePortParams,
            _payload: LifecyclePayload,
        ) -> LifecycleCallFuture<'a> {
            let _ = self.private_token;
            Box::pin(std::future::ready(Err(LifecycleError::new(
                LifecycleErrorVerifiedParams {
                    spec: LifecycleErrorSpec::PreCustodyMemberSource {
                        disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
                        member_source: Box::new(SampleLifecycleMemberError {
                            adapter: LifecycleIdentifier::Systemd,
                            operation: LifecycleOperationKind::StartService,
                        }),
                        unconsumed_authorization: None,
                    },
                },
            ))))
        }
    }
    let member = build_lifecycle_reconcile_member(
        Arc::new(SecretStatePort {
            private_token: "PRIVATE_ADAPTER_SENTINEL_8899",
        }),
        LifecycleReconcileMemberOverrides::default(),
    );
    let check = build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides {
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 16,
                }),
                secret_bytes: Some(b"SECRET_RAW_BYTES".to_vec()),
            },
        )),
        digest_key: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 16,
                }),
                secret_bytes: Some(b"DIGEST_KEY_BYTES".to_vec()),
            },
        )),
        context: Some(b"PUBLIC_CTX".to_vec()),
    });
    let inspect_target = build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
        fingerprint_check: Some(Some(check.clone())),
        ..Default::default()
    });
    let local_val = LifecycleReconcileValidationError::ExecutionScopeMismatch {
        operation: LifecycleOperationKind::FinalizeService,
        actual_scope: ExecutionIdempotencyScopeKind::StageExecution,
    };
    let delegating_vals = [
        LifecycleReconcileValidationError::TargetCommand(
            LifecycleDeclarationError::EmptyProductEncoding,
        ),
        LifecycleReconcileValidationError::SettledOutcomeDecode(
            LifecycleDeclarationError::EmptyProductEncoding,
        ),
        LifecycleReconcileValidationError::OutcomeRecordAssembly(
            IdempotencyStoreDeclarationError::OutcomeSlotDeclarationMismatch,
        ),
        LifecycleReconcileValidationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroIssueTimestamp,
        ),
    ];
    let other_local_vals = [
        LifecycleReconcileValidationError::ZeroObservationTimestamp,
        LifecycleReconcileValidationError::ScanBatchZero,
        LifecycleReconcileValidationError::UnselectedMember {
            identifier: LifecycleIdentifier::Launchd,
        },
        LifecycleReconcileValidationError::ReadOnlyInspection {
            operation: LifecycleInspectionOperation::InspectLock,
        },
        LifecycleReconcileValidationError::CustodySlotMismatch {
            expected_slots: 1,
            actual_slots: 0,
        },
        LifecycleReconcileValidationError::RecordedFingerprintMismatch {
            recorded: build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                digest: Some(build_keyed_digest(KeyedDigestOverrides {
                    bytes: Some([0x11_u8; KEYED_DIGEST_BYTE_LENGTH]),
                })),
            }),
            computed: build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
                digest: Some(build_keyed_digest(KeyedDigestOverrides {
                    bytes: Some([0x22_u8; KEYED_DIGEST_BYTE_LENGTH]),
                })),
            }),
        },
        LifecycleReconcileValidationError::UnexpectedStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
            actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
        },
        LifecycleReconcileValidationError::UnexpectedInspectionTarget {
            expected_target: LifecycleTargetKind::DaemonService,
            actual_target: LifecycleTargetKind::SingleInstanceLock,
            expected_unit: build_lifecycle_unit_name(Default::default()),
            actual_unit: build_lifecycle_unit_name(Default::default()),
        },
    ];
    let store_err = IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
            identifier: IdempotencyStoreIdentifier::Redb,
        },
        unconsumed_single_use_slots: Vec::new(),
    });
    let sample_member_err = SampleLifecycleMemberError {
        adapter: LifecycleIdentifier::Systemd,
        operation: LifecycleOperationKind::RestartService,
    };
    let port_err = LifecycleError::new(LifecycleErrorVerifiedParams {
        spec: LifecycleErrorSpec::PreCustodyMemberSource {
            disposition: LifecyclePreCustodyDisposition::PreEffectFailure,
            member_source: Box::new(sample_member_err),
            unconsumed_authorization: None,
        },
    });
    let acc_err =
        LifecycleReconcileError::Acceptance(LifecycleCompositionRefusal::HostPlatformMismatch {
            member: LifecycleIdentifier::Systemd,
            declared_platform: LifecycleHostPlatform::Linux,
            requested_platform: LifecycleHostPlatform::Windows,
        });
    let val_err = LifecycleReconcileError::Validation(Box::new(local_val.clone()));
    let wrapped_store = LifecycleReconcileError::IdempotencyStore(Box::new(store_err));
    let wrapped_port = LifecycleReconcileError::LifecyclePort(Box::new(port_err));

    // Act
    let member_dbg = format!("{member:?}");
    let check_dbg = format!("{check:?}");
    let target_dbg = format!("{inspect_target:?}");
    let val_disp = val_err.to_string();
    let acc_disp = acc_err.to_string();
    let store_disp = wrapped_store.to_string();
    let port_disp = wrapped_port.to_string();

    // Assert
    assert!(member_dbg.contains("LifecycleReconcileMember"));
    assert!(!member_dbg.contains("PRIVATE_ADAPTER_SENTINEL_8899"));
    assert!(check_dbg.contains("context_byte_length: 10"));
    assert!(!check_dbg.contains("SECRET_RAW_BYTES"));
    assert!(!check_dbg.contains("DIGEST_KEY_BYTES"));
    assert!(!target_dbg.contains("SECRET_RAW_BYTES"));
    assert!(local_val.source().is_none());
    for err in &other_local_vals {
        assert!(err.source().is_none());
        assert!(!err.to_string().is_empty());
    }
    for err in &delegating_vals {
        assert!(err.source().is_some());
        assert!(!err.to_string().is_empty());
    }
    assert!(val_err.source().is_some() && !val_disp.is_empty());
    assert!(acc_err.source().is_some() && !acc_disp.is_empty());
    assert!(wrapped_store.source().is_some() && !store_disp.is_empty());
    assert!(wrapped_port.source().is_some() && !port_disp.is_empty());
    assert!(wrapped_store.idempotency_store_error().is_some());
    assert!(wrapped_store.lifecycle_error().is_none());
    assert!(wrapped_port.lifecycle_error().is_some());
    assert!(wrapped_port.idempotency_store_error().is_none());
    assert!(val_err.idempotency_store_error().is_none());
    assert!(val_err.lifecycle_error().is_none());
    assert!(acc_err.into_lifecycle_error().is_none());
    let expected_store_err =
        IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            operation_kind: IdempotencyStoreOperationKind::ListLapsedRecords,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
                identifier: IdempotencyStoreIdentifier::Redb,
            },
            unconsumed_single_use_slots: Vec::new(),
        });
    let moved_store = wrapped_store.into_idempotency_store_error();
    assert_eq!(moved_store, Some(expected_store_err));
    let moved_port = wrapped_port
        .into_lifecycle_error()
        .expect("LifecyclePort must move out inner LifecycleError");
    assert_eq!(
        moved_port.downcast_member_source::<SampleLifecycleMemberError>(),
        Some(&sample_member_err)
    );
    let _member_type_check: LifecycleReconcileMember = member;
} // debug_display_error_source_and_recovery_stay_secret_free_and_intact

/// Covers: XA-03@v2, SI-06@v2, IC-03@v2, BRANCH-TEST-SUPPORT-BUILDERS-AND-FUNCTION-MOCK
/// Contract: test-support builders supply valid owned defaults/overrides and mock_reconcile_lifecycle implements LifecycleReconcileFn aligning outcome form with params and stage_key.
/// Arrange: default and overridden builders for every reconcile struct/enum, plus Lock and Service stage plans handed to mock_reconcile_lifecycle.
/// Act: build fixtures and invoke mock_reconcile_lifecycle through LifecycleReconcileFn for both DaemonService and SingleInstanceLock stage plans.
/// Assert: builders apply overrides cleanly and mock_reconcile_lifecycle returns Ok(AlreadySettled) matching params.stage_plan_params.computed_outcome_form() and payload.stage_key with zero port invocations.
#[test]
fn test_support_builders_and_function_mock_align_with_plan_and_stage_key() {
    // Arrange
    let fn_ptr: LifecycleReconcileFn = mock_reconcile_lifecycle;
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
    let _member =
        build_lifecycle_reconcile_member(shared_port, LifecycleReconcileMemberOverrides::default());
    let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides::default());
    let lock_plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::AcquireLock,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let service_params =
        build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides::default());
    let lock_params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(lock_plan),
        ..Default::default()
    });
    let resume_target = build_lifecycle_reconcile_target(LifecycleReconcileTargetOverrides {
        target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
    });
    let payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        target: Some(resume_target),
        ..Default::default()
    });
    let default_success = build_lifecycle_reconcile_success_return(
        LifecycleReconcileSuccessReturnOverrides::default(),
    );

    // Act
    let service_result = poll_ready(fn_ptr(&deps, service_params.clone(), payload.clone()))
        .expect("mock_reconcile_lifecycle must return Ok for service plan");
    let lock_result = poll_ready(fn_ptr(&deps, lock_params.clone(), payload.clone()))
        .expect("mock_reconcile_lifecycle must return Ok for lock plan");

    // Assert
    assert_eq!(
        default_success.resolution_kind(),
        LifecycleReconcileResolutionKind::AlreadySettledReplay
    );
    match service_result {
        LifecycleReconcileSuccessReturn::AlreadySettled(replay) => {
            assert_eq!(replay.stage_key, payload.stage_key);
            assert_eq!(
                replay.output.outcome.form_descriptor(),
                service_params.stage_plan_params.computed_outcome_form()
            );
        }
        other @ (LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::ObservedConflict(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected AlreadySettled from mock_reconcile_lifecycle, got {other:?}")
        }
    }
    match lock_result {
        LifecycleReconcileSuccessReturn::AlreadySettled(replay) => {
            assert_eq!(replay.stage_key, payload.stage_key);
            assert_eq!(
                replay.output.outcome.form_descriptor(),
                lock_params.stage_plan_params.computed_outcome_form()
            );
        }
        other @ (LifecycleReconcileSuccessReturn::SettledFromHost(_)
        | LifecycleReconcileSuccessReturn::ObservedConflict(_)
        | LifecycleReconcileSuccessReturn::Resumed(_)
        | LifecycleReconcileSuccessReturn::EscalationRequired(_)) => {
            panic!("expected AlreadySettled from mock_reconcile_lifecycle, got {other:?}")
        }
    }
    assert_eq!(port.call_count(), 0);
} // test_support_builders_and_function_mock_align_with_plan_and_stage_key
