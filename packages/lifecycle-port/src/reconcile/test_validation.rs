//! Unit tests covering pre-reconciliation validation, member lookup, acceptance refusal, execution-scope mismatch, and target-command validation for [`super::reconcile_lifecycle`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::acceptance::LifecycleCompositionRefusal;
use crate::declaration::{
    LifecycleDeclarationError, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleInspectionOperation, LifecycleMemberDeclarationParamsOverrides,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecycleSagaCompletionOperation,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanVerifiedParamsOverrides, build_lifecycle_member_declaration,
    build_lifecycle_stage_plan_params, wrap_untrusted_lifecycle_command_bytes,
};

use super::test_harness::{BASE_UNIX_MILLIS, poll_ready};
use super::test_port_harness::{RecordingSubscriber, ScriptedLifecyclePort};
use super::{
    LifecycleFingerprintCheckOverrides, LifecycleInspectTargetOverrides,
    LifecycleReconcileDepsOverrides, LifecycleReconcileError, LifecycleReconcileMemberOverrides,
    LifecycleReconcileParamsOverrides, LifecycleReconcilePayloadOverrides,
    LifecycleReconcileTarget, LifecycleReconcileTargetOverrides, LifecycleReconcileValidationError,
    build_lifecycle_fingerprint_check, build_lifecycle_inspect_target,
    build_lifecycle_reconcile_deps, build_lifecycle_reconcile_member,
    build_lifecycle_reconcile_params, build_lifecycle_reconcile_payload,
    build_lifecycle_reconcile_target, reconcile_lifecycle,
};

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-ZERO-TIMESTAMP-OR-BATCH-REFUSAL
/// Contract: zero observed_at_unix_millis or zero scan_batch_limit is refused ahead of member lookup, store calls, or port dispatch while emitting a tracing error event with duration_millis = 0 inside "lifecycle_reconcile".
/// Arrange: valid deps/params with a scripted port, one payload with observed_at_unix_millis = 0, and one payload with scan_batch_limit = 0.
/// Act: invoke reconcile_lifecycle under a recording tracing subscriber for both invalid payloads.
/// Assert: returns ZeroObservationTimestamp and ScanBatchZero respectively, calls port zero times, records "lifecycle_reconcile" span, and emits error outcome event with duration_millis = 0.
#[test]
fn reconcile_refuses_zero_timestamp_and_zero_scan_batch_with_zero_duration_tracing() {
    // Arrange
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
    let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Systemd,
            build_lifecycle_reconcile_member(
                shared_port,
                LifecycleReconcileMemberOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides::default());
    let zero_ts_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        observed_at_unix_millis: Some(0_u64),
        ..Default::default()
    });
    let zero_batch_payload =
        build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
            scan_batch_limit: Some(0_u16),
            ..Default::default()
        });
    let capture = RecordingSubscriber::new_capture();

    // Act
    let (ts_res, batch_res) = tracing::subscriber::with_default(capture.subscriber, || {
        let r1 = poll_ready(reconcile_lifecycle(&deps, params.clone(), zero_ts_payload));
        let r2 = poll_ready(reconcile_lifecycle(&deps, params, zero_batch_payload));
        (r1, r2)
    });

    // Assert
    assert_eq!(
        ts_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::ZeroObservationTimestamp
        )))
    );
    assert_eq!(
        batch_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::ScanBatchZero
        )))
    );
    assert_eq!(port.call_count(), 0);
    let captured_spans = capture.spans.lock().expect("lock spans");
    assert!(
        captured_spans
            .iter()
            .any(|s| s.name == "lifecycle_reconcile")
    );
    let captured_events = capture.events.lock().expect("lock events");
    assert!(captured_events.iter().any(|e| {
        e.fields.get("outcome").map(String::as_str) == Some("err")
            && e.fields.get("duration_millis").map(String::as_str) == Some("0")
    }));
} // reconcile_refuses_zero_timestamp_and_zero_scan_batch_with_zero_duration_tracing

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-UNSELECTED-MEMBER
/// Contract: unregistered or miskeyed lifecycle_member is refused ahead of acceptance, store, or OS port dispatch with UnselectedMember.
/// Arrange: one deps map missing Launchd and one deps map keying a Systemd declaration under Launchd.
/// Act: invoke reconcile_lifecycle selecting Launchd on both deps maps.
/// Assert: both calls return Err(Validation(UnselectedMember { identifier: Launchd })) with zero port invocations.
#[test]
fn reconcile_refuses_unregistered_and_miskeyed_lifecycle_member() {
    // Arrange
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let missing_deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        lifecycle_members: Some(BTreeMap::new()),
        ..Default::default()
    });
    let systemd_decl =
        build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
            identifier: Some(LifecycleIdentifier::Systemd),
            ..Default::default()
        });
    let cloned_port = Arc::clone(&port);
    let miskeyed_deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Launchd,
            build_lifecycle_reconcile_member(
                cloned_port,
                LifecycleReconcileMemberOverrides {
                    declaration: Some(systemd_decl),
                },
            ),
        )])),
        ..Default::default()
    });
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        lifecycle_member: Some(LifecycleIdentifier::Launchd),
        ..Default::default()
    });
    let payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default());

    // Act
    let missing_res = poll_ready(reconcile_lifecycle(
        &missing_deps,
        params.clone(),
        payload.clone(),
    ));
    let miskeyed_res = poll_ready(reconcile_lifecycle(&miskeyed_deps, params, payload));

    // Assert
    let expected = Err(LifecycleReconcileError::Validation(Box::new(
        LifecycleReconcileValidationError::UnselectedMember {
            identifier: LifecycleIdentifier::Launchd,
        },
    )));
    assert_eq!(missing_res, expected);
    assert_eq!(miskeyed_res, expected);
    assert_eq!(port.call_count(), 0);
} // reconcile_refuses_unregistered_and_miskeyed_lifecycle_member

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-READ-ONLY-INSPECTION-REFUSAL
/// Contract: read-only InspectLock and InspectService stage plans are refused with ReadOnlyInspection ahead of acceptance or store dispatch.
/// Arrange: registered Systemd member with stage plans targeting InspectLock and InspectService.
/// Act: call reconcile_lifecycle for both inspection stage plans.
/// Assert: returns Err(Validation(ReadOnlyInspection { operation })) for each with zero port invocations.
#[test]
fn reconcile_refuses_read_only_inspection_stage_plans() {
    // Arrange
    struct InspectionCase {
        operation: LifecycleInspectionOperation,
        params: super::LifecycleReconcileParams,
    }
    struct InspectionResult {
        operation: LifecycleInspectionOperation,
        result: super::LifecycleReconcileReturn,
    }
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
    let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Systemd,
            build_lifecycle_reconcile_member(
                shared_port,
                LifecycleReconcileMemberOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default());
    let inspection_cases = LifecycleInspectionOperation::ALL.map(|operation| {
        let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
            effect_spec: Some(LifecycleStageEffectSpec::Inspection { operation }),
            ..Default::default()
        });
        let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
            stage_plan_params: Some(plan),
            ..Default::default()
        });
        InspectionCase { operation, params }
    });

    // Act
    let results = inspection_cases.map(|case| InspectionResult {
        operation: case.operation,
        result: poll_ready(reconcile_lifecycle(&deps, case.params, payload.clone())),
    });

    // Assert
    for evaluated in results {
        assert_eq!(
            evaluated.result,
            Err(LifecycleReconcileError::Validation(Box::new(
                LifecycleReconcileValidationError::ReadOnlyInspection {
                    operation: evaluated.operation,
                }
            )))
        );
    }
    assert_eq!(port.call_count(), 0);
} // reconcile_refuses_read_only_inspection_stage_plans

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-ACCEPTANCE-REFUSAL
/// Contract: accept_lifecycle refusal is surfaced intact inside LifecycleReconcileError::Acceptance ahead of store or port calls.
/// Arrange: a Linux Systemd member paired with a Windows stage plan triggering HostPlatformMismatch.
/// Act: invoke reconcile_lifecycle.
/// Assert: returns Err(Acceptance(HostPlatformMismatch { member: Systemd, declared_platform: Linux, requested_platform: Windows })) with zero port calls.
#[test]
fn reconcile_surfaces_acceptance_refusal_intact() {
    // Arrange
    let decl = build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
        identifier: Some(LifecycleIdentifier::Systemd),
        host_platform: Some(LifecycleHostPlatform::Linux),
        ..Default::default()
    });
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let cloned_port = Arc::clone(&port);
    let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Systemd,
            build_lifecycle_reconcile_member(
                cloned_port,
                LifecycleReconcileMemberOverrides {
                    declaration: Some(decl),
                },
            ),
        )])),
        ..Default::default()
    });
    let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        host_platform: Some(LifecycleHostPlatform::Windows),
        ..Default::default()
    });
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(plan),
        ..Default::default()
    });
    let payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides::default());

    // Act
    let result = poll_ready(reconcile_lifecycle(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(LifecycleReconcileError::Acceptance(
            LifecycleCompositionRefusal::HostPlatformMismatch {
                member: LifecycleIdentifier::Systemd,
                declared_platform: LifecycleHostPlatform::Linux,
                requested_platform: LifecycleHostPlatform::Windows,
            }
        ))
    );
    assert_eq!(port.call_count(), 0);
} // reconcile_surfaces_acceptance_refusal_intact

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-EXECUTION-SCOPE-MISMATCH
/// Contract: stage_key execution scope outside accepted_forms.admitted_execution_scopes is refused with ExecutionScopeMismatch before store or port calls.
/// Arrange: a FinalizeService saga-completion plan (requiring SagaFinalizer) paired with a StageExecution stage_key.
/// Act: invoke reconcile_lifecycle.
/// Assert: returns Err(Validation(ExecutionScopeMismatch { operation: FinalizeService, actual_scope: StageExecution })) with zero port calls.
#[test]
fn reconcile_refuses_incompatible_execution_scope() {
    // Arrange
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
    let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Systemd,
            build_lifecycle_reconcile_member(
                shared_port,
                LifecycleReconcileMemberOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::SagaCompletion {
            operation: LifecycleSagaCompletionOperation::FinalizeService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(plan),
        ..Default::default()
    });
    let wrong_scope_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            issued_at_unix_millis: Some(BASE_UNIX_MILLIS),
            ..Default::default()
        },
    );
    let payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        stage_key: Some(wrong_scope_key),
        target: Some(LifecycleReconcileTarget::ResumeByKeyOnly),
        ..Default::default()
    });

    // Act
    let result = poll_ready(reconcile_lifecycle(&deps, params, payload));

    // Assert
    assert_eq!(
        result,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::ExecutionScopeMismatch {
                operation: LifecycleOperationKind::FinalizeService,
                actual_scope: ExecutionIdempotencyScopeKind::StageExecution,
            }
        )))
    );
    assert_eq!(port.call_count(), 0);
} // reconcile_refuses_incompatible_execution_scope

/// Covers: XA-03, SI-06, IC-03, BRANCH-RECONCILE-INVALID-TARGET-COMMAND
/// Contract: malformed target_command encodings or failing optional fingerprint_check parameters are refused with Validation(TargetCommand(_)) ahead of store or port calls.
/// Arrange: one InspectWithCommand carrying empty raw command bytes under the accepted DaemonService descriptor, and one carrying a valid command with oversized fingerprint_check context (> MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES).
/// Act: invoke reconcile_lifecycle on both targets.
/// Assert: both return Err(Validation(TargetCommand(_))) with zero port calls.
#[test]
fn reconcile_refuses_invalid_target_command_and_failing_fingerprint_check() {
    // Arrange
    let port = Arc::new(ScriptedLifecyclePort::new(Vec::new()));
    let cloned_port = Arc::clone(&port);
    let shared_port: super::SharedLifecyclePort = cloned_port;
    let deps = build_lifecycle_reconcile_deps(LifecycleReconcileDepsOverrides {
        lifecycle_members: Some(BTreeMap::from([(
            LifecycleIdentifier::Systemd,
            build_lifecycle_reconcile_member(
                shared_port,
                LifecycleReconcileMemberOverrides::default(),
            ),
        )])),
        ..Default::default()
    });
    let plan = build_lifecycle_stage_plan_params(LifecycleStagePlanVerifiedParamsOverrides {
        effect_spec: Some(LifecycleStageEffectSpec::ResumableMutation {
            operation: LifecyclePrimaryMutationOperation::StartService,
            authorization: LifecycleStageAuthorizationSpec::Absent,
            crash_repetition_admitted: true,
        }),
        ..Default::default()
    });
    let params = build_lifecycle_reconcile_params(LifecycleReconcileParamsOverrides {
        stage_plan_params: Some(plan),
        ..Default::default()
    });
    let bad_command =
        wrap_untrusted_lifecycle_command_bytes(plan.expected_command_form(), Vec::new());
    let bad_cmd_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        target: Some(build_lifecycle_reconcile_target(
            LifecycleReconcileTargetOverrides {
                target: Some(LifecycleReconcileTarget::InspectWithCommand(Box::new(
                    build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
                        target_command: Some(bad_command),
                        fingerprint_check: Some(None),
                    }),
                ))),
            },
        )),
        ..Default::default()
    });
    let oversized_check = build_lifecycle_fingerprint_check(LifecycleFingerprintCheckOverrides {
        secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(vec![0x44_u8; 32]),
            },
        )),
        context: Some(vec![0xAA_u8; 40_000]),
        ..Default::default()
    });
    let bad_fp_payload = build_lifecycle_reconcile_payload(LifecycleReconcilePayloadOverrides {
        target: Some(LifecycleReconcileTarget::InspectWithCommand(Box::new(
            build_lifecycle_inspect_target(LifecycleInspectTargetOverrides {
                fingerprint_check: Some(Some(oversized_check)),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });

    // Act
    let bad_cmd_res = poll_ready(reconcile_lifecycle(&deps, params.clone(), bad_cmd_payload));
    let bad_fp_res = poll_ready(reconcile_lifecycle(&deps, params, bad_fp_payload));

    // Assert
    assert_eq!(
        bad_cmd_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::TargetCommand(
                LifecycleDeclarationError::EmptyProductEncoding
            )
        )))
    );
    assert_eq!(
        bad_fp_res,
        Err(LifecycleReconcileError::Validation(Box::new(
            LifecycleReconcileValidationError::TargetCommand(
                LifecycleDeclarationError::DigestContextExceedsMaximum {
                    actual_bytes: 40_000,
                    max_bytes: crate::declaration::MAX_LIFECYCLE_DIGEST_CONTEXT_BYTES,
                }
            )
        )))
    );
    assert_eq!(port.call_count(), 0);
} // reconcile_refuses_invalid_target_command_and_failing_fingerprint_check
