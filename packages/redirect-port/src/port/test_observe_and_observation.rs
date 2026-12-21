//! Unit tests for [`RedirectObserveParams::validate_payload`] in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    build_principal_id,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshotConstructorParamsOverrides,
    RedirectBackupSnapshotFormOverrides, RedirectDeclarationError, RedirectOperationKind,
    RedirectOutputSlotFormsOverrides, RedirectScope, RedirectScopeFormOverrides,
    RedirectScopedBinding, RedirectScopedBindingForm, RedirectSnapshotLifecycleState,
    RedirectStagePlanParamsOverrides, build_redirect_backup_snapshot,
    build_redirect_backup_snapshot_form, build_redirect_output_slot_forms,
    build_redirect_scope_form, build_redirect_stage_plan_params,
};
use crate::error::RedirectReceiptSlot;

use super::interface_port::RedirectPortValidationError;
use super::mock::{
    RedirectObserveParamsOverrides, RedirectObservePayloadOverrides, build_redirect_observe_params,
    build_redirect_observe_payload, build_redirect_validated_observe_view,
};

/// Covers: SI-07, IC-06, BRANCH-OBSERVE-PARAMS-DISALLOWED-EXECUTION-SCOPE
/// Contract: RedirectObserveParams::validate_payload rejects observation queries whose execution key scope kind is disallowed for plan_params.operation ahead of product decoding.
/// Arrange: all five disallowed (RedirectOperationKind, ExecutionIdempotencyScopeKind) combinations.
/// Act: invoke RedirectObserveParams::validate_payload for each pair.
/// Assert: every call returns Err(DisallowedObserveExecutionScope { operation, scope_kind }).
#[test]
fn observe_params_validate_payload_refuses_disallowed_execution_scopes() {
    // Arrange
    let cases = [
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::StageExecution,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaCompensation,
        ),
    ];

    for (operation, scope_kind) in cases {
        let params = build_redirect_observe_params(RedirectObserveParamsOverrides {
            plan_params: Some(build_redirect_stage_plan_params(
                RedirectStagePlanParamsOverrides {
                    operation: Some(operation),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let payload = build_redirect_observe_payload(RedirectObservePayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(scope_kind),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

        // Act
        let outcome = params.validate_payload(&payload);

        // Assert
        assert_eq!(
            outcome,
            Err(
                RedirectPortValidationError::DisallowedObserveExecutionScope {
                    operation,
                    scope_kind,
                }
            )
        );
    }
} // observe_params_validate_payload_refuses_disallowed_execution_scopes

/// Covers: SI-07, IC-06, BRANCH-OBSERVE-PARAMS-SCOPE-OR-POLICY-MISMATCH
/// Contract: RedirectObserveParams::validate_payload checks scope agreement ahead of backup-policy agreement and refuses mismatched descriptors before product decoding.
/// Arrange: one RedirectObserveParams where both scope and backup policy disagree with plan_params, and one where scope agrees while backup policy disagrees.
/// Act: invoke validate_payload on both parameter sets against a default payload.
/// Assert: the first returns ScopeDisagreesWithPlan and the second returns BackupPolicyDisagreesWithPlan.
#[test]
fn observe_params_validate_payload_refuses_scope_and_backup_policy_disagreements_in_order() {
    // Arrange
    let payload = build_redirect_observe_payload(RedirectObservePayloadOverrides::default());
    let scope_and_policy_mismatch = build_redirect_observe_params(RedirectObserveParamsOverrides {
        expected_active_scope_form: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            scoped_binding: Some(RedirectScopedBindingForm::User),
            backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
            ..Default::default()
        })),
        ..Default::default()
    });
    let policy_only_mismatch = build_redirect_observe_params(RedirectObserveParamsOverrides {
        expected_active_scope_form: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let scope_err = scope_and_policy_mismatch.validate_payload(&payload);
    let policy_err = policy_only_mismatch.validate_payload(&payload);

    // Assert
    assert_eq!(
        scope_err,
        Err(RedirectPortValidationError::ScopeDisagreesWithPlan {
            plan_scope: RedirectScope::Project,
            form_scope: RedirectScope::User,
        })
    );
    assert_eq!(
        policy_err,
        Err(RedirectPortValidationError::BackupPolicyDisagreesWithPlan {
            plan_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
            form_policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
        })
    );
} // observe_params_validate_payload_refuses_scope_and_backup_policy_disagreements_in_order

/// Covers: SI-07, IC-06, BRANCH-OBSERVE-PARAMS-PRINCIPAL-OR-BINDING-RECEIPT-REFUSED
/// Contract: RedirectObserveParams::validate_payload refuses invalid PrincipalId and RedirectScopedBinding receipts under DeclarationReceipt { expected_slot: InputScopeTarget, .. }.
/// Arrange: default Project RedirectObserveParams, one payload carrying a ProtocolBytes64 PrincipalId against expected EvmBytes20, and one payload carrying RedirectScopedBinding::User against expected Project.
/// Act: invoke validate_payload on both payloads.
/// Assert: principal failure wraps DeploymentIdentityError::FormMismatch under InputScopeTarget, and binding failure wraps ScopedBindingFormMismatch under InputScopeTarget.
#[test]
fn observe_params_validate_payload_refuses_principal_and_scoped_binding_receipts() {
    // Arrange
    let params = build_redirect_observe_params(RedirectObserveParamsOverrides::default());
    let wrong_principal_payload = build_redirect_observe_payload(RedirectObservePayloadOverrides {
        authorizing_principal: Some(build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: None,
        })),
        ..Default::default()
    });
    let wrong_binding_payload = build_redirect_observe_payload(RedirectObservePayloadOverrides {
        scoped_binding: Some(RedirectScopedBinding::User),
        ..Default::default()
    });

    // Act
    let principal_err = params.validate_payload(&wrong_principal_payload);
    let binding_err = params.validate_payload(&wrong_binding_payload);

    // Assert
    assert_eq!(
        principal_err,
        Err(RedirectPortValidationError::DeclarationReceipt {
            expected_slot: RedirectReceiptSlot::InputScopeTarget,
            source: Box::new(RedirectDeclarationError::DeploymentIdentity(
                DeploymentIdentityError::PrincipalIdFormMismatch {
                    expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                    actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                }
            )),
        })
    );
    assert_eq!(
        binding_err,
        Err(RedirectPortValidationError::DeclarationReceipt {
            expected_slot: RedirectReceiptSlot::InputScopeTarget,
            source: Box::new(RedirectDeclarationError::ScopedBindingFormMismatch {
                expected_form: params.expected_active_scope_form.scoped_binding,
                actual_form: RedirectScopedBindingForm::User,
            }),
        })
    );
} // observe_params_validate_payload_refuses_principal_and_scoped_binding_receipts

/// Covers: SI-07, IC-06, BRANCH-OBSERVE-PARAMS-PRIOR-SNAPSHOT-PRESENCE-OR-LIFECYCLE-REFUSED
/// Contract: RedirectObserveParams::validate_payload rejects unexpected prior snapshots on BackupAndApply, missing prior snapshots on CompensateRestore and FinalizeRedirect, and transition-incompatible prior snapshot lifecycle states.
/// Arrange: six (operation, scope_kind, prior_snapshot) payloads covering unexpected apply snapshot, missing restore/finalize snapshots, CompensatedRestored on CompensateRestore, and CompensatedRestored/FinalizedActive on FinalizeRedirect.
/// Act: invoke validate_payload for each case.
/// Assert: each case returns its exact UnexpectedPriorSnapshotForApply, MissingPriorSnapshotForTransition, or InvalidPriorSnapshotLifecycle error.
#[test]
fn observe_params_validate_payload_refuses_invalid_prior_snapshot_presence_and_lifecycle() {
    // Arrange
    let provisional_snapshot =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides::default());
    let restored_snapshot =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(build_redirect_backup_snapshot_form(
                RedirectBackupSnapshotFormOverrides {
                    lifecycle_state: Some(RedirectSnapshotLifecycleState::CompensatedRestored),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let finalized_snapshot =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(build_redirect_backup_snapshot_form(
                RedirectBackupSnapshotFormOverrides {
                    lifecycle_state: Some(RedirectSnapshotLifecycleState::FinalizedActive),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let cases = [
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::StageExecution,
            Some(Box::new(provisional_snapshot)),
            RedirectPortValidationError::UnexpectedPriorSnapshotForApply,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            None,
            RedirectPortValidationError::MissingPriorSnapshotForTransition {
                operation: RedirectOperationKind::CompensateRestore,
            },
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            None,
            RedirectPortValidationError::MissingPriorSnapshotForTransition {
                operation: RedirectOperationKind::FinalizeRedirect,
            },
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            Some(Box::new(restored_snapshot.clone())),
            RedirectPortValidationError::InvalidPriorSnapshotLifecycle {
                operation: RedirectOperationKind::CompensateRestore,
                lifecycle_state: RedirectSnapshotLifecycleState::CompensatedRestored,
            },
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            Some(Box::new(restored_snapshot)),
            RedirectPortValidationError::InvalidPriorSnapshotLifecycle {
                operation: RedirectOperationKind::FinalizeRedirect,
                lifecycle_state: RedirectSnapshotLifecycleState::CompensatedRestored,
            },
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            Some(Box::new(finalized_snapshot)),
            RedirectPortValidationError::InvalidPriorSnapshotLifecycle {
                operation: RedirectOperationKind::FinalizeRedirect,
                lifecycle_state: RedirectSnapshotLifecycleState::FinalizedActive,
            },
        ),
    ];

    for (operation, scope_kind, prior_snapshot, expected_error) in cases {
        let params = build_redirect_observe_params(RedirectObserveParamsOverrides {
            plan_params: Some(build_redirect_stage_plan_params(
                RedirectStagePlanParamsOverrides {
                    operation: Some(operation),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        let payload = build_redirect_observe_payload(RedirectObservePayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(scope_kind),
                    ..Default::default()
                },
            )),
            prior_snapshot: Some(prior_snapshot),
            ..Default::default()
        });

        // Act
        let outcome = params.validate_payload(&payload);

        // Assert
        assert_eq!(outcome, Err(expected_error));
    }
} // observe_params_validate_payload_refuses_invalid_prior_snapshot_presence_and_lifecycle

/// Covers: SI-07, IC-06, BRANCH-OBSERVE-PARAMS-PRIOR-SNAPSHOT-RECEIPT-REFUSED
/// Contract: RedirectObserveParams::validate_payload verifies an admitted prior snapshot against expected_active_scope_form and boxes any RedirectDeclarationError under InputPriorSnapshot.
/// Arrange: CompensateRestore RedirectObserveParams expecting FailClosedOnConfigDrift paired with a ProvisionalApplied prior snapshot built with ForceRestoreFromSnapshotOnDrift.
/// Act: invoke validate_payload.
/// Assert: returns Err(DeclarationReceipt { expected_slot: InputPriorSnapshot, source: Box::new(BackupSnapshotFormMismatch { expected_form, actual_form }) }).
#[test]
fn observe_params_validate_payload_refuses_mismatched_prior_snapshot_receipt() {
    // Arrange
    let params = build_redirect_observe_params(RedirectObserveParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::CompensateRestore),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let mismatched_form =
        build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
            backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
            lifecycle_state: Some(RedirectSnapshotLifecycleState::ProvisionalApplied),
            ..Default::default()
        });
    let expected_form = build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
        backup_policy: Some(RedirectBackupPolicy::FailClosedOnConfigDrift),
        lifecycle_state: Some(RedirectSnapshotLifecycleState::ProvisionalApplied),
        ..Default::default()
    });
    let snapshot =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(mismatched_form),
            ..Default::default()
        });
    let payload = build_redirect_observe_payload(RedirectObservePayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                ..Default::default()
            },
        )),
        prior_snapshot: Some(Some(Box::new(snapshot))),
        ..Default::default()
    });

    // Act
    let outcome = params.validate_payload(&payload);

    // Assert
    assert_eq!(
        outcome,
        Err(RedirectPortValidationError::DeclarationReceipt {
            expected_slot: RedirectReceiptSlot::InputPriorSnapshot,
            source: Box::new(RedirectDeclarationError::BackupSnapshotFormMismatch {
                expected_form,
                actual_form: mismatched_form,
            }),
        })
    );
} // observe_params_validate_payload_refuses_mismatched_prior_snapshot_receipt

/// Covers: SI-07, IC-06, BRANCH-OBSERVE-PARAMS-VALID
/// Contract: RedirectObserveParams::validate_payload decodes authorizing_principal, directory_root, optional prior_snapshot, and derived expected_output_forms across BackupAndApply, CompensateRestore (ProvisionalApplied and FinalizedActive), and FinalizeRedirect (User scope).
/// Arrange: valid observe params and payloads for default BackupAndApply, CompensateRestore from ProvisionalApplied and FinalizedActive, and User-scoped FinalizeRedirect from ProvisionalApplied.
/// Act: invoke validate_payload on all four valid observation requests.
/// Assert: BackupAndApply matches build_redirect_validated_observe_view defaults, both CompensateRestore calls return boxed prior views with CompensatedRestored output forms, and User FinalizeRedirect returns directory_root == None with FinalizedActive output forms.
#[test]
fn observe_params_validate_payload_projects_validated_view_across_all_operations() {
    // Arrange
    let apply_params = build_redirect_observe_params(RedirectObserveParamsOverrides::default());
    let apply_payload = build_redirect_observe_payload(RedirectObservePayloadOverrides::default());
    let expected_apply_view = build_redirect_validated_observe_view(Default::default());

    let restore_params = build_redirect_observe_params(RedirectObserveParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::CompensateRestore),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let provisional_prior =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides::default());
    let restore_provisional_payload =
        build_redirect_observe_payload(RedirectObservePayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                    ..Default::default()
                },
            )),
            prior_snapshot: Some(Some(Box::new(provisional_prior))),
            ..Default::default()
        });
    let finalized_prior =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(build_redirect_backup_snapshot_form(
                RedirectBackupSnapshotFormOverrides {
                    lifecycle_state: Some(RedirectSnapshotLifecycleState::FinalizedActive),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let restore_finalized_payload =
        build_redirect_observe_payload(RedirectObservePayloadOverrides {
            idempotency_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(ExecutionIdempotencyScopeKind::SagaCompensation),
                    ..Default::default()
                },
            )),
            prior_snapshot: Some(Some(Box::new(finalized_prior))),
            ..Default::default()
        });

    let user_scope_form = build_redirect_scope_form(RedirectScopeFormOverrides {
        scoped_binding: Some(RedirectScopedBindingForm::User),
        ..Default::default()
    });
    let finalize_params = build_redirect_observe_params(RedirectObserveParamsOverrides {
        plan_params: Some(build_redirect_stage_plan_params(
            RedirectStagePlanParamsOverrides {
                operation: Some(RedirectOperationKind::FinalizeRedirect),
                scope: Some(RedirectScope::User),
                ..Default::default()
            },
        )),
        expected_active_scope_form: Some(user_scope_form),
        ..Default::default()
    });
    let user_prior =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(build_redirect_backup_snapshot_form(
                RedirectBackupSnapshotFormOverrides {
                    scoped_binding: Some(RedirectScopedBindingForm::User),
                    lifecycle_state: Some(RedirectSnapshotLifecycleState::ProvisionalApplied),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let finalize_payload = build_redirect_observe_payload(RedirectObservePayloadOverrides {
        idempotency_key: Some(build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(ExecutionIdempotencyScopeKind::SagaFinalizer),
                ..Default::default()
            },
        )),
        scoped_binding: Some(RedirectScopedBinding::User),
        prior_snapshot: Some(Some(Box::new(user_prior))),
        ..Default::default()
    });

    // Act
    let apply_view = apply_params.validate_payload(&apply_payload);
    let restore_provisional_view = restore_params.validate_payload(&restore_provisional_payload);
    let restore_finalized_view = restore_params.validate_payload(&restore_finalized_payload);
    let finalize_view = finalize_params.validate_payload(&finalize_payload);

    // Assert
    assert_eq!(apply_view, Ok(expected_apply_view));
    let expected_restore_output_forms =
        build_redirect_output_slot_forms(RedirectOutputSlotFormsOverrides {
            operation: Some(RedirectOperationKind::CompensateRestore),
            backup_snapshot_form: Some(build_redirect_backup_snapshot_form(
                RedirectBackupSnapshotFormOverrides {
                    lifecycle_state: Some(RedirectSnapshotLifecycleState::CompensatedRestored),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let Ok(restore_provisional_view) = restore_provisional_view else {
        assert!(restore_provisional_view.is_ok());
        return;
    };
    assert!(restore_provisional_view.directory_root.is_some());
    assert_eq!(
        restore_provisional_view
            .prior_snapshot
            .as_ref()
            .map(|snap| snap.form.lifecycle_state),
        Some(RedirectSnapshotLifecycleState::ProvisionalApplied)
    );
    assert_eq!(
        restore_provisional_view.expected_output_forms,
        expected_restore_output_forms
    );
    let Ok(restore_finalized_view) = restore_finalized_view else {
        assert!(restore_finalized_view.is_ok());
        return;
    };
    assert!(restore_finalized_view.directory_root.is_some());
    assert_eq!(
        restore_finalized_view
            .prior_snapshot
            .as_ref()
            .map(|snap| snap.form.lifecycle_state),
        Some(RedirectSnapshotLifecycleState::FinalizedActive)
    );
    assert_eq!(
        restore_finalized_view.expected_output_forms,
        expected_restore_output_forms
    );

    let Ok(finalize_view) = finalize_view else {
        assert!(finalize_view.is_ok());
        return;
    };
    assert_eq!(finalize_view.directory_root, None);
    assert_eq!(
        finalize_view
            .prior_snapshot
            .as_ref()
            .map(|snap| snap.form.lifecycle_state),
        Some(RedirectSnapshotLifecycleState::ProvisionalApplied)
    );
    let expected_finalize_output_forms =
        build_redirect_output_slot_forms(RedirectOutputSlotFormsOverrides {
            operation: Some(RedirectOperationKind::FinalizeRedirect),
            active_scope_form: Some(user_scope_form),
            backup_snapshot_form: Some(build_redirect_backup_snapshot_form(
                RedirectBackupSnapshotFormOverrides {
                    scoped_binding: Some(RedirectScopedBindingForm::User),
                    lifecycle_state: Some(RedirectSnapshotLifecycleState::FinalizedActive),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    assert_eq!(
        finalize_view.expected_output_forms,
        expected_finalize_output_forms
    );
} // observe_params_validate_payload_projects_validated_view_across_all_operations
