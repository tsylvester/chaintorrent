//! Unit tests for plan-level, execution-scope, and scope-target refusal branches in `accept_redirect`.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    RedirectBackupPolicy, RedirectCrashRepetitionMode, RedirectCrossSlotRelation,
    RedirectFinalityMode, RedirectIdentifier, RedirectInputSlotFormsOverrides,
    RedirectMemberDeclarationParamsOverrides, RedirectOperationKind, RedirectScope,
    RedirectScopeFormOverrides, RedirectScopedBindingForm, RedirectStagePlanParamsOverrides,
    build_redirect_input_slot_forms, build_redirect_member_declaration, build_redirect_scope_form,
    build_redirect_stage_plan_params,
};

use super::{
    RedirectAcceptanceDepsOverrides, RedirectAcceptanceParamsOverrides, RedirectCompositionRefusal,
    RedirectUnacceptedBackupPolicy, RedirectUnacceptedScope, accept_redirect,
    build_redirect_acceptance_deps, build_redirect_acceptance_params,
};

/// Covers: IC-05, SI-07, BRANCH-ACCEPT-FINALITY-MODE-MISMATCH
/// Contract: requesting Resumable or Terminal finality against a Compensable member declaration returns FinalityModeMismatch ahead of wiring and slot checks.
/// Arrange: default Compensable declaration, plan params requesting Resumable and Terminal with unwired hooks, and default input slot forms.
/// Act: invoke accept_redirect for both mismatched finality modes.
/// Assert: each call returns Err(FinalityModeMismatch) carrying Npm, declared Compensable, and the requested finality mode.
#[test]
fn accept_redirect_refuses_finality_mode_mismatch_ahead_of_wiring_checks() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides::default());

    for requested_finality in [
        RedirectFinalityMode::Resumable,
        RedirectFinalityMode::Terminal,
    ] {
        let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
            finality_mode: Some(requested_finality),
            compensation_wired: Some(false),
            finalizer_wired: Some(false),
            ..Default::default()
        });
        let params = build_redirect_acceptance_params(
            &declaration,
            RedirectAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                execution_scope: None,
            },
        );

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(RedirectCompositionRefusal::FinalityModeMismatch {
                member: RedirectIdentifier::Npm,
                declared_finality: RedirectFinalityMode::Compensable,
                requested_finality,
            })
        );
    }
} // accept_redirect_refuses_finality_mode_mismatch_ahead_of_wiring_checks

/// Covers: IC-05, SI-07, BRANCH-ACCEPT-MISSING-COMPENSATION-WIRING
/// Contract: a Compensable stage lacking compensation wiring returns MissingCompensationWiring ahead of finalizer checks.
/// Arrange: default Compensable declaration and plan params with compensation_wired false and finalizer_wired false.
/// Act: invoke accept_redirect.
/// Assert: returns Err(MissingCompensationWiring { member: Npm, finality_mode: Compensable }).
#[test]
fn accept_redirect_refuses_missing_compensation_wiring_ahead_of_finalizer() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        compensation_wired: Some(false),
        finalizer_wired: Some(false),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            execution_scope: None,
        },
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides::default());

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::MissingCompensationWiring {
            member: RedirectIdentifier::Npm,
            finality_mode: RedirectFinalityMode::Compensable,
        })
    );
} // accept_redirect_refuses_missing_compensation_wiring_ahead_of_finalizer

/// Covers: IC-05, SI-07, BRANCH-ACCEPT-MISSING-FINALIZER-WIRING
/// Contract: a Compensable stage with compensation_wired true and finalizer_wired false returns MissingFinalizerWiring.
/// Arrange: default Compensable declaration and plan params with compensation_wired true and finalizer_wired false.
/// Act: invoke accept_redirect.
/// Assert: returns Err(MissingFinalizerWiring { member: Npm, finality_mode: Compensable }).
#[test]
fn accept_redirect_refuses_missing_finalizer_wiring() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        compensation_wired: Some(true),
        finalizer_wired: Some(false),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            execution_scope: None,
        },
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides::default());

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::MissingFinalizerWiring {
            member: RedirectIdentifier::Npm,
            finality_mode: RedirectFinalityMode::Compensable,
        })
    );
} // accept_redirect_refuses_missing_finalizer_wiring

/// Covers: IC-05, SI-07, BRANCH-ACCEPT-CRASH-REPETITION-DISALLOWED
/// Contract: a declaration with MayRepeatAfterCrash refused when plan_params.allow_crash_repetition is false returns CrashRepetitionDisallowed.
/// Arrange: declaration with MayRepeatAfterCrash and plan params with allow_crash_repetition false.
/// Act: invoke accept_redirect.
/// Assert: returns Err(CrashRepetitionDisallowed { member: Npm, declared_mode: MayRepeatAfterCrash }).
#[test]
fn accept_redirect_refuses_disallowed_crash_repetition() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        crash_repetition_mode: Some(RedirectCrashRepetitionMode::MayRepeatAfterCrash),
        ..Default::default()
    });
    let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        allow_crash_repetition: Some(false),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            execution_scope: None,
        },
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides::default());

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::CrashRepetitionDisallowed {
            member: RedirectIdentifier::Npm,
            declared_mode: RedirectCrashRepetitionMode::MayRepeatAfterCrash,
        })
    );
} // accept_redirect_refuses_disallowed_crash_repetition

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-DISALLOWED-EXECUTION-SCOPE
/// Contract: every incompatible (operation, execution_scope) pairing fails closed with DisallowedExecutionScope.
/// Arrange: default declaration and all five disallowed (RedirectOperationKind, ExecutionIdempotencyScopeKind) combinations.
/// Act: invoke accept_redirect for each disallowed pairing.
/// Assert: each call returns Err(DisallowedExecutionScope { member: Npm, operation, scope_kind }).
#[test]
fn accept_redirect_refuses_every_disallowed_execution_scope_pairing() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides::default());
    let disallowed = [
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

    for (operation, scope_kind) in disallowed {
        let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
            operation: Some(operation),
            ..Default::default()
        });
        let params = build_redirect_acceptance_params(
            &declaration,
            RedirectAcceptanceParamsOverrides {
                plan_params: Some(plan_params),
                execution_scope: Some(Some(scope_kind)),
            },
        );

        // Act
        let result = accept_redirect(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(RedirectCompositionRefusal::DisallowedExecutionScope {
                member: RedirectIdentifier::Npm,
                operation,
                scope_kind,
            })
        );
    }
} // accept_redirect_refuses_every_disallowed_execution_scope_pairing

/// Covers: IC-05, SI-07, BRANCH-ACCEPT-UNACCEPTED-SCOPE
/// Contract: a planned RedirectScope absent from declaration.accepted_scopes returns UnacceptedScope with the member's accepted_scopes set.
/// Arrange: declaration accepting only User and Project scopes and plan params requesting CustomRegistry.
/// Act: invoke accept_redirect.
/// Assert: returns Err(UnacceptedScope) matching member, CustomRegistry, and {User, Project}.
#[test]
fn accept_redirect_refuses_unaccepted_scope() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let accepted_scopes: BTreeSet<RedirectScope> = [RedirectScope::User, RedirectScope::Project]
        .into_iter()
        .collect();
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_scopes: Some(accepted_scopes.clone()),
        ..Default::default()
    });
    let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        scope: Some(RedirectScope::CustomRegistry),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            execution_scope: None,
        },
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides::default());

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::UnacceptedScope(Box::new(
            RedirectUnacceptedScope {
                member: RedirectIdentifier::Npm,
                requested_scope: RedirectScope::CustomRegistry,
                accepted_scopes,
            }
        )))
    );
} // accept_redirect_refuses_unaccepted_scope

/// Covers: IC-05, SI-07, BRANCH-ACCEPT-UNACCEPTED-BACKUP-POLICY
/// Contract: a planned RedirectBackupPolicy absent from declaration.accepted_backup_policies returns UnacceptedBackupPolicy.
/// Arrange: declaration accepting only FailClosedOnConfigDrift and plan params requesting ForceRestoreFromSnapshotOnDrift.
/// Act: invoke accept_redirect.
/// Assert: returns Err(UnacceptedBackupPolicy) matching member, ForceRestoreFromSnapshotOnDrift, and {FailClosedOnConfigDrift}.
#[test]
fn accept_redirect_refuses_unaccepted_backup_policy() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let accepted_backup_policies: BTreeSet<RedirectBackupPolicy> =
        [RedirectBackupPolicy::FailClosedOnConfigDrift]
            .into_iter()
            .collect();
    let declaration = build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides {
        accepted_backup_policies: Some(accepted_backup_policies.clone()),
        ..Default::default()
    });
    let plan_params = build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides {
        backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
        ..Default::default()
    });
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            execution_scope: None,
        },
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides::default());

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::UnacceptedBackupPolicy(
            Box::new(RedirectUnacceptedBackupPolicy {
                member: RedirectIdentifier::Npm,
                requested_backup_policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
                accepted_backup_policies,
            })
        ))
    );
} // accept_redirect_refuses_unaccepted_backup_policy

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-SCOPE-TARGET-SCOPE-MISMATCH
/// Contract: when payload.scope_target.scoped_binding.scope() differs from plan_params.scope, accept_redirect returns ScopeTargetScopeMismatch.
/// Arrange: default declaration, plan params targeting Project, and payload.scope_target carrying User binding.
/// Act: invoke accept_redirect.
/// Assert: returns Err(ScopeTargetScopeMismatch) with ScopeTargetMatchesPlanParams, planned Project, and input User.
#[test]
fn accept_redirect_refuses_scope_target_scope_mismatch() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides::default(),
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            scoped_binding: Some(RedirectScopedBindingForm::User),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(RedirectCompositionRefusal::ScopeTargetScopeMismatch {
            member: RedirectIdentifier::Npm,
            relation: RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams,
            planned_scope: RedirectScope::Project,
            input_scope: RedirectScope::User,
        })
    );
} // accept_redirect_refuses_scope_target_scope_mismatch

/// Covers: IC-05, IC-06, BRANCH-ACCEPT-SCOPE-TARGET-BACKUP-POLICY-MISMATCH
/// Contract: when scope matches but payload.scope_target.backup_policy differs from plan_params.backup_policy, accept_redirect returns ScopeTargetBackupPolicyMismatch.
/// Arrange: default declaration, plan params requesting FailClosedOnConfigDrift, and payload.scope_target carrying ForceRestoreFromSnapshotOnDrift.
/// Act: invoke accept_redirect.
/// Assert: returns Err(ScopeTargetBackupPolicyMismatch) with ScopeTargetMatchesPlanParams and both policies.
#[test]
fn accept_redirect_refuses_scope_target_backup_policy_mismatch() {
    // Arrange
    let deps = build_redirect_acceptance_deps(RedirectAcceptanceDepsOverrides::default());
    let declaration =
        build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default());
    let params = build_redirect_acceptance_params(
        &declaration,
        RedirectAcceptanceParamsOverrides::default(),
    );
    let payload = build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
        scope_target: Some(build_redirect_scope_form(RedirectScopeFormOverrides {
            backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
            ..Default::default()
        })),
        ..Default::default()
    });

    // Act
    let result = accept_redirect(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(
            RedirectCompositionRefusal::ScopeTargetBackupPolicyMismatch {
                member: RedirectIdentifier::Npm,
                relation: RedirectCrossSlotRelation::ScopeTargetMatchesPlanParams,
                planned_backup_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
                input_backup_policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
            }
        )
    );
} // accept_redirect_refuses_scope_target_backup_policy_mismatch
