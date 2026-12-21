//! Unit tests for `LifecycleMemberDeclaration` verified/boundary constructors, accessors, and crash-repetition lookup.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use super::interface::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleDeclaredSetField,
    LifecycleFinalityMode, LifecycleHostPlatform, LifecycleLockScopeAdmission,
    LifecycleMemberFinalityProfile, LifecycleOperationKind, LifecyclePrimaryMutationOperation,
    LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScopeAdmission,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::LifecycleMemberDeclaration;
use super::mock::{
    LifecycleMemberDeclarationBoundaryParamsOverrides, LifecycleMemberDeclarationParamsOverrides,
    build_lifecycle_member_declaration, build_lifecycle_member_declaration_boundary_params,
};

/// Covers: SI-06@v2, IC-03@v2, BRANCH-MEMBER-DECLARATION-NEW-AND-ACCESSORS, BRANCH-MEMBER-DECLARATION-TRY-NEW-EMPTY-SET-REFUSED, BRANCH-MEMBER-DECLARATION-TRY-NEW-FINALITY-OR-FORM-SET-REFUSED, BRANCH-MEMBER-DECLARATION-TRY-NEW-VALID, BRANCH-MEMBER-CRASH-REPETITION-LOOKUP
/// Contract: LifecycleMemberDeclaration::new expands closed admission sums cleanly with has_inner_family_selections == false, try_new enforces non-empty sets and consistency, and crash_repetition_for_operation distinguishes inspection, explicit crash-repeating, and default mutations.
/// Arrange: verified member declaration with StartService in crash_repeating_primary_mutations plus invalid and valid boundary params.
/// Act: query accessors, crash_repetition_for_operation, and try_new across empty-set, missing-saga, unadmitted-primary, bad-crash-repeat, inconsistent-form, and valid inputs.
/// Assert: every valid projection matches and every boundary violation returns its exact typed error.
#[test]
fn member_declaration_expands_sets_enforces_boundary_rules_and_resolves_crash_repetition() {
    // Arrange
    let decl = build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
        privilege_admission: Some(LifecyclePrivilegeScopeAdmission::SystemElevatedOnly),
        lock_admission: Some(LifecycleLockScopeAdmission::MachineSingleInstanceOnly),
        principal_admission: Some(LifecyclePrincipalWidthAdmission::EvmBytes20Only),
        finality_profile: Some(LifecycleMemberFinalityProfile::CompensableOnly {
            refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
            default_crash_repetition: LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
        }),
        crash_repeating_primary_mutations: Some(BTreeSet::from([
            LifecyclePrimaryMutationOperation::StartService,
        ])),
        ..Default::default()
    });

    // Act
    let empty_priv =
        LifecycleMemberDeclaration::try_new(build_lifecycle_member_declaration_boundary_params(
            LifecycleMemberDeclarationBoundaryParamsOverrides {
                accepted_privilege_scopes: Some(BTreeSet::new()),
                ..Default::default()
            },
        ));
    let mut ops_without_saga = decl.accepted_operations().clone();
    ops_without_saga.remove(&LifecycleOperationKind::CompensateService);
    let missing_saga =
        LifecycleMemberDeclaration::try_new(build_lifecycle_member_declaration_boundary_params(
            LifecycleMemberDeclarationBoundaryParamsOverrides {
                accepted_operations: Some(ops_without_saga),
                ..Default::default()
            },
        ));
    let unadmitted_primary =
        LifecycleMemberDeclaration::try_new(build_lifecycle_member_declaration_boundary_params(
            LifecycleMemberDeclarationBoundaryParamsOverrides {
                accepted_finality_modes: Some(BTreeSet::from([LifecycleFinalityMode::Resumable])),
                ..Default::default()
            },
        ));
    let non_mutating_crash =
        LifecycleMemberDeclaration::try_new(build_lifecycle_member_declaration_boundary_params(
            LifecycleMemberDeclarationBoundaryParamsOverrides {
                crash_repeating_operations: Some(BTreeSet::from([
                    LifecycleOperationKind::InspectLock,
                ])),
                ..Default::default()
            },
        ));
    let mut reduced_ops = decl.accepted_operations().clone();
    reduced_ops.remove(&LifecycleOperationKind::RestartService);
    let unadmitted_crash =
        LifecycleMemberDeclaration::try_new(build_lifecycle_member_declaration_boundary_params(
            LifecycleMemberDeclarationBoundaryParamsOverrides {
                accepted_operations: Some(reduced_ops),
                crash_repeating_operations: Some(BTreeSet::from([
                    LifecycleOperationKind::RestartService,
                ])),
                ..Default::default()
            },
        ));
    let inconsistent_forms =
        LifecycleMemberDeclaration::try_new(build_lifecycle_member_declaration_boundary_params(
            LifecycleMemberDeclarationBoundaryParamsOverrides {
                host_platform: Some(LifecycleHostPlatform::Windows),
                accepted_command_forms: Some(decl.accepted_command_forms().clone()),
                ..Default::default()
            },
        ));
    let valid_boundary =
        LifecycleMemberDeclaration::try_new(build_lifecycle_member_declaration_boundary_params(
            LifecycleMemberDeclarationBoundaryParamsOverrides::default(),
        ));

    // Assert
    assert!(!decl.has_inner_family_selections());
    assert!(
        decl.accepted_operations()
            .contains(&LifecycleOperationKind::FinalizeService)
    );
    assert!(
        decl.accepted_operations()
            .contains(&LifecycleOperationKind::CompensateService)
    );
    assert_eq!(
        decl.crash_repetition_for_operation(LifecycleOperationKind::InspectService),
        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
    );
    assert_eq!(
        decl.crash_repetition_for_operation(LifecycleOperationKind::StartService),
        LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
    );
    assert_eq!(
        decl.crash_repetition_for_operation(LifecycleOperationKind::InstallService),
        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
    );
    assert_eq!(
        empty_priv,
        Err(LifecycleDeclarationError::EmptyDeclaredSet {
            field: LifecycleDeclaredSetField::AcceptedPrivilegeScopes,
        })
    );
    assert_eq!(
        missing_saga,
        Err(LifecycleDeclarationError::CompensableMemberMissingSagaOperations)
    );
    assert_eq!(
        unadmitted_primary,
        Err(LifecycleDeclarationError::PrimaryFinalityNotAdmitted {
            finality_mode: LifecycleFinalityMode::Compensable,
        })
    );
    assert_eq!(
        non_mutating_crash,
        Err(
            LifecycleDeclarationError::NonMutatingCrashRepetitionOperation {
                operation: LifecycleOperationKind::InspectLock,
            }
        )
    );
    assert_eq!(
        unadmitted_crash,
        Err(
            LifecycleDeclarationError::UnadmittedCrashRepetitionOperation {
                operation: LifecycleOperationKind::RestartService,
            }
        )
    );
    assert_eq!(
        inconsistent_forms,
        Err(LifecycleDeclarationError::InconsistentDeclaredFormSets)
    );
    assert_eq!(
        valid_boundary,
        Ok(build_lifecycle_member_declaration(
            LifecycleMemberDeclarationParamsOverrides::default(),
        ))
    );
} // member_declaration_expands_sets_enforces_boundary_rules_and_resolves_crash_repetition
