//! Unit tests proving fixed Windows SCM declaration constants, slot constructors, and lock-scope narrowing branches (`SI-06@v2`, `IC-03@v2`).

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalityMode,
    LifecycleFinalitySpec, LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
    LifecycleMemberDeclaration, LifecycleMemberFinalityProfile, LifecycleOperationKind,
    LifecyclePrimaryMutationOperation, LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope,
    LifecyclePrivilegeScopeAdmission, LifecycleRefusalPosture,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::settings::{
    WindowsServiceLifecycleSettingsOverrides, build_windows_service_lifecycle_settings,
};

use super::{
    WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS, WINDOWS_SERVICE_HAS_INNER_FAMILY_SELECTIONS,
    WINDOWS_SERVICE_LIFECYCLE_FINALITY_PROFILE, WINDOWS_SERVICE_LIFECYCLE_PRINCIPAL_ADMISSION,
    WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_ADMISSION, WindowsServiceLifecycleDeclarationDeps,
    WindowsServiceLifecycleDeclarationDepsOverrides, WindowsServiceLifecycleDeclarationFn,
    WindowsServiceLifecycleDeclarationParams, WindowsServiceLifecycleDeclarationParamsOverrides,
    build_windows_service_lifecycle_declaration, build_windows_service_lifecycle_declaration_deps,
    build_windows_service_lifecycle_declaration_params, windows_service_lifecycle_declaration,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_fixed_windows_scm_invariants(declaration: &LifecycleMemberDeclaration) {
    assert_eq!(
        declaration.identifier(),
        LifecycleIdentifier::WindowsService
    );
    assert_eq!(declaration.host_platform(), LifecycleHostPlatform::Windows);
    assert_eq!(
        declaration.accepted_privilege_scopes(),
        &BTreeSet::from([LifecyclePrivilegeScope::SystemElevated])
    );
    assert_eq!(
        declaration.accepted_principal_id_forms(),
        &BTreeSet::from([
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ])
    );
    assert_eq!(
        declaration.accepted_suite_id_forms(),
        &BTreeSet::from([CompatibilitySuiteIdFormDescriptor::CanonicalBytes64])
    );
    assert_eq!(
        declaration.accepted_binary_root_codecs(),
        &BTreeSet::from([MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi])
    );
    assert_eq!(
        declaration.accepted_operations(),
        &BTreeSet::from(LifecycleOperationKind::ALL)
    );
    assert_eq!(declaration.accepted_operations().len(), 12);
    assert!(
        declaration
            .accepted_operations()
            .contains(&LifecycleOperationKind::FinalizeService)
    );
    assert!(
        declaration
            .accepted_operations()
            .contains(&LifecycleOperationKind::CompensateService)
    );
    assert_eq!(
        declaration.accepted_finality_modes(),
        &BTreeSet::from([
            LifecycleFinalityMode::Compensable,
            LifecycleFinalityMode::Resumable,
        ])
    );
    assert_eq!(
        declaration.finality_declaration().finality_mode(),
        LifecycleFinalityMode::Compensable
    );
    assert_eq!(
        declaration.finality_declaration().refusal_posture(),
        LifecycleRefusalPosture::MayFollowOwnEffect
    );
    assert_eq!(
        declaration
            .finality_declaration()
            .default_crash_repetition(),
        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
    );
    assert!(
        declaration
            .finality_declaration()
            .can_refuse_after_admission()
    );
    assert!(
        declaration
            .finality_declaration()
            .refusal_can_follow_own_effect()
    );
    let expected_crash_repeating = BTreeSet::from([
        LifecycleOperationKind::StartService,
        LifecycleOperationKind::StopService,
        LifecycleOperationKind::RestartService,
    ]);
    assert_eq!(
        declaration.crash_repeating_operations(),
        &expected_crash_repeating
    );
    for operation in LifecycleOperationKind::ALL {
        let expected_behavior = if expected_crash_repeating.contains(&operation) {
            LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
        } else {
            LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
        };
        assert_eq!(
            declaration.crash_repetition_for_operation(operation),
            expected_behavior
        );
    }
    assert!(!declaration.has_inner_family_selections());
    assert_eq!(
        declaration.has_inner_family_selections(),
        WINDOWS_SERVICE_HAS_INNER_FAMILY_SELECTIONS
    );
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-SLOT-CONSTRUCTORS
/// Contract: WindowsServiceLifecycleDeclarationDeps::empty and WindowsServiceLifecycleDeclarationParams::empty construct the fieldless Copy four-slot structs matching test-support builders without production Default impls.
/// Arrange: Send + Sync + 'static type checks, function pointer binding to WindowsServiceLifecycleDeclarationFn, and test-support override structs.
/// Act: construct deps and params via empty() and via test-support builders, and inspect fixed declaration constants.
/// Assert: empty() values equal builder values, constants match Windows SCM invariants with strictly ascending crash-repeating mutations, and fn_ptr coerces cleanly.
#[test]
fn slot_constructors_and_fixed_constants_match_windows_scm_declaration_surface() {
    // Arrange
    assert_send_sync_static::<WindowsServiceLifecycleDeclarationDeps>();
    assert_send_sync_static::<WindowsServiceLifecycleDeclarationParams>();
    assert_send_sync_static::<LifecycleMemberDeclaration>();
    let fn_ptr: WindowsServiceLifecycleDeclarationFn = windows_service_lifecycle_declaration;

    // Act
    let deps_empty = WindowsServiceLifecycleDeclarationDeps::empty();
    let params_empty = WindowsServiceLifecycleDeclarationParams::empty();
    let deps_built = build_windows_service_lifecycle_declaration_deps(
        WindowsServiceLifecycleDeclarationDepsOverrides::default(),
    );
    let params_built = build_windows_service_lifecycle_declaration_params(
        WindowsServiceLifecycleDeclarationParamsOverrides::default(),
    );
    let settings = build_windows_service_lifecycle_settings(
        WindowsServiceLifecycleSettingsOverrides::default(),
    );
    let via_fn_ptr = fn_ptr(&deps_empty, params_empty, &settings);

    // Assert
    assert_eq!(deps_empty, WindowsServiceLifecycleDeclarationDeps {});
    assert_eq!(params_empty, WindowsServiceLifecycleDeclarationParams {});
    assert_eq!(deps_empty, deps_built);
    assert_eq!(params_empty, params_built);
    assert_eq!(
        WINDOWS_SERVICE_LIFECYCLE_PRIVILEGE_ADMISSION,
        LifecyclePrivilegeScopeAdmission::SystemElevatedOnly
    );
    assert_eq!(
        WINDOWS_SERVICE_LIFECYCLE_PRINCIPAL_ADMISSION,
        LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64
    );
    assert_eq!(
        WINDOWS_SERVICE_LIFECYCLE_FINALITY_PROFILE,
        LifecycleMemberFinalityProfile::CompensableAndResumable {
            primary_finality: LifecycleFinalitySpec::Compensable {
                refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            },
        }
    );
    assert_eq!(
        WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS,
        [
            LifecyclePrimaryMutationOperation::StartService,
            LifecyclePrimaryMutationOperation::StopService,
            LifecyclePrimaryMutationOperation::RestartService,
        ]
    );
    assert!(
        WINDOWS_SERVICE_CRASH_REPEATING_PRIMARY_MUTATIONS
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    const {
        assert!(!WINDOWS_SERVICE_HAS_INNER_FAMILY_SELECTIONS);
    }
    assert_fixed_windows_scm_invariants(&via_fn_ptr);
} // slot_constructors_and_fixed_constants_match_windows_scm_declaration_surface

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-MACHINE-LOCK-SCOPE-ONLY
/// Contract: windows_service_lifecycle_declaration narrows MachineSingleInstance-only validated settings to {MachineSingleInstance} alongside all fixed Windows SCM invariants.
/// Arrange: default fail-closed WindowsServiceLifecycleSettings admitting only LifecycleLockScope::MachineSingleInstance.
/// Act: invoke windows_service_lifecycle_declaration and build_windows_service_lifecycle_declaration with default overrides.
/// Assert: both declarations match identically, accepted_lock_scopes equals {MachineSingleInstance}, and all fixed Windows SCM invariants hold.
#[test]
fn declaration_narrows_machine_single_instance_lock_scope_only() {
    // Arrange
    let deps = WindowsServiceLifecycleDeclarationDeps::empty();
    let params = WindowsServiceLifecycleDeclarationParams::empty();
    let settings =
        build_windows_service_lifecycle_settings(WindowsServiceLifecycleSettingsOverrides {
            allowed_lock_scopes: Some(BTreeSet::from([LifecycleLockScope::MachineSingleInstance])),
            ..WindowsServiceLifecycleSettingsOverrides::default()
        });

    // Act
    let declaration = windows_service_lifecycle_declaration(&deps, params, &settings);
    let built = build_windows_service_lifecycle_declaration(
        WindowsServiceLifecycleSettingsOverrides::default(),
    );

    // Assert
    assert_eq!(declaration, built);
    assert_eq!(
        declaration.accepted_lock_scopes(),
        &BTreeSet::from([LifecycleLockScope::MachineSingleInstance])
    );
    assert_fixed_windows_scm_invariants(&declaration);
} // declaration_narrows_machine_single_instance_lock_scope_only

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-USER-PRINCIPAL-LOCK-SCOPE-ONLY
/// Contract: windows_service_lifecycle_declaration narrows UserPrincipalSingleInstance-only validated settings to {UserPrincipalSingleInstance} alongside all fixed Windows SCM invariants.
/// Arrange: validated WindowsServiceLifecycleSettings admitting only LifecycleLockScope::UserPrincipalSingleInstance.
/// Act: invoke windows_service_lifecycle_declaration(&deps, params, &settings).
/// Assert: accepted_lock_scopes equals {UserPrincipalSingleInstance} and all fixed Windows SCM invariants hold.
#[test]
fn declaration_narrows_user_principal_single_instance_lock_scope_only() {
    // Arrange
    let deps = WindowsServiceLifecycleDeclarationDeps::empty();
    let params = WindowsServiceLifecycleDeclarationParams::empty();
    let settings =
        build_windows_service_lifecycle_settings(WindowsServiceLifecycleSettingsOverrides {
            allowed_lock_scopes: Some(BTreeSet::from([
                LifecycleLockScope::UserPrincipalSingleInstance,
            ])),
            ..WindowsServiceLifecycleSettingsOverrides::default()
        });

    // Act
    let declaration = windows_service_lifecycle_declaration(&deps, params, &settings);

    // Assert
    assert_eq!(
        declaration.accepted_lock_scopes(),
        &BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])
    );
    assert_fixed_windows_scm_invariants(&declaration);
} // declaration_narrows_user_principal_single_instance_lock_scope_only

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-BOTH-LOCK-SCOPES
/// Contract: windows_service_lifecycle_declaration narrows dual-lock-scope validated settings to {MachineSingleInstance, UserPrincipalSingleInstance} alongside all fixed Windows SCM invariants.
/// Arrange: validated WindowsServiceLifecycleSettings admitting both MachineSingleInstance and UserPrincipalSingleInstance.
/// Act: invoke windows_service_lifecycle_declaration(&deps, params, &settings).
/// Assert: accepted_lock_scopes equals {MachineSingleInstance, UserPrincipalSingleInstance} and all fixed Windows SCM invariants hold.
#[test]
fn declaration_admits_both_lock_scopes_when_both_configured() {
    // Arrange
    let deps = WindowsServiceLifecycleDeclarationDeps::empty();
    let params = WindowsServiceLifecycleDeclarationParams::empty();
    let both_scopes = BTreeSet::from([
        LifecycleLockScope::MachineSingleInstance,
        LifecycleLockScope::UserPrincipalSingleInstance,
    ]);
    let settings =
        build_windows_service_lifecycle_settings(WindowsServiceLifecycleSettingsOverrides {
            allowed_lock_scopes: Some(both_scopes.clone()),
            ..WindowsServiceLifecycleSettingsOverrides::default()
        });

    // Act
    let declaration = windows_service_lifecycle_declaration(&deps, params, &settings);

    // Assert
    assert_eq!(declaration.accepted_lock_scopes(), &both_scopes);
    assert_fixed_windows_scm_invariants(&declaration);
} // declaration_admits_both_lock_scopes_when_both_configured
