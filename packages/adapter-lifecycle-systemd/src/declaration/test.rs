//! Unit tests proving static and settings-narrowed `SystemdLifecycleDeclaration` branches and projections (`SI-06@v2`, `IC-03@v2`).

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior, LifecycleFinalityMode,
    LifecycleFinalitySpec, LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope,
    LifecycleLockScopeAdmission, LifecycleMemberFinalityProfile, LifecycleOperationKind,
    LifecyclePrimaryMutationOperation, LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope,
    LifecyclePrivilegeScopeAdmission, LifecycleRefusalPosture,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::settings::{
    SYSTEMD_LIFECYCLE_HOST_PLATFORM, SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER,
    SystemdLifecycleSettingsOverrides, build_systemd_lifecycle_settings,
};

use super::{
    DeclareSystemdLifecycleDepsOverrides, DeclareSystemdLifecycleFn,
    DeclareSystemdLifecycleParamsOverrides, DeclareSystemdLifecyclePayloadOverrides,
    SYSTEMD_CRASH_REPEATING_PRIMARY_MUTATIONS, SYSTEMD_DECLARATION_FINALITY_PROFILE,
    SYSTEMD_DECLARATION_HOST_PLATFORM, SYSTEMD_DECLARATION_IDENTIFIER,
    SYSTEMD_DECLARATION_LOCK_ADMISSION, SYSTEMD_DECLARATION_PRINCIPAL_ADMISSION,
    SYSTEMD_DECLARATION_PRIVILEGE_ADMISSION, SYSTEMD_INNER_FAMILY_SELECTIONS,
    SystemdLifecycleDeclaration, build_declare_systemd_lifecycle_deps,
    build_declare_systemd_lifecycle_params, build_declare_systemd_lifecycle_payload,
    build_systemd_lifecycle_declaration, declare_systemd_lifecycle, mock_declare_systemd_lifecycle,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-STATIC-DECLARATION-FULL-CAPABILITY
/// Contract: SystemdLifecycleDeclaration::static_declaration admits both privilege scopes, both lock scopes, both principal widths, both finality modes with saga completions, RestartService crash repetition, and zero inner family selections.
/// Arrange: fixed systemd declaration constants and static_declaration entrypoint.
/// Act: invoke SystemdLifecycleDeclaration::static_declaration() and inspect its sealed LifecycleMemberDeclaration.
/// Assert: identifier, host platform, scope sets, principal/suite/codec sets, finality profile, saga completions, crash-repeating set, inner-family flag, and Send + Sync + 'static bounds all match the full Linux systemd capability.
#[test]
fn static_declaration_exposes_full_linux_systemd_capability() {
    // Arrange
    assert_send_sync_static::<SystemdLifecycleDeclaration>();
    let expected_privileges = BTreeSet::from([
        LifecyclePrivilegeScope::SystemElevated,
        LifecyclePrivilegeScope::UserPersistent,
    ]);
    let expected_locks = BTreeSet::from([
        LifecycleLockScope::MachineSingleInstance,
        LifecycleLockScope::UserPrincipalSingleInstance,
    ]);
    let expected_principals = BTreeSet::from([
        PrincipalIdFormDescriptor::EvmBytes20,
        PrincipalIdFormDescriptor::ProtocolBytes64,
    ]);
    let expected_finalities = BTreeSet::from([
        LifecycleFinalityMode::Compensable,
        LifecycleFinalityMode::Resumable,
    ]);

    // Act
    let declaration = SystemdLifecycleDeclaration::static_declaration();
    let member = declaration.member_declaration();

    // Assert
    assert_eq!(
        SYSTEMD_DECLARATION_IDENTIFIER,
        SYSTEMD_LIFECYCLE_MEMBER_IDENTIFIER
    );
    assert_eq!(
        SYSTEMD_DECLARATION_HOST_PLATFORM,
        SYSTEMD_LIFECYCLE_HOST_PLATFORM
    );
    assert_eq!(
        SYSTEMD_DECLARATION_PRIVILEGE_ADMISSION,
        LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent
    );
    assert_eq!(
        SYSTEMD_DECLARATION_LOCK_ADMISSION,
        LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance
    );
    assert_eq!(
        SYSTEMD_DECLARATION_PRINCIPAL_ADMISSION,
        LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64
    );
    assert_eq!(
        SYSTEMD_DECLARATION_FINALITY_PROFILE,
        LifecycleMemberFinalityProfile::CompensableAndResumable {
            primary_finality: LifecycleFinalitySpec::Compensable {
                refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            },
        }
    );
    assert_eq!(
        SYSTEMD_CRASH_REPEATING_PRIMARY_MUTATIONS,
        [LifecyclePrimaryMutationOperation::RestartService]
    );
    const {
        assert!(!SYSTEMD_INNER_FAMILY_SELECTIONS);
    }
    assert_eq!(
        declaration.has_inner_family_selections(),
        SYSTEMD_INNER_FAMILY_SELECTIONS
    );

    assert_eq!(member.identifier(), LifecycleIdentifier::Systemd);
    assert_eq!(member.host_platform(), LifecycleHostPlatform::Linux);
    assert_eq!(member.accepted_privilege_scopes(), &expected_privileges);
    assert_eq!(member.accepted_lock_scopes(), &expected_locks);
    assert_eq!(member.accepted_principal_id_forms(), &expected_principals);
    assert_eq!(
        member.accepted_suite_id_forms(),
        &BTreeSet::from(CompatibilitySuiteIdFormDescriptor::ALL)
    );
    assert_eq!(
        member.accepted_binary_root_codecs(),
        &BTreeSet::from(MerkleCodecKind::ALL)
    );
    assert_eq!(member.accepted_finality_modes(), &expected_finalities);
    assert_eq!(
        member.finality_declaration().finality_mode(),
        LifecycleFinalityMode::Compensable
    );
    assert_eq!(
        member.finality_declaration().refusal_posture(),
        LifecycleRefusalPosture::PreEffectOnly
    );
    assert!(member.finality_declaration().can_refuse_after_admission());
    assert!(
        member
            .accepted_operations()
            .contains(&LifecycleOperationKind::FinalizeService)
    );
    assert!(
        member
            .accepted_operations()
            .contains(&LifecycleOperationKind::CompensateService)
    );
    assert_eq!(
        member.crash_repeating_operations(),
        &BTreeSet::from([LifecycleOperationKind::RestartService])
    );
    assert!(!member.has_inner_family_selections());
} // static_declaration_exposes_full_linux_systemd_capability

/// Covers: SI-06@v2, IC-03@v2, BRANCH-FROM-VALIDATED-PRIVILEGE-SYSTEM-ONLY
/// Contract: SystemdLifecycleDeclaration::from_validated maps SystemElevated-only validated settings to SystemElevatedOnly.
/// Arrange: validated SystemdLifecycleSettings admitting only LifecyclePrivilegeScope::SystemElevated.
/// Act: invoke SystemdLifecycleDeclaration::from_validated(&settings).
/// Assert: privilege_admission is SystemElevatedOnly and member_declaration().accepted_privilege_scopes() equals {SystemElevated}.
#[test]
fn from_validated_narrows_privilege_scope_to_system_elevated_only() {
    // Arrange
    let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
        allowed_privilege_scopes: Some(BTreeSet::from([LifecyclePrivilegeScope::SystemElevated])),
        ..SystemdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = SystemdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(
        declaration.privilege_admission(),
        LifecyclePrivilegeScopeAdmission::SystemElevatedOnly
    );
    assert_eq!(
        declaration.member_declaration().accepted_privilege_scopes(),
        &BTreeSet::from([LifecyclePrivilegeScope::SystemElevated])
    );
} // from_validated_narrows_privilege_scope_to_system_elevated_only

/// Covers: SI-06@v2, IC-03@v2, BRANCH-FROM-VALIDATED-PRIVILEGE-USER-ONLY
/// Contract: SystemdLifecycleDeclaration::from_validated maps UserPersistent-only validated settings to UserPersistentOnly.
/// Arrange: validated SystemdLifecycleSettings admitting only LifecyclePrivilegeScope::UserPersistent.
/// Act: invoke SystemdLifecycleDeclaration::from_validated(&settings).
/// Assert: privilege_admission is UserPersistentOnly and member_declaration().accepted_privilege_scopes() equals {UserPersistent}.
#[test]
fn from_validated_narrows_privilege_scope_to_user_persistent_only() {
    // Arrange
    let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
        allowed_privilege_scopes: Some(BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])),
        ..SystemdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = SystemdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(
        declaration.privilege_admission(),
        LifecyclePrivilegeScopeAdmission::UserPersistentOnly
    );
    assert_eq!(
        declaration.member_declaration().accepted_privilege_scopes(),
        &BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])
    );
} // from_validated_narrows_privilege_scope_to_user_persistent_only

/// Covers: SI-06@v2, IC-03@v2, BRANCH-FROM-VALIDATED-PRIVILEGE-BOTH
/// Contract: SystemdLifecycleDeclaration::from_validated maps dual-privilege validated settings to SystemElevatedAndUserPersistent.
/// Arrange: validated SystemdLifecycleSettings admitting both SystemElevated and UserPersistent.
/// Act: invoke SystemdLifecycleDeclaration::from_validated(&settings).
/// Assert: privilege_admission is SystemElevatedAndUserPersistent and accepted_privilege_scopes equals {SystemElevated, UserPersistent}.
#[test]
fn from_validated_admits_both_privilege_scopes_when_both_configured() {
    // Arrange
    let both = BTreeSet::from([
        LifecyclePrivilegeScope::SystemElevated,
        LifecyclePrivilegeScope::UserPersistent,
    ]);
    let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
        allowed_privilege_scopes: Some(both.clone()),
        ..SystemdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = SystemdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(
        declaration.privilege_admission(),
        LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent
    );
    assert_eq!(
        declaration.member_declaration().accepted_privilege_scopes(),
        &both
    );
} // from_validated_admits_both_privilege_scopes_when_both_configured

/// Covers: IC-03@v2, BRANCH-FROM-VALIDATED-LOCK-MACHINE-ONLY
/// Contract: SystemdLifecycleDeclaration::from_validated maps MachineSingleInstance-only validated settings to MachineSingleInstanceOnly.
/// Arrange: validated SystemdLifecycleSettings admitting only LifecycleLockScope::MachineSingleInstance.
/// Act: invoke SystemdLifecycleDeclaration::from_validated(&settings).
/// Assert: lock_admission is MachineSingleInstanceOnly and accepted_lock_scopes equals {MachineSingleInstance}.
#[test]
fn from_validated_narrows_lock_scope_to_machine_only() {
    // Arrange
    let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
        allowed_lock_scopes: Some(BTreeSet::from([LifecycleLockScope::MachineSingleInstance])),
        ..SystemdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = SystemdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(
        declaration.lock_admission(),
        LifecycleLockScopeAdmission::MachineSingleInstanceOnly
    );
    assert_eq!(
        declaration.member_declaration().accepted_lock_scopes(),
        &BTreeSet::from([LifecycleLockScope::MachineSingleInstance])
    );
} // from_validated_narrows_lock_scope_to_machine_only

/// Covers: IC-03@v2, BRANCH-FROM-VALIDATED-LOCK-USER-PRINCIPAL-ONLY
/// Contract: SystemdLifecycleDeclaration::from_validated maps UserPrincipalSingleInstance-only validated settings to UserPrincipalSingleInstanceOnly.
/// Arrange: validated SystemdLifecycleSettings admitting only LifecycleLockScope::UserPrincipalSingleInstance.
/// Act: invoke SystemdLifecycleDeclaration::from_validated(&settings).
/// Assert: lock_admission is UserPrincipalSingleInstanceOnly and accepted_lock_scopes equals {UserPrincipalSingleInstance}.
#[test]
fn from_validated_narrows_lock_scope_to_user_principal_only() {
    // Arrange
    let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
        allowed_lock_scopes: Some(BTreeSet::from([
            LifecycleLockScope::UserPrincipalSingleInstance,
        ])),
        ..SystemdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = SystemdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(
        declaration.lock_admission(),
        LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
    );
    assert_eq!(
        declaration.member_declaration().accepted_lock_scopes(),
        &BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])
    );
} // from_validated_narrows_lock_scope_to_user_principal_only

/// Covers: IC-03@v2, BRANCH-FROM-VALIDATED-LOCK-BOTH
/// Contract: SystemdLifecycleDeclaration::from_validated maps dual-lock validated settings to MachineAndUserPrincipalSingleInstance.
/// Arrange: validated SystemdLifecycleSettings admitting both MachineSingleInstance and UserPrincipalSingleInstance.
/// Act: invoke SystemdLifecycleDeclaration::from_validated(&settings).
/// Assert: lock_admission is MachineAndUserPrincipalSingleInstance and accepted_lock_scopes equals {MachineSingleInstance, UserPrincipalSingleInstance}.
#[test]
fn from_validated_admits_both_lock_scopes_when_both_configured() {
    // Arrange
    let both = BTreeSet::from([
        LifecycleLockScope::MachineSingleInstance,
        LifecycleLockScope::UserPrincipalSingleInstance,
    ]);
    let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
        allowed_lock_scopes: Some(both.clone()),
        ..SystemdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = SystemdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(
        declaration.lock_admission(),
        LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance
    );
    assert_eq!(
        declaration.member_declaration().accepted_lock_scopes(),
        &both
    );
} // from_validated_admits_both_lock_scopes_when_both_configured

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-ACCESSORS-AND-PROJECTIONS
/// Contract: SystemdLifecycleDeclaration read-only accessors and into_member_declaration return exact sealed projections with deterministic ordering and zero mutation.
/// Arrange: a static declaration and a narrowed declaration built via test-support builders.
/// Act: query identifier, host_platform, privilege_admission, lock_admission, principal_admission, finality_profile, has_inner_family_selections, member_declaration, and into_member_declaration.
/// Assert: every projection matches its sealed constant or narrowed scope, into_member_declaration equals cloned member_declaration, and Ord/BTreeSet stores distinct declarations deterministically.
#[test]
fn declaration_accessors_and_into_member_declaration_match_sealed_projections() {
    // Arrange
    let narrowed_settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
        allowed_privilege_scopes: Some(BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])),
        allowed_lock_scopes: Some(BTreeSet::from([LifecycleLockScope::MachineSingleInstance])),
        ..SystemdLifecycleSettingsOverrides::default()
    });
    let static_decl = build_systemd_lifecycle_declaration(None);
    let narrowed_decl = build_systemd_lifecycle_declaration(Some(&narrowed_settings));

    // Act
    let expected_member = narrowed_decl.member_declaration().clone();
    let identifier = narrowed_decl.identifier();
    let host_platform = narrowed_decl.host_platform();
    let privilege_admission = narrowed_decl.privilege_admission();
    let lock_admission = narrowed_decl.lock_admission();
    let principal_admission = narrowed_decl.principal_admission();
    let finality_profile = narrowed_decl.finality_profile();
    let inner_family = narrowed_decl.has_inner_family_selections();
    let owned_member = narrowed_decl.clone().into_member_declaration();
    let ordered = BTreeSet::from([static_decl.clone(), narrowed_decl.clone()]);

    // Assert
    assert_eq!(identifier, LifecycleIdentifier::Systemd);
    assert_eq!(host_platform, LifecycleHostPlatform::Linux);
    assert_eq!(
        privilege_admission,
        LifecyclePrivilegeScopeAdmission::UserPersistentOnly
    );
    assert_eq!(
        lock_admission,
        LifecycleLockScopeAdmission::MachineSingleInstanceOnly
    );
    assert_eq!(
        principal_admission,
        LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64
    );
    assert_eq!(finality_profile, SYSTEMD_DECLARATION_FINALITY_PROFILE);
    assert!(!inner_family);
    assert_eq!(owned_member, expected_member);
    assert_eq!(ordered.len(), 2);
} // declaration_accessors_and_into_member_declaration_match_sealed_projections

/// Covers: IC-03@v2, BRANCH-DECLARATION-CRASH-REPETITION-RESTART
/// Contract: crash_repetition_for_operation classifies LifecycleOperationKind::RestartService as MayRepeatAfterCrash.
/// Arrange: a static SystemdLifecycleDeclaration.
/// Act: invoke declaration.crash_repetition_for_operation(LifecycleOperationKind::RestartService).
/// Assert: returns LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash.
#[test]
fn crash_repetition_classifies_restart_service_as_may_repeat_after_crash() {
    // Arrange
    let declaration = SystemdLifecycleDeclaration::static_declaration();

    // Act
    let behavior =
        declaration.crash_repetition_for_operation(LifecycleOperationKind::RestartService);

    // Assert
    assert_eq!(
        behavior,
        LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
    );
} // crash_repetition_classifies_restart_service_as_may_repeat_after_crash

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-CRASH-REPETITION-DEDUPLICATED
/// Contract: crash_repetition_for_operation classifies every LifecycleOperationKind other than RestartService as DeduplicatedByServiceState.
/// Arrange: a static SystemdLifecycleDeclaration and all LifecycleOperationKind::ALL variants excluding RestartService.
/// Act: invoke declaration.crash_repetition_for_operation(op) for every non-restart operation.
/// Assert: every non-restart operation (11 variants) returns LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState.
#[test]
fn crash_repetition_classifies_all_other_operations_as_deduplicated_by_service_state() {
    // Arrange
    let declaration = SystemdLifecycleDeclaration::static_declaration();
    let non_restart_ops: Vec<LifecycleOperationKind> = LifecycleOperationKind::ALL
        .into_iter()
        .filter(|op| *op != LifecycleOperationKind::RestartService)
        .collect();

    // Act
    let behaviors: Vec<LifecycleCrashRepetitionBehavior> = non_restart_ops
        .iter()
        .map(|&op| declaration.crash_repetition_for_operation(op))
        .collect();

    // Assert
    assert_eq!(non_restart_ops.len(), 11);
    assert!(
        behaviors.into_iter().all(
            |behavior| behavior == LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
        )
    );
} // crash_repetition_classifies_all_other_operations_as_deduplicated_by_service_state

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARE-STATIC-WHEN-SETTINGS-ABSENT
/// Contract: declare_systemd_lifecycle delegates infallibly to SystemdLifecycleDeclaration::static_declaration when payload.settings is None.
/// Arrange: DeclareSystemdLifecycleDeps, DeclareSystemdLifecycleParams, and DeclareSystemdLifecyclePayload with settings = None via test-support builders, plus function pointer bindings for production and mock entrypoints.
/// Act: invoke declare_systemd_lifecycle(&deps, params, payload) and mock_declare_systemd_lifecycle(&deps, params, payload) via DeclareSystemdLifecycleFn.
/// Assert: both return values equal SystemdLifecycleDeclaration::static_declaration().
#[test]
fn declare_systemd_lifecycle_returns_static_declaration_when_settings_absent() {
    // Arrange
    let fn_ptr: DeclareSystemdLifecycleFn = declare_systemd_lifecycle;
    let mock_ptr: DeclareSystemdLifecycleFn = mock_declare_systemd_lifecycle;
    let deps = build_declare_systemd_lifecycle_deps(DeclareSystemdLifecycleDepsOverrides {});
    let params = build_declare_systemd_lifecycle_params(DeclareSystemdLifecycleParamsOverrides {});
    let payload =
        build_declare_systemd_lifecycle_payload(DeclareSystemdLifecyclePayloadOverrides::default());

    // Act
    let declared = fn_ptr(&deps, params, payload);
    let mocked = mock_ptr(&deps, params, payload);

    // Assert
    assert_eq!(declared, SystemdLifecycleDeclaration::static_declaration());
    assert_eq!(mocked, SystemdLifecycleDeclaration::static_declaration());
} // declare_systemd_lifecycle_returns_static_declaration_when_settings_absent

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARE-NARROWED-FROM-VALIDATED-SETTINGS
/// Contract: declare_systemd_lifecycle delegates infallibly to SystemdLifecycleDeclaration::from_validated when payload.settings is Some(settings).
/// Arrange: validated SystemdLifecycleSettings with SystemElevated-only privilege scope and UserPrincipalSingleInstance-only lock scope wrapped in DeclareSystemdLifecyclePayload { settings: Some(&settings) }.
/// Act: invoke declare_systemd_lifecycle(&deps, params, payload).
/// Assert: returns the exact declaration produced by SystemdLifecycleDeclaration::from_validated(&settings) with narrowed privilege and lock admissions.
#[test]
fn declare_systemd_lifecycle_returns_narrowed_declaration_when_settings_present() {
    // Arrange
    let settings = build_systemd_lifecycle_settings(SystemdLifecycleSettingsOverrides {
        allowed_privilege_scopes: Some(BTreeSet::from([LifecyclePrivilegeScope::SystemElevated])),
        allowed_lock_scopes: Some(BTreeSet::from([
            LifecycleLockScope::UserPrincipalSingleInstance,
        ])),
        ..SystemdLifecycleSettingsOverrides::default()
    });
    let deps = build_declare_systemd_lifecycle_deps(DeclareSystemdLifecycleDepsOverrides {});
    let params = build_declare_systemd_lifecycle_params(DeclareSystemdLifecycleParamsOverrides {});
    let payload =
        build_declare_systemd_lifecycle_payload(DeclareSystemdLifecyclePayloadOverrides {
            settings: Some(Some(&settings)),
        });

    // Act
    let declared = declare_systemd_lifecycle(&deps, params, payload);

    // Assert
    assert_eq!(
        declared,
        SystemdLifecycleDeclaration::from_validated(&settings)
    );
    assert_eq!(
        declared.privilege_admission(),
        LifecyclePrivilegeScopeAdmission::SystemElevatedOnly
    );
    assert_eq!(
        declared.lock_admission(),
        LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
    );
} // declare_systemd_lifecycle_returns_narrowed_declaration_when_settings_present
