//! Unit tests covering every requirement and branch contract of [`super`].

use std::collections::BTreeSet;

use lifecycle_port::declaration::{
    LifecycleCrashRepetitionBehavior, LifecycleFinalityMode, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleLockScope, LifecycleLockScopeAdmission, LifecycleOperationKind,
    LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission, LifecycleRefusalPosture,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::settings::{
    LaunchdDomainTarget, LaunchdLifecycleSettingsOverrides, build_launchd_lifecycle_settings,
};

use super::{
    DeclareLaunchdLifecycleDepsOverrides, DeclareLaunchdLifecycleFn,
    DeclareLaunchdLifecycleParamsOverrides, DeclareLaunchdLifecyclePayloadOverrides,
    LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS, LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION,
    LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION, LAUNCHD_MEMBER_FINALITY_PROFILE,
    LAUNCHD_PRIMARY_FINALITY_SPEC, LAUNCHD_PRINCIPAL_WIDTH_ADMISSION, LaunchdLifecycleDeclaration,
    LaunchdLifecycleDeclarationOverrides, build_declare_launchd_lifecycle_deps,
    build_declare_launchd_lifecycle_params, build_declare_launchd_lifecycle_payload,
    build_launchd_lifecycle_declaration, declare_launchd_lifecycle, launchd_lock_scope_admission,
};

fn assert_common_launchd_member_invariants(
    declaration: &LaunchdLifecycleDeclaration,
    expected_privileges: BTreeSet<LifecyclePrivilegeScope>,
    expected_locks: BTreeSet<LifecycleLockScope>,
) {
    let member = declaration.member_declaration();
    assert_eq!(member.identifier(), LifecycleIdentifier::Launchd);
    assert_eq!(member.host_platform(), LifecycleHostPlatform::MacOs);
    assert_eq!(member.accepted_privilege_scopes(), &expected_privileges);
    assert_eq!(member.accepted_lock_scopes(), &expected_locks);
    assert_eq!(
        member.accepted_principal_id_forms(),
        &BTreeSet::from([
            PrincipalIdFormDescriptor::EvmBytes20,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ])
    );
    assert_eq!(
        member.accepted_suite_id_forms(),
        &BTreeSet::from([CompatibilitySuiteIdFormDescriptor::CanonicalBytes64])
    );
    assert_eq!(
        member.accepted_binary_root_codecs(),
        &BTreeSet::from([MerkleCodecKind::FieldFrame, MerkleCodecKind::EvmAbi])
    );
    assert_eq!(
        member.accepted_finality_modes(),
        &BTreeSet::from([
            LifecycleFinalityMode::Compensable,
            LifecycleFinalityMode::Resumable,
        ])
    );
    let finality = member.finality_declaration();
    assert_eq!(finality.finality_mode(), LifecycleFinalityMode::Compensable);
    assert_eq!(
        finality.refusal_posture(),
        LifecycleRefusalPosture::MayFollowOwnEffect
    );
    assert_eq!(
        finality.default_crash_repetition(),
        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
    );
    assert!(finality.can_refuse_after_admission());
    assert!(finality.refusal_can_follow_own_effect());
    assert_eq!(
        member.crash_repeating_operations(),
        &BTreeSet::from([LifecycleOperationKind::RestartService])
    );
    for operation in LifecycleOperationKind::ALL {
        let expected_behavior = match operation {
            LifecycleOperationKind::RestartService => {
                LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
            }
            LifecycleOperationKind::AcquireLock
            | LifecycleOperationKind::ReleaseLock
            | LifecycleOperationKind::InspectLock
            | LifecycleOperationKind::InstallService
            | LifecycleOperationKind::StartService
            | LifecycleOperationKind::StopService
            | LifecycleOperationKind::EnableService
            | LifecycleOperationKind::InspectService
            | LifecycleOperationKind::RemoveService
            | LifecycleOperationKind::FinalizeService
            | LifecycleOperationKind::CompensateService => {
                LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
            }
        };
        assert_eq!(
            member.crash_repetition_for_operation(operation),
            expected_behavior
        );
    }
    assert!(!member.has_inner_family_selections());
}

// Covers: SI-06@v2, IC-03@v2, BRANCH-LOCK-SCOPE-SYSTEM-DAEMON, BRANCH-LOCK-SCOPE-USER-AGENT, BRANCH-LOCK-SCOPE-SYSTEM-AND-USER
// Contract: launchd_lock_scope_admission maps each LaunchdDomainTarget to its exact least-authority LifecycleLockScopeAdmission.
// Arrange: all three LaunchdDomainTarget variants paired with expected LifecycleLockScopeAdmission values.
// Act: invoke launchd_lock_scope_admission on each variant.
// Assert: SystemDaemon -> MachineSingleInstanceOnly, UserAgent -> UserPrincipalSingleInstanceOnly, SystemDaemonAndUserAgent -> MachineAndUserPrincipalSingleInstance.
#[test]
fn launchd_lock_scope_admission_maps_every_domain_target() {
    // Arrange
    let cases = [
        (
            LaunchdDomainTarget::SystemDaemon,
            LifecycleLockScopeAdmission::MachineSingleInstanceOnly,
        ),
        (
            LaunchdDomainTarget::UserAgent,
            LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly,
        ),
        (
            LaunchdDomainTarget::SystemDaemonAndUserAgent,
            LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance,
        ),
    ];

    // Act
    let actual: Vec<(LaunchdDomainTarget, LifecycleLockScopeAdmission)> = cases
        .iter()
        .map(|&(target, _)| (target, launchd_lock_scope_admission(target)))
        .collect();

    // Assert
    assert_eq!(actual.as_slice(), &cases);
}

// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-FROM-VALIDATED-SYSTEM-DAEMON
// Contract: LaunchdLifecycleDeclaration::from_validated narrows SystemDaemon settings to SystemElevatedOnly and MachineSingleInstanceOnly.
// Arrange: validated LaunchdLifecycleSettings built with domain_target = SystemDaemon.
// Act: construct LaunchdLifecycleDeclaration::from_validated(&settings).
// Assert: projections expose SystemDaemon, SystemElevatedOnly, MachineSingleInstanceOnly, and full macOS launchd member invariants.
#[test]
fn from_validated_system_daemon_narrows_to_machine_and_elevated_scope() {
    // Arrange
    let settings = build_launchd_lifecycle_settings(LaunchdLifecycleSettingsOverrides {
        domain_target: Some(LaunchdDomainTarget::SystemDaemon),
        ..LaunchdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = LaunchdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(
        declaration.domain_target(),
        LaunchdDomainTarget::SystemDaemon
    );
    assert_eq!(
        declaration.privilege_scope_admission(),
        LifecyclePrivilegeScopeAdmission::SystemElevatedOnly
    );
    assert_eq!(
        declaration.lock_scope_admission(),
        LifecycleLockScopeAdmission::MachineSingleInstanceOnly
    );
    assert_common_launchd_member_invariants(
        &declaration,
        BTreeSet::from([LifecyclePrivilegeScope::SystemElevated]),
        BTreeSet::from([LifecycleLockScope::MachineSingleInstance]),
    );
}

// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-FROM-VALIDATED-USER-AGENT
// Contract: LaunchdLifecycleDeclaration::from_validated narrows UserAgent settings to UserPersistentOnly and UserPrincipalSingleInstanceOnly.
// Arrange: validated LaunchdLifecycleSettings built with domain_target = UserAgent.
// Act: construct LaunchdLifecycleDeclaration::from_validated(&settings).
// Assert: projections expose UserAgent, UserPersistentOnly, UserPrincipalSingleInstanceOnly, and full macOS launchd member invariants.
#[test]
fn from_validated_user_agent_narrows_to_user_principal_and_unprivileged_scope() {
    // Arrange
    let settings = build_launchd_lifecycle_settings(LaunchdLifecycleSettingsOverrides {
        domain_target: Some(LaunchdDomainTarget::UserAgent),
        ..LaunchdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = LaunchdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(declaration.domain_target(), LaunchdDomainTarget::UserAgent);
    assert_eq!(
        declaration.privilege_scope_admission(),
        LifecyclePrivilegeScopeAdmission::UserPersistentOnly
    );
    assert_eq!(
        declaration.lock_scope_admission(),
        LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
    );
    assert_common_launchd_member_invariants(
        &declaration,
        BTreeSet::from([LifecyclePrivilegeScope::UserPersistent]),
        BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance]),
    );
}

// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-FROM-VALIDATED-SYSTEM-AND-USER
// Contract: LaunchdLifecycleDeclaration::from_validated under SystemDaemonAndUserAgent admits both privilege and lock scopes.
// Arrange: validated LaunchdLifecycleSettings built with domain_target = SystemDaemonAndUserAgent.
// Act: construct LaunchdLifecycleDeclaration::from_validated(&settings).
// Assert: projections expose SystemDaemonAndUserAgent, full privilege and lock admissions, and full macOS launchd member invariants.
#[test]
fn from_validated_system_and_user_admits_both_privilege_and_lock_scopes() {
    // Arrange
    let settings = build_launchd_lifecycle_settings(LaunchdLifecycleSettingsOverrides {
        domain_target: Some(LaunchdDomainTarget::SystemDaemonAndUserAgent),
        ..LaunchdLifecycleSettingsOverrides::default()
    });

    // Act
    let declaration = LaunchdLifecycleDeclaration::from_validated(&settings);

    // Assert
    assert_eq!(
        declaration.domain_target(),
        LaunchdDomainTarget::SystemDaemonAndUserAgent
    );
    assert_eq!(
        declaration.privilege_scope_admission(),
        LAUNCHD_DEFAULT_PRIVILEGE_SCOPE_ADMISSION
    );
    assert_eq!(
        declaration.lock_scope_admission(),
        LAUNCHD_DEFAULT_LOCK_SCOPE_ADMISSION
    );
    assert_common_launchd_member_invariants(
        &declaration,
        BTreeSet::from([
            LifecyclePrivilegeScope::SystemElevated,
            LifecyclePrivilegeScope::UserPersistent,
        ]),
        BTreeSet::from([
            LifecycleLockScope::MachineSingleInstance,
            LifecycleLockScope::UserPrincipalSingleInstance,
        ]),
    );
}

// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARATION-STATIC-CAPABILITY
// Contract: LaunchdLifecycleDeclaration::static_capability equals from_validated under SystemDaemonAndUserAgent and preserves member_declaration across into_member_declaration.
// Arrange: validated SystemDaemonAndUserAgent settings and expected static capability constants.
// Act: construct LaunchdLifecycleDeclaration::static_capability() and extract into_member_declaration().
// Assert: static capability matches from_validated(SystemDaemonAndUserAgent), exposes expected constants, and into_member_declaration equals member_declaration.
#[test]
fn static_capability_matches_full_dual_domain_declaration_and_constants() {
    // Arrange
    let settings = build_launchd_lifecycle_settings(LaunchdLifecycleSettingsOverrides {
        domain_target: Some(LaunchdDomainTarget::SystemDaemonAndUserAgent),
        ..LaunchdLifecycleSettingsOverrides::default()
    });
    let expected = LaunchdLifecycleDeclaration::from_validated(&settings);

    // Act
    let static_decl = LaunchdLifecycleDeclaration::static_capability();
    let borrowed_member = static_decl.member_declaration().clone();
    let owned_member = static_decl.clone().into_member_declaration();

    // Assert
    assert_eq!(static_decl, expected);
    assert_eq!(owned_member, borrowed_member);
    assert_eq!(
        LAUNCHD_PRINCIPAL_WIDTH_ADMISSION,
        lifecycle_port::declaration::LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64
    );
    assert_eq!(
        LAUNCHD_MEMBER_FINALITY_PROFILE,
        lifecycle_port::declaration::LifecycleMemberFinalityProfile::CompensableAndResumable {
            primary_finality: LAUNCHD_PRIMARY_FINALITY_SPEC,
        }
    );
    assert_eq!(
        LAUNCHD_CRASH_REPEATING_PRIMARY_MUTATIONS,
        [lifecycle_port::declaration::LifecyclePrimaryMutationOperation::RestartService]
    );
}

// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARE-LAUNCHD-LIFECYCLE
// Contract: declare_launchd_lifecycle satisfies DeclareLaunchdLifecycleFn and returns the exact LifecycleMemberDeclaration of LaunchdLifecycleDeclaration::from_validated.
// Arrange: test-support builders for deps, params, payload over each LaunchdDomainTarget, and a DeclareLaunchdLifecycleFn function pointer.
// Act: invoke entrypoint(&deps, params, payload) for every LaunchdDomainTarget and compare with build_launchd_lifecycle_declaration.
// Assert: returned LifecycleMemberDeclaration equals LaunchdLifecycleDeclaration::from_validated(&settings).into_member_declaration() for every target.
#[test]
fn declare_launchd_lifecycle_entrypoint_and_test_support_builders_agree() {
    // Arrange
    let entrypoint: DeclareLaunchdLifecycleFn = declare_launchd_lifecycle;
    let deps =
        build_declare_launchd_lifecycle_deps(DeclareLaunchdLifecycleDepsOverrides::default());
    let params =
        build_declare_launchd_lifecycle_params(DeclareLaunchdLifecycleParamsOverrides::default());

    // Act
    let mut results = Vec::new();
    for target in LaunchdDomainTarget::ALL {
        let settings = build_launchd_lifecycle_settings(LaunchdLifecycleSettingsOverrides {
            domain_target: Some(target),
            ..LaunchdLifecycleSettingsOverrides::default()
        });
        let payload = build_declare_launchd_lifecycle_payload(
            &settings,
            DeclareLaunchdLifecyclePayloadOverrides::default(),
        );
        let from_fn = entrypoint(&deps, params, payload);
        let from_builder =
            build_launchd_lifecycle_declaration(LaunchdLifecycleDeclarationOverrides {
                settings: Some(settings.clone()),
            })
            .into_member_declaration();
        results.push((from_fn, from_builder));
    }
    let default_builder_decl =
        build_launchd_lifecycle_declaration(LaunchdLifecycleDeclarationOverrides::default());

    // Assert
    for (from_fn, from_builder) in results {
        assert_eq!(from_fn, from_builder);
    }
    assert_eq!(
        default_builder_decl.domain_target(),
        LaunchdDomainTarget::UserAgent
    );
}
