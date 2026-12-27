//! Unit tests proving static Windows Task Scheduler `LifecycleMemberDeclaration` constants, constructors, and invariants (`SI-06@v2`, `IC-03@v2`).

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use lifecycle_port::declaration::{
    LifecycleAuthorizationSlotForm, LifecycleCompensableRefusalSpec,
    LifecycleCrashRepetitionBehavior, LifecycleFinalityMode, LifecycleFinalitySpec,
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleLockScope, LifecycleLockScopeAdmission,
    LifecycleMemberFinalityProfile, LifecycleOperationKind, LifecyclePrimaryMutationOperation,
    LifecyclePrincipalWidthAdmission, LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission,
    LifecycleRefusalPosture, LifecycleSagaCompletionOperation,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::settings::{
    SCHEDULED_TASK_HOST_PLATFORM, SCHEDULED_TASK_LIFECYCLE_IDENTIFIER, SCHEDULED_TASK_LOCK_SCOPE,
    SCHEDULED_TASK_PRIVILEGE_SCOPE, ScheduledTaskSettingsDocumentOverrides,
    build_scheduled_task_lifecycle_settings,
};

use super::{
    SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS, SCHEDULED_TASK_FINALITY_PROFILE,
    SCHEDULED_TASK_HAS_INNER_FAMILY_SELECTIONS, SCHEDULED_TASK_LOCK_ADMISSION,
    SCHEDULED_TASK_PRINCIPAL_ADMISSION, SCHEDULED_TASK_PRIVILEGE_ADMISSION,
    ScheduledTaskDeclarationDeps, ScheduledTaskDeclarationDepsOverrides,
    ScheduledTaskDeclarationFn, ScheduledTaskDeclarationParams,
    ScheduledTaskDeclarationParamsOverrides, ScheduledTaskDeclarationPayload,
    ScheduledTaskDeclarationPayloadOverrides, build_scheduled_task_declaration_deps,
    build_scheduled_task_declaration_params, build_scheduled_task_declaration_payload,
    build_scheduled_task_member_declaration, declare_scheduled_task_lifecycle,
    mock_declare_scheduled_task_lifecycle,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-EMPTY-CONSTRUCTORS
/// Contract: ScheduledTaskDeclarationDeps::empty and ScheduledTaskDeclarationParams::empty construct the fieldless Copy slot values without Default.
/// Arrange: const invocations of ScheduledTaskDeclarationDeps::empty() and ScheduledTaskDeclarationParams::empty(), plus test-support builders.
/// Act: compare empty() outputs against struct literals and builder outputs.
/// Assert: both empty() constructors match struct literals, match builder outputs, and satisfy Send + Sync + 'static.
#[test]
fn empty_constructors_return_fieldless_slot_values() {
    // Arrange
    assert_send_sync_static::<ScheduledTaskDeclarationDeps>();
    assert_send_sync_static::<ScheduledTaskDeclarationParams>();
    assert_send_sync_static::<ScheduledTaskDeclarationPayload>();
    const CONST_DEPS: ScheduledTaskDeclarationDeps = ScheduledTaskDeclarationDeps::empty();
    const CONST_PARAMS: ScheduledTaskDeclarationParams = ScheduledTaskDeclarationParams::empty();

    // Act
    let built_deps =
        build_scheduled_task_declaration_deps(ScheduledTaskDeclarationDepsOverrides::default());
    let built_params =
        build_scheduled_task_declaration_params(ScheduledTaskDeclarationParamsOverrides::default());

    // Assert
    assert_eq!(CONST_DEPS, ScheduledTaskDeclarationDeps {});
    assert_eq!(CONST_PARAMS, ScheduledTaskDeclarationParams {});
    assert_eq!(CONST_DEPS, built_deps);
    assert_eq!(CONST_PARAMS, built_params);
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARE-STATIC-MEMBER-DECLARATION
/// Contract: declare_scheduled_task_lifecycle produces the static Windows UserPersistent UserPrincipalSingleInstance LifecycleMemberDeclaration with exact constants, capability sets, finality profile, and crash-repetition classification.
/// Arrange: fieldless deps/params, defaulted admitted ScheduledTaskLifecycleSettings wrapped in ScheduledTaskDeclarationPayload, and expected capability sets.
/// Act: invoke declare_scheduled_task_lifecycle through ScheduledTaskDeclarationFn and inspect all declaration projections.
/// Assert: identifier, host platform, privilege/lock scopes, principal/suite/codec sets, all twelve operations, finality declaration, crash-repeating classification, and inner-family flag all match the Windows Task Scheduler specification.
#[test]
fn declare_scheduled_task_lifecycle_emits_static_windows_user_persistent_declaration() {
    // Arrange
    let fn_ptr: ScheduledTaskDeclarationFn = declare_scheduled_task_lifecycle;
    let deps = ScheduledTaskDeclarationDeps::empty();
    let params = ScheduledTaskDeclarationParams::empty();
    let settings =
        build_scheduled_task_lifecycle_settings(ScheduledTaskSettingsDocumentOverrides::default());
    let payload = ScheduledTaskDeclarationPayload {
        settings: settings.clone(),
    };
    let expected_crash_repeating = BTreeSet::from([
        LifecycleOperationKind::StartService,
        LifecycleOperationKind::StopService,
        LifecycleOperationKind::RestartService,
    ]);

    // Act
    let declaration = fn_ptr(&deps, params, payload);

    // Assert
    assert_eq!(
        SCHEDULED_TASK_PRIVILEGE_ADMISSION,
        LifecyclePrivilegeScopeAdmission::UserPersistentOnly
    );
    assert_eq!(
        SCHEDULED_TASK_LOCK_ADMISSION,
        LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly
    );
    assert_eq!(
        SCHEDULED_TASK_PRINCIPAL_ADMISSION,
        LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64
    );
    assert_eq!(
        SCHEDULED_TASK_FINALITY_PROFILE,
        LifecycleMemberFinalityProfile::CompensableAndResumable {
            primary_finality: LifecycleFinalitySpec::Compensable {
                refusal_spec: LifecycleCompensableRefusalSpec::PreEffectOnlyAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            },
        }
    );
    assert_eq!(
        SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS,
        [
            LifecyclePrimaryMutationOperation::StartService,
            LifecyclePrimaryMutationOperation::StopService,
            LifecyclePrimaryMutationOperation::RestartService,
        ]
    );
    assert!(
        SCHEDULED_TASK_CRASH_REPEATING_MUTATIONS
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    const {
        assert!(!SCHEDULED_TASK_HAS_INNER_FAMILY_SELECTIONS);
    }

    assert_eq!(declaration.identifier(), LifecycleIdentifier::ScheduledTask);
    assert_eq!(
        declaration.identifier(),
        SCHEDULED_TASK_LIFECYCLE_IDENTIFIER
    );
    assert_eq!(declaration.identifier(), settings.lifecycle_identifier());
    assert_eq!(declaration.host_platform(), LifecycleHostPlatform::Windows);
    assert_eq!(declaration.host_platform(), SCHEDULED_TASK_HOST_PLATFORM);
    assert_eq!(declaration.host_platform(), settings.host_platform());
    assert_eq!(
        declaration.has_inner_family_selections(),
        SCHEDULED_TASK_HAS_INNER_FAMILY_SELECTIONS
    );
    assert_eq!(
        declaration.accepted_privilege_scopes(),
        &BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])
    );
    assert!(
        declaration
            .accepted_privilege_scopes()
            .contains(&SCHEDULED_TASK_PRIVILEGE_SCOPE)
    );
    assert!(
        declaration
            .accepted_privilege_scopes()
            .contains(&settings.privilege_scope())
    );
    assert_eq!(
        declaration.accepted_lock_scopes(),
        &BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])
    );
    assert!(
        declaration
            .accepted_lock_scopes()
            .contains(&SCHEDULED_TASK_LOCK_SCOPE)
    );
    assert!(
        declaration
            .accepted_lock_scopes()
            .contains(&settings.lock_scope())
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
    assert_eq!(
        LifecycleSagaCompletionOperation::FinalizeService.required_execution_scope(),
        ExecutionIdempotencyScopeKind::SagaFinalizer
    );
    assert_eq!(
        LifecycleSagaCompletionOperation::CompensateService.required_execution_scope(),
        ExecutionIdempotencyScopeKind::SagaCompensation
    );
    assert_eq!(
        declaration.accepted_finality_modes(),
        &BTreeSet::from([
            LifecycleFinalityMode::Compensable,
            LifecycleFinalityMode::Resumable,
        ])
    );

    let finality = declaration.finality_declaration();
    assert_eq!(finality.finality_mode(), LifecycleFinalityMode::Compensable);
    assert_eq!(
        finality.refusal_posture(),
        LifecycleRefusalPosture::PreEffectOnly
    );
    assert_eq!(
        finality.default_crash_repetition(),
        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
    );
    assert!(finality.can_refuse_after_admission());
    assert!(!finality.refusal_can_follow_own_effect());

    assert_eq!(
        declaration.crash_repeating_operations(),
        &expected_crash_repeating
    );
    for op in LifecycleOperationKind::ALL {
        let expected_behavior = if expected_crash_repeating.contains(&op) {
            LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash
        } else {
            LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState
        };
        assert_eq!(
            declaration.crash_repetition_for_operation(op),
            expected_behavior
        );
    }
}

/// Covers: SI-06@v2, IC-03@v2, BRANCH-DECLARE-STATIC-MEMBER-DECLARATION
/// Contract: Accepted command forms, authorization slots, and emitted outcome forms are scoped strictly to Windows, UserPersistent, and UserPrincipalSingleInstance across both principal widths and both Merkle codecs, and remain invariant across distinct admitted settings.
/// Arrange: defaulted settings payload, explicitly overridden settings payload (custom task name, folder prefix, lock root, deadline, retries, backoffs), and function mock / convenience builder.
/// Act: invoke declare_scheduled_task_lifecycle for both payloads, invoke mock_declare_scheduled_task_lifecycle via ScheduledTaskDeclarationFn, and invoke build_scheduled_task_member_declaration.
/// Assert: all four declarations are identical, and every command form, authorization slot (with PublicUnscoped PresenceConfirmationNonce), and outcome form is scoped strictly to Windows, UserPersistent, and UserPrincipalSingleInstance.
#[test]
fn declaration_forms_are_strictly_scoped_and_invariant_across_admitted_settings() {
    // Arrange
    let mock_ptr: ScheduledTaskDeclarationFn = mock_declare_scheduled_task_lifecycle;
    let deps = ScheduledTaskDeclarationDeps::empty();
    let params = ScheduledTaskDeclarationParams::empty();
    let default_payload = build_scheduled_task_declaration_payload(
        ScheduledTaskDeclarationPayloadOverrides::default(),
    );
    let custom_settings =
        build_scheduled_task_lifecycle_settings(ScheduledTaskSettingsDocumentOverrides {
            task_name: Some("custom-holder-daemon".to_owned()),
            task_folder_prefix: Some("\\ChainTorrent\\CustomHolder".to_owned()),
            lock_root: Some("D:\\Holders\\alpha\\locks".to_owned()),
            supervisor_deadline_millis: Some(45_000),
            max_retry_attempts: Some(4),
            initial_retry_backoff_millis: Some(250),
            max_retry_backoff_millis: Some(5_000),
            ..ScheduledTaskSettingsDocumentOverrides::default()
        });
    let custom_payload =
        build_scheduled_task_declaration_payload(ScheduledTaskDeclarationPayloadOverrides {
            settings: Some(custom_settings),
        });

    // Act
    let default_decl = declare_scheduled_task_lifecycle(&deps, params, default_payload.clone());
    let custom_decl = declare_scheduled_task_lifecycle(&deps, params, custom_payload);
    let mocked_decl = mock_ptr(&deps, params, default_payload);
    let built_decl = build_scheduled_task_member_declaration();

    // Assert
    assert_eq!(default_decl, custom_decl);
    assert_eq!(default_decl, mocked_decl);
    assert_eq!(default_decl, built_decl);

    assert!(!default_decl.accepted_command_forms().is_empty());
    for command_form in default_decl.accepted_command_forms() {
        assert_eq!(command_form.host_platform(), LifecycleHostPlatform::Windows);
        assert_eq!(
            command_form.privilege_scope(),
            LifecyclePrivilegeScope::UserPersistent
        );
        assert_eq!(
            command_form.lock_scope(),
            LifecycleLockScope::UserPrincipalSingleInstance
        );
    }

    assert!(
        default_decl
            .accepted_authorization_slots()
            .contains(&LifecycleAuthorizationSlotForm::Absent)
    );
    let mut required_auth_count: usize = 0;
    for slot in default_decl.accepted_authorization_slots() {
        match slot {
            LifecycleAuthorizationSlotForm::Absent => {}
            LifecycleAuthorizationSlotForm::Required(auth_form) => {
                required_auth_count = required_auth_count.saturating_add(1);
                assert_eq!(
                    auth_form.privilege_scope,
                    LifecyclePrivilegeScope::UserPersistent
                );
                assert_eq!(
                    auth_form.lock_scope,
                    LifecycleLockScope::UserPrincipalSingleInstance
                );
                assert_eq!(
                    auth_form.single_use_form_descriptor(),
                    SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: auth_form.encoded_byte_length(),
                    }
                );
            }
        }
    }
    assert!(required_auth_count > 0);

    assert!(!default_decl.emitted_outcome_forms().is_empty());
    for outcome_form in default_decl.emitted_outcome_forms() {
        assert_eq!(outcome_form.host_platform(), LifecycleHostPlatform::Windows);
        assert_eq!(
            outcome_form.privilege_scope(),
            LifecyclePrivilegeScope::UserPersistent
        );
        assert_eq!(
            outcome_form.lock_scope(),
            LifecycleLockScope::UserPrincipalSingleInstance
        );
    }
}
