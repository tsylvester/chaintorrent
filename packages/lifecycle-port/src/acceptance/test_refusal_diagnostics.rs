//! Slot-attribution, secret-free `Display`, and `Error::source` tests for [`super::LifecycleCompositionRefusal`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationKind,
    LifecycleAuthorizationSlotForm, LifecycleCommandFormDescriptor,
    LifecycleCrashRepetitionBehavior, LifecycleFinalityMode, LifecycleHostPlatform,
    LifecycleIdentifier, LifecycleInputSlot, LifecycleLockScope, LifecycleOperationKind,
    LifecyclePrivilegeScope, LifecycleRefusalPosture, LifecycleSlotRelation,
};

use super::interface::LifecycleCompositionRefusal;

fn all_sample_refusals() -> [LifecycleCompositionRefusal; 18] {
    let lock_cmd = LifecycleCommandFormDescriptor::SingleInstanceLock {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::UserPersistent,
        lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let service_cmd = LifecycleCommandFormDescriptor::DaemonService {
        host_platform: LifecycleHostPlatform::Linux,
        privilege_scope: LifecyclePrivilegeScope::SystemElevated,
        lock_scope: LifecycleLockScope::MachineSingleInstance,
        principal_id_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        binary_root_codec: MerkleCodecKind::EvmAbi,
    };
    let auth_slot =
        LifecycleAuthorizationSlotForm::Required(LifecycleAuthorizationFormDescriptor {
            authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
            privilege_scope: LifecyclePrivilegeScope::UserPersistent,
            lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        });
    let pub_single_use = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 138,
    };
    let mem_only_single_use = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
    };
    [
        LifecycleCompositionRefusal::HostPlatformMismatch {
            member: LifecycleIdentifier::Systemd,
            declared_platform: LifecycleHostPlatform::Linux,
            requested_platform: LifecycleHostPlatform::MacOs,
        },
        LifecycleCompositionRefusal::UnacceptedPrivilegeScope {
            member: LifecycleIdentifier::Launchd,
            requested_scope: LifecyclePrivilegeScope::SystemElevated,
        },
        LifecycleCompositionRefusal::UnacceptedLockScope {
            member: LifecycleIdentifier::WindowsService,
            requested_scope: LifecycleLockScope::MachineSingleInstance,
        },
        LifecycleCompositionRefusal::UnacceptedPrincipalIdForm {
            member: LifecycleIdentifier::ScheduledTask,
            requested_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        LifecycleCompositionRefusal::UnacceptedBinaryRootCodec {
            member: LifecycleIdentifier::Systemd,
            requested_codec: MerkleCodecKind::EvmAbi,
        },
        LifecycleCompositionRefusal::UnacceptedOperation {
            member: LifecycleIdentifier::ScheduledTask,
            requested_operation: LifecycleOperationKind::FinalizeService,
        },
        LifecycleCompositionRefusal::UnacceptedFinalityMode {
            member: LifecycleIdentifier::Systemd,
            operation: LifecycleOperationKind::InstallService,
            requested_finality: LifecycleFinalityMode::Compensable,
        },
        LifecycleCompositionRefusal::PostEffectRefusalRequiresCompensableFinality {
            member: LifecycleIdentifier::Systemd,
            operation: LifecycleOperationKind::InstallService,
            refusal_posture: LifecycleRefusalPosture::MayFollowOwnEffect,
        },
        LifecycleCompositionRefusal::UnadmittedCrashRepetition {
            member: LifecycleIdentifier::Systemd,
            operation: LifecycleOperationKind::RestartService,
            declared_behavior: LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash,
        },
        LifecycleCompositionRefusal::IncompatibleAuthorizationKindForOperation {
            operation: LifecycleOperationKind::AcquireLock,
            authorization_kind: LifecycleAuthorizationKind::LockLeaseRelease,
        },
        LifecycleCompositionRefusal::MissingRequiredSlotRelation {
            expected_relation: LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
        },
        LifecycleCompositionRefusal::UnacceptedCommandForm {
            member: LifecycleIdentifier::Systemd,
            actual_form: lock_cmd,
        },
        LifecycleCompositionRefusal::CommandSlotFormMismatch {
            expected_form: service_cmd,
            actual_form: lock_cmd,
        },
        LifecycleCompositionRefusal::UnacceptedAuthorizationSlotForm {
            member: LifecycleIdentifier::Systemd,
            actual_slot: auth_slot,
        },
        LifecycleCompositionRefusal::AuthorizationSlotFormMismatch {
            expected_slot: auth_slot,
            actual_slot: LifecycleAuthorizationSlotForm::Absent,
        },
        LifecycleCompositionRefusal::UnexpectedSingleUseWrapperForm {
            actual_single_use_form: pub_single_use,
        },
        LifecycleCompositionRefusal::MemoryOnlySingleUseCustodyRefused {
            custody_class: SecretCustodyClass::MemoryOnly,
            actual_single_use_form: mem_only_single_use,
        },
        LifecycleCompositionRefusal::SingleUseAuthorizationWrapperFormMismatch {
            expected_single_use_form: pub_single_use,
            actual_single_use_form: None,
        },
    ]
}

/// Covers: IC-05, SI-06, BRANCH-REFUSAL-SLOT-COMMAND
/// Contract: LifecycleCompositionRefusal::refused_input_slot returns Some(LifecycleInputSlot::Command) for UnacceptedCommandForm and CommandSlotFormMismatch.
/// Arrange: sample UnacceptedCommandForm and CommandSlotFormMismatch refusal instances from all_sample_refusals().
/// Act: invoke refused_input_slot() on both variants.
/// Assert: both return Some(LifecycleInputSlot::Command).
#[test]
fn refused_input_slot_classifies_command_variants() {
    // Arrange
    let refusals = all_sample_refusals();
    let command_refusals = [refusals[11], refusals[12]];

    // Act
    let slots = command_refusals.map(|refusal| refusal.refused_input_slot());

    // Assert
    assert_eq!(
        slots,
        [
            Some(LifecycleInputSlot::Command),
            Some(LifecycleInputSlot::Command),
        ]
    );
} // refused_input_slot_classifies_command_variants

/// Covers: IC-05, SI-06, BRANCH-REFUSAL-SLOT-AUTHORIZATION
/// Contract: LifecycleCompositionRefusal::refused_input_slot returns Some(LifecycleInputSlot::Authorization) for all five authorization-slot and single-use wrapper refusal variants.
/// Arrange: all five authorization and single-use refusal variants from all_sample_refusals().
/// Act: invoke refused_input_slot() on each variant.
/// Assert: all five return Some(LifecycleInputSlot::Authorization).
#[test]
fn refused_input_slot_classifies_authorization_variants() {
    // Arrange
    let refusals = all_sample_refusals();
    let auth_refusals = [
        refusals[13],
        refusals[14],
        refusals[15],
        refusals[16],
        refusals[17],
    ];

    // Act
    let slots = auth_refusals.map(|refusal| refusal.refused_input_slot());

    // Assert
    assert_eq!(slots, [Some(LifecycleInputSlot::Authorization); 5]);
} // refused_input_slot_classifies_authorization_variants

/// Covers: IC-05, SI-06, IC-03, BRANCH-REFUSAL-SLOT-DECLARATION-OR-PLAN
/// Contract: LifecycleCompositionRefusal::refused_input_slot returns None for all eleven declaration and stage-plan refusal variants.
/// Arrange: all eleven declaration and stage-plan refusal variants from all_sample_refusals().
/// Act: invoke refused_input_slot() on each variant.
/// Assert: all eleven return None.
#[test]
fn refused_input_slot_classifies_declaration_and_plan_variants_as_none() {
    // Arrange
    let refusals = all_sample_refusals();

    // Act
    let slots: Vec<Option<LifecycleInputSlot>> = refusals[0..11]
        .iter()
        .map(LifecycleCompositionRefusal::refused_input_slot)
        .collect();

    // Assert
    assert_eq!(slots, vec![None; 11]);
} // refused_input_slot_classifies_declaration_and_plan_variants_as_none

/// Covers: IC-05, SI-06, IC-03, BRANCH-REFUSAL-DISPLAY-SECRET-FREE
/// Contract: Display formats every LifecycleCompositionRefusal variant deterministically from canonical identifier names and descriptor summaries without raw debug struct braces.
/// Arrange: all eighteen closed LifecycleCompositionRefusal variants with expected canonical substrings.
/// Act: format each variant via to_string().
/// Assert: every formatted message is non-empty, contains its expected canonical identifier spellings, and omits raw Debug struct braces.
#[test]
fn display_formats_all_refusal_variants_secret_free_with_canonical_names() {
    // Arrange
    let refusals = all_sample_refusals();
    let expected_tokens: [&[&str]; 18] = [
        &["systemd", "linux", "macos"],
        &["launchd", "system_elevated"],
        &["windows_service", "machine_single_instance"],
        &["scheduled_task", "principal_id_protocol_bytes64"],
        &["systemd", "evm_abi"],
        &["scheduled_task", "finalize_service"],
        &["systemd", "compensable", "install_service"],
        &["systemd", "may_follow_own_effect", "install_service"],
        &["systemd", "may_repeat_after_crash", "restart_service"],
        &["lock_lease_release", "acquire_lock"],
        &["matching_principal_unit_and_fencing_floor"],
        &["systemd", "single_instance_lock", "user_persistent"],
        &["daemon_service", "single_instance_lock", "evm_abi"],
        &["systemd", "presence_confirmed_mutation", "user_persistent"],
        &["presence_confirmed_mutation", "absent"],
        &["unscoped:public:presence_confirmation_nonce:138B"],
        &["memory_only", "unscoped:piece_group_key:memory_only:32B"],
        &["unscoped:public:presence_confirmation_nonce:138B", "none"],
    ];

    // Act
    let rendered: Vec<String> = refusals.iter().map(ToString::to_string).collect();

    // Assert
    for (message, tokens) in rendered.iter().zip(expected_tokens.iter()) {
        assert!(!message.is_empty());
        assert!(!message.contains('{') && !message.contains('}'));
        for token in *tokens {
            assert!(
                message.contains(token),
                "expected refusal display {message:?} to contain {token:?}"
            );
        }
    }
} // display_formats_all_refusal_variants_secret_free_with_canonical_names

/// Covers: IC-05, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// Contract: std::error::Error::source returns None on every LifecycleCompositionRefusal variant.
/// Arrange: all eighteen closed LifecycleCompositionRefusal variants.
/// Act: query Error::source on each variant.
/// Assert: every variant returns None.
#[test]
fn error_source_is_none_for_every_refusal_variant() {
    // Arrange
    let refusals = all_sample_refusals();

    // Act
    let has_any_source = refusals.iter().any(|refusal| refusal.source().is_some());

    // Assert
    assert!(!has_any_source);
} // error_source_is_none_for_every_refusal_variant
