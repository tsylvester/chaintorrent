//! `test-support` builders and `Overrides` structs for closed identifiers, form descriptors, and declaration value objects in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use super::interface::{
    LifecycleAuthorizationKind, LifecycleCompensableRefusalSpec, LifecycleCrashRepetitionBehavior,
    LifecycleFinalityMode, LifecycleFinalitySpec, LifecycleHostPlatform, LifecycleIdentifier,
    LifecycleInheritedFieldBinding, LifecycleInheritedProperty, LifecycleInputSlot,
    LifecycleLockScope, LifecycleLockScopeAdmission, LifecycleMemberFinalityProfile,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecyclePrincipalWidthAdmission,
    LifecyclePrivilegeScope, LifecyclePrivilegeScopeAdmission, LifecycleRefusalPosture,
    LifecycleSlotRelation,
};
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleFinalityBoundaryParams, LifecycleFinalityDeclaration,
    LifecycleFinalityVerifiedParams, LifecycleInputFormBundle, LifecycleMemberDeclaration,
    LifecycleMemberDeclarationBoundaryParams, LifecycleMemberDeclarationParams,
    LifecycleOutcomeFormDescriptor, LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec,
    LifecycleStagePlanBoundaryParams, LifecycleStagePlanParams, LifecycleStagePlanVerifiedParams,
    LifecycleUnitName, LifecycleUnitNameConstructorParams,
};

/// Optional field overrides for [`build_lifecycle_inherited_field_binding`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleInheritedFieldBindingOverrides {
    /// Optional replacement source input slot.
    pub source_slot: Option<LifecycleInputSlot>,
    /// Optional replacement inherited property.
    pub property: Option<LifecycleInheritedProperty>,
}

/// Builds a valid [`LifecycleInheritedFieldBinding`].
#[must_use]
pub fn build_lifecycle_inherited_field_binding(
    overrides: LifecycleInheritedFieldBindingOverrides,
) -> LifecycleInheritedFieldBinding {
    LifecycleInheritedFieldBinding {
        source_slot: overrides.source_slot.unwrap_or(LifecycleInputSlot::Command),
        property: overrides
            .property
            .unwrap_or(LifecycleInheritedProperty::HostPlatform),
    }
}

/// Optional field overrides for [`build_lifecycle_authorization_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleAuthorizationFormDescriptorOverrides {
    /// Optional replacement authorization kind.
    pub authorization_kind: Option<LifecycleAuthorizationKind>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement principal identifier form descriptor.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
}

/// Builds a valid [`LifecycleAuthorizationFormDescriptor`].
#[must_use]
pub fn build_lifecycle_authorization_form_descriptor(
    overrides: LifecycleAuthorizationFormDescriptorOverrides,
) -> LifecycleAuthorizationFormDescriptor {
    LifecycleAuthorizationFormDescriptor {
        authorization_kind: overrides
            .authorization_kind
            .unwrap_or(LifecycleAuthorizationKind::PresenceConfirmedMutation),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
    }
}

/// Optional field overrides for [`build_lifecycle_input_form_bundle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleInputFormBundleOverrides {
    /// Optional replacement command form descriptor.
    pub command_form: Option<LifecycleCommandFormDescriptor>,
    /// Optional replacement authorization slot descriptor.
    pub authorization_slot: Option<LifecycleAuthorizationSlotForm>,
}

/// Builds a valid [`LifecycleInputFormBundle`].
#[must_use]
pub fn build_lifecycle_input_form_bundle(
    overrides: LifecycleInputFormBundleOverrides,
) -> LifecycleInputFormBundle {
    LifecycleInputFormBundle {
        command_form: overrides.command_form.unwrap_or(
            LifecycleCommandFormDescriptor::DaemonService {
                host_platform: LifecycleHostPlatform::Linux,
                privilege_scope: LifecyclePrivilegeScope::UserPersistent,
                lock_scope: LifecycleLockScope::UserPrincipalSingleInstance,
                principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
                suite_id_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
                binary_root_codec: MerkleCodecKind::FieldFrame,
            },
        ),
        authorization_slot: overrides
            .authorization_slot
            .unwrap_or(LifecycleAuthorizationSlotForm::Absent),
    }
}

/// Optional field overrides for [`build_lifecycle_unit_name_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleUnitNameConstructorParamsOverrides {
    /// Optional replacement candidate unit name string.
    pub name: Option<String>,
}

/// Builds valid [`LifecycleUnitNameConstructorParams`].
#[must_use]
pub fn build_lifecycle_unit_name_constructor_params(
    overrides: LifecycleUnitNameConstructorParamsOverrides,
) -> LifecycleUnitNameConstructorParams {
    LifecycleUnitNameConstructorParams {
        name: overrides
            .name
            .unwrap_or_else(|| "chaintorrent.daemon-v1".to_owned()),
    }
}

/// Builds a real validated [`LifecycleUnitName`].
#[must_use]
pub fn build_lifecycle_unit_name(
    overrides: LifecycleUnitNameConstructorParamsOverrides,
) -> LifecycleUnitName {
    LifecycleUnitName::try_new(build_lifecycle_unit_name_constructor_params(overrides))
        .expect("default lifecycle unit name constructor params must be valid")
}

/// Optional field overrides for [`build_lifecycle_finality_verified_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleFinalityVerifiedParamsOverrides {
    /// Optional replacement finality specification.
    pub spec: Option<LifecycleFinalitySpec>,
}

/// Builds valid [`LifecycleFinalityVerifiedParams`].
#[must_use]
pub fn build_lifecycle_finality_verified_params(
    overrides: LifecycleFinalityVerifiedParamsOverrides,
) -> LifecycleFinalityVerifiedParams {
    LifecycleFinalityVerifiedParams {
        spec: overrides
            .spec
            .unwrap_or(LifecycleFinalitySpec::Compensable {
                refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
                default_crash_repetition:
                    LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
            }),
    }
}

/// Optional field overrides for [`build_lifecycle_finality_boundary_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleFinalityBoundaryParamsOverrides {
    /// Optional replacement finality mode.
    pub finality_mode: Option<LifecycleFinalityMode>,
    /// Optional replacement refusal posture.
    pub refusal_posture: Option<LifecycleRefusalPosture>,
    /// Optional replacement default crash-repetition behavior.
    pub default_crash_repetition: Option<LifecycleCrashRepetitionBehavior>,
    /// Optional replacement post-admission refusal flag.
    pub can_refuse_after_admission: Option<bool>,
}

/// Builds valid [`LifecycleFinalityBoundaryParams`].
#[must_use]
pub fn build_lifecycle_finality_boundary_params(
    overrides: LifecycleFinalityBoundaryParamsOverrides,
) -> LifecycleFinalityBoundaryParams {
    LifecycleFinalityBoundaryParams {
        finality_mode: overrides
            .finality_mode
            .unwrap_or(LifecycleFinalityMode::Compensable),
        refusal_posture: overrides
            .refusal_posture
            .unwrap_or(LifecycleRefusalPosture::MayFollowOwnEffect),
        default_crash_repetition: overrides
            .default_crash_repetition
            .unwrap_or(LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState),
        can_refuse_after_admission: overrides.can_refuse_after_admission.unwrap_or(true),
    }
}

/// Builds a real validated [`LifecycleFinalityDeclaration`].
#[must_use]
pub fn build_lifecycle_finality_declaration(
    overrides: LifecycleFinalityVerifiedParamsOverrides,
) -> LifecycleFinalityDeclaration {
    LifecycleFinalityDeclaration::new(build_lifecycle_finality_verified_params(overrides))
}

/// Optional field overrides for [`build_lifecycle_stage_plan_verified_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleStagePlanVerifiedParamsOverrides {
    /// Optional replacement stage effect specification.
    pub effect_spec: Option<LifecycleStageEffectSpec>,
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement principal identifier form descriptor.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement compatibility suite form descriptor.
    pub suite_id_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement binary Merkle root codec.
    pub binary_root_codec: Option<MerkleCodecKind>,
}

/// Builds valid [`LifecycleStagePlanVerifiedParams`].
#[must_use]
pub fn build_lifecycle_stage_plan_verified_params(
    overrides: LifecycleStagePlanVerifiedParamsOverrides,
) -> LifecycleStagePlanVerifiedParams {
    LifecycleStagePlanVerifiedParams {
        effect_spec: overrides.effect_spec.unwrap_or(
            LifecycleStageEffectSpec::CompensableMutation {
                operation: LifecyclePrimaryMutationOperation::InstallService,
                authorization: LifecycleStageAuthorizationSpec::Required {
                    authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                    slot_relation: Some(
                        LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
                    ),
                },
                crash_repetition_admitted: false,
            },
        ),
        host_platform: overrides
            .host_platform
            .unwrap_or(LifecycleHostPlatform::Linux),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        principal_id_form: overrides
            .principal_id_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        suite_id_form: overrides
            .suite_id_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        binary_root_codec: overrides
            .binary_root_codec
            .unwrap_or(MerkleCodecKind::FieldFrame),
    }
}

/// Optional field overrides for [`build_lifecycle_stage_plan_boundary_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleStagePlanBoundaryParamsOverrides {
    /// Optional replacement operation kind.
    pub operation: Option<LifecycleOperationKind>,
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement principal identifier form descriptor.
    pub principal_id_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement compatibility suite form descriptor.
    pub suite_id_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement binary Merkle root form.
    pub binary_root_form: Option<MerkleRootForm>,
    /// Optional replacement authorization slot form.
    pub authorization_slot: Option<LifecycleAuthorizationSlotForm>,
    /// Optional replacement slot relation (`Some(None)` clears the relation).
    pub slot_relation: Option<Option<LifecycleSlotRelation>>,
    /// Optional replacement finality mode (`Some(None)` clears the finality mode).
    pub finality_mode: Option<Option<LifecycleFinalityMode>>,
    /// Optional replacement crash-repetition flag.
    pub crash_repetition_admitted: Option<bool>,
}

/// Builds valid [`LifecycleStagePlanBoundaryParams`].
#[must_use]
pub fn build_lifecycle_stage_plan_boundary_params(
    overrides: LifecycleStagePlanBoundaryParamsOverrides,
) -> LifecycleStagePlanBoundaryParams {
    let privilege_scope = overrides
        .privilege_scope
        .unwrap_or(LifecyclePrivilegeScope::UserPersistent);
    let lock_scope = overrides
        .lock_scope
        .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance);
    let principal_id_form = overrides
        .principal_id_form
        .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20);
    LifecycleStagePlanBoundaryParams {
        operation: overrides
            .operation
            .unwrap_or(LifecycleOperationKind::InstallService),
        host_platform: overrides
            .host_platform
            .unwrap_or(LifecycleHostPlatform::Linux),
        privilege_scope,
        lock_scope,
        principal_id_form,
        suite_id_form: overrides
            .suite_id_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        binary_root_form: overrides
            .binary_root_form
            .unwrap_or(MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
        authorization_slot: overrides.authorization_slot.unwrap_or(
            LifecycleAuthorizationSlotForm::Required(LifecycleAuthorizationFormDescriptor {
                authorization_kind: LifecycleAuthorizationKind::PresenceConfirmedMutation,
                privilege_scope,
                lock_scope,
                principal_id_form,
            }),
        ),
        slot_relation: overrides.slot_relation.unwrap_or(Some(
            LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor,
        )),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(Some(LifecycleFinalityMode::Compensable)),
        crash_repetition_admitted: overrides.crash_repetition_admitted.unwrap_or(false),
    }
}

/// Builds a real validated [`LifecycleStagePlanParams`].
#[must_use]
pub fn build_lifecycle_stage_plan_params(
    overrides: LifecycleStagePlanVerifiedParamsOverrides,
) -> LifecycleStagePlanParams {
    LifecycleStagePlanParams::new(build_lifecycle_stage_plan_verified_params(overrides))
}

/// Optional field overrides for [`build_lifecycle_member_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleMemberDeclarationParamsOverrides {
    /// Optional replacement lifecycle member identifier.
    pub identifier: Option<LifecycleIdentifier>,
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege-scope admission subset.
    pub privilege_admission: Option<LifecyclePrivilegeScopeAdmission>,
    /// Optional replacement lock-scope admission subset.
    pub lock_admission: Option<LifecycleLockScopeAdmission>,
    /// Optional replacement principal-width admission subset.
    pub principal_admission: Option<LifecyclePrincipalWidthAdmission>,
    /// Optional replacement member finality profile.
    pub finality_profile: Option<LifecycleMemberFinalityProfile>,
    /// Optional replacement set of crash-repeating primary mutations.
    pub crash_repeating_primary_mutations: Option<BTreeSet<LifecyclePrimaryMutationOperation>>,
}

/// Builds valid [`LifecycleMemberDeclarationParams`].
#[must_use]
pub fn build_lifecycle_member_declaration_params(
    overrides: LifecycleMemberDeclarationParamsOverrides,
) -> LifecycleMemberDeclarationParams {
    LifecycleMemberDeclarationParams {
        identifier: overrides.identifier.unwrap_or(LifecycleIdentifier::Systemd),
        host_platform: overrides
            .host_platform
            .unwrap_or(LifecycleHostPlatform::Linux),
        privilege_admission: overrides
            .privilege_admission
            .unwrap_or(LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent),
        lock_admission: overrides
            .lock_admission
            .unwrap_or(LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance),
        principal_admission: overrides
            .principal_admission
            .unwrap_or(LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64),
        finality_profile: overrides.finality_profile.unwrap_or(
            LifecycleMemberFinalityProfile::CompensableAndResumable {
                primary_finality: LifecycleFinalitySpec::Compensable {
                    refusal_spec: LifecycleCompensableRefusalSpec::MayFollowOwnEffectAfterAdmission,
                    default_crash_repetition:
                        LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState,
                },
            },
        ),
        crash_repeating_primary_mutations: overrides
            .crash_repeating_primary_mutations
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_lifecycle_member_declaration_boundary_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleMemberDeclarationBoundaryParamsOverrides {
    /// Optional replacement lifecycle member identifier.
    pub identifier: Option<LifecycleIdentifier>,
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement accepted privilege scopes.
    pub accepted_privilege_scopes: Option<BTreeSet<LifecyclePrivilegeScope>>,
    /// Optional replacement accepted lock scopes.
    pub accepted_lock_scopes: Option<BTreeSet<LifecycleLockScope>>,
    /// Optional replacement accepted principal forms.
    pub accepted_principal_id_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement accepted compatibility suite forms.
    pub accepted_suite_id_forms: Option<BTreeSet<CompatibilitySuiteIdFormDescriptor>>,
    /// Optional replacement accepted binary root codecs.
    pub accepted_binary_root_codecs: Option<BTreeSet<MerkleCodecKind>>,
    /// Optional replacement accepted operations.
    pub accepted_operations: Option<BTreeSet<LifecycleOperationKind>>,
    /// Optional replacement accepted command forms.
    pub accepted_command_forms: Option<BTreeSet<LifecycleCommandFormDescriptor>>,
    /// Optional replacement accepted authorization slots.
    pub accepted_authorization_slots: Option<BTreeSet<LifecycleAuthorizationSlotForm>>,
    /// Optional replacement emitted outcome forms.
    pub emitted_outcome_forms: Option<BTreeSet<LifecycleOutcomeFormDescriptor>>,
    /// Optional replacement accepted finality modes.
    pub accepted_finality_modes: Option<BTreeSet<LifecycleFinalityMode>>,
    /// Optional replacement primary finality declaration.
    pub finality_declaration: Option<LifecycleFinalityDeclaration>,
    /// Optional replacement crash-repeating operations.
    pub crash_repeating_operations: Option<BTreeSet<LifecycleOperationKind>>,
}

/// Builds valid [`LifecycleMemberDeclarationBoundaryParams`].
#[must_use]
pub fn build_lifecycle_member_declaration_boundary_params(
    overrides: LifecycleMemberDeclarationBoundaryParamsOverrides,
) -> LifecycleMemberDeclarationBoundaryParams {
    let base = build_lifecycle_member_declaration(LifecycleMemberDeclarationParamsOverrides {
        identifier: overrides.identifier,
        host_platform: overrides.host_platform,
        ..Default::default()
    });
    LifecycleMemberDeclarationBoundaryParams {
        identifier: overrides.identifier.unwrap_or(base.identifier()),
        host_platform: overrides.host_platform.unwrap_or(base.host_platform()),
        accepted_privilege_scopes: overrides
            .accepted_privilege_scopes
            .unwrap_or_else(|| base.accepted_privilege_scopes().clone()),
        accepted_lock_scopes: overrides
            .accepted_lock_scopes
            .unwrap_or_else(|| base.accepted_lock_scopes().clone()),
        accepted_principal_id_forms: overrides
            .accepted_principal_id_forms
            .unwrap_or_else(|| base.accepted_principal_id_forms().clone()),
        accepted_suite_id_forms: overrides
            .accepted_suite_id_forms
            .unwrap_or_else(|| base.accepted_suite_id_forms().clone()),
        accepted_binary_root_codecs: overrides
            .accepted_binary_root_codecs
            .unwrap_or_else(|| base.accepted_binary_root_codecs().clone()),
        accepted_operations: overrides
            .accepted_operations
            .unwrap_or_else(|| base.accepted_operations().clone()),
        accepted_command_forms: overrides
            .accepted_command_forms
            .unwrap_or_else(|| base.accepted_command_forms().clone()),
        accepted_authorization_slots: overrides
            .accepted_authorization_slots
            .unwrap_or_else(|| base.accepted_authorization_slots().clone()),
        emitted_outcome_forms: overrides
            .emitted_outcome_forms
            .unwrap_or_else(|| base.emitted_outcome_forms().clone()),
        accepted_finality_modes: overrides
            .accepted_finality_modes
            .unwrap_or_else(|| base.accepted_finality_modes().clone()),
        finality_declaration: overrides
            .finality_declaration
            .unwrap_or(base.finality_declaration()),
        crash_repeating_operations: overrides
            .crash_repeating_operations
            .unwrap_or_else(|| base.crash_repeating_operations().clone()),
    }
}

/// Builds a real validated [`LifecycleMemberDeclaration`].
#[must_use]
pub fn build_lifecycle_member_declaration(
    overrides: LifecycleMemberDeclarationParamsOverrides,
) -> LifecycleMemberDeclaration {
    LifecycleMemberDeclaration::new(build_lifecycle_member_declaration_params(overrides))
}
