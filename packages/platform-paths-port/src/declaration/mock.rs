//! Reusable `test-support` builders (`*Overrides` and `build_*`) for [`super`] owned objects and constructor parameter structs.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use super::interface::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, HostTargetSpec,
    MAX_STORE_ROOT_PATH_BYTES, OutputFieldInheritance, OutputFieldInheritanceParams,
    PathSyntaxKind, PlatformPathsCallBounds, PlatformPathsCallBoundsConstructorParams,
    PlatformPathsIdentifier, PlatformPathsInheritedProperty, PlatformPathsInputForms,
    PlatformPathsIrreversibilityMode, PlatformPathsMemberDeclaration,
    PlatformPathsMemberDeclarationConstructorParams, PlatformPathsOutputForms,
    PlatformPathsOutputFormsConstructorParams, PlatformPathsPlanParameters,
    PlatformPathsPlanParametersConstructorParams, PlatformPathsSlotRelation,
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootFormDescriptor,
    StoreRootFormDescriptorParams, StoreRootKind, StoreRootPathByteLimit,
    StoreRootPathByteLimitConstructorParams, StoreRootSlotSpec, StoreRootSlotSpecConstructorParams,
    UniformOutputFormsParams, ValidatedPlatformPathsMemberDeclarationParams,
    ValidatedStoreRootSlotSpecParams,
};

const DEFAULT_PATH_BYTES: u16 = 512;
const DEFAULT_DISCOVERY_DEADLINE_MILLIS: u64 = 5_000;
const DEFAULT_MAX_RETRY_ATTEMPTS: u8 = 2;
const DEFAULT_RETRY_BASE_BACKOFF_MILLIS: u64 = 100;

/// Optional field overrides for [`build_store_root_path_byte_limit_constructor_params`] and [`build_store_root_path_byte_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootPathByteLimitConstructorParamsOverrides {
    /// Optional replacement maximum path length in bytes.
    pub max_path_bytes: Option<u16>,
}

/// Builds a valid [`StoreRootPathByteLimitConstructorParams`] defaulting to `512` bytes.
#[must_use]
pub fn build_store_root_path_byte_limit_constructor_params(
    overrides: StoreRootPathByteLimitConstructorParamsOverrides,
) -> StoreRootPathByteLimitConstructorParams {
    StoreRootPathByteLimitConstructorParams {
        max_path_bytes: overrides.max_path_bytes.unwrap_or(DEFAULT_PATH_BYTES),
    }
}

/// Builds a validated [`StoreRootPathByteLimit`] via [`StoreRootPathByteLimit::try_new`].
#[must_use]
pub fn build_store_root_path_byte_limit(
    overrides: StoreRootPathByteLimitConstructorParamsOverrides,
) -> StoreRootPathByteLimit {
    StoreRootPathByteLimit::try_new(build_store_root_path_byte_limit_constructor_params(
        overrides,
    ))
    .expect("built StoreRootPathByteLimitConstructorParams satisfy declared byte bounds")
}

/// Optional field overrides for [`build_host_target_spec`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetSpecOverrides {
    /// Optional replacement [`HostArchitectureIdentifier`].
    pub architecture: Option<HostArchitectureIdentifier>,
    /// Optional replacement [`PrincipalPermissionScope`].
    pub permission_scope: Option<PrincipalPermissionScope>,
}

/// Builds a valid [`HostTargetSpec`] defaulting to `X86_64` and `HolderUserExclusive`.
#[must_use]
pub fn build_host_target_spec(overrides: HostTargetSpecOverrides) -> HostTargetSpec {
    HostTargetSpec {
        architecture: overrides
            .architecture
            .unwrap_or(HostArchitectureIdentifier::X86_64),
        permission_scope: overrides
            .permission_scope
            .unwrap_or(PrincipalPermissionScope::HolderUserExclusive),
    }
}

/// Optional field overrides for [`build_store_root_slot_spec_constructor_params`] and [`build_store_root_slot_spec`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootSlotSpecConstructorParamsOverrides {
    /// Optional replacement [`PathSyntaxKind`].
    pub path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement [`PrincipalPermissionScope`].
    pub permission_scope: Option<PrincipalPermissionScope>,
    /// Optional replacement maximum path length in bytes.
    pub max_path_bytes: Option<u16>,
}

/// Builds a valid [`StoreRootSlotSpecConstructorParams`] defaulting to POSIX holder-user-exclusive `512`-byte ceiling.
#[must_use]
pub fn build_store_root_slot_spec_constructor_params(
    overrides: StoreRootSlotSpecConstructorParamsOverrides,
) -> StoreRootSlotSpecConstructorParams {
    StoreRootSlotSpecConstructorParams {
        path_syntax: overrides
            .path_syntax
            .unwrap_or(PathSyntaxKind::PosixAbsolute),
        permission_scope: overrides
            .permission_scope
            .unwrap_or(PrincipalPermissionScope::HolderUserExclusive),
        max_path_bytes: overrides.max_path_bytes.unwrap_or(DEFAULT_PATH_BYTES),
    }
}

/// Optional field overrides for [`build_validated_store_root_slot_spec_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedStoreRootSlotSpecParamsOverrides {
    /// Optional replacement [`PathSyntaxKind`].
    pub path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement [`PrincipalPermissionScope`].
    pub permission_scope: Option<PrincipalPermissionScope>,
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub path_byte_limit: Option<StoreRootPathByteLimit>,
}

/// Builds a valid [`ValidatedStoreRootSlotSpecParams`] defaulting to POSIX holder-user-exclusive `512`-byte ceiling.
#[must_use]
pub fn build_validated_store_root_slot_spec_params(
    overrides: ValidatedStoreRootSlotSpecParamsOverrides,
) -> ValidatedStoreRootSlotSpecParams {
    ValidatedStoreRootSlotSpecParams {
        path_syntax: overrides
            .path_syntax
            .unwrap_or(PathSyntaxKind::PosixAbsolute),
        permission_scope: overrides
            .permission_scope
            .unwrap_or(PrincipalPermissionScope::HolderUserExclusive),
        path_byte_limit: overrides.path_byte_limit.unwrap_or_else(|| {
            build_store_root_path_byte_limit(
                StoreRootPathByteLimitConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a validated [`StoreRootSlotSpec`] via [`StoreRootSlotSpec::try_new`].
#[must_use]
pub fn build_store_root_slot_spec(
    overrides: StoreRootSlotSpecConstructorParamsOverrides,
) -> StoreRootSlotSpec {
    StoreRootSlotSpec::try_new(build_store_root_slot_spec_constructor_params(overrides))
        .expect("built StoreRootSlotSpecConstructorParams satisfy declared byte bounds")
}

/// Optional field overrides for [`build_store_root_form_descriptor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootFormDescriptorParamsOverrides {
    /// Optional replacement [`StoreRootKind`].
    pub store_root_kind: Option<StoreRootKind>,
    /// Optional replacement validated [`StoreRootSlotSpec`].
    pub spec: Option<StoreRootSlotSpec>,
}

/// Builds a valid [`StoreRootFormDescriptorParams`] defaulting to `StoreRootKind::Config` and default [`StoreRootSlotSpec`].
#[must_use]
pub fn build_store_root_form_descriptor_params(
    overrides: StoreRootFormDescriptorParamsOverrides,
) -> StoreRootFormDescriptorParams {
    StoreRootFormDescriptorParams {
        store_root_kind: overrides.store_root_kind.unwrap_or(StoreRootKind::Config),
        spec: overrides.spec.unwrap_or_else(|| {
            build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_output_field_inheritance_params`] and [`build_output_field_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutputFieldInheritanceParamsOverrides {
    /// Optional replacement [`StoreRootKind`].
    pub output_slot: Option<StoreRootKind>,
    /// Optional replacement [`PlatformPathsInheritedProperty`].
    pub inherited_property: Option<PlatformPathsInheritedProperty>,
}

/// Builds a valid [`OutputFieldInheritanceParams`] defaulting to `Config` and `HolderPrincipalScope`.
#[must_use]
pub fn build_output_field_inheritance_params(
    overrides: OutputFieldInheritanceParamsOverrides,
) -> OutputFieldInheritanceParams {
    OutputFieldInheritanceParams {
        output_slot: overrides.output_slot.unwrap_or(StoreRootKind::Config),
        inherited_property: overrides
            .inherited_property
            .unwrap_or(PlatformPathsInheritedProperty::HolderPrincipalScope),
    }
}

/// Builds a valid [`OutputFieldInheritance`] via [`OutputFieldInheritance::for_property`].
#[must_use]
pub fn build_output_field_inheritance(
    overrides: OutputFieldInheritanceParamsOverrides,
) -> OutputFieldInheritance {
    OutputFieldInheritance::for_property(build_output_field_inheritance_params(overrides))
}

/// Optional field overrides for [`build_platform_paths_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsInputFormsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub holder_principal: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement [`HostTargetFormDescriptor`].
    pub host_target: Option<HostTargetFormDescriptor>,
}

/// Builds a valid [`PlatformPathsInputForms`] defaulting to `EvmBytes20` and POSIX `X86_64` `HolderUserExclusive`.
#[must_use]
pub fn build_platform_paths_input_forms(
    overrides: PlatformPathsInputFormsOverrides,
) -> PlatformPathsInputForms {
    PlatformPathsInputForms {
        holder_principal: overrides
            .holder_principal
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        host_target: overrides.host_target.unwrap_or_else(|| {
            HostTargetFormDescriptor::PosixAbsolute(build_host_target_spec(
                HostTargetSpecOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_uniform_output_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UniformOutputFormsParamsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub holder_principal: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement uniform [`StoreRootSlotSpec`].
    pub slot_spec: Option<StoreRootSlotSpec>,
}

/// Builds a valid [`UniformOutputFormsParams`] defaulting to `EvmBytes20` and default [`StoreRootSlotSpec`].
#[must_use]
pub fn build_uniform_output_forms_params(
    overrides: UniformOutputFormsParamsOverrides,
) -> UniformOutputFormsParams {
    UniformOutputFormsParams {
        holder_principal: overrides
            .holder_principal
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        slot_spec: overrides.slot_spec.unwrap_or_else(|| {
            build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_platform_paths_output_forms_constructor_params`] and [`build_platform_paths_output_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsOutputFormsConstructorParamsOverrides {
    /// Optional replacement [`PrincipalIdFormDescriptor`].
    pub holder_principal: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement map of store-root descriptors.
    pub store_roots: Option<BTreeMap<StoreRootKind, StoreRootFormDescriptor>>,
    /// Optional replacement set of output-field inheritances.
    pub inheritance: Option<BTreeSet<OutputFieldInheritance>>,
}

/// Builds a valid [`PlatformPathsOutputFormsConstructorParams`] covering all six `ST-02` store roots and all `18` inheritance records.
#[must_use]
pub fn build_platform_paths_output_forms_constructor_params(
    overrides: PlatformPathsOutputFormsConstructorParamsOverrides,
) -> PlatformPathsOutputFormsConstructorParams {
    let default_slot_spec =
        build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides::default());
    let store_roots = overrides.store_roots.unwrap_or_else(|| {
        StoreRootKind::ALL
            .into_iter()
            .map(|store_root_kind| {
                (
                    store_root_kind,
                    StoreRootFormDescriptor::for_kind(StoreRootFormDescriptorParams {
                        store_root_kind,
                        spec: default_slot_spec,
                    }),
                )
            })
            .collect()
    });
    PlatformPathsOutputFormsConstructorParams {
        holder_principal: overrides
            .holder_principal
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        store_roots,
        inheritance: overrides
            .inheritance
            .unwrap_or_else(OutputFieldInheritance::all_store_root_inheritances),
    }
}

/// Builds a validated [`PlatformPathsOutputForms`] via [`PlatformPathsOutputForms::try_new`].
#[must_use]
pub fn build_platform_paths_output_forms(
    overrides: PlatformPathsOutputFormsConstructorParamsOverrides,
) -> PlatformPathsOutputForms {
    PlatformPathsOutputForms::try_new(build_platform_paths_output_forms_constructor_params(
        overrides,
    ))
    .expect(
        "built PlatformPathsOutputFormsConstructorParams satisfy all ST-02 output-form invariants",
    )
}

/// Optional field overrides for [`build_platform_paths_plan_parameters_constructor_params`] and [`build_platform_paths_plan_parameters`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPlanParametersConstructorParamsOverrides {
    /// Optional replacement [`PathSyntaxKind`].
    pub target_path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement [`HostArchitectureIdentifier`].
    pub target_architecture: Option<HostArchitectureIdentifier>,
    /// Optional replacement [`PrincipalPermissionScope`].
    pub permission_scope: Option<PrincipalPermissionScope>,
    /// Optional replacement maximum path length in bytes.
    pub max_path_bytes: Option<u16>,
}

/// Builds a valid [`PlatformPathsPlanParametersConstructorParams`] defaulting to POSIX `X86_64` holder-user-exclusive `512`-byte ceiling.
#[must_use]
pub fn build_platform_paths_plan_parameters_constructor_params(
    overrides: PlatformPathsPlanParametersConstructorParamsOverrides,
) -> PlatformPathsPlanParametersConstructorParams {
    PlatformPathsPlanParametersConstructorParams {
        target_path_syntax: overrides
            .target_path_syntax
            .unwrap_or(PathSyntaxKind::PosixAbsolute),
        target_architecture: overrides
            .target_architecture
            .unwrap_or(HostArchitectureIdentifier::X86_64),
        permission_scope: overrides
            .permission_scope
            .unwrap_or(PrincipalPermissionScope::HolderUserExclusive),
        max_path_bytes: overrides.max_path_bytes.unwrap_or(DEFAULT_PATH_BYTES),
    }
}

/// Builds a validated [`PlatformPathsPlanParameters`] via [`PlatformPathsPlanParameters::try_new`].
#[must_use]
pub fn build_platform_paths_plan_parameters(
    overrides: PlatformPathsPlanParametersConstructorParamsOverrides,
) -> PlatformPathsPlanParameters {
    PlatformPathsPlanParameters::try_new(build_platform_paths_plan_parameters_constructor_params(
        overrides,
    ))
    .expect("built PlatformPathsPlanParametersConstructorParams satisfy declared byte bounds")
}

/// Optional field overrides for [`build_platform_paths_call_bounds_constructor_params`] and [`build_platform_paths_call_bounds`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsCallBoundsConstructorParamsOverrides {
    /// Optional replacement discovery deadline in milliseconds.
    pub deadline_millis: Option<u64>,
    /// Optional replacement maximum retry attempts.
    pub max_retry_attempts: Option<u8>,
    /// Optional replacement base retry backoff in milliseconds.
    pub retry_base_backoff_millis: Option<u64>,
    /// Optional replacement set of retryable transient failure classes.
    pub retryable_transient_failures: Option<BTreeSet<PlatformPathsTransientFailureClass>>,
}

/// Builds a valid [`PlatformPathsCallBoundsConstructorParams`] defaulting to `5_000` ms deadline, `2` retries, `100` ms base backoff, and both transient failure classes.
#[must_use]
pub fn build_platform_paths_call_bounds_constructor_params(
    overrides: PlatformPathsCallBoundsConstructorParamsOverrides,
) -> PlatformPathsCallBoundsConstructorParams {
    PlatformPathsCallBoundsConstructorParams {
        deadline_millis: overrides
            .deadline_millis
            .unwrap_or(DEFAULT_DISCOVERY_DEADLINE_MILLIS),
        max_retry_attempts: overrides
            .max_retry_attempts
            .unwrap_or(DEFAULT_MAX_RETRY_ATTEMPTS),
        retry_base_backoff_millis: overrides
            .retry_base_backoff_millis
            .unwrap_or(DEFAULT_RETRY_BASE_BACKOFF_MILLIS),
        retryable_transient_failures: overrides.retryable_transient_failures.unwrap_or_else(|| {
            PlatformPathsTransientFailureClass::ALL
                .into_iter()
                .collect()
        }),
    }
}

/// Builds a validated [`PlatformPathsCallBounds`] via [`PlatformPathsCallBounds::try_new`].
#[must_use]
pub fn build_platform_paths_call_bounds(
    overrides: PlatformPathsCallBoundsConstructorParamsOverrides,
) -> PlatformPathsCallBounds {
    PlatformPathsCallBounds::try_new(build_platform_paths_call_bounds_constructor_params(
        overrides,
    ))
    .expect("built PlatformPathsCallBoundsConstructorParams satisfy discovery call bounds")
}

/// Optional field overrides for [`build_validated_platform_paths_member_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPlatformPathsMemberDeclarationParamsOverrides {
    /// Optional replacement [`PlatformPathsIdentifier`].
    pub member: Option<PlatformPathsIdentifier>,
    /// Optional replacement [`PathSyntaxKind`].
    pub path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement primary accepted [`PrincipalIdFormDescriptor`].
    pub primary_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement additional accepted [`PrincipalIdFormDescriptor`] set.
    pub additional_principal_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement primary supported [`HostArchitectureIdentifier`].
    pub primary_architecture: Option<HostArchitectureIdentifier>,
    /// Optional replacement additional supported [`HostArchitectureIdentifier`] set.
    pub additional_architectures: Option<BTreeSet<HostArchitectureIdentifier>>,
    /// Optional replacement primary supported [`PrincipalPermissionScope`].
    pub primary_permission_scope: Option<PrincipalPermissionScope>,
    /// Optional replacement additional supported [`PrincipalPermissionScope`] set.
    pub additional_permission_scopes: Option<BTreeSet<PrincipalPermissionScope>>,
    /// Optional replacement validated [`StoreRootPathByteLimit`].
    pub max_supported_path_bytes: Option<StoreRootPathByteLimit>,
    /// Optional replacement primary admitted [`ExecutionIdempotencyScopeKind`].
    pub primary_execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement additional admitted [`ExecutionIdempotencyScopeKind`] set.
    pub additional_execution_scopes: Option<BTreeSet<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement retryable [`PlatformPathsTransientFailureClass`] set.
    pub retryable_transient_failures: Option<BTreeSet<PlatformPathsTransientFailureClass>>,
}

/// Builds a valid [`ValidatedPlatformPathsMemberDeclarationParams`] defaulting to Linux POSIX support across all principal forms, architectures, permission scopes, execution scopes, and transient failures.
#[must_use]
pub fn build_validated_platform_paths_member_declaration_params(
    overrides: ValidatedPlatformPathsMemberDeclarationParamsOverrides,
) -> ValidatedPlatformPathsMemberDeclarationParams {
    ValidatedPlatformPathsMemberDeclarationParams {
        member: overrides.member.unwrap_or(PlatformPathsIdentifier::Linux),
        path_syntax: overrides
            .path_syntax
            .unwrap_or(PathSyntaxKind::PosixAbsolute),
        primary_principal_form: overrides
            .primary_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        additional_principal_forms: overrides.additional_principal_forms.unwrap_or_else(|| {
            [PrincipalIdFormDescriptor::ProtocolBytes64]
                .into_iter()
                .collect()
        }),
        primary_architecture: overrides
            .primary_architecture
            .unwrap_or(HostArchitectureIdentifier::X86_64),
        additional_architectures: overrides
            .additional_architectures
            .unwrap_or_else(|| [HostArchitectureIdentifier::Aarch64].into_iter().collect()),
        primary_permission_scope: overrides
            .primary_permission_scope
            .unwrap_or(PrincipalPermissionScope::HolderUserExclusive),
        additional_permission_scopes: overrides.additional_permission_scopes.unwrap_or_else(|| {
            [PrincipalPermissionScope::ServicePrincipalExclusive]
                .into_iter()
                .collect()
        }),
        max_supported_path_bytes: overrides
            .max_supported_path_bytes
            .unwrap_or_else(StoreRootPathByteLimit::max_limit),
        primary_execution_scope: overrides
            .primary_execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        additional_execution_scopes: overrides.additional_execution_scopes.unwrap_or_else(|| {
            [
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
                ExecutionIdempotencyScopeKind::SagaCompensation,
                ExecutionIdempotencyScopeKind::SagaFinalizer,
            ]
            .into_iter()
            .collect()
        }),
        retryable_transient_failures: overrides.retryable_transient_failures.unwrap_or_else(|| {
            PlatformPathsTransientFailureClass::ALL
                .into_iter()
                .collect()
        }),
    }
}

/// Optional field overrides for [`build_platform_paths_member_declaration_constructor_params`] and [`build_platform_paths_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`PlatformPathsIdentifier`].
    pub member: Option<PlatformPathsIdentifier>,
    /// Optional replacement [`PathSyntaxKind`].
    pub path_syntax: Option<PathSyntaxKind>,
    /// Optional replacement accepted [`PrincipalIdFormDescriptor`] set.
    pub accepted_principal_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement supported [`HostArchitectureIdentifier`] set.
    pub supported_architectures: Option<BTreeSet<HostArchitectureIdentifier>>,
    /// Optional replacement supported [`PrincipalPermissionScope`] set.
    pub supported_permission_scopes: Option<BTreeSet<PrincipalPermissionScope>>,
    /// Optional replacement raw maximum supported path-byte ceiling.
    pub max_supported_path_bytes: Option<u16>,
    /// Optional replacement required [`PlatformPathsSlotRelation`] set.
    pub required_slot_relations: Option<BTreeSet<PlatformPathsSlotRelation>>,
    /// Optional replacement admitted [`ExecutionIdempotencyScopeKind`] set.
    pub admitted_execution_scopes: Option<BTreeSet<ExecutionIdempotencyScopeKind>>,
    /// Optional replacement retryable [`PlatformPathsTransientFailureClass`] set.
    pub retryable_transient_failures: Option<BTreeSet<PlatformPathsTransientFailureClass>>,
    /// Optional replacement [`PlatformPathsIrreversibilityMode`].
    pub irreversibility_mode: Option<PlatformPathsIrreversibilityMode>,
    /// Optional replacement `crash_repetition_safe` flag.
    pub crash_repetition_safe: Option<bool>,
    /// Optional replacement `can_raise_post_admission_refusal` flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement `can_refuse_after_own_effect` flag.
    pub can_refuse_after_own_effect: Option<bool>,
    /// Optional replacement `has_inner_family_selections` flag.
    pub has_inner_family_selections: Option<bool>,
}

/// Builds a valid [`PlatformPathsMemberDeclarationConstructorParams`] defaulting to Linux POSIX support over all closed sets and read-only leaf-adapter invariants.
#[must_use]
pub fn build_platform_paths_member_declaration_constructor_params(
    overrides: PlatformPathsMemberDeclarationConstructorParamsOverrides,
) -> PlatformPathsMemberDeclarationConstructorParams {
    PlatformPathsMemberDeclarationConstructorParams {
        member: overrides.member.unwrap_or(PlatformPathsIdentifier::Linux),
        path_syntax: overrides
            .path_syntax
            .unwrap_or(PathSyntaxKind::PosixAbsolute),
        accepted_principal_forms: overrides
            .accepted_principal_forms
            .unwrap_or_else(|| PrincipalIdFormDescriptor::ALL.into_iter().collect()),
        supported_architectures: overrides
            .supported_architectures
            .unwrap_or_else(|| HostArchitectureIdentifier::ALL.into_iter().collect()),
        supported_permission_scopes: overrides
            .supported_permission_scopes
            .unwrap_or_else(|| PrincipalPermissionScope::ALL.into_iter().collect()),
        max_supported_path_bytes: overrides
            .max_supported_path_bytes
            .unwrap_or(MAX_STORE_ROOT_PATH_BYTES),
        required_slot_relations: overrides
            .required_slot_relations
            .unwrap_or_else(|| PlatformPathsSlotRelation::ALL.into_iter().collect()),
        admitted_execution_scopes: overrides
            .admitted_execution_scopes
            .unwrap_or_else(|| ExecutionIdempotencyScopeKind::ALL.into_iter().collect()),
        retryable_transient_failures: overrides.retryable_transient_failures.unwrap_or_else(|| {
            PlatformPathsTransientFailureClass::ALL
                .into_iter()
                .collect()
        }),
        irreversibility_mode: overrides
            .irreversibility_mode
            .unwrap_or(PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly),
        crash_repetition_safe: overrides.crash_repetition_safe.unwrap_or(true),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        can_refuse_after_own_effect: overrides.can_refuse_after_own_effect.unwrap_or(false),
        has_inner_family_selections: overrides.has_inner_family_selections.unwrap_or(false),
    }
}

/// Builds a validated [`PlatformPathsMemberDeclaration`] via [`PlatformPathsMemberDeclaration::try_new`].
#[must_use]
pub fn build_platform_paths_member_declaration(
    overrides: PlatformPathsMemberDeclarationConstructorParamsOverrides,
) -> PlatformPathsMemberDeclaration {
    PlatformPathsMemberDeclaration::try_new(
        build_platform_paths_member_declaration_constructor_params(overrides),
    )
    .expect(
        "built PlatformPathsMemberDeclarationConstructorParams satisfy all declaration invariants",
    )
}
