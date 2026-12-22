//! Reusable `test-support` `<Type>Overrides` and `build_<type>` owned-object builders for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};

use super::interface::{
    ArtifactSignatureScheme, FirstRunClosureDisclosure, HealthProbeBasis,
    HealthReportFormDescriptor, InstallConsentFormDescriptor,
    InstallConsentFormDescriptorConstructorParams, InstallConsentItem, InstallControlSurface,
    InstallHealthState, InstallOperatingMode, InstallStageInputSlot, InstallStageOutputInheritance,
    InstallStageOutputSlot, InstallStoreRootKind, OnboardingSecretFormDescriptor,
    OnboardingSecretFormDescriptorConstructorParams, PlatformTargetFormDescriptor,
    PlatformTargetFormDescriptorConstructorParams, RedirectConsentDecision, RepairComponentKind,
    RepairFormDescriptor, RepairFormDescriptorConstructorParams, ServiceFacilityKind,
    StorePermissionScope, StoreRootLayoutFormDescriptor,
    StoreRootLayoutFormDescriptorConstructorParams, TargetCpuArchitecture, TargetOperatingSystem,
    UpdateFormDescriptor, UpdateFormDescriptorConstructorParams, UpdateSchemaTransitionKind,
};
pub use super::mock_composition_and_decl::{
    InstallCompositionFormDescriptorConstructorParamsOverrides,
    InstallCompositionFormDescriptorOverrides,
    InstallStageMemberDeclarationConstructorParamsOverrides,
    InstallStageMemberDeclarationOverrides, InstallStagePlanParamsConstructorParamsOverrides,
    InstallStagePlanParamsOverrides, build_install_composition_form_descriptor,
    build_install_composition_form_descriptor_constructor_params,
    build_install_stage_member_declaration,
    build_install_stage_member_declaration_constructor_params, build_install_stage_plan_params,
    build_install_stage_plan_params_constructor_params,
};

/// Optional field overrides for [`build_platform_target_form_descriptor_constructor_params`] and [`build_platform_target_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlatformTargetFormDescriptorConstructorParamsOverrides {
    /// Optional replacement operating system.
    pub operating_system: Option<TargetOperatingSystem>,
    /// Optional replacement CPU architecture.
    pub architecture: Option<TargetCpuArchitecture>,
    /// Optional replacement host service facility.
    pub service_facility: Option<ServiceFacilityKind>,
    /// Optional replacement artifact signature verifier.
    pub artifact_verifier: Option<ArtifactSignatureScheme>,
}

/// Alias for [`PlatformTargetFormDescriptorConstructorParamsOverrides`].
pub type PlatformTargetFormDescriptorOverrides =
    PlatformTargetFormDescriptorConstructorParamsOverrides;

/// Builds a valid [`PlatformTargetFormDescriptorConstructorParams`] (`Linux`, `X86_64`, `SystemdUser`, `Sigstore`).
#[must_use]
pub fn build_platform_target_form_descriptor_constructor_params(
    overrides: PlatformTargetFormDescriptorConstructorParamsOverrides,
) -> PlatformTargetFormDescriptorConstructorParams {
    PlatformTargetFormDescriptorConstructorParams {
        operating_system: overrides
            .operating_system
            .unwrap_or(TargetOperatingSystem::Linux),
        architecture: overrides
            .architecture
            .unwrap_or(TargetCpuArchitecture::X86_64),
        service_facility: overrides
            .service_facility
            .unwrap_or(ServiceFacilityKind::SystemdUser),
        artifact_verifier: overrides
            .artifact_verifier
            .unwrap_or(ArtifactSignatureScheme::Sigstore),
    }
}

/// Builds a valid [`PlatformTargetFormDescriptor`] via [`PlatformTargetFormDescriptor::try_new`].
#[must_use]
pub fn build_platform_target_form_descriptor(
    overrides: PlatformTargetFormDescriptorOverrides,
) -> PlatformTargetFormDescriptor {
    PlatformTargetFormDescriptor::try_new(build_platform_target_form_descriptor_constructor_params(
        overrides,
    ))
    .expect(
        "default or caller-overridden PlatformTargetFormDescriptorConstructorParams must be valid",
    )
}

/// Optional field overrides for [`build_store_root_layout_form_descriptor_constructor_params`] and [`build_store_root_layout_form_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct StoreRootLayoutFormDescriptorConstructorParamsOverrides {
    /// Optional replacement store-root permission map.
    pub root_scopes: Option<BTreeMap<InstallStoreRootKind, StorePermissionScope>>,
    /// Optional replacement IPC endpoint permission scope.
    pub ipc_endpoint_scope: Option<StorePermissionScope>,
}

/// Alias for [`StoreRootLayoutFormDescriptorConstructorParamsOverrides`].
pub type StoreRootLayoutFormDescriptorOverrides =
    StoreRootLayoutFormDescriptorConstructorParamsOverrides;

/// Builds a valid [`StoreRootLayoutFormDescriptorConstructorParams`] covering all six store roots with `CurrentPrincipalOnly`.
#[must_use]
pub fn build_store_root_layout_form_descriptor_constructor_params(
    overrides: StoreRootLayoutFormDescriptorConstructorParamsOverrides,
) -> StoreRootLayoutFormDescriptorConstructorParams {
    StoreRootLayoutFormDescriptorConstructorParams {
        root_scopes: overrides.root_scopes.unwrap_or_else(|| {
            InstallStoreRootKind::ALL
                .into_iter()
                .map(|root| (root, StorePermissionScope::CurrentPrincipalOnly))
                .collect()
        }),
        ipc_endpoint_scope: overrides
            .ipc_endpoint_scope
            .unwrap_or(StorePermissionScope::CurrentPrincipalOnly),
    }
}

/// Builds a valid [`StoreRootLayoutFormDescriptor`] via [`StoreRootLayoutFormDescriptor::try_new`].
#[must_use]
pub fn build_store_root_layout_form_descriptor(
    overrides: StoreRootLayoutFormDescriptorOverrides,
) -> StoreRootLayoutFormDescriptor {
    StoreRootLayoutFormDescriptor::try_new(
        build_store_root_layout_form_descriptor_constructor_params(overrides),
    )
    .expect(
        "default or caller-overridden StoreRootLayoutFormDescriptorConstructorParams must be valid",
    )
}

/// Optional field overrides for [`build_install_consent_form_descriptor_constructor_params`] and [`build_install_consent_form_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallConsentFormDescriptorConstructorParamsOverrides {
    /// Optional replacement operating mode.
    pub operating_mode: Option<InstallOperatingMode>,
    /// Optional replacement consent item dispositions.
    pub item_decisions: Option<BTreeMap<InstallConsentItem, RedirectConsentDecision>>,
    /// Optional replacement closure disclosure state.
    pub closure_disclosure: Option<FirstRunClosureDisclosure>,
}

/// Alias for [`InstallConsentFormDescriptorConstructorParamsOverrides`].
pub type InstallConsentFormDescriptorOverrides =
    InstallConsentFormDescriptorConstructorParamsOverrides;

/// Builds a valid [`InstallConsentFormDescriptorConstructorParams`] (`FullNetworked`, disclosed doubling, explicit grant-request and prefetch decisions).
#[must_use]
pub fn build_install_consent_form_descriptor_constructor_params(
    overrides: InstallConsentFormDescriptorConstructorParamsOverrides,
) -> InstallConsentFormDescriptorConstructorParams {
    InstallConsentFormDescriptorConstructorParams {
        operating_mode: overrides
            .operating_mode
            .unwrap_or(InstallOperatingMode::FullNetworked),
        item_decisions: overrides.item_decisions.unwrap_or_else(|| {
            let mut items = BTreeMap::new();
            items.insert(
                InstallConsentItem::OsPermissionOrFirewall,
                RedirectConsentDecision::Accepted,
            );
            items.insert(
                InstallConsentItem::AutomaticGrantRequests,
                RedirectConsentDecision::Accepted,
            );
            items.insert(
                InstallConsentItem::CiphertextPrefetch,
                RedirectConsentDecision::Declined,
            );
            items
        }),
        closure_disclosure: overrides
            .closure_disclosure
            .unwrap_or(FirstRunClosureDisclosure::DisclosedDiskAndBandwidthDoubling),
    }
}

/// Builds a valid [`InstallConsentFormDescriptor`] via [`InstallConsentFormDescriptor::try_new`].
#[must_use]
pub fn build_install_consent_form_descriptor(
    overrides: InstallConsentFormDescriptorOverrides,
) -> InstallConsentFormDescriptor {
    InstallConsentFormDescriptor::try_new(build_install_consent_form_descriptor_constructor_params(
        overrides,
    ))
    .expect(
        "default or caller-overridden InstallConsentFormDescriptorConstructorParams must be valid",
    )
}

/// Optional field overrides for [`build_health_report_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct HealthReportFormDescriptorOverrides {
    /// Optional replacement health state.
    pub health_state: Option<InstallHealthState>,
    /// Optional replacement readiness probe basis.
    pub probe_basis: Option<HealthProbeBasis>,
    /// Optional replacement control surface.
    pub control_surface: Option<InstallControlSurface>,
}

/// Builds a valid [`HealthReportFormDescriptor`] (`Ready`, `ActiveEndToEndProbe`, `Cli`).
#[must_use]
pub fn build_health_report_form_descriptor(
    overrides: HealthReportFormDescriptorOverrides,
) -> HealthReportFormDescriptor {
    HealthReportFormDescriptor {
        health_state: overrides.health_state.unwrap_or(InstallHealthState::Ready),
        probe_basis: overrides
            .probe_basis
            .unwrap_or(HealthProbeBasis::ActiveEndToEndProbe),
        control_surface: overrides
            .control_surface
            .unwrap_or(InstallControlSurface::Cli),
    }
}

/// Optional field overrides for [`build_update_form_descriptor_constructor_params`] and [`build_update_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UpdateFormDescriptorConstructorParamsOverrides {
    /// Optional replacement artifact signature verifier.
    pub artifact_verifier: Option<ArtifactSignatureScheme>,
    /// Optional replacement schema transition kind.
    pub schema_transition: Option<UpdateSchemaTransitionKind>,
    /// Optional replacement source configuration schema version.
    pub from_config_version: Option<u32>,
    /// Optional replacement target configuration schema version.
    pub to_config_version: Option<u32>,
}

/// Alias for [`UpdateFormDescriptorConstructorParamsOverrides`].
pub type UpdateFormDescriptorOverrides = UpdateFormDescriptorConstructorParamsOverrides;

/// Builds a valid [`UpdateFormDescriptorConstructorParams`] (`Sigstore`, `ForwardAdditiveMigration`, `1 -> 2`).
#[must_use]
pub fn build_update_form_descriptor_constructor_params(
    overrides: UpdateFormDescriptorConstructorParamsOverrides,
) -> UpdateFormDescriptorConstructorParams {
    UpdateFormDescriptorConstructorParams {
        artifact_verifier: overrides
            .artifact_verifier
            .unwrap_or(ArtifactSignatureScheme::Sigstore),
        schema_transition: overrides
            .schema_transition
            .unwrap_or(UpdateSchemaTransitionKind::ForwardAdditiveMigration),
        from_config_version: overrides.from_config_version.unwrap_or(1_u32),
        to_config_version: overrides.to_config_version.unwrap_or(2_u32),
    }
}

/// Builds a valid [`UpdateFormDescriptor`] via [`UpdateFormDescriptor::try_new`].
#[must_use]
pub fn build_update_form_descriptor(
    overrides: UpdateFormDescriptorOverrides,
) -> UpdateFormDescriptor {
    UpdateFormDescriptor::try_new(build_update_form_descriptor_constructor_params(overrides))
        .expect("default or caller-overridden UpdateFormDescriptorConstructorParams must be valid")
}

/// Optional field overrides for [`build_repair_form_descriptor_constructor_params`] and [`build_repair_form_descriptor`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RepairFormDescriptorConstructorParamsOverrides {
    /// Optional replacement repair target component set.
    pub target_components: Option<BTreeSet<RepairComponentKind>>,
    /// Optional replacement invoking control surface.
    pub invoking_surface: Option<InstallControlSurface>,
}

/// Alias for [`RepairFormDescriptorConstructorParamsOverrides`].
pub type RepairFormDescriptorOverrides = RepairFormDescriptorConstructorParamsOverrides;

/// Builds a valid [`RepairFormDescriptorConstructorParams`] (`ServiceRegistration`, `Cli`).
#[must_use]
pub fn build_repair_form_descriptor_constructor_params(
    overrides: RepairFormDescriptorConstructorParamsOverrides,
) -> RepairFormDescriptorConstructorParams {
    RepairFormDescriptorConstructorParams {
        target_components: overrides.target_components.unwrap_or_else(|| {
            let mut components = BTreeSet::new();
            components.insert(RepairComponentKind::ServiceRegistration);
            components
        }),
        invoking_surface: overrides
            .invoking_surface
            .unwrap_or(InstallControlSurface::Cli),
    }
}

/// Builds a valid [`RepairFormDescriptor`] via [`RepairFormDescriptor::try_new`].
#[must_use]
pub fn build_repair_form_descriptor(
    overrides: RepairFormDescriptorOverrides,
) -> RepairFormDescriptor {
    RepairFormDescriptor::try_new(build_repair_form_descriptor_constructor_params(overrides))
        .expect("default or caller-overridden RepairFormDescriptorConstructorParams must be valid")
}

/// Optional field overrides for [`build_onboarding_secret_form_descriptor_constructor_params`] and [`build_onboarding_secret_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OnboardingSecretFormDescriptorConstructorParamsOverrides {
    /// Optional replacement single-use form descriptor.
    pub single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement single-use commit mode.
    pub commit_mode: Option<SingleUseCommitMode>,
}

/// Alias for [`OnboardingSecretFormDescriptorConstructorParamsOverrides`].
pub type OnboardingSecretFormDescriptorOverrides =
    OnboardingSecretFormDescriptorConstructorParamsOverrides;

/// Builds a valid [`OnboardingSecretFormDescriptorConstructorParams`] (`IdentitySigningKey` custody-protected secret under `DurableStoreCustody`).
#[must_use]
pub fn build_onboarding_secret_form_descriptor_constructor_params(
    overrides: OnboardingSecretFormDescriptorConstructorParamsOverrides,
) -> OnboardingSecretFormDescriptorConstructorParams {
    OnboardingSecretFormDescriptorConstructorParams {
        single_use_form: overrides
            .single_use_form
            .unwrap_or(SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::IdentitySigningKey {
                    declared_byte_length: 64,
                },
            }),
        commit_mode: overrides
            .commit_mode
            .unwrap_or(SingleUseCommitMode::DurableStoreCustody),
    }
}

/// Builds a valid [`OnboardingSecretFormDescriptor`] via [`OnboardingSecretFormDescriptor::try_new`].
#[must_use]
pub fn build_onboarding_secret_form_descriptor(
    overrides: OnboardingSecretFormDescriptorOverrides,
) -> OnboardingSecretFormDescriptor {
    OnboardingSecretFormDescriptor::try_new(
        build_onboarding_secret_form_descriptor_constructor_params(overrides),
    )
    .expect("default or caller-overridden OnboardingSecretFormDescriptorConstructorParams must be valid")
}

/// Optional field overrides for [`build_install_stage_output_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct InstallStageOutputInheritanceOverrides {
    /// Optional replacement emitted output slot.
    pub output_slot: Option<InstallStageOutputSlot>,
    /// Optional replacement source input slot.
    pub inherited_from_input_slot: Option<InstallStageInputSlot>,
}

/// Builds a valid [`InstallStageOutputInheritance`] linking `CompositionPlan` to `CompositionStatementReceipt`.
#[must_use]
pub fn build_install_stage_output_inheritance(
    overrides: InstallStageOutputInheritanceOverrides,
) -> InstallStageOutputInheritance {
    InstallStageOutputInheritance {
        output_slot: overrides
            .output_slot
            .unwrap_or(InstallStageOutputSlot::CompositionStatementReceipt),
        inherited_from_input_slot: overrides
            .inherited_from_input_slot
            .unwrap_or(InstallStageInputSlot::CompositionPlan),
    }
}
