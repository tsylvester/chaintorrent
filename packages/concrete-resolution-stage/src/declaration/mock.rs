//! Owned-object `<Type>Overrides`, `build_<type>` builders, and standalone function mocks for [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use resolution_stage_port::declaration::{
    ResolutionInnerFamilySlot, ResolutionOperatingMode, ResolutionStageFinalityMode,
    ResolutionStageInputForm, ResolutionStageMemberDeclaration, ResolutionStageOperationKind,
    ResolutionStageOutputForm, ResolutionStagePlanParametersConstructorParamsOverrides,
    build_resolution_stage_plan_parameters,
};

use crate::settings::Settings;

use super::interface::{
    DeriveOutputFormParams, DeriveOutputFormReturn, HEDGED_RESOLUTION_MEMBER_ID,
    MemberDeclarationConformanceReturn, PlanParametersFromSettingsParams,
    PlanParametersFromSettingsReturn,
};

/// Field-level overrides for [`build_plan_parameters_from_settings_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlanParametersFromSettingsParamsOverrides {
    /// Override for [`PlanParametersFromSettingsParams::operation_kind`].
    pub operation_kind: Option<ResolutionStageOperationKind>,
    /// Override for [`PlanParametersFromSettingsParams::finality_mode`].
    pub finality_mode: Option<ResolutionStageFinalityMode>,
    /// Override for [`PlanParametersFromSettingsParams::admitted_release_set_form`].
    pub admitted_release_set_form: Option<Option<ReleaseCompatibilitySetFormDescriptor>>,
}

/// Builds valid mode-aligned [`PlanParametersFromSettingsParams`] borrowing `settings`.
#[must_use]
pub fn build_plan_parameters_from_settings_params(
    settings: &Settings,
    overrides: PlanParametersFromSettingsParamsOverrides,
) -> PlanParametersFromSettingsParams<'_> {
    let default_release_set = match settings.operating_mode() {
        ResolutionOperatingMode::DefaultHedged => {
            Some(ReleaseCompatibilitySetFormDescriptor::DualStage)
        }
        ResolutionOperatingMode::CacheOnly => None,
    };
    PlanParametersFromSettingsParams {
        settings,
        operation_kind: overrides
            .operation_kind
            .unwrap_or(ResolutionStageOperationKind::ResolvePackage),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(ResolutionStageFinalityMode::Compensable),
        admitted_release_set_form: overrides
            .admitted_release_set_form
            .unwrap_or(default_release_set),
    }
}

/// Field-level overrides for [`build_derive_output_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeriveOutputFormParamsOverrides {
    /// Override for [`DeriveOutputFormParams::input_form`].
    pub input_form: Option<ResolutionStageInputForm>,
}

/// Builds valid mode-aligned [`DeriveOutputFormParams`] borrowing `settings`.
#[must_use]
pub fn build_derive_output_form_params(
    settings: &Settings,
    overrides: DeriveOutputFormParamsOverrides,
) -> DeriveOutputFormParams<'_> {
    let default_input_form = match settings.operating_mode() {
        ResolutionOperatingMode::DefaultHedged => ResolutionStageInputForm::ResolvePackageHedged {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        ResolutionOperatingMode::CacheOnly => ResolutionStageInputForm::ResolvePackageCacheOnly {
            plaintext_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        },
    };
    DeriveOutputFormParams {
        settings,
        input_form: overrides.input_form.unwrap_or(default_input_form),
    }
}

/// Standalone function mock matching [`super::HedgedResolutionMemberDeclarationFn`].
#[must_use]
pub fn mock_hedged_resolution_member_declaration() -> ResolutionStageMemberDeclaration {
    ResolutionStageMemberDeclaration::for_member(HEDGED_RESOLUTION_MEMBER_ID)
}

/// Standalone function mock matching [`super::VerifyMemberDeclarationConformanceFn`].
pub fn mock_verify_member_declaration_conformance(
    _declaration: &ResolutionStageMemberDeclaration,
) -> MemberDeclarationConformanceReturn {
    Ok(())
}

/// Standalone function mock matching [`super::BuildPlanParametersFromSettingsFn`].
pub fn mock_build_plan_parameters_from_settings(
    _params: PlanParametersFromSettingsParams<'_>,
) -> PlanParametersFromSettingsReturn {
    Ok(build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides::default(),
    ))
}

/// Standalone function mock matching [`super::DeriveOutputFormForInputFn`].
pub fn mock_derive_output_form_for_input(
    _params: DeriveOutputFormParams<'_>,
) -> DeriveOutputFormReturn {
    Ok(ResolutionStageOutputForm::ResolvedPackageHedged {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        non_blocking_upstream_serve: true,
    })
}

/// Standalone function mock matching [`super::ActiveInnerFamilySlotsForSettingsFn`].
#[must_use]
pub fn mock_active_inner_family_slots_for_settings(
    _settings: &Settings,
) -> BTreeSet<ResolutionInnerFamilySlot> {
    BTreeSet::from(ResolutionInnerFamilySlot::ALL)
}

/// Standalone function mock matching [`super::AdmittedOperationsForSettingsFn`].
#[must_use]
pub fn mock_admitted_operations_for_settings(
    _settings: &Settings,
) -> BTreeSet<ResolutionStageOperationKind> {
    BTreeSet::from(ResolutionStageOperationKind::ALL)
}
