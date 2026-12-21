//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and production-typed standalone function mock for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use crate::declaration::{
    PairingInnerCollaborator, PairingStageDeclaration,
    PairingStageDeclarationConstructorParamsOverrides, PairingStageInputForms,
    PairingStageOutputForms, PairingStagePlanParams,
    PairingStagePlanParamsConstructorParamsOverrides, PreparedBootstrapOutputFormsOverrides,
    build_pairing_stage_declaration, build_pairing_stage_plan_params,
    build_prepared_bootstrap_output_forms,
};

use super::interface::{
    PairingStageAcceptanceDeps, PairingStageAcceptanceFn, PairingStageAcceptanceParams,
    PairingStageAcceptancePayload, PairingStageAcceptanceReturn,
};

/// Unit overrides struct for [`build_pairing_stage_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageAcceptanceDepsOverrides;

/// Builds a valid [`PairingStageAcceptanceDeps`] instance.
#[must_use]
pub const fn build_pairing_stage_acceptance_deps(
    overrides: PairingStageAcceptanceDepsOverrides,
) -> PairingStageAcceptanceDeps {
    let PairingStageAcceptanceDepsOverrides = overrides;
    PairingStageAcceptanceDeps
}

/// Optional field overrides for [`build_pairing_stage_acceptance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageAcceptanceParamsOverrides {
    /// Optional replacement [`PairingStageDeclaration`].
    pub declaration: Option<PairingStageDeclaration>,
    /// Optional replacement [`PairingStagePlanParams`].
    pub plan_params: Option<PairingStagePlanParams>,
    /// Optional replacement [`ReleaseCompatibilitySetFormDescriptor`].
    pub release_compatibility_form: Option<ReleaseCompatibilitySetFormDescriptor>,
    /// Optional replacement wired [`PairingInnerCollaborator`] set.
    pub wired_collaborators: Option<BTreeSet<PairingInnerCollaborator>>,
    /// Optional replacement device authentication [`SignatureSchemeId`].
    pub device_signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement [`ReplayKeyingModeIdentifier`].
    pub replay_keying_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement session [`SuiteKdfIdentifier`].
    pub session_kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement required [`CredentialForm`] set.
    pub required_credential_forms: Option<BTreeSet<CredentialForm>>,
}

/// Builds a valid [`PairingStageAcceptanceParams`] instance composing `build_pairing_stage_declaration` and `build_pairing_stage_plan_params`.
#[must_use]
pub fn build_pairing_stage_acceptance_params(
    overrides: PairingStageAcceptanceParamsOverrides,
) -> PairingStageAcceptanceParams {
    PairingStageAcceptanceParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_pairing_stage_declaration(
                PairingStageDeclarationConstructorParamsOverrides::default(),
            )
        }),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides::default(),
            )
        }),
        release_compatibility_form: overrides
            .release_compatibility_form
            .unwrap_or(ReleaseCompatibilitySetFormDescriptor::DualStage),
        wired_collaborators: overrides
            .wired_collaborators
            .unwrap_or_else(|| BTreeSet::from(PairingInnerCollaborator::ALL)),
        device_signer_scheme: overrides
            .device_signer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        replay_keying_mode: overrides
            .replay_keying_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        session_kdf: overrides.session_kdf.unwrap_or(SuiteKdfIdentifier::Kmac256),
        required_credential_forms: overrides.required_credential_forms.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_pairing_stage_acceptance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairingStageAcceptancePayloadOverrides {
    /// Optional replacement [`IdempotencyScopeKind`].
    pub execution_scope: Option<IdempotencyScopeKind>,
    /// Optional replacement [`SingleUseCommitMode`].
    pub single_use_commit_mode: Option<SingleUseCommitMode>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub admission_settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement [`PairingStageInputForms`].
    pub input_forms: Option<PairingStageInputForms>,
}

/// Builds a valid [`PairingStageAcceptancePayload`] instance aligned with [`build_pairing_stage_acceptance_params`] defaults.
#[must_use]
pub fn build_pairing_stage_acceptance_payload(
    overrides: PairingStageAcceptancePayloadOverrides,
) -> PairingStageAcceptancePayload {
    PairingStageAcceptancePayload {
        execution_scope: overrides
            .execution_scope
            .unwrap_or(IdempotencyScopeKind::StageExecution),
        single_use_commit_mode: overrides
            .single_use_commit_mode
            .unwrap_or(SingleUseCommitMode::OutputEmission),
        admission_settlement_tier: overrides
            .admission_settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        input_forms: overrides.input_forms.unwrap_or_else(|| {
            build_pairing_stage_plan_params(
                PairingStagePlanParamsConstructorParamsOverrides::default(),
            )
            .expected_input_forms()
        }),
    }
}

/// Production-typed standalone function mock implementing [`PairingStageAcceptanceFn`] with zero extra parameters or configuration state.
pub fn mock_admit_pairing_stage_composition(
    _deps: &PairingStageAcceptanceDeps,
    _params: PairingStageAcceptanceParams,
    _payload: PairingStageAcceptancePayload,
) -> PairingStageAcceptanceReturn {
    Ok(PairingStageOutputForms::PreparedBootstrap(
        build_prepared_bootstrap_output_forms(PreparedBootstrapOutputFormsOverrides::default()),
    ))
}

const _: PairingStageAcceptanceFn = mock_admit_pairing_stage_composition;
