//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::DeliveryPurpose;

use super::interface::{
    KemCapsuleGeometry, KemCollaboratorProfile, KemCrashRepetition, KemEffectPosture,
    KemIdentifier, KemInheritedProperty, KemInputSlot, KemMemberDeclaration,
    KemMemberDeclarationConstructorParams, KemOperation, KemOutputSlot, KemReissueHopBound,
    KemRuntimeFailurePosture, KemSlotInheritanceRule, KemStagePlanParams, KemSupportedScopes,
};

/// Optional field overrides for [`build_kem_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemStagePlanParamsOverrides {
    /// Optional replacement [`KemOperation`].
    pub operation: Option<KemOperation>,
    /// Optional replacement [`IdentityScope`].
    pub identity_scope: Option<IdentityScope>,
    /// Optional replacement `Option<DeliveryPurpose>` (`Some(None)` clears purpose; `Some(Some(purpose))` sets `purpose`).
    pub delivery_purpose: Option<Option<DeliveryPurpose>>,
}

/// Builds valid [`KemStagePlanParams`] (defaulting `delivery_purpose` coherently for `operation` unless explicitly overridden).
#[must_use]
pub fn build_kem_stage_plan_params(overrides: KemStagePlanParamsOverrides) -> KemStagePlanParams {
    let operation = overrides.operation.unwrap_or(KemOperation::Issue);
    let default_purpose = match operation {
        KemOperation::Issue => Some(DeliveryPurpose::Mint),
        KemOperation::Reissue => Some(DeliveryPurpose::Resale),
        KemOperation::Setup | KemOperation::Encapsulate | KemOperation::Decapsulate => None,
    };
    KemStagePlanParams {
        operation,
        identity_scope: overrides.identity_scope.unwrap_or(IdentityScope::Asset),
        delivery_purpose: overrides.delivery_purpose.unwrap_or(default_purpose),
    }
}

/// Optional field overrides for [`build_kem_slot_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemSlotInheritanceRuleOverrides {
    /// Optional replacement [`KemOutputSlot`].
    pub output_slot: Option<KemOutputSlot>,
    /// Optional replacement [`KemInputSlot`].
    pub source_input_slot: Option<KemInputSlot>,
    /// Optional replacement [`KemInheritedProperty`].
    pub property: Option<KemInheritedProperty>,
}

/// Builds a valid [`KemSlotInheritanceRule`].
#[must_use]
pub fn build_kem_slot_inheritance_rule(
    overrides: KemSlotInheritanceRuleOverrides,
) -> KemSlotInheritanceRule {
    KemSlotInheritanceRule {
        output_slot: overrides
            .output_slot
            .unwrap_or(KemOutputSlot::IssuedCredential),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(KemInputSlot::ParameterSet),
        property: overrides
            .property
            .unwrap_or(KemInheritedProperty::ParameterSetDigest),
    }
}

/// Optional field overrides for [`build_kem_member_declaration_constructor_params`] and [`build_kem_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KemMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement [`KemIdentifier`].
    pub identifier: Option<KemIdentifier>,
    /// Optional replacement [`AlgebraicCapabilityChoice`].
    pub capability_choice: Option<AlgebraicCapabilityChoice>,
    /// Optional replacement [`SuiteKemConstructionIdentifier`].
    pub kem_construction: Option<SuiteKemConstructionIdentifier>,
    /// Optional replacement [`CompatibilityStatementFormDescriptor`].
    pub compatibility_statement_form: Option<CompatibilityStatementFormDescriptor>,
    /// Optional replacement [`KemCollaboratorProfile`].
    pub collaborator_profile: Option<KemCollaboratorProfile>,
    /// Optional replacement [`KemSupportedScopes`].
    pub supported_scopes: Option<KemSupportedScopes>,
    /// Optional replacement [`KemCapsuleGeometry`].
    pub capsule_geometry: Option<KemCapsuleGeometry>,
    /// Optional replacement [`KemReissueHopBound`].
    pub reissue_hop_bound: Option<KemReissueHopBound>,
    /// Optional replacement [`KemEffectPosture`].
    pub effect_posture: Option<KemEffectPosture>,
    /// Optional replacement [`KemCrashRepetition`].
    pub crash_repetition: Option<KemCrashRepetition>,
    /// Optional replacement [`KemRuntimeFailurePosture`].
    pub runtime_failure_posture: Option<KemRuntimeFailurePosture>,
    /// Optional replacement [`CredentialForm`] set.
    pub admitted_credential_forms: Option<BTreeSet<CredentialForm>>,
}

/// Builds [`KemMemberDeclarationConstructorParams`] defaulting unoverridden fields to `identifier`'s canonical declaration invariants.
#[must_use]
pub fn build_kem_member_declaration_constructor_params(
    overrides: KemMemberDeclarationConstructorParamsOverrides,
) -> KemMemberDeclarationConstructorParams {
    let identifier = overrides.identifier.unwrap_or(KemIdentifier::C12MpCat5);
    KemMemberDeclarationConstructorParams {
        identifier,
        capability_choice: overrides
            .capability_choice
            .unwrap_or_else(|| identifier.capability_choice()),
        kem_construction: overrides
            .kem_construction
            .unwrap_or_else(|| identifier.kem_construction()),
        compatibility_statement_form: overrides
            .compatibility_statement_form
            .unwrap_or_else(|| identifier.compatibility_statement_form()),
        collaborator_profile: overrides
            .collaborator_profile
            .unwrap_or_else(|| identifier.collaborator_profile()),
        supported_scopes: overrides
            .supported_scopes
            .unwrap_or_else(|| identifier.supported_scopes()),
        capsule_geometry: overrides
            .capsule_geometry
            .unwrap_or_else(|| identifier.capsule_geometry()),
        reissue_hop_bound: overrides
            .reissue_hop_bound
            .unwrap_or_else(|| identifier.reissue_hop_bound()),
        effect_posture: overrides
            .effect_posture
            .unwrap_or(KemEffectPosture::PureInProcessZeroIrreversibleEffects),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(KemCrashRepetition::StatelessSafeRerun),
        runtime_failure_posture: overrides
            .runtime_failure_posture
            .unwrap_or(KemRuntimeFailurePosture::PreOutputRefusalWithSingleUseMoveRecovery),
        admitted_credential_forms: overrides.admitted_credential_forms.unwrap_or_else(|| {
            identifier
                .admitted_credential_forms()
                .iter()
                .copied()
                .collect()
        }),
    }
}

/// Builds a validated [`KemMemberDeclaration`] via [`KemMemberDeclaration::try_new`].
#[must_use]
pub fn build_kem_member_declaration(
    overrides: KemMemberDeclarationConstructorParamsOverrides,
) -> KemMemberDeclaration {
    KemMemberDeclaration::try_new(build_kem_member_declaration_constructor_params(overrides))
        .expect(
            "built KemMemberDeclarationConstructorParams satisfy KemMemberDeclaration invariants",
        )
}
