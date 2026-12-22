//! Reusable `test-support` builders for [`PublishStageFinalityDeclaration`] and [`PublishStageMemberDeclaration`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::ContentTermsFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm};

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage,
    MAX_DEPENDENCY_CLOSURE_ENTRIES, PostAdmissionRefusalProfile,
    PublishStageCrashRepetitionBehavior, PublishStageFinalityDeclaration,
    PublishStageFinalityDeclarationConstructorParams, PublishStageFinalityMode,
    PublishStageIdentifier, PublishStageInnerFamilyKind, PublishStageMemberDeclaration,
    PublishStageMemberDeclarationConstructorParams, PublishStageOperationKind,
    SupplyIssuancePolicy,
};

/// Optional field overrides for [`build_publish_stage_finality_declaration_constructor_params`] and [`build_publish_stage_finality_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageFinalityDeclarationConstructorParamsOverrides {
    /// Optional replacement static finality mode.
    pub finality_mode: Option<PublishStageFinalityMode>,
    /// Optional replacement irreversible side-effect flag.
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement crash-repetition recovery classification.
    pub crash_repetition: Option<PublishStageCrashRepetitionBehavior>,
    /// Optional replacement post-admission refusal profile.
    pub refusal_profile: Option<PostAdmissionRefusalProfile>,
    /// Optional replacement idempotency execution scope kind.
    pub execution_scope_kind: Option<ExecutionIdempotencyScopeKind>,
}

/// Alias for [`PublishStageFinalityDeclarationConstructorParamsOverrides`].
pub type PublishStageFinalityDeclarationOverrides =
    PublishStageFinalityDeclarationConstructorParamsOverrides;

/// Builds a valid [`PublishStageFinalityDeclarationConstructorParams`] (`Compensable`, irreversible, `DeduplicatedByIdempotencyKey`, `RefusesBeforeOrAfterOwnEffect`, `StageExecution`).
#[must_use]
pub fn build_publish_stage_finality_declaration_constructor_params(
    overrides: PublishStageFinalityDeclarationConstructorParamsOverrides,
) -> PublishStageFinalityDeclarationConstructorParams {
    PublishStageFinalityDeclarationConstructorParams {
        finality_mode: overrides
            .finality_mode
            .unwrap_or(PublishStageFinalityMode::Compensable),
        performs_irreversible_side_effect: overrides
            .performs_irreversible_side_effect
            .unwrap_or(true),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(PublishStageCrashRepetitionBehavior::DeduplicatedByIdempotencyKey),
        refusal_profile: overrides
            .refusal_profile
            .unwrap_or(PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect),
        execution_scope_kind: overrides
            .execution_scope_kind
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
    }
}

/// Builds a valid [`PublishStageFinalityDeclaration`] via [`PublishStageFinalityDeclaration::try_new`].
#[must_use]
pub fn build_publish_stage_finality_declaration(
    overrides: PublishStageFinalityDeclarationOverrides,
) -> PublishStageFinalityDeclaration {
    PublishStageFinalityDeclaration::try_new(
        build_publish_stage_finality_declaration_constructor_params(overrides),
    )
    .expect(
        "default or caller-overridden PublishStageFinalityDeclarationConstructorParams must be valid",
    )
}

/// Optional field overrides for [`build_publish_stage_member_declaration_constructor_params`] and [`build_publish_stage_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStageMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement closed member identifier.
    pub member_id: Option<PublishStageIdentifier>,
    /// Optional replacement supported operations set.
    pub supported_operations: Option<BTreeSet<PublishStageOperationKind>>,
    /// Optional replacement accepted `CAIP-2` chain namespaces set.
    pub accepted_chain_namespaces: Option<BTreeSet<Caip2ChainNamespace>>,
    /// Optional replacement accepted catalog pricing tiers set.
    pub accepted_pricing_tiers: Option<BTreeSet<CatalogPricingTier>>,
    /// Optional replacement accepted key-derivation lineages set.
    pub accepted_key_lineages: Option<BTreeSet<KeyDerivationLineage>>,
    /// Optional replacement accepted KDF suites set.
    pub accepted_kdf_suites: Option<BTreeSet<SuiteKdfIdentifier>>,
    /// Optional replacement accepted supply-issuance policies set.
    pub accepted_supply_policies: Option<BTreeSet<SupplyIssuancePolicy>>,
    /// Optional replacement accepted content-terms forms set.
    pub accepted_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    /// Optional replacement accepted plaintext-root disclosure modes set.
    pub accepted_disclosure_modes: Option<BTreeSet<PlaintextRootDisclosureMode>>,
    /// Optional replacement accepted compatibility-statement forms set.
    pub accepted_statement_forms: Option<BTreeSet<CompatibilityStatementFormDescriptor>>,
    /// Optional replacement accepted credential-KEM forms set.
    pub accepted_credential_forms: Option<BTreeSet<CredentialForm>>,
    /// Optional replacement accepted dependency-closure modes set.
    pub accepted_closure_modes: Option<BTreeSet<DependencyClosureMode>>,
    /// Optional replacement accepted claim-proof classes set.
    pub accepted_proof_classes: Option<BTreeSet<ClaimProofClassIdentifier>>,
    /// Optional replacement accepted signed-intent forms set.
    pub accepted_signed_intent_forms: Option<BTreeSet<SignedIntentFormDescriptor>>,
    /// Optional replacement accepted claim-voucher forms set.
    pub accepted_claim_voucher_forms: Option<BTreeSet<ClaimVoucherFormDescriptor>>,
    /// Optional replacement accepted swarm-locator forms set.
    pub accepted_swarm_locator_forms: Option<BTreeSet<SwarmLocatorForm>>,
    /// Optional replacement fixed inner family ports set.
    pub fixed_inner_families: Option<BTreeSet<PublishStageInnerFamilyKind>>,
    /// Optional replacement finality-declarations map.
    pub finality_declarations:
        Option<BTreeMap<PublishStageFinalityMode, PublishStageFinalityDeclaration>>,
    /// Optional replacement maximum closure dependencies bound.
    pub max_closure_dependencies: Option<u16>,
}

/// Alias for [`PublishStageMemberDeclarationConstructorParamsOverrides`].
pub type PublishStageMemberDeclarationOverrides =
    PublishStageMemberDeclarationConstructorParamsOverrides;

fn default_finality_declarations()
-> BTreeMap<PublishStageFinalityMode, PublishStageFinalityDeclaration> {
    let compensable = build_publish_stage_finality_declaration(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Compensable),
            refusal_profile: Some(PostAdmissionRefusalProfile::RefusesBeforeOrAfterOwnEffect),
            ..Default::default()
        },
    );
    let terminal = build_publish_stage_finality_declaration(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Terminal),
            refusal_profile: Some(PostAdmissionRefusalProfile::RefusesBeforeOwnEffectOnly),
            ..Default::default()
        },
    );
    let resumable = build_publish_stage_finality_declaration(
        PublishStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(PublishStageFinalityMode::Resumable),
            refusal_profile: Some(PostAdmissionRefusalProfile::NeverRefusesAfterAdmission),
            ..Default::default()
        },
    );
    BTreeMap::from([
        (PublishStageFinalityMode::Compensable, compensable),
        (PublishStageFinalityMode::Terminal, terminal),
        (PublishStageFinalityMode::Resumable, resumable),
    ])
}

/// Builds a valid [`PublishStageMemberDeclarationConstructorParams`] covering all closed publish-stage capabilities, inner families, and finality modes.
#[must_use]
pub fn build_publish_stage_member_declaration_constructor_params(
    overrides: PublishStageMemberDeclarationConstructorParamsOverrides,
) -> PublishStageMemberDeclarationConstructorParams {
    PublishStageMemberDeclarationConstructorParams {
        member_id: overrides
            .member_id
            .unwrap_or(PublishStageIdentifier::ExplicitPublisher),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| BTreeSet::from(PublishStageOperationKind::ALL)),
        accepted_chain_namespaces: overrides
            .accepted_chain_namespaces
            .unwrap_or_else(|| BTreeSet::from(Caip2ChainNamespace::ALL)),
        accepted_pricing_tiers: overrides
            .accepted_pricing_tiers
            .unwrap_or_else(|| BTreeSet::from(CatalogPricingTier::ALL)),
        accepted_key_lineages: overrides
            .accepted_key_lineages
            .unwrap_or_else(|| BTreeSet::from(KeyDerivationLineage::ALL)),
        accepted_kdf_suites: overrides
            .accepted_kdf_suites
            .unwrap_or_else(|| BTreeSet::from(SuiteKdfIdentifier::ALL)),
        accepted_supply_policies: overrides
            .accepted_supply_policies
            .unwrap_or_else(|| BTreeSet::from(SupplyIssuancePolicy::ALL)),
        accepted_content_terms_forms: overrides
            .accepted_content_terms_forms
            .unwrap_or_else(|| BTreeSet::from(ContentTermsFormDescriptor::ALL)),
        accepted_disclosure_modes: overrides
            .accepted_disclosure_modes
            .unwrap_or_else(|| BTreeSet::from(PlaintextRootDisclosureMode::ALL)),
        accepted_statement_forms: overrides
            .accepted_statement_forms
            .unwrap_or_else(|| BTreeSet::from(CompatibilityStatementFormDescriptor::ALL)),
        accepted_credential_forms: overrides
            .accepted_credential_forms
            .unwrap_or_else(|| BTreeSet::from(CredentialForm::ALL)),
        accepted_closure_modes: overrides
            .accepted_closure_modes
            .unwrap_or_else(|| BTreeSet::from(DependencyClosureMode::ALL)),
        accepted_proof_classes: overrides
            .accepted_proof_classes
            .unwrap_or_else(|| BTreeSet::from(ClaimProofClassIdentifier::ALL)),
        accepted_signed_intent_forms: overrides
            .accepted_signed_intent_forms
            .unwrap_or_else(|| BTreeSet::from(SignedIntentFormDescriptor::ALL)),
        accepted_claim_voucher_forms: overrides
            .accepted_claim_voucher_forms
            .unwrap_or_else(|| BTreeSet::from(ClaimVoucherFormDescriptor::ALL)),
        accepted_swarm_locator_forms: overrides.accepted_swarm_locator_forms.unwrap_or_else(|| {
            BTreeSet::from([
                SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
                SwarmLocatorForm::BitTorrentV1DeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                },
            ])
        }),
        fixed_inner_families: overrides
            .fixed_inner_families
            .unwrap_or_else(|| BTreeSet::from(PublishStageInnerFamilyKind::ALL)),
        finality_declarations: overrides
            .finality_declarations
            .unwrap_or_else(default_finality_declarations),
        max_closure_dependencies: overrides
            .max_closure_dependencies
            .unwrap_or(MAX_DEPENDENCY_CLOSURE_ENTRIES),
    }
}

/// Builds a valid [`PublishStageMemberDeclaration`] via [`PublishStageMemberDeclaration::try_new`].
#[must_use]
pub fn build_publish_stage_member_declaration(
    overrides: PublishStageMemberDeclarationOverrides,
) -> PublishStageMemberDeclaration {
    PublishStageMemberDeclaration::try_new(
        build_publish_stage_member_declaration_constructor_params(overrides),
    )
    .expect(
        "default or caller-overridden PublishStageMemberDeclarationConstructorParams must be valid",
    )
}
