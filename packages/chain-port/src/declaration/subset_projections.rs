//! Narrowed closed-set subset projections, [`ValidatedBasePricingPolicySet`], [`ChainDeclaredEffect`], [`ValidatedStageSettlementTierPolicy`], and [`ResourceEstimationInputForm`] projections for [`super`].

use std::collections::BTreeSet;

use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor,
};
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::ledger_views::BaseCatalogPricingPolicy;

use super::interface::{
    BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, ChainEffectPosture,
    ChainFinalityMode, ChainOperation, ChainPqAdmittedVerifierForm, ChainPqPricedHashCardForm,
    ChainPqRecipientArchiveEnvelopeForm, NonArchiveChainOperation, PureLatticePqVerifierForm,
    ValidatedBasePricingPolicySet,
};
use super::interface_forms_and_tables::ResourceEstimationInputForm;
use super::interface_member_and_plan::ChainDeclaredEffect;
use super::interface_stage_plan::ValidatedStageSettlementTierPolicy;

impl NonArchiveChainOperation {
    /// Complete ordered array of all twelve non-archive operations in strictly ascending `Ord` order.
    pub const ALL: [Self; 12] = [
        Self::ReadServiceDeclaration,
        Self::CurrentSettlementReference,
        Self::InspectReferenceTier,
        Self::EvaluateAuthorization,
        Self::EvaluateAuthorizationBatch,
        Self::ReadDeploymentAndLocators,
        Self::ReadAssetSupplyAndParameterSets,
        Self::ReadEntitlementTransitionsAndLocks,
        Self::ReadGrantRequestsBatch,
        Self::ReadAccountAndEnvelopeKeys,
        Self::VerifyStateAndEventProofs,
        Self::EstimateFeeAndResources,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReadServiceDeclaration => "read_service_declaration",
            Self::CurrentSettlementReference => "current_settlement_reference",
            Self::InspectReferenceTier => "inspect_reference_tier",
            Self::EvaluateAuthorization => "evaluate_authorization",
            Self::EvaluateAuthorizationBatch => "evaluate_authorization_batch",
            Self::ReadDeploymentAndLocators => "read_deployment_and_locators",
            Self::ReadAssetSupplyAndParameterSets => "read_asset_supply_and_parameter_sets",
            Self::ReadEntitlementTransitionsAndLocks => "read_entitlement_transitions_and_locks",
            Self::ReadGrantRequestsBatch => "read_grant_requests_batch",
            Self::ReadAccountAndEnvelopeKeys => "read_account_and_envelope_keys",
            Self::VerifyStateAndEventProofs => "verify_state_and_event_proofs",
            Self::EstimateFeeAndResources => "estimate_fee_and_resources",
        }
    }

    /// Total infallible widening into [`ChainOperation`].
    #[must_use]
    pub const fn into_chain_operation(self) -> ChainOperation {
        match self {
            Self::ReadServiceDeclaration => ChainOperation::ReadServiceDeclaration,
            Self::CurrentSettlementReference => ChainOperation::CurrentSettlementReference,
            Self::InspectReferenceTier => ChainOperation::InspectReferenceTier,
            Self::EvaluateAuthorization => ChainOperation::EvaluateAuthorization,
            Self::EvaluateAuthorizationBatch => ChainOperation::EvaluateAuthorizationBatch,
            Self::ReadDeploymentAndLocators => ChainOperation::ReadDeploymentAndLocators,
            Self::ReadAssetSupplyAndParameterSets => {
                ChainOperation::ReadAssetSupplyAndParameterSets
            }
            Self::ReadEntitlementTransitionsAndLocks => {
                ChainOperation::ReadEntitlementTransitionsAndLocks
            }
            Self::ReadGrantRequestsBatch => ChainOperation::ReadGrantRequestsBatch,
            Self::ReadAccountAndEnvelopeKeys => ChainOperation::ReadAccountAndEnvelopeKeys,
            Self::VerifyStateAndEventProofs => ChainOperation::VerifyStateAndEventProofs,
            Self::EstimateFeeAndResources => ChainOperation::EstimateFeeAndResources,
        }
    }
}

impl BaseUnpricedHashCardForm {
    /// Complete ordered array of all three unpriced `Base` hash-card forms (`LC-03`, `S23`).
    pub const ALL: [Self; 3] = [
        Self::FirstFinderEscrowPublic,
        Self::PublicRightsHolder,
        Self::ProjectPackageDogfood,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FirstFinderEscrowPublic => "first_finder_escrow_public",
            Self::PublicRightsHolder => "public_rights_holder",
            Self::ProjectPackageDogfood => "project_package_dogfood",
        }
    }

    /// Total infallible widening into [`DeploymentHashCardFormDescriptor`].
    #[must_use]
    pub const fn into_hash_card_form(self) -> DeploymentHashCardFormDescriptor {
        match self {
            Self::FirstFinderEscrowPublic => {
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
            }
            Self::PublicRightsHolder => {
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
            }
            Self::ProjectPackageDogfood => {
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
            }
        }
    }
}

impl ChainPqPricedHashCardForm {
    /// Complete ordered array of all three priced `Chain_PQ` hash-card forms (`LC-03`, `S43`).
    pub const ALL: [Self; 3] = [
        Self::PublicRightsHolder,
        Self::ProjectPackageDogfood,
        Self::ConfidentialCatalog,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicRightsHolder => "public_rights_holder",
            Self::ProjectPackageDogfood => "project_package_dogfood",
            Self::ConfidentialCatalog => "confidential_catalog",
        }
    }

    /// Total infallible widening into [`DeploymentHashCardFormDescriptor`].
    #[must_use]
    pub const fn into_hash_card_form(self) -> DeploymentHashCardFormDescriptor {
        match self {
            Self::PublicRightsHolder => {
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
            }
            Self::ProjectPackageDogfood => {
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage
            }
            Self::ConfidentialCatalog => {
                DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential
            }
        }
    }
}

impl PureLatticePqVerifierForm {
    /// Complete ordered array of all four pure-lattice `LNP22` verifier forms (`BS29`).
    pub const ALL: [Self; 4] = [
        Self::Cat5RegimeB,
        Self::Cat5RegimeA,
        Self::Cat3RegimeB,
        Self::Cat3RegimeA,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cat5RegimeB => "cat5_regime_b",
            Self::Cat5RegimeA => "cat5_regime_a",
            Self::Cat3RegimeB => "cat3_regime_b",
            Self::Cat3RegimeA => "cat3_regime_a",
        }
    }

    /// Total infallible widening into [`VerifierForm`].
    #[must_use]
    pub const fn into_verifier_form(self) -> VerifierForm {
        match self {
            Self::Cat5RegimeB => VerifierForm::Lnp22VeCat5RegimeB,
            Self::Cat5RegimeA => VerifierForm::Lnp22VeCat5RegimeA,
            Self::Cat3RegimeB => VerifierForm::Lnp22VeCat3RegimeB,
            Self::Cat3RegimeA => VerifierForm::Lnp22VeCat3RegimeA,
        }
    }
}

impl ChainPqAdmittedVerifierForm {
    /// Complete ordered array of all six `Chain_PQ`-admitted verifier forms (`BS29`).
    pub const ALL: [Self; 6] = [
        Self::Lnp22VeCat5RegimeB,
        Self::Lnp22VeCat5RegimeA,
        Self::AlternativeDConjunctiveRegimeB,
        Self::AlternativeDConjunctiveRegimeA,
        Self::Lnp22VeCat3RegimeB,
        Self::Lnp22VeCat3RegimeA,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lnp22VeCat5RegimeB => "lnp22_ve_cat5_regime_b",
            Self::Lnp22VeCat5RegimeA => "lnp22_ve_cat5_regime_a",
            Self::AlternativeDConjunctiveRegimeB => "alternative_d_conjunctive_regime_b",
            Self::AlternativeDConjunctiveRegimeA => "alternative_d_conjunctive_regime_a",
            Self::Lnp22VeCat3RegimeB => "lnp22_ve_cat3_regime_b",
            Self::Lnp22VeCat3RegimeA => "lnp22_ve_cat3_regime_a",
        }
    }

    /// Total infallible widening into [`VerifierForm`].
    #[must_use]
    pub const fn into_verifier_form(self) -> VerifierForm {
        match self {
            Self::Lnp22VeCat5RegimeB => VerifierForm::Lnp22VeCat5RegimeB,
            Self::Lnp22VeCat5RegimeA => VerifierForm::Lnp22VeCat5RegimeA,
            Self::AlternativeDConjunctiveRegimeB => VerifierForm::AlternativeDConjunctiveRegimeB,
            Self::AlternativeDConjunctiveRegimeA => VerifierForm::AlternativeDConjunctiveRegimeA,
            Self::Lnp22VeCat3RegimeB => VerifierForm::Lnp22VeCat3RegimeB,
            Self::Lnp22VeCat3RegimeA => VerifierForm::Lnp22VeCat3RegimeA,
        }
    }
}

impl BaseRecipientArchiveEnvelopeForm {
    /// Complete ordered array of all seven `Base` recipient-delivery archive envelope forms (`LC-05`).
    pub const ALL: [Self; 7] = [
        Self::C12MpCat5AssetMlwe,
        Self::BonehBoyenBls12_381AssetElGamal,
        Self::BonehBoyenBls12_381EntitlementElGamal,
        Self::BonehBoyenBn254AssetElGamal,
        Self::BonehBoyenBn254EntitlementElGamal,
        Self::AlternativeDDualEntitlement,
        Self::C12MpCat3AssetMlwe,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::C12MpCat5AssetMlwe => "c12_mp_cat5_asset_mlwe",
            Self::BonehBoyenBls12_381AssetElGamal => "boneh_boyen_bls12_381_asset_elgamal",
            Self::BonehBoyenBls12_381EntitlementElGamal => {
                "boneh_boyen_bls12_381_entitlement_elgamal"
            }
            Self::BonehBoyenBn254AssetElGamal => "boneh_boyen_bn254_asset_elgamal",
            Self::BonehBoyenBn254EntitlementElGamal => "boneh_boyen_bn254_entitlement_elgamal",
            Self::AlternativeDDualEntitlement => "alternative_d_dual_entitlement",
            Self::C12MpCat3AssetMlwe => "c12_mp_cat3_asset_mlwe",
        }
    }

    /// Total infallible widening into [`EnvelopeProductFormDescriptor`].
    #[must_use]
    pub const fn into_envelope_form(self) -> EnvelopeProductFormDescriptor {
        match self {
            Self::C12MpCat5AssetMlwe => EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            Self::BonehBoyenBls12_381AssetElGamal => {
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
            }
            Self::BonehBoyenBls12_381EntitlementElGamal => {
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
            }
            Self::BonehBoyenBn254AssetElGamal => {
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
            }
            Self::BonehBoyenBn254EntitlementElGamal => {
                EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal
            }
            Self::AlternativeDDualEntitlement => {
                EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
            }
            Self::C12MpCat3AssetMlwe => EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
        }
    }
}

impl ChainPqRecipientArchiveEnvelopeForm {
    /// Complete ordered array of all three `Chain_PQ` recipient-delivery archive envelope forms (`LC-05`, `BS29`).
    pub const ALL: [Self; 3] = [
        Self::Cat5AssetMlwe,
        Self::ConjunctiveAlternativeDEntitlement,
        Self::Cat3AssetMlwe,
    ];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Cat5AssetMlwe => "cat5_asset_mlwe",
            Self::ConjunctiveAlternativeDEntitlement => "conjunctive_alternative_d_entitlement",
            Self::Cat3AssetMlwe => "cat3_asset_mlwe",
        }
    }

    /// Total infallible widening into [`EnvelopeProductFormDescriptor`].
    #[must_use]
    pub const fn into_envelope_form(self) -> EnvelopeProductFormDescriptor {
        match self {
            Self::Cat5AssetMlwe => EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            Self::ConjunctiveAlternativeDEntitlement => {
                EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
            }
            Self::Cat3AssetMlwe => EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
        }
    }
}

impl ValidatedBasePricingPolicySet {
    /// Complete ordered array of both closed `Base` pricing-policy set postures (`LC-03`, `S23`).
    pub const ALL: [Self; 2] = [Self::ZeroPricePublicOnly, Self::WithProjectDogfoodFlowProof];

    /// Total canonical lowercase snake-case spelling for `self`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ZeroPricePublicOnly => "zero_price_public_only",
            Self::WithProjectDogfoodFlowProof => "with_project_dogfood_flow_proof",
        }
    }

    /// Expands `self` into a non-empty [`BTreeSet`] containing `PublicPlaintextZeroPrice`.
    #[must_use]
    pub fn into_pricing_policy_set(self) -> BTreeSet<BaseCatalogPricingPolicy> {
        match self {
            Self::ZeroPricePublicOnly => {
                BTreeSet::from([BaseCatalogPricingPolicy::PublicPlaintextZeroPrice])
            }
            Self::WithProjectDogfoodFlowProof => BTreeSet::from([
                BaseCatalogPricingPolicy::PublicPlaintextZeroPrice,
                BaseCatalogPricingPolicy::ProjectDogfoodFlowProof,
            ]),
        }
    }
}

impl ChainDeclaredEffect {
    /// Projects the closed [`ChainEffectPosture`] identifier for `self`.
    #[must_use]
    pub const fn effect_posture(self) -> ChainEffectPosture {
        match self {
            Self::ReadOnlyExternalView => ChainEffectPosture::ReadOnlyExternalView,
            Self::IrreversibleMutation { .. } => ChainEffectPosture::IrreversibleMutation,
        }
    }

    /// Returns `true` iff `self` performs an irreversible external side effect.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::ReadOnlyExternalView => false,
            Self::IrreversibleMutation { .. } => true,
        }
    }

    /// Returns `Some(finality_mode)` on irreversible effects and `None` on read-only views.
    #[must_use]
    pub const fn finality_mode(self) -> Option<ChainFinalityMode> {
        match self {
            Self::ReadOnlyExternalView => None,
            Self::IrreversibleMutation { finality_mode, .. } => Some(finality_mode),
        }
    }

    /// Returns `true` iff a refusal can follow the member's own irreversible effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        match self {
            Self::ReadOnlyExternalView => false,
            Self::IrreversibleMutation {
                refusal_can_follow_own_effect,
                ..
            } => refusal_can_follow_own_effect,
        }
    }
}

impl ValidatedStageSettlementTierPolicy {
    /// Returns `true` when `self` models a priced deployment (`LC-04`).
    #[must_use]
    pub const fn is_priced(self) -> bool {
        match self {
            Self::Unpriced { .. } => false,
            Self::PricedSoftOrHigher(_) => true,
        }
    }

    /// Projects the effective minimum [`SettlementTierIdentifier`] (`Soft` or higher when priced, `LC-04`).
    #[must_use]
    pub const fn minimum_settlement_tier(self) -> SettlementTierIdentifier {
        match self {
            Self::Unpriced { minimum_tier } => minimum_tier,
            Self::PricedSoftOrHigher(tier) => tier.into_settlement_tier(),
        }
    }
}

impl ResourceEstimationInputForm {
    /// Projects the [`ChainFormsIdentifier`] (`Evm` vs `Pq`) matching `self`.
    #[must_use]
    pub const fn chain_forms_identifier(self) -> ChainFormsIdentifier {
        match self {
            Self::UnsignedIntentTranscript(form) => match form {
                ChainIntentTranscriptFormDescriptor::EvmEip712 => ChainFormsIdentifier::Evm,
                ChainIntentTranscriptFormDescriptor::PqMlDsa87 => ChainFormsIdentifier::Pq,
            },
            Self::StatementTranscript(form) => match form {
                ChainStatementTranscriptFormDescriptor::Delivery(
                    ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr
                    | ChainDeliveryTranscriptFormDescriptor::EvmUnchainedLnp22
                    | ChainDeliveryTranscriptFormDescriptor::EvmAlternativeDConjunctive,
                )
                | ChainStatementTranscriptFormDescriptor::RecipientPop(
                    ChainPopTranscriptFormDescriptor::EvmClassicalSchnorr
                    | ChainPopTranscriptFormDescriptor::EvmMlweT1ShortKey
                    | ChainPopTranscriptFormDescriptor::EvmAlternativeDDual,
                ) => ChainFormsIdentifier::Evm,
                ChainStatementTranscriptFormDescriptor::Delivery(
                    ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22
                    | ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
                )
                | ChainStatementTranscriptFormDescriptor::RecipientPop(
                    ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey
                    | ChainPopTranscriptFormDescriptor::PqAlternativeDDual,
                ) => ChainFormsIdentifier::Pq,
            },
            Self::BorrowedSignedIntent(form) => match form.caip2_namespace() {
                Caip2ChainNamespace::Eip155 => ChainFormsIdentifier::Evm,
                Caip2ChainNamespace::ChainPq => ChainFormsIdentifier::Pq,
            },
            Self::BorrowedClaimVoucher(form) => match form.principal_form() {
                PrincipalIdFormDescriptor::EvmBytes20 => ChainFormsIdentifier::Evm,
                PrincipalIdFormDescriptor::ProtocolBytes64 => ChainFormsIdentifier::Pq,
            },
        }
    }

    /// Returns `true` solely on `BorrowedSignedIntent` and `BorrowedClaimVoucher` (`LC-07`, `LC-10`, `X33`).
    #[must_use]
    pub const fn borrows_single_use_product(self) -> bool {
        match self {
            Self::UnsignedIntentTranscript(_) | Self::StatementTranscript(_) => false,
            Self::BorrowedSignedIntent(_) | Self::BorrowedClaimVoucher(_) => true,
        }
    }
}
