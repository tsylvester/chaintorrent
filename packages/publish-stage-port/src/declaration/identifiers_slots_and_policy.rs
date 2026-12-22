//! `CatalogPricingTier` `LC-03`/`LI-01` catalog policy predicates and `ALL`/spelling/admission implementations for slot, accepted-set, and inner-family identifiers in [`super`].

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentAuthorityPosture,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use super::identifiers::admit_by_name;
use super::interface::{
    CatalogPricingTier, CatalogPricingTierAdmissionReturn, PublishStageAcceptedFormSetKind,
    PublishStageAcceptedFormSetKindAdmissionReturn, PublishStageDeclarationError,
    PublishStageDomain, PublishStageInnerFamilyKind, PublishStageInnerFamilyKindAdmissionReturn,
    PublishStageInputSlotRole, PublishStageInputSlotRoleAdmissionReturn,
    PublishStageOutputSlotRole, PublishStageOutputSlotRoleAdmissionReturn,
};

impl CatalogPricingTier {
    /// Complete ordered array of all `5` closed [`CatalogPricingTier`] variants.
    pub const ALL: [Self; 5] = [
        Self::EscrowZeroPricePublic,
        Self::ExplicitZeroPricePublic,
        Self::ExplicitPricedProjectDogfood,
        Self::ExplicitPricedGeneralCatalog,
        Self::ExplicitConfidentialZeroPrice,
    ];

    /// Total canonical lowercase snake-case spelling for this catalog pricing tier.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EscrowZeroPricePublic => "escrow_zero_price_public",
            Self::ExplicitZeroPricePublic => "explicit_zero_price_public",
            Self::ExplicitPricedProjectDogfood => "explicit_priced_project_dogfood",
            Self::ExplicitPricedGeneralCatalog => "explicit_priced_general_catalog",
            Self::ExplicitConfidentialZeroPrice => "explicit_confidential_zero_price",
        }
    }

    /// Admits boundary text into [`CatalogPricingTier`].
    pub fn try_from_name(name: &str) -> CatalogPricingTierAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::CatalogPricingTier,
            name,
        )
    }

    /// Projects the [`DeploymentAuthorityPosture`] required by this catalog pricing tier.
    #[must_use]
    pub const fn authority_posture(self) -> DeploymentAuthorityPosture {
        match self {
            Self::EscrowZeroPricePublic => DeploymentAuthorityPosture::FirstFinderEscrow,
            Self::ExplicitZeroPricePublic
            | Self::ExplicitPricedProjectDogfood
            | Self::ExplicitPricedGeneralCatalog
            | Self::ExplicitConfidentialZeroPrice => DeploymentAuthorityPosture::ExplicitPublisher,
        }
    }

    /// Returns `true` when this catalog tier admits non-zero pricing (`R10`).
    #[must_use]
    pub const fn is_priced(self) -> bool {
        match self {
            Self::EscrowZeroPricePublic
            | Self::ExplicitZeroPricePublic
            | Self::ExplicitConfidentialZeroPrice => false,
            Self::ExplicitPricedProjectDogfood | Self::ExplicitPricedGeneralCatalog => true,
        }
    }

    /// Projects the minimum settlement finality floor (`Soft` when priced, `Included` when `$0.00`).
    #[must_use]
    pub const fn minimum_settlement_tier(self) -> SettlementTierIdentifier {
        if self.is_priced() {
            SettlementTierIdentifier::Soft
        } else {
            SettlementTierIdentifier::Included
        }
    }

    /// Checks `LC-03` launch-stage `Base` vs `Chain_PQ` chain-namespace admission.
    #[must_use]
    pub const fn admits_chain_namespace(self, namespace: Caip2ChainNamespace) -> bool {
        match namespace {
            Caip2ChainNamespace::ChainPq => true,
            Caip2ChainNamespace::Eip155 => match self {
                Self::EscrowZeroPricePublic
                | Self::ExplicitZeroPricePublic
                | Self::ExplicitPricedProjectDogfood => true,
                Self::ExplicitPricedGeneralCatalog | Self::ExplicitConfidentialZeroPrice => false,
            },
        }
    }

    /// Checks whether Option C1 `mode` is admitted by this catalog tier (`LC-03`).
    #[must_use]
    pub const fn admits_disclosure_mode(self, mode: PlaintextRootDisclosureMode) -> bool {
        match self {
            Self::EscrowZeroPricePublic
            | Self::ExplicitZeroPricePublic
            | Self::ExplicitPricedProjectDogfood => match mode {
                PlaintextRootDisclosureMode::Public => true,
                PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => false,
            },
            Self::ExplicitPricedGeneralCatalog => match mode {
                PlaintextRootDisclosureMode::Public
                | PlaintextRootDisclosureMode::Keyed
                | PlaintextRootDisclosureMode::Absent => true,
            },
            Self::ExplicitConfidentialZeroPrice => match mode {
                PlaintextRootDisclosureMode::Public => false,
                PlaintextRootDisclosureMode::Keyed | PlaintextRootDisclosureMode::Absent => true,
            },
        }
    }

    /// Checks whether mandatory `LI-01` `ContentTermsFormDescriptor` is admitted by this catalog tier.
    #[must_use]
    pub const fn admits_content_terms_form(self, form: ContentTermsFormDescriptor) -> bool {
        match self {
            Self::EscrowZeroPricePublic => match form {
                ContentTermsFormDescriptor::RightsHolder => true,
                ContentTermsFormDescriptor::ProjectPackage => false,
            },
            Self::ExplicitPricedProjectDogfood => match form {
                ContentTermsFormDescriptor::ProjectPackage => true,
                ContentTermsFormDescriptor::RightsHolder => false,
            },
            Self::ExplicitZeroPricePublic
            | Self::ExplicitPricedGeneralCatalog
            | Self::ExplicitConfidentialZeroPrice => match form {
                ContentTermsFormDescriptor::RightsHolder
                | ContentTermsFormDescriptor::ProjectPackage => true,
            },
        }
    }

    /// Checks `LC-03` compatibility-statement admission under `(self, namespace)`.
    #[must_use]
    pub const fn admits_compatibility_statement_form(
        self,
        namespace: Caip2ChainNamespace,
        form: CompatibilityStatementFormDescriptor,
    ) -> bool {
        if !self.admits_chain_namespace(namespace) {
            return false;
        }
        match namespace {
            Caip2ChainNamespace::Eip155 => match form {
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice
                | CompatibilityStatementFormDescriptor::HybridDualCombiner
                | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => true,
            },
            Caip2ChainNamespace::ChainPq => match form {
                CompatibilityStatementFormDescriptor::PurePostQuantumLattice
                | CompatibilityStatementFormDescriptor::HybridDualCombiner => true,
                CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => false,
            },
        }
    }
}

impl TryFrom<&str> for CatalogPricingTier {
    type Error = PublishStageDeclarationError;

    fn try_from(value: &str) -> CatalogPricingTierAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PublishStageInputSlotRole {
    /// Complete ordered array of all `11` closed [`PublishStageInputSlotRole`] variants.
    pub const ALL: [Self; 11] = [
        Self::DeploymentAllocation,
        Self::PublisherDerivationSecret,
        Self::PublisherAuthorityProof,
        Self::ContentTerms,
        Self::CompatibilityStatement,
        Self::PieceGeometry,
        Self::MerkleCommitments,
        Self::CredentialAndSidecar,
        Self::EnvelopeAndDelivery,
        Self::SignedIntentAndLocators,
        Self::DependencyClosurePlan,
    ];

    /// Total canonical lowercase snake-case spelling for this input slot role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentAllocation => "deployment_allocation",
            Self::PublisherDerivationSecret => "publisher_derivation_secret",
            Self::PublisherAuthorityProof => "publisher_authority_proof",
            Self::ContentTerms => "content_terms",
            Self::CompatibilityStatement => "compatibility_statement",
            Self::PieceGeometry => "piece_geometry",
            Self::MerkleCommitments => "merkle_commitments",
            Self::CredentialAndSidecar => "credential_and_sidecar",
            Self::EnvelopeAndDelivery => "envelope_and_delivery",
            Self::SignedIntentAndLocators => "signed_intent_and_locators",
            Self::DependencyClosurePlan => "dependency_closure_plan",
        }
    }

    /// Admits boundary text into [`PublishStageInputSlotRole`].
    pub fn try_from_name(name: &str) -> PublishStageInputSlotRoleAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::InputSlotRole,
            name,
        )
    }
}

impl TryFrom<&str> for PublishStageInputSlotRole {
    type Error = PublishStageDeclarationError;

    fn try_from(value: &str) -> PublishStageInputSlotRoleAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PublishStageOutputSlotRole {
    /// Complete ordered array of all `5` closed [`PublishStageOutputSlotRole`] variants.
    pub const ALL: [Self; 5] = [
        Self::DeploymentHashCard,
        Self::HeaderSidecarEntry,
        Self::CiphertextLocator,
        Self::SidecarLocator,
        Self::DeliveryStatementAndProof,
    ];

    /// Total canonical lowercase snake-case spelling for this output slot role.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeploymentHashCard => "deployment_hash_card",
            Self::HeaderSidecarEntry => "header_sidecar_entry",
            Self::CiphertextLocator => "ciphertext_locator",
            Self::SidecarLocator => "sidecar_locator",
            Self::DeliveryStatementAndProof => "delivery_statement_and_proof",
        }
    }

    /// Admits boundary text into [`PublishStageOutputSlotRole`].
    pub fn try_from_name(name: &str) -> PublishStageOutputSlotRoleAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::OutputSlotRole,
            name,
        )
    }
}

impl TryFrom<&str> for PublishStageOutputSlotRole {
    type Error = PublishStageDeclarationError;

    fn try_from(value: &str) -> PublishStageOutputSlotRoleAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PublishStageAcceptedFormSetKind {
    /// Complete ordered array of all `17` closed [`PublishStageAcceptedFormSetKind`] variants.
    pub const ALL: [Self; 17] = [
        Self::Operations,
        Self::ChainNamespaces,
        Self::PricingTiers,
        Self::KeyLineages,
        Self::KdfSuites,
        Self::SupplyPolicies,
        Self::ContentTermsForms,
        Self::DisclosureModes,
        Self::StatementForms,
        Self::CredentialForms,
        Self::ClosureModes,
        Self::ProofClasses,
        Self::SignedIntentForms,
        Self::ClaimVoucherForms,
        Self::SwarmLocatorForms,
        Self::FixedInnerFamilies,
        Self::FinalityDeclarations,
    ];

    /// Total canonical lowercase snake-case spelling for this accepted-form set discriminator.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Operations => "operations",
            Self::ChainNamespaces => "chain_namespaces",
            Self::PricingTiers => "pricing_tiers",
            Self::KeyLineages => "key_lineages",
            Self::KdfSuites => "kdf_suites",
            Self::SupplyPolicies => "supply_policies",
            Self::ContentTermsForms => "content_terms_forms",
            Self::DisclosureModes => "disclosure_modes",
            Self::StatementForms => "statement_forms",
            Self::CredentialForms => "credential_forms",
            Self::ClosureModes => "closure_modes",
            Self::ProofClasses => "proof_classes",
            Self::SignedIntentForms => "signed_intent_forms",
            Self::ClaimVoucherForms => "claim_voucher_forms",
            Self::SwarmLocatorForms => "swarm_locator_forms",
            Self::FixedInnerFamilies => "fixed_inner_families",
            Self::FinalityDeclarations => "finality_declarations",
        }
    }

    /// Admits boundary text into [`PublishStageAcceptedFormSetKind`].
    pub fn try_from_name(name: &str) -> PublishStageAcceptedFormSetKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::AcceptedFormSetKind,
            name,
        )
    }
}

impl TryFrom<&str> for PublishStageAcceptedFormSetKind {
    type Error = PublishStageDeclarationError;

    fn try_from(value: &str) -> PublishStageAcceptedFormSetKindAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl PublishStageInnerFamilyKind {
    /// Complete ordered array of all `12` closed [`PublishStageInnerFamilyKind`] variants.
    pub const ALL: [Self; 12] = [
        Self::Kdf,
        Self::Kem,
        Self::Hashing,
        Self::Cipher,
        Self::SidecarStage,
        Self::PublisherProof,
        Self::Identity,
        Self::Chain,
        Self::Submission,
        Self::SeedHost,
        Self::Ingest,
        Self::IdempotencyStore,
    ];

    /// Total canonical lowercase snake-case spelling for this inner family selection.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kdf => "kdf",
            Self::Kem => "kem",
            Self::Hashing => "hashing",
            Self::Cipher => "cipher",
            Self::SidecarStage => "sidecar_stage",
            Self::PublisherProof => "publisher_proof",
            Self::Identity => "identity",
            Self::Chain => "chain",
            Self::Submission => "submission",
            Self::SeedHost => "seed_host",
            Self::Ingest => "ingest",
            Self::IdempotencyStore => "idempotency_store",
        }
    }

    /// Admits boundary text into [`PublishStageInnerFamilyKind`].
    pub fn try_from_name(name: &str) -> PublishStageInnerFamilyKindAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            PublishStageDomain::InnerFamilySelection,
            name,
        )
    }
}

impl TryFrom<&str> for PublishStageInnerFamilyKind {
    type Error = PublishStageDeclarationError;

    fn try_from(value: &str) -> PublishStageInnerFamilyKindAdmissionReturn {
        Self::try_from_name(value)
    }
}
