//! Uniquely owned secret-free [`PublishStageDeclarationError`] surface for [`super`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, CompatibilitySuiteError, DeploymentAuthorityPosture,
    SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::delivery_statements::DeliveryProofFormDescriptor;
use protocol_products::deployment_identity::ContentTermsFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::merkle_commitment::{MerkleRootForm, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;
use protocol_products::swarm_locators::SwarmLocatorScope;

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PostAdmissionRefusalProfile,
    PublishStageAcceptedFormSetKind, PublishStageDomain, PublishStageFinalityMode,
    PublishStageInputSlotRole, PublishStageOperationKind, PublishStageOutputSlotRole,
};

/// Uniquely owned secret-free declaration validation error (`Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStageDeclarationError {
    /// Unrecognized boundary text spelling for an owned closed identifier domain.
    UnknownIdentifierName {
        /// Identifier domain whose `ALL` set contained no match.
        domain: PublishStageDomain,
        /// Unrecognized boundary text supplied by the caller.
        unrecognized_name: String,
    },
    /// Derivation KDF suite disagrees with sidecar key-wrapping suite (`CR-05`).
    KdfWrapSuiteMismatch {
        /// Selected derivation KDF suite.
        kdf_suite: SuiteKdfIdentifier,
        /// Selected sidecar wrapping suite.
        sidecar_wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Explicit-publisher key hierarchy omitted a required `PublisherDerivationSeed` form (`CR-05`, `PC-01`).
    MissingPublisherDerivationSeedForm,
    /// First Finder random escrow lineage unexpectedly supplied a publisher derivation seed (`CR-05`, `PC-02`).
    UnexpectedPublisherDerivationSeedForm,
    /// Publisher derivation seed slot carried a non-`PublisherDerivationSeed` secret material kind (`CR-05`).
    InvalidPublisherSeedMaterialKind {
        /// Actual secret material kind supplied.
        actual_kind: SecretMaterialKind,
    },
    /// Publisher derivation seed byte length fell outside `MIN_PUBLISHER_DERIVATION_SEED_BYTES..=MAX_PUBLISHER_DERIVATION_SEED_BYTES` (`CR-05`).
    PublisherSeedByteLengthOutOfBounds {
        /// Caller-declared byte length.
        declared_byte_length: usize,
        /// Inclusive minimum admitted byte length.
        min_bytes: usize,
        /// Inclusive maximum admitted byte length.
        max_bytes: usize,
    },
    /// Catalog pricing tier is disallowed on the selected `CAIP-2` chain namespace (`LC-03`).
    PricingTierRefusedOnChainNamespace {
        /// Selected catalog pricing tier.
        pricing_tier: CatalogPricingTier,
        /// Selected `CAIP-2` chain namespace.
        chain_namespace: Caip2ChainNamespace,
    },
    /// Option C1 plaintext-root disclosure mode is disallowed for the selected catalog pricing tier (`LC-03`).
    DisclosureModeRefusedForPricingTier {
        /// Selected catalog pricing tier.
        pricing_tier: CatalogPricingTier,
        /// Selected plaintext-root disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Mandatory `LI-01` content-terms form is disallowed for the selected catalog pricing tier (`LI-01`, `LC-03`).
    ContentTermsRefusedForPricingTier {
        /// Selected catalog pricing tier.
        pricing_tier: CatalogPricingTier,
        /// Selected content-terms form descriptor.
        content_terms_form: ContentTermsFormDescriptor,
    },
    /// Compatibility-statement form violates the `LC-03` launch catalog policy for `(chain_namespace, pricing_tier)`.
    StatementFormRefusedForCatalogPolicy {
        /// Selected `CAIP-2` chain namespace.
        chain_namespace: Caip2ChainNamespace,
        /// Selected catalog pricing tier.
        pricing_tier: CatalogPricingTier,
        /// Rejected compatibility-statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Explicit publishing on `Base` (`Eip155`) omitted Day-1 `bytes64` `pq_key_commitment` registration (`PC-01`).
    MissingDayOnePqKeyCommitmentOnBase,
    /// Key-derivation lineage authority posture disagrees with catalog pricing tier posture (`CR-05`, `PC-02`).
    LineagePostureMismatch {
        /// Selected key-derivation lineage.
        lineage: KeyDerivationLineage,
        /// Selected catalog pricing tier.
        pricing_tier: CatalogPricingTier,
    },
    /// First Finder escrow paired with an entitlement-scoped credential suite (`PC-02`).
    FirstFinderEscrowRequiresAssetScope {
        /// Non-asset-scoped credential form supplied.
        credential_form: CredentialForm,
    },
    /// Selected KDF suite is disallowed for the credential suite's algebraic capability choice (`CR-05`).
    KdfRefusedForCapabilityChoice {
        /// Selected KDF suite.
        kdf_suite: SuiteKdfIdentifier,
        /// Credential suite algebraic capability choice.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Compatibility-statement form disagrees with `credential_form.capability_choice()`.
    StatementFormCredentialCapabilityMismatch {
        /// Caller-supplied compatibility-statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Caller-supplied credential form descriptor.
        credential_form: CredentialForm,
    },
    /// Publish-stage operation kind posture disagrees with catalog pricing tier posture (`PC-01`, `PC-02`, `FF-09`).
    OperationAuthorityPostureMismatch {
        /// Selected publish-stage operation kind.
        operation: PublishStageOperationKind,
        /// Authority posture required by the selected catalog pricing tier.
        posture: DeploymentAuthorityPosture,
    },
    /// Declared `FF-09` transitive dependency-closure count is incompatible with `closure_mode` or exceeds `max_count`.
    ClosureDependencyCountMismatch {
        /// Selected dependency-closure mode.
        closure_mode: DependencyClosureMode,
        /// Caller-declared dependency count.
        declared_count: u16,
        /// Inclusive upper bound (`MAX_DEPENDENCY_CLOSURE_ENTRIES`).
        max_count: u16,
    },
    /// Merkle root form carried an invalid object role for its input slot (`PC-01`).
    InvalidMerkleRootSlotRole {
        /// Input slot holding the misplaced Merkle root form.
        slot: PublishStageInputSlotRole,
        /// Offending Merkle root form descriptor.
        form: MerkleRootForm,
    },
    /// Cryptographic input or output slot carried a `CredentialForm` disagreeing with the expected suite (`PC-01`, `R10`).
    CredentialFormSlotMismatch {
        /// Expected shared `CredentialForm`.
        expected: CredentialForm,
        /// Conflicting `CredentialForm` observed in another slot.
        actual: CredentialForm,
    },
    /// Piece-group key slot counter layout disagreed with `PieceGeometryForm::counter_layout` (`CR-05`).
    CounterLayoutSlotMismatch {
        /// Counter layout declared by `piece_geometry_form`.
        expected: CounterLayout,
        /// Conflicting counter layout observed in a key slot.
        actual: CounterLayout,
    },
    /// Wrapped piece-group key wrap suite disagreed with header-sidecar wrap suite (`CR-05`).
    WrapSuiteSlotMismatch {
        /// Expected sidecar key-wrapping suite.
        expected: SidecarWrapSuiteIdentifier,
        /// Conflicting sidecar key-wrapping suite.
        actual: SidecarWrapSuiteIdentifier,
    },
    /// Delivery-proof form disagreed with `delivery_statement_form.expected_proof_form()` (`PC-01`, `R10`).
    DeliveryProofFormSlotMismatch {
        /// Expected delivery-proof form descriptor.
        expected: DeliveryProofFormDescriptor,
        /// Conflicting delivery-proof form descriptor.
        actual: DeliveryProofFormDescriptor,
    },
    /// Envelope product form disagreed with `delivery_statement_form.envelope_form()` (`PC-01`, `R10`).
    EnvelopeFormSlotMismatch {
        /// Expected envelope product form descriptor.
        expected: EnvelopeProductFormDescriptor,
        /// Conflicting envelope product form descriptor.
        actual: EnvelopeProductFormDescriptor,
    },
    /// Recipient envelope public-key form disagreed with `delivery_statement_form.recipient_public_key_form()` (`PC-01`, `R10`).
    EnvelopePublicKeySlotMismatch {
        /// Expected recipient envelope public-key form descriptor.
        expected: EnvelopePublicKeyFormDescriptor,
        /// Conflicting recipient envelope public-key form descriptor.
        actual: EnvelopePublicKeyFormDescriptor,
    },
    /// Proof-of-possession statement algebra disagreed with `envelope_public_key_form.envelope_algebra()` (`PC-01`, `R10`).
    PopAlgebraSlotMismatch {
        /// Expected envelope algebra identifier.
        expected: EnvelopeAlgebraIdentifier,
        /// Conflicting PoP envelope algebra identifier.
        actual: EnvelopeAlgebraIdentifier,
    },
    /// Emitted swarm-locator output slot carried a mismatched deployment target scope (`PC-01`, `FF-09`).
    LocatorScopeMismatch {
        /// Output slot holding the mismatched swarm locator.
        slot: PublishStageOutputSlotRole,
        /// Expected swarm-locator target scope.
        expected_scope: SwarmLocatorScope,
        /// Actual swarm-locator target scope.
        actual_scope: SwarmLocatorScope,
    },
    /// Post-admission refusal profile is incompatible with the declared static finality mode.
    RefusalProfileIncompatibleWithFinality {
        /// Caller-supplied post-admission refusal profile.
        refusal_profile: PostAdmissionRefusalProfile,
        /// Caller-supplied static finality mode.
        finality_mode: PublishStageFinalityMode,
    },
    /// Non-irreversible finality declaration entry refused inside irreversible `publish-stage-port`.
    NonIrreversibleFinalityDeclarationRefused,
    /// Required accepted-form set or finality-declaration map on `PublishStageMemberDeclaration` was empty.
    EmptyAcceptedFormSet {
        /// Exact empty collection discriminator.
        set_kind: PublishStageAcceptedFormSetKind,
    },
    /// Irreversible `publish-stage-port` member declaration omitted `PublishStageInnerFamilyKind::IdempotencyStore`.
    MissingIdempotencyStoreInnerFamily,
    /// Map key in `finality_declarations` disagreed with the entry's `PublishStageFinalityDeclaration::finality_mode()`.
    FinalityMapKeyMismatch {
        /// Map key supplied in `finality_declarations`.
        map_key: PublishStageFinalityMode,
        /// Conflicting finality mode stored inside the mapped declaration.
        declaration_mode: PublishStageFinalityMode,
    },
    /// Member declaration advertised general paid or confidential catalogs without accepting `Caip2ChainNamespace::ChainPq` (`LC-03`).
    ChainPqRequiredForGeneralOrConfidentialCatalog,
    /// Member declaration accepted `VerifyPresentAndBootstrapAbsentAsEscrow` with `max_closure_dependencies == 0` (`FF-09`).
    ClosureCapacityRequiredForBootstrapMode {
        /// Caller-declared maximum closure dependency capacity.
        max_closure_dependencies: u16,
    },
    /// Member declaration `max_closure_dependencies` exceeded `MAX_DEPENDENCY_CLOSURE_ENTRIES` (`FF-09`).
    ClosureCapacityExceedsMaximum {
        /// Caller-declared maximum closure dependency capacity.
        max_closure_dependencies: u16,
        /// Inclusive declaration ceiling (`MAX_DEPENDENCY_CLOSURE_ENTRIES`).
        ceiling: u16,
    },
    /// Upstream `protocol_products::compatibility_suite` hash-card resolution refusal surfaced unchanged via `std::error::Error::source`.
    CompatibilitySuite(CompatibilitySuiteError),
}
