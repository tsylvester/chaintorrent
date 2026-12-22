//! Closed composite form descriptors, plan-parameter bundles, slot-inheritance records, finality declarations, static member declarations, constructor parameter structs, and return aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor,
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteKdfIdentifier, UpstreamAttestationPresence,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleRootForm, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::SwarmLocatorForm;

use super::interface::{
    CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PostAdmissionRefusalProfile,
    PublishStageCrashRepetitionBehavior, PublishStageFinalityMode, PublishStageIdentifier,
    PublishStageInnerFamilyKind, PublishStageInputSlotRole, PublishStageOperationKind,
    SupplyIssuancePolicy,
};
use super::interface_error::PublishStageDeclarationError;

/// Constructor parameters for [`PublishKeyHierarchyForm::try_new`] (`CR-05`, `PC-01`, `PC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishKeyHierarchyFormConstructorParams {
    /// Key-derivation lineage (`ExplicitPublisherHierarchy` vs `FirstFinderRandom`).
    pub lineage: KeyDerivationLineage,
    /// Derivation KDF suite (`Kmac256` or `Blake3Keyed`).
    pub kdf_suite: SuiteKdfIdentifier,
    /// Sidecar key-wrapping suite aligned with `kdf_suite`.
    pub sidecar_wrap_suite: SidecarWrapSuiteIdentifier,
    /// Single-use deployment-identifier form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Piece-group index boundary product form descriptor.
    pub group_index_form: GroupIndexForm,
    /// Per-group symmetric piece-group key form descriptor.
    pub piece_group_key_form: PieceGroupKeyFormDescriptor,
    /// Publisher derivation seed descriptor (`Some(PublisherDerivationSeed)` for explicit publisher, `None` for escrow).
    pub publisher_seed_form: Option<SecretFormDescriptor>,
}

/// Two-arm constructor return type for [`PublishKeyHierarchyForm::try_new`].
pub type PublishKeyHierarchyFormReturn =
    Result<PublishKeyHierarchyForm, PublishStageDeclarationError>;

/// Validated closed key-derivation hierarchy form descriptor (`CR-05`, `PC-01`, `PC-02`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, PC-01, BRANCH-KEY-HIERARCHY-VALID
/// // Contract: PublishKeyHierarchyForm::try_new validates KDF/wrap-suite alignment and publisher seed bounds and projects PublicUnscoped DeploymentId single-use form.
/// // Arrange: ExplicitPublisherHierarchy with Kmac256, Kmac256OptionH1, and a 64-byte PublisherDerivationSeed form descriptor.
/// // Act: construct PublishKeyHierarchyForm via try_new and query single_use_deployment_id_form().
/// // Assert: construction succeeds and single_use_deployment_id_form() equals DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor().
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use protocol_products::capsule_and_key_forms::{
///     PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::piece_geometry::GroupIndexForm;
/// use publish_stage_port::declaration::{
///     KeyDerivationLineage, PublishKeyHierarchyForm, PublishKeyHierarchyFormConstructorParams,
///     PublishStageDeclarationError,
/// };
///
/// // Arrange
/// let params = PublishKeyHierarchyFormConstructorParams {
///     lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
///     kdf_suite: SuiteKdfIdentifier::Kmac256,
///     sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     group_index_form: GroupIndexForm::EvmAbi,
///     piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     publisher_seed_form: Some(SecretFormDescriptor::PublisherDerivationSeed {
///         declared_byte_length: 64,
///     }),
/// };
///
/// // Act
/// let form = PublishKeyHierarchyForm::try_new(params)?;
/// let single_use = form.single_use_deployment_id_form();
///
/// // Assert
/// assert_eq!(form.lineage(), KeyDerivationLineage::ExplicitPublisherHierarchy);
/// assert_eq!(
///     single_use,
///     DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor()
/// );
/// # Ok::<(), PublishStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishKeyHierarchyForm {
    pub(super) lineage: KeyDerivationLineage,
    pub(super) kdf_suite: SuiteKdfIdentifier,
    pub(super) sidecar_wrap_suite: SidecarWrapSuiteIdentifier,
    pub(super) deployment_id_form: DeploymentIdFormDescriptor,
    pub(super) group_index_form: GroupIndexForm,
    pub(super) piece_group_key_form: PieceGroupKeyFormDescriptor,
    pub(super) publisher_seed_form: Option<SecretFormDescriptor>,
}

/// Constructor parameters for [`PublishStagePlanParams::try_new`] (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStagePlanParamsConstructorParams {
    /// Target publish-stage operation kind.
    pub operation: PublishStageOperationKind,
    /// Target `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub chain_namespace: Caip2ChainNamespace,
    /// Launch-stage catalog pricing and disclosure tier (`LC-03`).
    pub catalog_pricing_tier: CatalogPricingTier,
    /// `R10` dynamic unbounded discretionary supply policy.
    pub supply_policy: SupplyIssuancePolicy,
    /// Validated key-derivation hierarchy form.
    pub key_hierarchy_form: PublishKeyHierarchyForm,
    /// Mandatory `LI-01` `ContentTermsProduct` form descriptor.
    pub content_terms_form: ContentTermsFormDescriptor,
    /// Option C1 plaintext-root disclosure mode.
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Compatibility-statement form descriptor matching `credential_form`.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Credential-KEM suite form descriptor.
    pub credential_form: CredentialForm,
    /// `FF-09` transitive dependency-closure completeness mode.
    pub dependency_closure_mode: DependencyClosureMode,
    /// Declared transitive dependency count (`0` for leaf, `1..=MAX_DEPENDENCY_CLOSURE_ENTRIES` for bootstrap).
    pub declared_closure_dependency_count: u16,
    /// Static saga finality mode for this execution plan.
    pub finality_mode: PublishStageFinalityMode,
    /// Explicit plan admission for crash-repetition where declared.
    pub admit_crash_repetition: bool,
    /// Mandatory Day-1 `bytes64` `pq_key_commitment` flag for explicit `Base` (`Eip155`) publishing (`PC-01`).
    pub require_day_one_pq_key_commitment: bool,
}

/// Two-arm constructor return type for [`PublishStagePlanParams::try_new`].
pub type PublishStagePlanParamsReturn =
    Result<PublishStagePlanParams, PublishStageDeclarationError>;

/// Validated pre-execution publish-stage plan parameters storing the resolved [`DeploymentHashCardFormDescriptor`] (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, CR-05, LC-03, LI-01, FF-09, R10, BRANCH-PLAN-PARAMS-VALID
/// // Contract: PublishStagePlanParams::try_new admits coherent ChainPq general paid publishing plans and projects ChainPq hash-card, identity, intent, voucher, and Soft settlement forms.
/// // Arrange: valid ChainPq ExplicitPricedGeneralCatalog plan with Option H1 KMAC256, C12MpCat5Asset, and VerifyPresentAndBootstrapAbsentAsEscrow with 2 dependencies.
/// // Act: construct PublishStagePlanParams via try_new and query expected_* total projections.
/// // Assert: projections return ExplicitPublisherPublicRightsHolder, ChainPq, ProtocolBytes64, PqNativeMlDsa87, PqPureMlDsa87, and Soft.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use protocol_products::capsule_and_key_forms::{
///     PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
///     SuiteChainFormsIdentifier, SuiteKdfIdentifier,
/// };
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::deployment_identity::{
///     ContentTermsFormDescriptor, DeploymentIdFormDescriptor, EntitlementIdFormDescriptor,
///     PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainNamespace, ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
/// };
/// use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
/// use protocol_products::piece_geometry::GroupIndexForm;
/// use publish_stage_port::declaration::{
///     CatalogPricingTier, DependencyClosureMode, KeyDerivationLineage, PublishKeyHierarchyForm,
///     PublishKeyHierarchyFormConstructorParams, PublishStageDeclarationError,
///     PublishStageFinalityMode, PublishStageOperationKind, PublishStagePlanParams,
///     PublishStagePlanParamsConstructorParams, SupplyIssuancePolicy,
/// };
///
/// // Arrange
/// let key_hierarchy_form = PublishKeyHierarchyForm::try_new(
///     PublishKeyHierarchyFormConstructorParams {
///         lineage: KeyDerivationLineage::ExplicitPublisherHierarchy,
///         kdf_suite: SuiteKdfIdentifier::Kmac256,
///         sidecar_wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         group_index_form: GroupIndexForm::EvmAbi,
///         piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///         publisher_seed_form: Some(SecretFormDescriptor::PublisherDerivationSeed {
///             declared_byte_length: 64,
///         }),
///     },
/// )?;
/// let params = PublishStagePlanParamsConstructorParams {
///     operation: PublishStageOperationKind::PublishDeployment,
///     chain_namespace: Caip2ChainNamespace::ChainPq,
///     catalog_pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
///     supply_policy: SupplyIssuancePolicy::UnboundedDiscretionary,
///     key_hierarchy_form,
///     content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///     plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
///     compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     dependency_closure_mode: DependencyClosureMode::VerifyPresentAndBootstrapAbsentAsEscrow,
///     declared_closure_dependency_count: 2,
///     finality_mode: PublishStageFinalityMode::Compensable,
///     admit_crash_repetition: false,
///     require_day_one_pq_key_commitment: true,
/// };
///
/// // Act
/// let plan = PublishStagePlanParams::try_new(params)?;
///
/// // Assert
/// assert_eq!(
///     plan.expected_hash_card_form(),
///     DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
/// );
/// assert_eq!(plan.expected_chain_forms(), SuiteChainFormsIdentifier::ChainPq);
/// assert_eq!(plan.expected_principal_form(), PrincipalIdFormDescriptor::ProtocolBytes64);
/// assert_eq!(plan.expected_entitlement_form(), EntitlementIdFormDescriptor::ProtocolBytes64);
/// assert_eq!(plan.expected_signed_intent_form(), SignedIntentFormDescriptor::PqNativeMlDsa87);
/// assert_eq!(plan.expected_claim_voucher_form(), ClaimVoucherFormDescriptor::PqPureMlDsa87);
/// assert_eq!(plan.expected_minimum_settlement_tier(), SettlementTierIdentifier::Soft);
/// # Ok::<(), PublishStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStagePlanParams {
    pub(super) operation: PublishStageOperationKind,
    pub(super) chain_namespace: Caip2ChainNamespace,
    pub(super) catalog_pricing_tier: CatalogPricingTier,
    pub(super) supply_policy: SupplyIssuancePolicy,
    pub(super) key_hierarchy_form: PublishKeyHierarchyForm,
    pub(super) content_terms_form: ContentTermsFormDescriptor,
    pub(super) plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    pub(super) compatibility_statement_form: CompatibilityStatementFormDescriptor,
    pub(super) credential_form: CredentialForm,
    pub(super) dependency_closure_mode: DependencyClosureMode,
    pub(super) declared_closure_dependency_count: u16,
    pub(super) finality_mode: PublishStageFinalityMode,
    pub(super) admit_crash_repetition: bool,
    pub(super) require_day_one_pq_key_commitment: bool,
    pub(super) resolved_hash_card_form: DeploymentHashCardFormDescriptor,
}

/// Constructor parameters for [`PublishStageInputForms::try_new`] (`PC-01`, `PC-03`, `CR-05`, `LI-01`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageInputFormsConstructorParams {
    /// Deployment-identifier slot form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Compatibility-statement slot form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Release compatibility-set slot form descriptor.
    pub release_set_form: ReleaseCompatibilitySetFormDescriptor,
    /// Piece-geometry slot form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Piece-group index slot form descriptor.
    pub group_index_form: GroupIndexForm,
    /// Plaintext Merkle root slot form descriptor (`PlaintextPublic`, `PlaintextKeyed`, or `PlaintextAbsent`).
    pub plaintext_root_form: MerkleRootForm,
    /// Ciphertext Merkle root slot form descriptor (`Ciphertext`).
    pub ciphertext_root_form: MerkleRootForm,
    /// Verification sidecar Merkle root slot form descriptor (`Sidecar`).
    pub sidecar_root_form: MerkleRootForm,
    /// Mandatory `LI-01` content-terms slot form descriptor.
    pub content_terms_form: ContentTermsFormDescriptor,
    /// Swarm-locator input slot form descriptor.
    pub swarm_locator_form: SwarmLocatorForm,
    /// Optional payment-asset slot form descriptor.
    pub payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    /// Explicit upstream source-attestation presence tag.
    pub upstream_attestation_presence: UpstreamAttestationPresence,
    /// Optional publisher derivation seed slot form descriptor.
    pub publisher_seed_form: Option<SecretFormDescriptor>,
    /// Public parameter-set slot form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Issuance-secret slot form descriptor.
    pub issuance_secret_form: IssuanceSecretFormDescriptor,
    /// Capsule slot form descriptor.
    pub capsule_form: CapsuleFormDescriptor,
    /// Encapsulated-key slot form descriptor.
    pub encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    /// Piece-group symmetric key slot form descriptor.
    pub piece_group_key_form: PieceGroupKeyFormDescriptor,
    /// Wrapped piece-group key slot form descriptor.
    pub wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor,
    /// Header-sidecar entry slot form descriptor.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
    /// Recipient envelope public-key slot form descriptor.
    pub envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    /// Wrapped-credential envelope slot form descriptor.
    pub envelope_product_form: EnvelopeProductFormDescriptor,
    /// Proof-of-possession statement slot form descriptor.
    pub pop_statement_form: PopStatementFormDescriptor,
    /// Verifiable-delivery statement slot form descriptor.
    pub delivery_statement_form: DeliveryStatementFormDescriptor,
    /// Verifiable-delivery proof slot form descriptor.
    pub delivery_proof_form: DeliveryProofFormDescriptor,
    /// Signed-intent slot form descriptor.
    pub signed_intent_form: SignedIntentFormDescriptor,
    /// Optional publisher authority claim-proof class identifier.
    pub authority_proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional signed claim-voucher slot form descriptor.
    pub claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
    /// Post-quantum key-commitment anchor slot form descriptor.
    pub pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
    /// DID document anchor slot form descriptor.
    pub did_document_anchor_form: DidDocumentAnchorFormDescriptor,
    /// Handshake key-commitment slot form descriptor.
    pub handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Two-arm constructor return type for [`PublishStageInputForms::try_new`].
pub type PublishStageInputFormsReturn =
    Result<PublishStageInputForms, PublishStageDeclarationError>;

/// Validated bundle of input-slot form descriptors for `publish-stage-port` execution (`PC-01`, `PC-03`, `CR-05`, `LI-01`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageInputForms {
    pub(super) deployment_id_form: DeploymentIdFormDescriptor,
    pub(super) compatibility_statement_form: CompatibilityStatementFormDescriptor,
    pub(super) release_set_form: ReleaseCompatibilitySetFormDescriptor,
    pub(super) piece_geometry_form: PieceGeometryForm,
    pub(super) group_index_form: GroupIndexForm,
    pub(super) plaintext_root_form: MerkleRootForm,
    pub(super) ciphertext_root_form: MerkleRootForm,
    pub(super) sidecar_root_form: MerkleRootForm,
    pub(super) content_terms_form: ContentTermsFormDescriptor,
    pub(super) swarm_locator_form: SwarmLocatorForm,
    pub(super) payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    pub(super) upstream_attestation_presence: UpstreamAttestationPresence,
    pub(super) publisher_seed_form: Option<SecretFormDescriptor>,
    pub(super) parameter_set_form: ParameterSetFormDescriptor,
    pub(super) issuance_secret_form: IssuanceSecretFormDescriptor,
    pub(super) capsule_form: CapsuleFormDescriptor,
    pub(super) encapsulated_key_form: EncapsulatedKeyFormDescriptor,
    pub(super) piece_group_key_form: PieceGroupKeyFormDescriptor,
    pub(super) wrapped_piece_group_key_form: WrappedPieceGroupKeyFormDescriptor,
    pub(super) sidecar_entry_form: SidecarEntryFormDescriptor,
    pub(super) envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    pub(super) envelope_product_form: EnvelopeProductFormDescriptor,
    pub(super) pop_statement_form: PopStatementFormDescriptor,
    pub(super) delivery_statement_form: DeliveryStatementFormDescriptor,
    pub(super) delivery_proof_form: DeliveryProofFormDescriptor,
    pub(super) signed_intent_form: SignedIntentFormDescriptor,
    pub(super) authority_proof_class: Option<ClaimProofClassIdentifier>,
    pub(super) claim_voucher_form: Option<ClaimVoucherFormDescriptor>,
    pub(super) pq_key_commitment_form: PqKeyCommitmentFormDescriptor,
    pub(super) did_document_anchor_form: DidDocumentAnchorFormDescriptor,
    pub(super) handshake_key_commitment_form: HandshakeKeyCommitmentFormDescriptor,
}

/// Infallible parameter bundle for [`PublishStageOutputInheritance::from_params`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageOutputInheritanceParams {
    /// Input slot sourcing emitted hash-card content terms.
    pub hash_card_terms_source: PublishStageInputSlotRole,
    /// Input slot sourcing emitted hash-card compatibility statement.
    pub hash_card_statement_source: PublishStageInputSlotRole,
    /// Input slot sourcing emitted hash-card piece geometry.
    pub hash_card_geometry_source: PublishStageInputSlotRole,
    /// Input slot sourcing emitted hash-card Merkle commitments.
    pub hash_card_commitments_source: PublishStageInputSlotRole,
    /// Input slot sourcing emitted hash-card authority posture and proof.
    pub hash_card_authority_source: PublishStageInputSlotRole,
    /// Input slot sourcing emitted header-sidecar credential form.
    pub sidecar_credential_source: PublishStageInputSlotRole,
    /// Input slot sourcing emitted swarm-locator Merkle commitments.
    pub locator_commitment_source: PublishStageInputSlotRole,
    /// Input slot sourcing emitted delivery-statement envelope metadata.
    pub delivery_envelope_source: PublishStageInputSlotRole,
}

/// Named input-slot provenance record for inherited output properties, excluding output-slot self-reference by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageOutputInheritance {
    pub(super) hash_card_terms_source: PublishStageInputSlotRole,
    pub(super) hash_card_statement_source: PublishStageInputSlotRole,
    pub(super) hash_card_geometry_source: PublishStageInputSlotRole,
    pub(super) hash_card_commitments_source: PublishStageInputSlotRole,
    pub(super) hash_card_authority_source: PublishStageInputSlotRole,
    pub(super) sidecar_credential_source: PublishStageInputSlotRole,
    pub(super) locator_commitment_source: PublishStageInputSlotRole,
    pub(super) delivery_envelope_source: PublishStageInputSlotRole,
}

/// Constructor parameters for [`PublishStageOutputForms::try_new`] (`PC-01`, `FF-09`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageOutputFormsConstructorParams {
    /// Emitted deployment hash-card form descriptor.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Emitted header-sidecar entry form descriptor.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
    /// Emitted ciphertext swarm-locator form (`SwarmLocatorScope::DeploymentCiphertext`).
    pub ciphertext_locator_form: SwarmLocatorForm,
    /// Emitted sidecar swarm-locator form (`SwarmLocatorScope::DeploymentSidecar`).
    pub sidecar_locator_form: SwarmLocatorForm,
    /// Emitted delivery-statement form descriptor.
    pub delivery_statement_form: DeliveryStatementFormDescriptor,
    /// Emitted delivery-proof form descriptor matching `delivery_statement_form`.
    pub delivery_proof_form: DeliveryProofFormDescriptor,
    /// Retained durable settlement outcome-record schema version.
    pub outcome_record_version: SettlementOutcomeRecordVersion,
    /// Persistence custody mode for emitted settled output slots.
    pub output_slot_custody_mode: OutputSlotCustodyMode,
    /// Explicit input-slot provenance for inherited output properties.
    pub inheritance: PublishStageOutputInheritance,
}

/// Two-arm constructor return type for [`PublishStageOutputForms::try_new`].
pub type PublishStageOutputFormsReturn =
    Result<PublishStageOutputForms, PublishStageDeclarationError>;

/// Validated emitted output-slot form descriptors computed by `publish-stage-port/acceptance` (`PC-01`, `FF-09`, `R10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageOutputForms {
    pub(super) hash_card_form: DeploymentHashCardFormDescriptor,
    pub(super) sidecar_entry_form: SidecarEntryFormDescriptor,
    pub(super) ciphertext_locator_form: SwarmLocatorForm,
    pub(super) sidecar_locator_form: SwarmLocatorForm,
    pub(super) delivery_statement_form: DeliveryStatementFormDescriptor,
    pub(super) delivery_proof_form: DeliveryProofFormDescriptor,
    pub(super) outcome_record_version: SettlementOutcomeRecordVersion,
    pub(super) output_slot_custody_mode: OutputSlotCustodyMode,
    pub(super) inheritance: PublishStageOutputInheritance,
}

/// Constructor parameters for [`PublishStageFinalityDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageFinalityDeclarationConstructorParams {
    /// Declared static saga finality mode (`Compensable`, `Terminal`, or `Resumable`).
    pub finality_mode: PublishStageFinalityMode,
    /// Must be `true` because `publish-stage-port` is an irreversible write-path family.
    pub performs_irreversible_side_effect: bool,
    /// Declared crash-repetition recovery classification.
    pub crash_repetition: PublishStageCrashRepetitionBehavior,
    /// Declared post-admission refusal profile compatible with `finality_mode`.
    pub refusal_profile: PostAdmissionRefusalProfile,
    /// Non-`SagaRun` idempotency execution scope governing this declaration.
    pub execution_scope_kind: ExecutionIdempotencyScopeKind,
}

/// Two-arm constructor return type for [`PublishStageFinalityDeclaration::try_new`].
pub type PublishStageFinalityDeclarationReturn =
    Result<PublishStageFinalityDeclaration, PublishStageDeclarationError>;

/// Validated static finality declaration for an irreversible `publish-stage-port` binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageFinalityDeclaration {
    pub(super) finality_mode: PublishStageFinalityMode,
    pub(super) performs_irreversible_side_effect: bool,
    pub(super) crash_repetition: PublishStageCrashRepetitionBehavior,
    pub(super) refusal_profile: PostAdmissionRefusalProfile,
    pub(super) execution_scope_kind: ExecutionIdempotencyScopeKind,
}

/// Constructor parameters for [`PublishStageMemberDeclaration::try_new`] (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageMemberDeclarationConstructorParams {
    /// Closed production member identifier.
    pub member_id: PublishStageIdentifier,
    /// Non-empty set of supported `IPublishStagePort` operations.
    pub supported_operations: BTreeSet<PublishStageOperationKind>,
    /// Non-empty set of accepted `CAIP-2` chain namespaces.
    pub accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>,
    /// Non-empty set of accepted catalog pricing tiers (`LC-03`).
    pub accepted_pricing_tiers: BTreeSet<CatalogPricingTier>,
    /// Non-empty set of accepted key-derivation lineages (`CR-05`).
    pub accepted_key_lineages: BTreeSet<KeyDerivationLineage>,
    /// Non-empty set of accepted KDF suites (`CR-05`).
    pub accepted_kdf_suites: BTreeSet<SuiteKdfIdentifier>,
    /// Non-empty set of accepted supply-issuance policies (`R10`).
    pub accepted_supply_policies: BTreeSet<SupplyIssuancePolicy>,
    /// Non-empty set of accepted `LI-01` content-terms forms.
    pub accepted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Non-empty set of accepted Option C1 plaintext-root disclosure modes.
    pub accepted_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>,
    /// Non-empty set of accepted compatibility-statement forms.
    pub accepted_statement_forms: BTreeSet<CompatibilityStatementFormDescriptor>,
    /// Non-empty set of accepted credential-KEM forms.
    pub accepted_credential_forms: BTreeSet<CredentialForm>,
    /// Non-empty set of accepted `FF-09` dependency-closure modes.
    pub accepted_closure_modes: BTreeSet<DependencyClosureMode>,
    /// Non-empty set of accepted `PC-03` publisher claim-proof classes.
    pub accepted_proof_classes: BTreeSet<ClaimProofClassIdentifier>,
    /// Non-empty set of accepted signed-intent forms.
    pub accepted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    /// Non-empty set of accepted claim-voucher forms.
    pub accepted_claim_voucher_forms: BTreeSet<ClaimVoucherFormDescriptor>,
    /// Non-empty set of accepted swarm-locator forms.
    pub accepted_swarm_locator_forms: BTreeSet<SwarmLocatorForm>,
    /// Non-empty set of fixed inner family ports (must include `IdempotencyStore`).
    pub fixed_inner_families: BTreeSet<PublishStageInnerFamilyKind>,
    /// Non-empty map of static finality declarations keyed by exact `PublishStageFinalityMode`.
    pub finality_declarations: BTreeMap<PublishStageFinalityMode, PublishStageFinalityDeclaration>,
    /// Bounded `FF-09` dependency-closure entry capacity (`0..=MAX_DEPENDENCY_CLOSURE_ENTRIES`, `>= 1` when bootstrap mode is accepted).
    pub max_closure_dependencies: u16,
}

/// Two-arm constructor return type for [`PublishStageMemberDeclaration::try_new`].
pub type PublishStageMemberDeclarationReturn =
    Result<PublishStageMemberDeclaration, PublishStageDeclarationError>;

/// Validated static member declaration consumed by pre-fold DAG composition and `publish-stage-port/acceptance`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublishStageMemberDeclaration {
    pub(super) member_id: PublishStageIdentifier,
    pub(super) supported_operations: BTreeSet<PublishStageOperationKind>,
    pub(super) accepted_chain_namespaces: BTreeSet<Caip2ChainNamespace>,
    pub(super) accepted_pricing_tiers: BTreeSet<CatalogPricingTier>,
    pub(super) accepted_key_lineages: BTreeSet<KeyDerivationLineage>,
    pub(super) accepted_kdf_suites: BTreeSet<SuiteKdfIdentifier>,
    pub(super) accepted_supply_policies: BTreeSet<SupplyIssuancePolicy>,
    pub(super) accepted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    pub(super) accepted_disclosure_modes: BTreeSet<PlaintextRootDisclosureMode>,
    pub(super) accepted_statement_forms: BTreeSet<CompatibilityStatementFormDescriptor>,
    pub(super) accepted_credential_forms: BTreeSet<CredentialForm>,
    pub(super) accepted_closure_modes: BTreeSet<DependencyClosureMode>,
    pub(super) accepted_proof_classes: BTreeSet<ClaimProofClassIdentifier>,
    pub(super) accepted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor>,
    pub(super) accepted_claim_voucher_forms: BTreeSet<ClaimVoucherFormDescriptor>,
    pub(super) accepted_swarm_locator_forms: BTreeSet<SwarmLocatorForm>,
    pub(super) fixed_inner_families: BTreeSet<PublishStageInnerFamilyKind>,
    pub(super) finality_declarations:
        BTreeMap<PublishStageFinalityMode, PublishStageFinalityDeclaration>,
    pub(super) max_closure_dependencies: u16,
}
