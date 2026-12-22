//! Domain-separation constants, bounded ceilings, closed-set identifiers, boundary admission return aliases, and public re-exports for [`super`].

pub use super::interface_error::PublishStageDeclarationError;
pub use super::interface_forms::{
    PublishKeyHierarchyForm, PublishKeyHierarchyFormConstructorParams,
    PublishKeyHierarchyFormReturn, PublishStageFinalityDeclaration,
    PublishStageFinalityDeclarationConstructorParams, PublishStageFinalityDeclarationReturn,
    PublishStageInputForms, PublishStageInputFormsConstructorParams, PublishStageInputFormsReturn,
    PublishStageMemberDeclaration, PublishStageMemberDeclarationConstructorParams,
    PublishStageMemberDeclarationReturn, PublishStageOutputForms,
    PublishStageOutputFormsConstructorParams, PublishStageOutputFormsReturn,
    PublishStageOutputInheritance, PublishStageOutputInheritanceParams, PublishStagePlanParams,
    PublishStagePlanParamsConstructorParams, PublishStagePlanParamsReturn,
};

/// `NIST SP 800-185` `KMAC256` customization tag isolating `publisher_root` derived from `seed_phrase` (`CR-05`).
pub const PUBLISHER_ROOT_KMAC_CUSTOMIZATION: &[u8] = b"ct.publisher-root.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating per-asset `asset_seed` derived from `publisher_root` and universal `64`-byte `CT-MERKLE-512-4K-V1` `plaintext_root` (`CR-05`).
pub const ASSET_SEED_KMAC_CUSTOMIZATION: &[u8] = b"ct.asset-seed.v1";

/// Option H1 `KMAC256` derivation label separating issuance-secret material under `(asset_seed, deployment_id)` (`CR-05`).
pub const ISSUANCE_SECRET_DERIVATION_LABEL: &[u8] = b"issuance-secret";

/// Option H1 `KMAC256` derivation label separating public parameter-set material under `(asset_seed, deployment_id)` (`CR-05`).
pub const PARAMETER_SET_PUBLIC_DERIVATION_LABEL: &[u8] = b"parameter-set-public";

/// Option H1 `KMAC256` derivation label separating per-group symmetric piece-group keys `k_j` from per-group capsule coins `t_j` under `(asset_seed, deployment_id, group_index)` (`CR-05`).
pub const PIECE_GROUP_KEY_DERIVATION_LABEL: &[u8] = b"piece-group-key";

/// Inclusive minimum byte length (`32`, `256`-bit entropy floor) for a `PublisherDerivationSeed` (`CR-05`).
pub const MIN_PUBLISHER_DERIVATION_SEED_BYTES: usize = 32;

/// Inclusive maximum byte length (`1_024`) for a `PublisherDerivationSeed`, strictly bounded within `SecretWrapper::MAX_SECRET_BYTE_LENGTH` (`CR-05`).
pub const MAX_PUBLISHER_DERIVATION_SEED_BYTES: usize = 1_024;

/// Inclusive upper bound (`4_096`) on per-publication `FF-09` transitive dependency-closure entries.
pub const MAX_DEPENDENCY_CLOSURE_ENTRIES: u16 = 4_096_u16;

/// Closed identifier domain typing unknown-spelling boundary refusals across [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageDomain {
    /// Domain of [`PublishStageDomain`] itself (`"domain"`).
    Domain,
    /// Domain of [`PublishStageIdentifier`] (`"member_identifier"`).
    MemberIdentifier,
    /// Domain of [`PublishStageOperationKind`] (`"operation_kind"`).
    OperationKind,
    /// Domain of [`KeyDerivationLineage`] (`"key_derivation_lineage"`).
    KeyDerivationLineage,
    /// Domain of [`SupplyIssuancePolicy`] (`"supply_issuance_policy"`).
    SupplyIssuancePolicy,
    /// Domain of [`CatalogPricingTier`] (`"catalog_pricing_tier"`).
    CatalogPricingTier,
    /// Domain of [`DependencyClosureMode`] (`"dependency_closure_mode"`).
    DependencyClosureMode,
    /// Domain of [`PublishStageFinalityMode`] (`"finality_mode"`).
    FinalityMode,
    /// Domain of [`PublishStageCrashRepetitionBehavior`] (`"crash_repetition_behavior"`).
    CrashRepetitionBehavior,
    /// Domain of [`PostAdmissionRefusalProfile`] (`"post_admission_refusal_profile"`).
    PostAdmissionRefusalProfile,
    /// Domain of [`PublishStageInputSlotRole`] (`"input_slot_role"`).
    InputSlotRole,
    /// Domain of [`PublishStageOutputSlotRole`] (`"output_slot_role"`).
    OutputSlotRole,
    /// Domain of [`PublishStageAcceptedFormSetKind`] (`"accepted_form_set_kind"`).
    AcceptedFormSetKind,
    /// Domain of [`PublishStageInnerFamilyKind`] (`"inner_family_selection"`).
    InnerFamilySelection,
}

/// Two-arm boundary admission return type for [`PublishStageDomain`].
pub type PublishStageDomainAdmissionReturn =
    Result<PublishStageDomain, PublishStageDeclarationError>;

/// Closed production member identifier for the `publish-stage-port` family (`PC-01` to `PC-03`, `CR-05`, `LC-03`, `LI-01`, `FF-09`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, CR-05, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: PublishStageIdentifier maps ExplicitPublisher to "explicit_publisher", round-trips try_from_name, and refuses unrecognized text.
/// // Arrange: PublishStageIdentifier::ExplicitPublisher and an unrecognized member name.
/// // Act: inspect name(), admit via try_from_name, and submit an unknown spelling.
/// // Assert: name equals "explicit_publisher", known admission returns Ok(ExplicitPublisher), and unknown returns UnknownIdentifierName for MemberIdentifier.
/// use publish_stage_port::declaration::{
///     PublishStageDeclarationError, PublishStageDomain, PublishStageIdentifier,
/// };
///
/// // Arrange
/// let member = PublishStageIdentifier::ExplicitPublisher;
///
/// // Act
/// let spelling = member.name();
/// let admitted = PublishStageIdentifier::try_from_name(spelling)?;
/// let refused = PublishStageIdentifier::try_from_name("unknown_publisher");
///
/// // Assert
/// assert_eq!(spelling, "explicit_publisher");
/// assert_eq!(admitted, PublishStageIdentifier::ExplicitPublisher);
/// assert_eq!(
///     refused,
///     Err(PublishStageDeclarationError::UnknownIdentifierName {
///         domain: PublishStageDomain::MemberIdentifier,
///         unrecognized_name: String::from("unknown_publisher"),
///     })
/// );
/// # Ok::<(), PublishStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageIdentifier {
    /// Sole admitted production member of `publish-stage-port` (`"explicit_publisher"`).
    ExplicitPublisher,
}

/// Two-arm boundary admission return type for [`PublishStageIdentifier`].
pub type PublishStageIdentifierAdmissionReturn =
    Result<PublishStageIdentifier, PublishStageDeclarationError>;

/// Closed operation kind partitioning the four cohesive `IPublishStagePort` operations (`PC-01`, `PC-02`, `CR-05`, `FF-09`, `R10`).
///
/// # Examples
///
/// ```
/// // Covers: PC-01, PC-02, FF-09, BRANCH-OPERATION-POSTURE-EXPLICIT, BRANCH-OPERATION-POSTURE-ESCROW-CLOSURE
/// // Contract: PublishStageOperationKind maps BootstrapDependencyClosure to FirstFinderEscrow and the remaining operations to ExplicitPublisher.
/// // Arrange: PublishStageOperationKind::PublishDeployment and PublishStageOperationKind::BootstrapDependencyClosure.
/// // Act: query authority_posture() on both operation kinds.
/// // Assert: PublishDeployment projects ExplicitPublisher and BootstrapDependencyClosure projects FirstFinderEscrow.
/// use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
/// use publish_stage_port::declaration::PublishStageOperationKind;
///
/// // Arrange
/// let publish = PublishStageOperationKind::PublishDeployment;
/// let bootstrap = PublishStageOperationKind::BootstrapDependencyClosure;
///
/// // Act
/// let publish_posture = publish.authority_posture();
/// let bootstrap_posture = bootstrap.authority_posture();
///
/// // Assert
/// assert_eq!(publish_posture, DeploymentAuthorityPosture::ExplicitPublisher);
/// assert_eq!(bootstrap_posture, DeploymentAuthorityPosture::FirstFinderEscrow);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageOperationKind {
    /// Option H1 `KMAC256` deterministic explicit-publisher key derivation (`"derive_publisher_keys"`).
    DerivePublisherKeys,
    /// Explicit-publisher deployment registration, sidecar binding, and `LI-01` `ContentTermsProduct` publication (`"publish_deployment"`).
    PublishDeployment,
    /// `FF-09` absent-dependency transitive closure bootstrap under `FirstFinderEscrow` (`"bootstrap_dependency_closure"`).
    BootstrapDependencyClosure,
    /// `R10` post-registration discretionary dynamic pricing update and unbounded entitlement minting (`"set_dynamic_pricing_and_mint"`).
    SetDynamicPricingAndMint,
}

/// Two-arm boundary admission return type for [`PublishStageOperationKind`].
pub type PublishStageOperationKindAdmissionReturn =
    Result<PublishStageOperationKind, PublishStageDeclarationError>;

/// Closed key-derivation lineage separating Option H1 `KMAC256` publisher hierarchy from random First Finder escrow generation (`CR-05`, `PC-01`, `PC-02`, `FF-09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, PC-01, PC-02, BRANCH-LINEAGE-PROJECTIONS, BRANCH-LINEAGE-ADMIT-KDF-VALID, BRANCH-LINEAGE-REFUSE-KDF-CLASSICAL-ON-PQ
/// // Contract: KeyDerivationLineage maps authority posture and seed requirement and confines Blake3Keyed strictly to classical pairing suites.
/// // Arrange: ExplicitPublisherHierarchy and FirstFinderRandom alongside Kmac256, Blake3Keyed, ModuleLweCat5, and Bls12_381.
/// // Act: inspect authority_posture, requires_publisher_derivation_seed, and admits_kdf_suite.
/// // Assert: ExplicitPublisherHierarchy requires a publisher seed, FirstFinderRandom does not, Kmac256 admits ModuleLweCat5, and Blake3Keyed refuses ModuleLweCat5 while admitting Bls12_381.
/// use protocol_products::compatibility_suite::{DeploymentAuthorityPosture, SuiteKdfIdentifier};
/// use protocol_products::credential_forms::AlgebraicCapabilityChoice;
/// use publish_stage_port::declaration::KeyDerivationLineage;
///
/// // Arrange
/// let explicit = KeyDerivationLineage::ExplicitPublisherHierarchy;
/// let escrow = KeyDerivationLineage::FirstFinderRandom;
///
/// // Act
/// let kmac_on_pq = explicit.admits_kdf_suite(SuiteKdfIdentifier::Kmac256, AlgebraicCapabilityChoice::ModuleLweCat5);
/// let blake3_on_pq = explicit.admits_kdf_suite(SuiteKdfIdentifier::Blake3Keyed, AlgebraicCapabilityChoice::ModuleLweCat5);
/// let blake3_on_bls = escrow.admits_kdf_suite(SuiteKdfIdentifier::Blake3Keyed, AlgebraicCapabilityChoice::Bls12_381);
///
/// // Assert
/// assert_eq!(explicit.authority_posture(), DeploymentAuthorityPosture::ExplicitPublisher);
/// assert!(explicit.requires_publisher_derivation_seed());
/// assert_eq!(escrow.authority_posture(), DeploymentAuthorityPosture::FirstFinderEscrow);
/// assert!(!escrow.requires_publisher_derivation_seed());
/// assert!(kmac_on_pq);
/// assert!(!blake3_on_pq);
/// assert!(blake3_on_bls);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyDerivationLineage {
    /// Deterministic Option H1 `KMAC256` derivation from `PublisherDerivationSeed`, universal `plaintext_root`, `deployment_id`, and `GroupIndex` (`"explicit_publisher_hierarchy"`).
    ExplicitPublisherHierarchy,
    /// Cryptographic random First Finder escrow generation with zero publisher hierarchy above it (`"first_finder_random"`).
    FirstFinderRandom,
}

/// Two-arm boundary admission return type for [`KeyDerivationLineage`].
pub type KeyDerivationLineageAdmissionReturn =
    Result<KeyDerivationLineage, PublishStageDeclarationError>;

/// Closed supply-issuance policy enforcing `R10` dynamic unbounded discretionary entitlement supply while keeping setup-fixed supply bounds unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupplyIssuancePolicy {
    /// Post-registration discretionary unbounded supply with `O(1)` per-group sidecar and capsule cost (`"unbounded_discretionary"`).
    UnboundedDiscretionary,
}

/// Two-arm boundary admission return type for [`SupplyIssuancePolicy`].
pub type SupplyIssuancePolicyAdmissionReturn =
    Result<SupplyIssuancePolicy, PublishStageDeclarationError>;

/// Closed catalog pricing and disclosure tier encoding the `LC-03`, `LI-01`, `PC-02`, and `R10` launch-stage `Base` vs `Chain_PQ` matrix.
///
/// # Examples
///
/// ```
/// // Covers: LC-03, LI-01, PC-02, R10, BRANCH-CATALOG-TIER-METADATA, BRANCH-CATALOG-TIER-CHAIN-ADMITTED, BRANCH-CATALOG-TIER-CHAIN-REFUSED-BASE
/// // Contract: CatalogPricingTier refuses ExplicitPricedGeneralCatalog on Eip155 while admitting ExplicitPricedProjectDogfood on Eip155 and all tiers on ChainPq.
/// // Arrange: ExplicitPricedProjectDogfood and ExplicitPricedGeneralCatalog alongside Caip2ChainNamespace::Eip155 and ChainPq.
/// // Act: inspect pricing, settlement tier, and admits_chain_namespace on both tiers.
/// // Assert: both tiers are priced with Soft settlement floor, dogfood is admitted on Eip155 and ChainPq, and general catalog is refused on Eip155 while admitted on ChainPq.
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use publish_stage_port::declaration::CatalogPricingTier;
///
/// // Arrange
/// let dogfood = CatalogPricingTier::ExplicitPricedProjectDogfood;
/// let general = CatalogPricingTier::ExplicitPricedGeneralCatalog;
///
/// // Act
/// let dogfood_base = dogfood.admits_chain_namespace(Caip2ChainNamespace::Eip155);
/// let dogfood_pq = dogfood.admits_chain_namespace(Caip2ChainNamespace::ChainPq);
/// let general_base = general.admits_chain_namespace(Caip2ChainNamespace::Eip155);
/// let general_pq = general.admits_chain_namespace(Caip2ChainNamespace::ChainPq);
///
/// // Assert
/// assert!(dogfood.is_priced());
/// assert_eq!(dogfood.minimum_settlement_tier(), SettlementTierIdentifier::Soft);
/// assert!(general.is_priced());
/// assert_eq!(general.minimum_settlement_tier(), SettlementTierIdentifier::Soft);
/// assert!(dogfood_base);
/// assert!(dogfood_pq);
/// assert!(!general_base);
/// assert!(general_pq);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CatalogPricingTier {
    /// `$0.00` public First Finder escrow catalog tier (`"escrow_zero_price_public"`).
    EscrowZeroPricePublic,
    /// `$0.00` public explicit-publisher catalog tier (`"explicit_zero_price_public"`).
    ExplicitZeroPricePublic,
    /// Priced public project-package dogfood catalog tier (`"explicit_priced_project_dogfood"`).
    ExplicitPricedProjectDogfood,
    /// Priced general explicit-publisher catalog tier confined to `Chain_PQ` (`"explicit_priced_general_catalog"`).
    ExplicitPricedGeneralCatalog,
    /// `$0.00` confidential (`Keyed`/`Absent` disclosure) explicit-publisher tier confined to `Chain_PQ` (`"explicit_confidential_zero_price"`).
    ExplicitConfidentialZeroPrice,
}

/// Two-arm boundary admission return type for [`CatalogPricingTier`].
pub type CatalogPricingTierAdmissionReturn =
    Result<CatalogPricingTier, PublishStageDeclarationError>;

/// Closed `FF-09` transitive dependency-closure completeness mode omitting any skip-dependency option.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DependencyClosureMode {
    /// Leaf package with zero declared dependencies (`"leaf_package_zero_dependencies"`).
    LeafPackageZeroDependencies,
    /// Verifies present transitive dependencies and bootstraps absent ones as `$0.00` First Finder escrow (`"verify_present_and_bootstrap_absent_as_escrow"`).
    VerifyPresentAndBootstrapAbsentAsEscrow,
}

/// Two-arm boundary admission return type for [`DependencyClosureMode`].
pub type DependencyClosureModeAdmissionReturn =
    Result<DependencyClosureMode, PublishStageDeclarationError>;

/// Closed static saga finality classification for irreversible `publish-stage-port` bindings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageFinalityMode {
    /// Provisional effect guarded by an idempotent finalizer and idempotent compensation (`"compensable"`).
    Compensable,
    /// Non-compensable terminal effect standing downstream of refusal-capable stages (`"terminal"`).
    Terminal,
    /// Non-compensable resumable effect standing downstream of refusal-capable stages (`"resumable"`).
    Resumable,
}

/// Two-arm boundary admission return type for [`PublishStageFinalityMode`].
pub type PublishStageFinalityModeAdmissionReturn =
    Result<PublishStageFinalityMode, PublishStageDeclarationError>;

/// Closed crash-repetition recovery classification paired with [`PublishStageFinalityMode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageCrashRepetitionBehavior {
    /// Lapsed-lease reconciliation deduplicates repeated execution by idempotency key (`"deduplicated_by_idempotency_key"`).
    DeduplicatedByIdempotencyKey,
    /// Crash recovery may repeat the underlying operation and requires explicit plan-parameter admission (`"may_repeat_after_crash_requires_plan_admission"`).
    MayRepeatAfterCrashRequiresPlanAdmission,
}

/// Two-arm boundary admission return type for [`PublishStageCrashRepetitionBehavior`].
pub type PublishStageCrashRepetitionBehaviorAdmissionReturn =
    Result<PublishStageCrashRepetitionBehavior, PublishStageDeclarationError>;

/// Closed post-admission refusal profile making non-refusal with post-effect refusal unrepresentable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostAdmissionRefusalProfile {
    /// Never raises a refusal after stage admission (`"never_refuses_after_admission"`).
    NeverRefusesAfterAdmission,
    /// May refuse solely prior to emitting its own irreversible effect (`"refuses_before_own_effect_only"`).
    RefusesBeforeOwnEffectOnly,
    /// May refuse before or after its own provisional effect (admitted solely on `Compensable` finality; `"refuses_before_or_after_own_effect"`).
    RefusesBeforeOrAfterOwnEffect,
}

/// Two-arm boundary admission return type for [`PostAdmissionRefusalProfile`].
pub type PostAdmissionRefusalProfileAdmissionReturn =
    Result<PostAdmissionRefusalProfile, PublishStageDeclarationError>;

/// Closed named input-slot role for `publish-stage-port` operations, disjoint from [`PublishStageOutputSlotRole`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageInputSlotRole {
    /// Single-use deployment-identifier allocation slot (`"deployment_allocation"`).
    DeploymentAllocation,
    /// Explicit-publisher deterministic derivation secret slot (`"publisher_derivation_secret"`).
    PublisherDerivationSecret,
    /// Publisher authority proof and optional claim-voucher slot (`"publisher_authority_proof"`).
    PublisherAuthorityProof,
    /// Mandatory `LI-01` `ContentTermsProduct` slot (`"content_terms"`).
    ContentTerms,
    /// Compatibility-statement and release-set slot (`"compatibility_statement"`).
    CompatibilityStatement,
    /// Deterministic piece-geometry and group-index slot (`"piece_geometry"`).
    PieceGeometry,
    /// Plaintext, ciphertext, and sidecar Merkle commitment slot (`"merkle_commitments"`).
    MerkleCommitments,
    /// Credential parameter-set, issuance-secret, capsule, key, and sidecar slot (`"credential_and_sidecar"`).
    CredentialAndSidecar,
    /// Recipient envelope, PoP, delivery-statement, and delivery-proof slot (`"envelope_and_delivery"`).
    EnvelopeAndDelivery,
    /// Signed-intent, payment-asset, key-commitment, and swarm-locator slot (`"signed_intent_and_locators"`).
    SignedIntentAndLocators,
    /// `FF-09` transitive dependency-closure plan slot (`"dependency_closure_plan"`).
    DependencyClosurePlan,
}

/// Two-arm boundary admission return type for [`PublishStageInputSlotRole`].
pub type PublishStageInputSlotRoleAdmissionReturn =
    Result<PublishStageInputSlotRole, PublishStageDeclarationError>;

/// Closed named output-slot role emitted by `publish-stage-port` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageOutputSlotRole {
    /// Emitted `DeploymentHashCardProduct` slot (`"deployment_hash_card"`).
    DeploymentHashCard,
    /// Emitted `SidecarEntryProduct` header-sidecar slot (`"header_sidecar_entry"`).
    HeaderSidecarEntry,
    /// Emitted `DeploymentCiphertext` swarm-locator slot (`"ciphertext_locator"`).
    CiphertextLocator,
    /// Emitted `DeploymentSidecar` swarm-locator slot (`"sidecar_locator"`).
    SidecarLocator,
    /// Emitted `DeliveryStatementProduct` and `DeliveryProofProduct` slot (`"delivery_statement_and_proof"`).
    DeliveryStatementAndProof,
}

/// Two-arm boundary admission return type for [`PublishStageOutputSlotRole`].
pub type PublishStageOutputSlotRoleAdmissionReturn =
    Result<PublishStageOutputSlotRole, PublishStageDeclarationError>;

/// Closed collection-slot discriminator typing [`PublishStageDeclarationError::EmptyAcceptedFormSet`] without raw text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageAcceptedFormSetKind {
    /// `supported_operations` set (`"operations"`).
    Operations,
    /// `accepted_chain_namespaces` set (`"chain_namespaces"`).
    ChainNamespaces,
    /// `accepted_pricing_tiers` set (`"pricing_tiers"`).
    PricingTiers,
    /// `accepted_key_lineages` set (`"key_lineages"`).
    KeyLineages,
    /// `accepted_kdf_suites` set (`"kdf_suites"`).
    KdfSuites,
    /// `accepted_supply_policies` set (`"supply_policies"`).
    SupplyPolicies,
    /// `accepted_content_terms_forms` set (`"content_terms_forms"`).
    ContentTermsForms,
    /// `accepted_disclosure_modes` set (`"disclosure_modes"`).
    DisclosureModes,
    /// `accepted_statement_forms` set (`"statement_forms"`).
    StatementForms,
    /// `accepted_credential_forms` set (`"credential_forms"`).
    CredentialForms,
    /// `accepted_closure_modes` set (`"closure_modes"`).
    ClosureModes,
    /// `accepted_proof_classes` set (`"proof_classes"`).
    ProofClasses,
    /// `accepted_signed_intent_forms` set (`"signed_intent_forms"`).
    SignedIntentForms,
    /// `accepted_claim_voucher_forms` set (`"claim_voucher_forms"`).
    ClaimVoucherForms,
    /// `accepted_swarm_locator_forms` set (`"swarm_locator_forms"`).
    SwarmLocatorForms,
    /// `fixed_inner_families` set (`"fixed_inner_families"`).
    FixedInnerFamilies,
    /// `finality_declarations` map (`"finality_declarations"`).
    FinalityDeclarations,
}

/// Two-arm boundary admission return type for [`PublishStageAcceptedFormSetKind`].
pub type PublishStageAcceptedFormSetKindAdmissionReturn =
    Result<PublishStageAcceptedFormSetKind, PublishStageDeclarationError>;

/// Closed inner family-port selection identifier declaring fixed dependencies of a publish-stage concrete without Ring 2a crate cycles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageInnerFamilyKind {
    /// Key-derivation family (`"kdf"`).
    Kdf,
    /// Credential-KEM family (`"kem"`).
    Kem,
    /// Verified-streaming Merkle hashing family (`"hashing"`).
    Hashing,
    /// Payload stream-cipher family (`"cipher"`).
    Cipher,
    /// Header-sidecar stage family (`"sidecar_stage"`).
    SidecarStage,
    /// Publisher authority-proof family (`"publisher_proof"`).
    PublisherProof,
    /// Identity and key-commitment family (`"identity"`).
    Identity,
    /// Settlement ledger chain family (`"chain"`).
    Chain,
    /// Intent submission family (`"submission"`).
    Submission,
    /// Seed-host publication family (`"seed_host"`).
    SeedHost,
    /// Content ingest family (`"ingest"`).
    Ingest,
    /// Durable idempotency-store custody family (`"idempotency_store"`).
    IdempotencyStore,
}

/// Two-arm boundary admission return type for [`PublishStageInnerFamilyKind`].
pub type PublishStageInnerFamilyKindAdmissionReturn =
    Result<PublishStageInnerFamilyKind, PublishStageDeclarationError>;
