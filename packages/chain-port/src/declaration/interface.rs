//! Public scope, runtime-limit, validator-set, quorum, and `KMAC256` customization constants, nine wire-coded closed identifier enums, seven narrowed closed-set subsets, and [`ValidatedBasePricingPolicySet`] for [`super`].

use super::interface_error::ChainDeclarationError;

/// Inclusive minimum byte length of a printable-ASCII `AliasRecord` namespace identifier (`1`, `LC-01`).
pub const MIN_ALIAS_NAMESPACE_BYTES: usize = 1;

/// Inclusive maximum byte length of a printable-ASCII `AliasRecord` namespace identifier (`128`, `LC-01`).
pub const MAX_ALIAS_NAMESPACE_BYTES: usize = 128;

/// Inclusive maximum explicit contract [`protocol_products::deployment_identity::PrincipalId`] allowlist size per holder-scoped adapter handle (`32`, `LC-01`).
pub const MAX_SCOPE_ALLOWED_CONTRACTS: usize = 32;

/// Inclusive maximum explicit alias-namespace allowlist size per holder-scoped adapter handle (`64`, `LC-01`).
pub const MAX_SCOPE_ALLOWED_NAMESPACES: usize = 64;

/// Canonical `256`-bit (`32`-byte) `Base` block-hash and state-root width anchored inside [`super::ImportedHardBFreezeSnapshot`].
pub const EVM_BLOCK_HASH_BYTES: usize = 32;

/// `64 KiB` (`65_536`-byte) `QRVM` `MaxCodeSize` capability floor enclosing post-quantum `Hyperion` registry and verifier contracts.
pub const CHAIN_PQ_MAX_CONTRACT_CODE_BYTES: usize = 65_536;

/// Federated PoA independent validator-operator floor (`21`, `< 1/3` BFT power per operator, `LC09`, `R13`).
pub const MIN_POA_VALIDATOR_OPERATOR_COUNT: u16 = 21_u16;

/// Minimum independent RPC endpoint count required for `2`-of-`3` read quorum (`3`, `LC-06`, `R13`).
pub const MIN_QUORUM_ENDPOINT_COUNT: u8 = 3_u8;

/// Required agreeing RPC endpoint count preventing unilateral operator read censorship (`2`, `LC-06`, `R13`).
pub const REQUIRED_QUORUM_AGREEMENT_COUNT: u8 = 2_u8;

/// Non-empty `45`-byte `NIST SP 800-185` `KMAC256` customization tag isolating `chain-port/declaration` fingerprints.
pub const CHAIN_DECLARATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.chain-port.declaration.digest.v1";

/// Closed identifier naming every wire-coded closed-set domain in [`super`] for typed boundary refusals (`1_u8..=9_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainDeclarationDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`ChainOperation`] operation set (`"operation"`, wire code `2_u8`).
    Operation,
    /// Closed [`ChainInputSlot`] named input-slot set (`"input_slot"`, wire code `3_u8`).
    InputSlot,
    /// Closed [`ChainOutputSlot`] named output-slot set (`"output_slot"`, wire code `4_u8`).
    OutputSlot,
    /// Closed [`ChainCrossSlotRelation`] cross-slot relation set (`"cross_slot_relation"`, wire code `5_u8`).
    CrossSlotRelation,
    /// Closed [`ChainEffectPosture`] effect-posture set (`"effect_posture"`, wire code `6_u8`).
    EffectPosture,
    /// Closed [`ChainFinalityMode`] finality-mode set (`"finality_mode"`, wire code `7_u8`).
    FinalityMode,
    /// Closed [`ChainCrashRepetitionPolicy`] crash-repetition set (`"crash_repetition"`, wire code `8_u8`).
    CrashRepetition,
    /// Closed [`PricedSettlementTier`] narrowed priced finality-tier set (`"priced_settlement_tier"`, wire code `9_u8`).
    PricedSettlementTier,
}

/// Two-arm boundary admission return type for [`ChainDeclarationDomain`].
pub type ChainDeclarationDomainAdmissionReturn =
    Result<ChainDeclarationDomain, ChainDeclarationError>;

/// Closed operation identifier naming all thirteen cohesive read-only `IChainPort` operations (`1_u8..=13_u8`).
///
/// # Examples
///
/// ```
/// // Covers: LC-04, LC-06, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: ChainOperation projects distinct lowercase snake-case spellings and 1..=13 u8 wire codes and round-trips through try_from_name and try_from_wire_code.
/// // Arrange: ChainOperation::EvaluateAuthorizationBatch and ChainOperation::EstimateFeeAndResources.
/// // Act: inspect name() and wire_code() and round-trip through try_from_name and try_from_wire_code.
/// // Assert: spellings equal "evaluate_authorization_batch" (5) and "estimate_fee_and_resources" (13), and admissions return Ok(variant).
/// use chain_port::declaration::{ChainDeclarationError, ChainOperation};
///
/// // Arrange
/// let auth_batch = ChainOperation::EvaluateAuthorizationBatch;
/// let estimate = ChainOperation::EstimateFeeAndResources;
///
/// // Act
/// let by_name = ChainOperation::try_from_name(auth_batch.name())?;
/// let by_code = ChainOperation::try_from_wire_code(estimate.wire_code())?;
///
/// // Assert
/// assert_eq!(auth_batch.name(), "evaluate_authorization_batch");
/// assert_eq!(auth_batch.wire_code(), 5_u8);
/// assert_eq!(estimate.name(), "estimate_fee_and_resources");
/// assert_eq!(estimate.wire_code(), 13_u8);
/// assert_eq!(by_name, auth_batch);
/// assert_eq!(by_code, estimate);
/// # Ok::<(), ChainDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainOperation {
    /// Pre-fold chain service capability and policy declaration read (`"read_service_declaration"`, wire code `1_u8`).
    ReadServiceDeclaration,
    /// Current consensus settlement reference query (`"current_settlement_reference"`, wire code `2_u8`).
    CurrentSettlementReference,
    /// Checkpoint finality-tier and proof-requirement inspection (`"inspect_reference_tier"`, wire code `3_u8`).
    InspectReferenceTier,
    /// Single-attempt `BS36` authorization evaluation (`"evaluate_authorization"`, wire code `4_u8`).
    EvaluateAuthorization,
    /// Zero-gas paginated `BS36` authorization batch evaluation (`"evaluate_authorization_batch"`, wire code `5_u8`).
    EvaluateAuthorizationBatch,
    /// Deployment record and transport-independent swarm locator read (`"read_deployment_and_locators"`, wire code `6_u8`).
    ReadDeploymentAndLocators,
    /// Asset authority, supply, parameter-set, escrow, and append-only alias read (`"read_asset_supply_and_parameter_sets"`, wire code `7_u8`).
    ReadAssetSupplyAndParameterSets,
    /// Single-asset entitlement interval, delivery transition, and payment-lock read (`"read_entitlement_transitions_and_locks"`, wire code `8_u8`).
    ReadEntitlementTransitionsAndLocks,
    /// Paginated zero-authority durable grant-request batch read (`"read_grant_requests_batch"`, wire code `9_u8`).
    ReadGrantRequestsBatch,
    /// Account device-signer, `ML-DSA-87` anchor, DID anchor, and registered recipient envelope-key read (`"read_account_and_envelope_keys"`, wire code `10_u8`).
    ReadAccountAndEnvelopeKeys,
    /// `< 4 KiB` `CT-JMT-512` state and `receipts_root_64B` event proof verification (`"verify_state_and_event_proofs"`, wire code `11_u8`).
    VerifyStateAndEventProofs,
    /// Recorded recipient-delivery archive `E_n` envelope recovery (`"recover_archive_envelope"`, wire code `12_u8`).
    RecoverArchiveEnvelope,
    /// Fee, three-dimensional vector resource, and sponsorship-allowance estimation (`"estimate_fee_and_resources"`, wire code `13_u8`).
    EstimateFeeAndResources,
}

/// Two-arm boundary admission return type for [`ChainOperation`].
pub type ChainOperationAdmissionReturn = Result<ChainOperation, ChainDeclarationError>;

/// Closed named input-slot identifier across all thirteen read-only `IChainPort` operations (`1_u8..=13_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainInputSlot {
    /// Requested settlement finality tier (`"target_settlement_tier"`, wire code `1_u8`).
    TargetSettlementTier,
    /// Monotonic consensus reference checkpoint (`"reference_checkpoint"`, wire code `2_u8`).
    ReferenceCheckpoint,
    /// Complete single-attempt authorization context (`"single_attempt_context"`, wire code `3_u8`).
    SingleAttemptContext,
    /// Paginated per-attempt authorization batch request (`"attempt_context_batch"`, wire code `4_u8`).
    AttemptContextBatch,
    /// Asset Merkle-root state query (`"asset_root_query"`, wire code `5_u8`).
    AssetRootQuery,
    /// Append-only namespace/opaque-key alias lookup query (`"alias_lookup_query"`, wire code `6_u8`).
    AliasLookupQuery,
    /// Deployment identifier and locator lookup (`"deployment_lookup"`, wire code `7_u8`).
    DeploymentLookup,
    /// Entitlement contract and token transition/lock lookup (`"entitlement_lookup"`, wire code `8_u8`).
    EntitlementLookup,
    /// Paginated grant-request filter (`"grant_request_filter"`, wire code `9_u8`).
    GrantRequestFilter,
    /// Account principal state and envelope-key query (`"account_principal_query"`, wire code `10_u8`).
    AccountPrincipalQuery,
    /// State and receipt-event proof verification query (`"state_and_event_proof_query"`, wire code `11_u8`).
    StateAndEventProofQuery,
    /// Archive recipient-delivery `E_n` envelope lookup (`"archive_envelope_query"`, wire code `12_u8`).
    ArchiveEnvelopeQuery,
    /// Borrow-only resource and sponsorship estimation target (`"resource_estimation_target"`, wire code `13_u8`).
    ResourceEstimationTarget,
}

/// Two-arm boundary admission return type for [`ChainInputSlot`].
pub type ChainInputSlotAdmissionReturn = Result<ChainInputSlot, ChainDeclarationError>;

/// Closed named output-slot identifier across all thirteen read-only `IChainPort` operations (`1_u8..=13_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainOutputSlot {
    /// Pre-fold service capability declaration (`"service_declaration_capabilities"`, wire code `1_u8`).
    ServiceDeclarationCapabilities,
    /// Current consensus settlement reference (`"current_reference"`, wire code `2_u8`).
    CurrentReference,
    /// Inspected checkpoint finality-tier status (`"inspected_reference_status"`, wire code `3_u8`).
    InspectedReferenceStatus,
    /// Single-attempt authorization evaluation (`"single_authorization_evaluation"`, wire code `4_u8`).
    SingleAuthorizationEvaluation,
    /// Paginated authorization batch response page (`"paginated_authorization_batch"`, wire code `5_u8`).
    PaginatedAuthorizationBatch,
    /// Deployment ledger record and swarm locators view (`"deployment_and_locators_record"`, wire code `6_u8`).
    DeploymentAndLocatorsRecord,
    /// Asset supply, parameter-set, escrow, and alias state view (`"asset_supply_and_parameter_sets_record"`, wire code `7_u8`).
    AssetSupplyAndParameterSetsRecord,
    /// Entitlement interval, delivery transitions, and payment locks view (`"entitlement_transitions_and_locks_record"`, wire code `8_u8`).
    EntitlementTransitionsAndLocksRecord,
    /// Paginated grant-request batch response page (`"paginated_grant_requests"`, wire code `9_u8`).
    PaginatedGrantRequests,
    /// Account signers, anchors, and registered recipient envelope keys view (`"account_and_envelope_keys_record"`, wire code `10_u8`).
    AccountAndEnvelopeKeysRecord,
    /// Verified `< 4 KiB` state and receipt-event proof bundle (`"verified_state_and_event_proofs"`, wire code `11_u8`).
    VerifiedStateAndEventProofs,
    /// Recovered recipient-delivery archive `E_n` envelope record (`"recovered_envelope_record"`, wire code `12_u8`).
    RecoveredEnvelopeRecord,
    /// Fee, three-dimensional vector resource, and sponsorship estimate (`"resource_and_sponsorship_estimate"`, wire code `13_u8`).
    ResourceAndSponsorshipEstimate,
}

/// Two-arm boundary admission return type for [`ChainOutputSlot`].
pub type ChainOutputSlotAdmissionReturn = Result<ChainOutputSlot, ChainDeclarationError>;

/// Closed cross-slot relation identifier enforced by `chain-port` acceptance and adapters (`1_u8..=9_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainCrossSlotRelation {
    /// Holder-scoped [`super::ChainAccessScope`] contains the stage operation, contracts, and alias namespaces (`"holder_scope_contains_operation_and_targets"`, wire code `1_u8`).
    HolderScopeContainsOperationAndTargets,
    /// `chain_forms` matches `20`/`32` B `Base` vs `64`/`64` B `Chain_PQ` addressing widths (`"chain_forms_matches_principal_and_entitlement_width"`, wire code `2_u8`).
    ChainFormsMatchesPrincipalAndEntitlementWidth,
    /// Priced deployments declare at least `Soft` settlement finality (`"priced_deployment_requires_soft_or_higher_tier"`, wire code `3_u8`).
    PricedDeploymentRequiresSoftOrHigherTier,
    /// `Base` restricts catalogs to `$0.00` public plaintext or project-package dogfood policy (`"base_restricts_to_public_or_project_dogfood_policy"`, wire code `4_u8`).
    BaseRestrictsToPublicOrProjectDogfoodPolicy,
    /// `Chain_PQ` disables standalone classical cryptography and requires `< 4 KiB` proofs (`"chain_pq_disables_standalone_classical_and_requires_proofs"`, wire code `5_u8`).
    ChainPqDisablesStandaloneClassicalAndRequiresProofs,
    /// `BS36` authorization evaluation preserves the complete `AttemptContext` (`"authorization_preserves_complete_attempt_context"`, wire code `6_u8`).
    AuthorizationPreservesCompleteAttemptContext,
    /// Entitlement intervals and transitions remain bound to one immutable asset (`"entitlement_remains_single_asset_bound"`, wire code `7_u8`).
    EntitlementRemainsSingleAssetBound,
    /// Deployment locators cover every live `ParameterSetLifecycleState::Live` sidecar (`"deployment_covers_every_live_parameter_set_sidecar"`, wire code `8_u8`).
    DeploymentCoversEveryLiveParameterSetSidecar,
    /// Archive envelope recovery restricts strictly to `EnvelopeChannelRole::RecipientDelivery` (`"recovered_envelope_restricts_to_recipient_delivery_role"`, wire code `9_u8`).
    RecoveredEnvelopeRestrictsToRecipientDeliveryRole,
}

/// Two-arm boundary admission return type for [`ChainCrossSlotRelation`].
pub type ChainCrossSlotRelationAdmissionReturn =
    Result<ChainCrossSlotRelation, ChainDeclarationError>;

/// Closed effect-posture identifier classifying read-only external ledger queries vs state-mutating calls (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainEffectPosture {
    /// Read-only external ledger observation (`"read_only_external_view"`, wire code `1_u8`).
    ReadOnlyExternalView,
    /// Irreversible external mutation (`"irreversible_mutation"`, wire code `2_u8`).
    IrreversibleMutation,
}

/// Two-arm boundary admission return type for [`ChainEffectPosture`].
pub type ChainEffectPostureAdmissionReturn = Result<ChainEffectPosture, ChainDeclarationError>;

/// Closed saga finality-mode identifier (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFinalityMode {
    /// Compensable side effect (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Resumable side effect (`"resumable"`, wire code `2_u8`).
    Resumable,
    /// Terminal side effect (`"terminal"`, wire code `3_u8`).
    Terminal,
}

/// Two-arm boundary admission return type for [`ChainFinalityMode`].
pub type ChainFinalityModeAdmissionReturn = Result<ChainFinalityMode, ChainDeclarationError>;

/// Closed crash-repetition policy identifier (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainCrashRepetitionPolicy {
    /// Idempotent read-only ledger query safe to repeat across crashes (`"idempotent_read_only_query"`, wire code `1_u8`).
    IdempotentReadOnlyQuery,
    /// Non-idempotent state-mutating write (`"non_idempotent_write"`, wire code `2_u8`).
    NonIdempotentWrite,
}

/// Two-arm boundary admission return type for [`ChainCrashRepetitionPolicy`].
pub type ChainCrashRepetitionPolicyAdmissionReturn =
    Result<ChainCrashRepetitionPolicy, ChainDeclarationError>;

/// Closed narrowed priced settlement finality tier excluding `Included` so priced stage plans make `Included` unrepresentable (`1_u8..=3_u8`, `LC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PricedSettlementTier {
    /// Sequencer/soft confirmation tier (`"soft"`, wire code `1_u8`).
    Soft,
    /// Hard BFT/destruction confirmation tier (`"hard"`, wire code `2_u8`).
    Hard,
    /// Full L1/finalized settlement tier (`"settled"`, wire code `3_u8`).
    Settled,
}

/// Two-arm boundary admission return type for [`PricedSettlementTier`].
pub type PricedSettlementTierAdmissionReturn = Result<PricedSettlementTier, ChainDeclarationError>;

/// Narrowed twelve-operation subset excluding [`ChainOperation::RecoverArchiveEnvelope`] so `!permits_archive_history_reads` scopes construct infallibly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NonArchiveChainOperation {
    /// Pre-fold chain service capability read (`"read_service_declaration"`).
    ReadServiceDeclaration,
    /// Current consensus settlement reference query (`"current_settlement_reference"`).
    CurrentSettlementReference,
    /// Checkpoint finality-tier inspection (`"inspect_reference_tier"`).
    InspectReferenceTier,
    /// Single-attempt `BS36` authorization evaluation (`"evaluate_authorization"`).
    EvaluateAuthorization,
    /// Paginated `BS36` authorization batch evaluation (`"evaluate_authorization_batch"`).
    EvaluateAuthorizationBatch,
    /// Deployment record and swarm locator read (`"read_deployment_and_locators"`).
    ReadDeploymentAndLocators,
    /// Asset supply, parameter-set, escrow, and alias read (`"read_asset_supply_and_parameter_sets"`).
    ReadAssetSupplyAndParameterSets,
    /// Entitlement interval, delivery transition, and payment-lock read (`"read_entitlement_transitions_and_locks"`).
    ReadEntitlementTransitionsAndLocks,
    /// Paginated durable grant-request batch read (`"read_grant_requests_batch"`).
    ReadGrantRequestsBatch,
    /// Account signer, anchor, and recipient envelope-key read (`"read_account_and_envelope_keys"`).
    ReadAccountAndEnvelopeKeys,
    /// `< 4 KiB` state and receipt-event proof verification (`"verify_state_and_event_proofs"`).
    VerifyStateAndEventProofs,
    /// Fee, vector resource, and sponsorship estimation (`"estimate_fee_and_resources"`).
    EstimateFeeAndResources,
}

/// Narrowed unpriced `Base` deployment hash-card form subset (`LC-03`, `S23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseUnpricedHashCardForm {
    /// Zero-price public First-Finder escrow hash-card form (`"first_finder_escrow_public"`).
    FirstFinderEscrowPublic,
    /// Explicit publisher public rights-holder `$0.00` hash-card form (`"public_rights_holder"`).
    PublicRightsHolder,
    /// Explicit publisher public project-package dogfood hash-card form (`"project_package_dogfood"`).
    ProjectPackageDogfood,
}

/// Narrowed priced `Chain_PQ` deployment hash-card form subset excluding `$0.00`-only `FirstFinderEscrowPublic` (`LC-03`, `S43`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPqPricedHashCardForm {
    /// Explicit publisher public rights-holder priced hash-card form (`"public_rights_holder"`).
    PublicRightsHolder,
    /// Explicit publisher public project-package priced hash-card form (`"project_package_dogfood"`).
    ProjectPackageDogfood,
    /// Explicit publisher confidential (`Keyed` or `Absent`) priced hash-card form (`"confidential_catalog"`).
    ConfidentialCatalog,
}

/// Narrowed pure-lattice post-quantum verifier form subset admitted under `PqPairingPrecompileMode::DisabledStandaloneClassical` (`BS29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PureLatticePqVerifierForm {
    /// Category 5 computationally binding `LNP22` `Regime B` verifier (`"cat5_regime_b"`).
    Cat5RegimeB,
    /// Category 5 statistically binding `LNP22` `Regime A` verifier (`"cat5_regime_a"`).
    Cat5RegimeA,
    /// Category 3 computationally binding `LNP22` `Regime B` verifier (`"cat3_regime_b"`).
    Cat3RegimeB,
    /// Category 3 statistically binding `LNP22` `Regime A` verifier (`"cat3_regime_a"`).
    Cat3RegimeA,
}

/// Narrowed `Chain_PQ`-admitted verifier form subset excluding standalone classical `Schnorr*` verifiers (`BS29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPqAdmittedVerifierForm {
    /// Category 5 `LNP22` `Regime B` lattice verifier (`"lnp22_ve_cat5_regime_b"`).
    Lnp22VeCat5RegimeB,
    /// Category 5 `LNP22` `Regime A` lattice verifier (`"lnp22_ve_cat5_regime_a"`).
    Lnp22VeCat5RegimeA,
    /// Conjunctive `Alternative D` `Regime B` hybrid verifier (`"alternative_d_conjunctive_regime_b"`).
    AlternativeDConjunctiveRegimeB,
    /// Conjunctive `Alternative D` `Regime A` hybrid verifier (`"alternative_d_conjunctive_regime_a"`).
    AlternativeDConjunctiveRegimeA,
    /// Category 3 `LNP22` `Regime B` lattice verifier (`"lnp22_ve_cat3_regime_b"`).
    Lnp22VeCat3RegimeB,
    /// Category 3 `LNP22` `Regime A` lattice verifier (`"lnp22_ve_cat3_regime_a"`).
    Lnp22VeCat3RegimeA,
}

/// Narrowed seven-variant `Base` recipient-delivery archive `E_n` envelope form subset excluding `Q17g` pairwise sync forms (`LC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseRecipientArchiveEnvelopeForm {
    /// Category 5 `C12-MP` `Module-LWE` asset-scoped envelope (`"c12_mp_cat5_asset_mlwe"`).
    C12MpCat5AssetMlwe,
    /// `BonehBoyen` `BLS12-381` asset-scoped `ElGamal` envelope (`"boneh_boyen_bls12_381_asset_elgamal"`).
    BonehBoyenBls12_381AssetElGamal,
    /// `BonehBoyen` `BLS12-381` entitlement-scoped `ElGamal` envelope (`"boneh_boyen_bls12_381_entitlement_elgamal"`).
    BonehBoyenBls12_381EntitlementElGamal,
    /// `BonehBoyen` `BN254` asset-scoped `ElGamal` envelope (`"boneh_boyen_bn254_asset_elgamal"`).
    BonehBoyenBn254AssetElGamal,
    /// `BonehBoyen` `BN254` entitlement-scoped `ElGamal` envelope (`"boneh_boyen_bn254_entitlement_elgamal"`).
    BonehBoyenBn254EntitlementElGamal,
    /// `Alternative D` dual entitlement-scoped envelope (`"alternative_d_dual_entitlement"`).
    AlternativeDDualEntitlement,
    /// Category 3 `C12-MP` `Module-LWE` asset-scoped envelope (`"c12_mp_cat3_asset_mlwe"`).
    C12MpCat3AssetMlwe,
}

/// Narrowed three-variant `Chain_PQ` recipient-delivery archive `E_n` envelope form subset excluding `Q17g` pairwise and standalone classical forms (`LC-05`, `BS29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPqRecipientArchiveEnvelopeForm {
    /// Category 5 `C12-MP` `Module-LWE` asset-scoped envelope (`"cat5_asset_mlwe"`).
    Cat5AssetMlwe,
    /// Conjunctive `Alternative D` dual entitlement-scoped envelope (`"conjunctive_alternative_d_entitlement"`).
    ConjunctiveAlternativeDEntitlement,
    /// Category 3 `C12-MP` `Module-LWE` asset-scoped envelope (`"cat3_asset_mlwe"`).
    Cat3AssetMlwe,
}

/// Closed non-empty `Base` catalog pricing-policy set guaranteeing `PublicPlaintextZeroPrice` membership (`LC-03`, `S23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedBasePricingPolicySet {
    /// `$0.00` public plaintext catalogs only (`"zero_price_public_only"`).
    ZeroPricePublicOnly,
    /// `$0.00` public plaintext catalogs plus project-package dogfood flow proof (`"with_project_dogfood_flow_proof"`).
    WithProjectDogfoodFlowProof,
}
