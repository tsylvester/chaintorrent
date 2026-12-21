//! Public constants, wire-coded closed identifiers, narrowed settlement-tier finality and posture subsets, and secret-free error types for [`super`].

use protocol_products::deployment_identity::SettlementTierIdentifier;

use crate::declaration::ChainOperation;
use crate::error::{ChainError, ServiceDeclarationRefusal};
use crate::ledger_views::{AuthorizationDecision, AuthorizationDenialReason, ChainIdentifier};

/// Per-table capacity ceiling bounding every in-memory ledger table inside [`super::ChainPortSubstitute`] (`256`).
pub const MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE: usize = 256;

/// Fixed direct workspace `tracing` target emitting secret-free identifier and form-descriptor span and outcome telemetry (`XA-06`).
pub const CHAIN_PORT_SUBSTITUTE_SPAN_TARGET: &str = "chaintorrent::chain_port::port_substitute";

pub(super) type InternalSubstituteAdmissionReturn<T> = Result<T, ChainSubstituteError>;
pub(super) type InternalSubstituteUnitReturn = Result<(), ChainSubstituteError>;
pub(super) type InternalPortResult<T> = Result<T, Box<ChainError>>;
pub(super) type InternalPreFoldResult<T> = Result<T, Box<ServiceDeclarationRefusal>>;

/// Closed identifier naming every wire-coded closed-set domain in [`super`] for typed boundary refusals (`1_u8..=6_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-06, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: ChainSubstituteDomain maps all six variants to distinct lowercase snake-case spellings and ascending nonzero u8 wire codes and round-trips through boundary admissions.
/// // Arrange: ChainSubstituteDomain::ALL.
/// // Act: check wire_code() and name() and round-trip via try_from_name and try_from_wire_code.
/// // Assert: wire codes equal 1..=6 in strict ascending Ord order and every variant round-trips identically.
/// use chain_port::port_substitute::{ChainSubstituteDomain, ChainSubstituteError};
///
/// // Arrange
/// let all = ChainSubstituteDomain::ALL;
///
/// // Act
/// let mut codes = Vec::new();
/// for domain in all {
///     let by_name = ChainSubstituteDomain::try_from_name(domain.name())?;
///     let by_code = ChainSubstituteDomain::try_from_wire_code(domain.wire_code())?;
///     assert_eq!(by_name, domain);
///     assert_eq!(by_code, domain);
///     codes.push(domain.wire_code());
/// }
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8]);
/// # Ok::<(), ChainSubstituteError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSubstituteDomain {
    /// Domain identifier set itself (`"substitute_domain"`, wire code `1_u8`).
    Domain,
    /// Endpoint health posture set (`"endpoint_health_mode"`, wire code `2_u8`).
    EndpointHealthMode,
    /// Outbound-transfer `EC-08` lifecycle stage set (`"transfer_lifecycle_stage"`, wire code `3_u8`).
    TransferLifecycleStage,
    /// Port-contract scenario slot set (`"port_contract_scenario_slot"`, wire code `4_u8`).
    ScenarioSlot,
    /// Port-contract verification profile set (`"port_contract_verification_profile"`, wire code `5_u8`).
    VerificationProfile,
    /// Substitute bounded ledger-table set (`"substitute_ledger_table"`, wire code `6_u8`).
    LedgerTable,
}

/// Two-arm boundary admission return type for [`ChainSubstituteDomain`].
pub type ChainSubstituteDomainAdmissionReturn = Result<ChainSubstituteDomain, ChainSubstituteError>;

/// Closed endpoint health posture identifier projecting [`super::ChainSubstituteActivePosture`] (`1_u8..=7_u8`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSubstituteEndpointHealth {
    /// Endpoint serves canonical ledger views cleanly (`"healthy_canonical"`, wire code `1_u8`).
    HealthyCanonical,
    /// Endpoint injects a pre-fold `ServiceDeclarationRefusal` (`"pre_fold_fault_injected"`, wire code `2_u8`).
    PreFoldFaultInjected,
    /// Endpoint simulates transport/RPC unavailability (`"transport_unavailable"`, wire code `3_u8`).
    TransportUnavailable,
    /// Endpoint reports a lagging head behind canonical peers (`"lagging_behind_head"`, wire code `4_u8`).
    LaggingBehindHead,
    /// Endpoint reports a stalled head exceeding `τ_soft` freshness (`"stalled_head_reference"`, wire code `5_u8`).
    StalledHeadReference,
    /// Endpoint overlays conflicting state or corrupts `Chain_PQ` proofs (`"divergent_view_overlay"`, wire code `6_u8`).
    DivergentViewOverlay,
    /// Endpoint injects a post-admission `ChainQuorumRefusal` (`"quorum_fault_injected"`, wire code `7_u8`).
    QuorumFaultInjected,
}

/// Two-arm boundary admission return type for [`ChainSubstituteEndpointHealth`].
pub type ChainSubstituteEndpointHealthAdmissionReturn =
    Result<ChainSubstituteEndpointHealth, ChainSubstituteError>;

/// Closed `EC-08` outbound-transfer credential lifecycle stage identifier (`1_u8..=4_u8`, `EC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSubstituteTransferStage {
    /// Active holder remains authorized for decryption (`"active_holder_authorized"`, wire code `1_u8`).
    ActiveHolderAuthorized,
    /// Outbound transfer observed at `Included` or `Soft`: stops attempts without premature credential destruction (`"observed_pre_hard_stop"`, wire code `2_u8`).
    ObservedPreHardStop,
    /// Outbound transfer finalized at `Hard` or `Settled`: locks irreversible credential destruction (`"finalized_at_hard_destroy"`, wire code `3_u8`).
    FinalizedAtHardDestroy,
    /// Pre-`Hard` outbound transfer rolled back by reorganization restoring holder authority (`"rolled_back_by_pre_hard_reorg"`, wire code `4_u8`).
    RolledBackByPreHardReorg,
}

/// Two-arm boundary admission return type for [`ChainSubstituteTransferStage`].
pub type ChainSubstituteTransferStageAdmissionReturn =
    Result<ChainSubstituteTransferStage, ChainSubstituteError>;

/// Closed port-contract scenario slot identifier exercised by [`super::run_chain_port_contract`] (`1_u8..=16_u8`, `XA-06`, `EC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPortScenarioSlot {
    /// Pre-fold unreachable endpoint refusal (`"pre_fold_unreachable"`, wire code `1_u8`).
    PreFoldUnreachable,
    /// Pre-fold TLS 1.3 profile refusal (`"pre_fold_tls_rejected"`, wire code `2_u8`).
    PreFoldTlsRejected,
    /// Pre-fold chain ID mismatch refusal (`"pre_fold_chain_id_mismatch"`, wire code `3_u8`).
    PreFoldChainIdMismatch,
    /// Pre-fold invalid contract binding refusal (`"pre_fold_contract_binding_invalid"`, wire code `4_u8`).
    PreFoldContractBindingInvalid,
    /// Pre-fold capability policy violation refusal (`"pre_fold_capability_policy"`, wire code `5_u8`).
    PreFoldCapabilityPolicy,
    /// Pre-fold insufficient `2`-of-`3` quorum readiness refusal (`"pre_fold_quorum_readiness"`, wire code `6_u8`).
    PreFoldQuorumReadiness,
    /// Post-admission transport failure (`"post_admission_transport_fault"`, wire code `7_u8`).
    PostAdmissionTransportFault,
    /// Least-authority narrowed holder scope refusal (`"narrowed_holder_scope"`, wire code `8_u8`).
    NarrowedHolderScope,
    /// `Included`-tier `PendingSettlement` authorization probe (`"included_tier_pending"`, wire code `9_u8`).
    IncludedTierPending,
    /// `Soft`-tier `EC-08` outbound-transfer stop probe without `Hard` destruction (`"soft_tier_transfer_stop"`, wire code `10_u8`).
    SoftTierTransferStop,
    /// `Hard`-tier `EC-08` outbound-transfer irreversible destruction probe (`"hard_tier_transfer_destroy"`, wire code `11_u8`).
    HardTierTransferDestroy,
    /// `Settled`-tier monotonic finality probe (`"settled_tier_monotonic"`, wire code `12_u8`).
    SettledTierMonotonic,
    /// Pre-`Hard` reorganization supersession and rollback probe (`"pre_hard_reorg_supersession"`, wire code `13_u8`).
    PreHardReorgSupersession,
    /// Revoked account device signer `HandshakeKeyNotAdmitted` denial probe (`"revoked_device_denial"`, wire code `14_u8`).
    RevokedDeviceDenial,
    /// Stale head beyond `τ_soft` node probe (`"stale_beyond_tau_soft_node"`, wire code `15_u8`).
    StaleBeyondTauSoftNode,
    /// Divergent state or corrupted `Chain_PQ` `< 4 KiB` proof node probe (`"divergent_or_invalid_proof_node"`, wire code `16_u8`).
    DivergentOrInvalidProofNode,
}

/// Two-arm boundary admission return type for [`ChainPortScenarioSlot`].
pub type ChainPortScenarioSlotAdmissionReturn = Result<ChainPortScenarioSlot, ChainSubstituteError>;

/// Closed verification profile controlling required scenario coverage in [`super::run_chain_port_contract`] (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPortVerificationProfile {
    /// Requires every slot in [`ChainPortScenarioSlot::ALL`] (`"deterministic_full_matrix"`, wire code `1_u8`).
    DeterministicFullMatrix,
    /// Requires only the caller-declared subset in `required_scenarios` (`"live_service_subset"`, wire code `2_u8`).
    LiveServiceSubset,
}

/// Two-arm boundary admission return type for [`ChainPortVerificationProfile`].
pub type ChainPortVerificationProfileAdmissionReturn =
    Result<ChainPortVerificationProfile, ChainSubstituteError>;

/// Closed ledger-table identifier naming every bounded in-memory table inside [`super::ChainPortSubstitute`] (`1_u8..=15_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSubstituteTable {
    /// Monotonic settlement-tier head map (`"tier_head"`, wire code `1_u8`).
    TierHead,
    /// Canonical `ReferenceTierInspectionView` table (`"canonical_inspection"`, wire code `2_u8`).
    CanonicalInspection,
    /// Pre-`Hard` superseded reorganization table (`"superseded_reorg"`, wire code `3_u8`).
    SupersededReorg,
    /// Outbound-transfer `EC-08` lifecycle table (`"entitlement_lifecycle"`, wire code `4_u8`).
    EntitlementLifecycle,
    /// Single `BS36` authorization evaluation table (`"authorization_evaluation"`, wire code `5_u8`).
    AuthorizationEvaluation,
    /// Paginated `BS36` authorization batch-page table (`"authorization_batch_page"`, wire code `6_u8`).
    AuthorizationBatchPage,
    /// Deployment and locator record table (`"deployment_record"`, wire code `7_u8`).
    DeploymentRecord,
    /// Asset supply and parameter-set table keyed by `MerkleRoot` (`"asset_by_root"`, wire code `8_u8`).
    AssetByRoot,
    /// Append-only alias key to `MerkleRoot` table (`"alias_to_root"`, wire code `9_u8`).
    AliasToRoot,
    /// Entitlement interval, lock, and transition view table (`"entitlement_view"`, wire code `10_u8`).
    EntitlementView,
    /// Paginated zero-authority grant-request page table (`"grant_request_page"`, wire code `11_u8`).
    GrantRequestPage,
    /// Account device-signer and PoP envelope-key table (`"account_by_principal"`, wire code `12_u8`).
    AccountByPrincipal,
    /// Chain-aligned `BaseReceiptEvents` / `ChainPqBundle` proof table (`"proof_verification"`, wire code `13_u8`).
    ProofVerification,
    /// Recovered recipient-delivery archive `E_n` table (`"archive_envelope"`, wire code `14_u8`).
    ArchiveEnvelope,
    /// Chain fee and vector resource-estimation table (`"resource_estimate"`, wire code `15_u8`).
    ResourceEstimate,
}

/// Two-arm boundary admission return type for [`ChainSubstituteTable`].
pub type ChainSubstituteTableAdmissionReturn = Result<ChainSubstituteTable, ChainSubstituteError>;

/// Narrowed pre-`Hard` reorganizable settlement-tier subset (`Included`, `Soft`) making `Hard`/`Settled` unrepresentable (`EC-08`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreHardSettlementTier {
    /// Block included in a candidate block (`"included"`).
    Included,
    /// Soft-confirmed block below `Hard` finality (`"soft"`).
    Soft,
}

/// Narrowed finalized irreversible destruction settlement-tier subset (`Hard`, `Settled`) making pre-`Hard` tiers unrepresentable (`EC-08`, `XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardOrSettledTier {
    /// Irreversible `Hard` finality tier (`"hard"`).
    Hard,
    /// Fully settled finality tier (`"settled"`).
    Settled,
}

/// Closed consuming partition of [`SettlementTierIdentifier`] separating pre-`Hard` reorganizable states from `Hard`/`Settled` irreversible destruction states (`EC-08`, `XA-06`).
///
/// # Examples
///
/// ```
/// // Covers: EC-08, XA-06, BRANCH-TIER-FINALITY-NARROWING-AND-POSTURE-PROJECTIONS
/// // Contract: SettlementTierFinalitySplit partitions Included/Soft into PreHard and Hard/Settled into Finalized with lossless round-trip via into_tier().
/// // Arrange: all four SettlementTierIdentifier variants.
/// // Act: call SettlementTierFinalitySplit::from_settlement_tier on each variant and project back via into_tier().
/// // Assert: Included/Soft map to PreHard, Hard/Settled map to Finalized, and every into_tier() equals the original tier.
/// use chain_port::port_substitute::{
///     HardOrSettledTier, PreHardSettlementTier, SettlementTierFinalitySplit,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
///
/// // Arrange
/// let cases = [
///     (
///         SettlementTierIdentifier::Included,
///         SettlementTierFinalitySplit::PreHard(PreHardSettlementTier::Included),
///     ),
///     (
///         SettlementTierIdentifier::Soft,
///         SettlementTierFinalitySplit::PreHard(PreHardSettlementTier::Soft),
///     ),
///     (
///         SettlementTierIdentifier::Hard,
///         SettlementTierFinalitySplit::Finalized(HardOrSettledTier::Hard),
///     ),
///     (
///         SettlementTierIdentifier::Settled,
///         SettlementTierFinalitySplit::Finalized(HardOrSettledTier::Settled),
///     ),
/// ];
///
/// // Act & Assert
/// for (tier, expected) in cases {
///     let split = SettlementTierFinalitySplit::from_settlement_tier(tier);
///     assert_eq!(split, expected);
///     let round_tripped = match split {
///         SettlementTierFinalitySplit::PreHard(pre) => pre.into_tier(),
///         SettlementTierFinalitySplit::Finalized(fin) => fin.into_tier(),
///     };
///     assert_eq!(round_tripped, tier);
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettlementTierFinalitySplit {
    /// Pre-`Hard` reorganizable tier (`Included` or `Soft`).
    PreHard(PreHardSettlementTier),
    /// Finalized irreversible destruction tier (`Hard` or `Settled`).
    Finalized(HardOrSettledTier),
}

/// Narrowed chain-independent endpoint posture subset consumed by infallible [`super::VerifiedSubstitutePostureBinding::from_valid`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSubstituteChainAgnosticPosture {
    /// Healthy canonical serving posture (`"healthy_canonical"`).
    HealthyCanonical,
    /// Transport-unavailable fault posture (`"transport_unavailable"`).
    TransportUnavailable,
}

/// Opaque uniquely owned member-source error (`Send + Sync + 'static`, `< 128` B, zero `Arc`/`Rc` or secrets) carried inside `ServiceDeclarationRefusal` and `ChainError` (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSubstituteMemberError {
    /// Pre-fold service-declaration endpoint timed out or refused connection.
    PreFoldTransportTimeout {
        /// Chain member whose pre-fold read failed.
        chain: ChainIdentifier,
    },
    /// Post-admission RPC endpoint was unavailable or fault-injected.
    RpcEndpointUnavailable {
        /// Chain member whose RPC endpoint was unavailable.
        chain: ChainIdentifier,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
    },
    /// Requested minimum settlement tier has not yet been reached on the substitute timeline.
    TargetTierNotYetReached {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Minimum settlement tier requested by the caller.
        requested_tier: SettlementTierIdentifier,
        /// Highest settlement tier currently available on the substitute timeline.
        highest_available_tier: SettlementTierIdentifier,
    },
    /// Requested ledger record was not seeded in the substitute's in-memory tables.
    UnseededLedgerResource {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
    },
    /// Endpoint returned corrupted `< 4 KiB` `CT-JMT-512` / `receipts_root_64B` proof verification data (`XA-06`).
    EndpointDataCorruption {
        /// Target chain member (`ChainPq`).
        chain: ChainIdentifier,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
    },
}

/// Secret-free validation and state-transition error (`Send + Sync + 'static`, `< 128` B) returned by substitute boundary `try_new` constructors and control methods (`XA-06`, `EC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainSubstituteError {
    /// Boundary text matched no canonical spelling in `domain` (omits untrusted raw text).
    UnknownIdentifierName {
        /// Closed identifier domain that refused the candidate spelling.
        domain: ChainSubstituteDomain,
    },
    /// Boundary `u8` wire code was reserved `0_u8` or outside `domain`'s declared nonzero range.
    UnrecognizedWireCode {
        /// Closed identifier domain that refused `wire_code`.
        domain: ChainSubstituteDomain,
        /// Rejected wire code.
        wire_code: u8,
    },
    /// Supplied chain identifier disagreed with the expected chain member.
    ChainIdentityMismatch {
        /// Expected chain member (`Base` or `ChainPq`).
        expected_chain: ChainIdentifier,
        /// Conflicting actual chain member.
        actual_chain: ChainIdentifier,
    },
    /// Supplied numeric chain ID disagreed with the declaration's `CAIP-2` numeric chain ID.
    ChainIdNumberMismatch {
        /// Expected numeric chain ID.
        expected_chain_id: u64,
        /// Conflicting actual numeric chain ID.
        actual_chain_id: u64,
    },
    /// Supplied `ReferenceTierInspectionView::read_reference()` disagreed with the paired `SettlementReference`.
    InspectionReferenceMismatch {
        /// Expected block height from the paired reference.
        expected_height: u64,
        /// Actual block height from `read_reference()`.
        actual_height: u64,
    },
    /// A block reference appeared simultaneously in canonical timeline state and `superseded_reorgs`.
    TimelineCanonicalSupersededConflict {
        /// Conflicting block height.
        block_height: u64,
    },
    /// A bounded substitute ledger table exceeded [`MAX_SUBSTITUTE_LEDGER_ENTRIES_PER_TABLE`].
    TableCapacityExceeded {
        /// Bounded ledger table whose ceiling was exceeded.
        table: ChainSubstituteTable,
        /// Candidate entry count.
        actual_count: usize,
        /// Inclusive maximum table entry count (`256`).
        max_count: usize,
    },
    /// A bounded `Vec` ledger table contained two entries with identical lookup keys.
    DuplicateLedgerEntryKey {
        /// Bounded ledger table carrying duplicate keys.
        table: ChainSubstituteTable,
    },
    /// An alias binding pointed to a `MerkleRoot` not seeded in `assets_by_root`.
    UnseededAliasTargetRoot,
    /// Settlement-tier heads violated monotonic `Settled <= Hard <= Soft <= Included` height/timestamp ordering.
    NonMonotonicTierTimeline {
        /// More-final (lower height/timestamp) settlement tier.
        lower_tier: SettlementTierIdentifier,
        /// Less-final (higher height/timestamp) settlement tier.
        higher_tier: SettlementTierIdentifier,
    },
    /// Proposed canonical head progression regressed below the current head height or tier.
    BackwardHeadProgressionRefused {
        /// Current canonical head block height.
        current_height: u64,
        /// Current canonical head settlement tier.
        current_tier: SettlementTierIdentifier,
        /// Proposed regressing block height.
        proposed_height: u64,
        /// Proposed regressing settlement tier.
        proposed_tier: SettlementTierIdentifier,
    },
    /// Attempted chain reorganization targeted a finalized `Hard` or `Settled` reference (`EC-08`, `XA-06`).
    FinalizedReferenceReorgForbidden {
        /// Finalized irreversible settlement tier (`Hard` or `Settled`).
        finalized_tier: HardOrSettledTier,
        /// Block height of the finalized reference.
        block_height: u64,
    },
    /// Reorganization replacement reference equaled the superseded reference or lacked matching inspection alignment.
    ReorgReplacementInvalid {
        /// Block height of the superseded reference.
        block_height: u64,
    },
    /// Outbound-transfer lifecycle progression violated `EC-08` finality monotonicity or stage rules.
    InvalidTransferStageProgression {
        /// Prior lifecycle stage.
        from_stage: ChainSubstituteTransferStage,
        /// Rejected target lifecycle stage.
        attempted_stage: ChainSubstituteTransferStage,
        /// Settlement tier of the observed reference.
        observed_tier: SettlementTierIdentifier,
    },
    /// Supplied `AuthorizationItemEvaluation` disagreed with the declared `EC-08` transfer stage or tier.
    EvaluationStageMismatch {
        /// Target lifecycle stage.
        stage: ChainSubstituteTransferStage,
        /// Observed authorization decision on the evaluation.
        decision: AuthorizationDecision,
        /// Observed denial reason when `decision == Denied`.
        denial_reason: Option<AuthorizationDenialReason>,
        /// Whether the observed reference had reached `Hard`/`Settled` destruction finality.
        reached_hard_destruction_tier: bool,
    },
    /// `RevokeAccountDeviceSigner` did not carry a matching revoked (`!is_currently_active()`) signer entry in `account_state`.
    RevokedDeviceMissingInAccountState,
}
