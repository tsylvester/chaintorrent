//! Public proof-packet, pagination, collection-bound, and `KMAC256` customization constants, closed domain/chain/policy identifiers, and boundary admission return aliases for [`super`].

use super::interface_error::ChainLedgerViewError;

/// Exclusive `< 4 KiB` byte ceiling (`4_096`) enforced on `CT-JMT-512` `ct_getProof`, `receipts_root_64B` event-log, and `tx_envelope_root_64B` inclusion proof packets (`LC-06`).
pub const CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES: usize = 4_096;

/// Inclusive per-packet proof byte ceiling (`4_095`, `1..=4_095` B, `LC-06`).
pub const MAX_CT_PROOF_PACKET_BYTES: usize = 4_095;

/// Inclusive `FlyClient` MMR ancestry peak byte ceiling (`2_048`) inside `CtJmtStateProofPacket` (`LC-06`).
pub const MAX_ANCESTRY_MMR_PEAK_BYTES: usize = 2_048;

/// Inclusive maximum `64`-byte indexed event topics per `ChainReceiptEventProofPacket` (`4`, `LC-06`).
pub const MAX_RECEIPT_EVENT_TOPICS: usize = 4;

/// Inclusive maximum non-envelope event log payload byte count (`65_536`, `LC-06`).
pub const MAX_RECEIPT_EVENT_DATA_BYTES: usize = 65_536;

/// Maximum per-page contexts or item evaluations in zero-gas `BS36` authorization batches (`256`, `LC-06`, `BS36`).
pub const MAX_AUTHORIZATION_BATCH_PAGE_ITEMS: usize = 256;

/// Maximum per-page grant-request records in paginated grant-request reads (`256`, `LC-06`, `LC-12`).
pub const MAX_GRANT_REQUEST_BATCH_PAGE_ITEMS: usize = 256;

/// Maximum registered live plus retired parameter-set records per asset (`64`, `LC-01`, `LC-08`, `LC-09`).
pub const MAX_ASSET_PARAMETER_SETS: usize = 64;

/// Maximum registered deployment IDs per single-snapshot `AssetLedgerStateView` (`256`, `LC-01`, `FF-04`).
pub const MAX_ASSET_DEPLOYMENTS: usize = 256;

/// Maximum append-only alias binding records per single-snapshot `AssetLedgerStateView` (`256`, `LC-01`).
pub const MAX_ASSET_ALIAS_BINDINGS: usize = 256;

/// Maximum byte length of an un-interpreted opaque registry alias key (`256`, `LC-01`).
pub const MAX_ALIAS_OPAQUE_KEY_BYTES: usize = 256;

/// Maximum active plus revoked device-signer entries per `ChainAccountStateView` (`64`, `LC-13`).
pub const MAX_ACCOUNT_DEVICE_SIGNERS: usize = 64;

/// Maximum suite-keyed recipient envelope-key bindings per `ChainAccountStateView` (`32`, `LC-01`, `LC-08`).
pub const MAX_ACCOUNT_REGISTERED_ENVELOPE_KEYS: usize = 32;

/// Non-empty `46`-byte `NIST SP 800-185` `KMAC256` customization tag isolating read-path observation fingerprints.
pub const CHAIN_READ_OBSERVATION_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.chain-port.ledger-views.digest.v1";

/// Closed identifier naming every closed identifier domain in [`super`] for typed boundary refusals (`1_u8..=15_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainLedgerViewsDomain {
    /// Domain of [`ChainLedgerViewsDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`ChainIdentifier`] (`"chain_member"`, wire code `2_u8`).
    ChainMember,
    /// Domain of [`BaseCatalogPricingPolicy`] (`"base_catalog_pricing_policy"`, wire code `3_u8`).
    BaseCatalogPricingPolicy,
    /// Domain of [`PqPairingPrecompileMode`] (`"pq_pairing_precompile_mode"`, wire code `4_u8`).
    PqPairingPrecompileMode,
    /// Domain of [`PqUtilityPrecompilePosture`] (`"pq_utility_precompile_posture"`, wire code `5_u8`).
    PqUtilityPrecompilePosture,
    /// Domain of [`PqStarkVerifierPosture`] (`"pq_stark_verifier_posture"`, wire code `6_u8`).
    PqStarkVerifierPosture,
    /// Domain of [`BFreezeContinuityPosture`] (`"b_freeze_continuity_posture"`, wire code `7_u8`).
    BFreezeContinuityPosture,
    /// Domain of [`AuthorizationDecision`] (`"authorization_decision"`, wire code `8_u8`).
    AuthorizationDecision,
    /// Domain of [`AuthorizationDenialReason`] (`"authorization_denial_reason"`, wire code `9_u8`).
    AuthorizationDenialReason,
    /// Domain of [`ParameterSetLifecycleState`] (`"parameter_set_lifecycle_state"`, wire code `10_u8`).
    ParameterSetLifecycleState,
    /// Domain of [`EntitlementTransitionKind`] (`"entitlement_transition_kind"`, wire code `11_u8`).
    EntitlementTransitionKind,
    /// Domain of [`PaymentLockStatus`] (`"payment_lock_status"`, wire code `12_u8`).
    PaymentLockStatus,
    /// Domain of [`GrantRequestStatus`] (`"grant_request_status"`, wire code `13_u8`).
    GrantRequestStatus,
    /// Domain of [`SponsorshipQuotaStatus`] (`"sponsorship_quota_status"`, wire code `14_u8`).
    SponsorshipQuotaStatus,
    /// Domain of [`ArchiveEnvelopeSourceKind`] (`"archive_envelope_source_kind"`, wire code `15_u8`).
    ArchiveEnvelopeSourceKind,
}

/// Two-arm boundary admission return type for [`ChainLedgerViewsDomain`].
pub type ChainLedgerViewsDomainAdmissionReturn =
    Result<ChainLedgerViewsDomain, ChainLedgerViewError>;

/// Closed settlement chain member identifier selecting Stage-1 `Base` or Stage-2 `Chain_PQ` (`LC04`, `LC-06`, `BS29`, `S23`, `S43`).
///
/// # Examples
///
/// ```
/// // Covers: LC04, LC-03, LC-06, BS29, S23, S43, BRANCH-CHAIN-PROJECTIONS-BASE, BRANCH-CHAIN-PROJECTIONS-CHAIN-PQ, BRANCH-BASE-CATALOG-PRICING-POLICY-ADMITTED, BRANCH-BASE-CATALOG-PRICING-POLICY-REFUSED, BRANCH-CHAIN-PQ-REFUSES-STANDALONE-CLASSICAL-CAPABILITY
/// // Contract: ChainIdentifier projects 20B/32B Base vs 64B/64B Chain_PQ widths, enforces $0.00 public-plaintext and public dogfood pricing on Base vs confidential paid/free catalogs on Chain_PQ, and refuses standalone classical pairing capabilities on Chain_PQ.
/// // Arrange: ChainIdentifier::Base and ChainIdentifier::ChainPq alongside PublicPlaintextZeroPrice, ProjectDogfoodFlowProof, PlaintextRootDisclosureMode::{Public, Keyed}, and AlgebraicCapabilityChoice::{Bls12_381, ModuleLweCat5}.
/// // Act: inspect widths, proof requirements, admits_base_catalog_pricing, and admits_capability_choice.
/// // Assert: Base projects (20, 32, false), admits public $0.00 and dogfood priced catalogs, and refuses confidential or non-dogfood priced catalogs; ChainPq projects (64, 64, true), admits confidential paid catalogs with None policy, and refuses Bls12_381 while admitting ModuleLweCat5.
/// use chain_port::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier};
/// use protocol_products::credential_forms::AlgebraicCapabilityChoice;
/// use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
///
/// // Arrange
/// let base = ChainIdentifier::Base;
/// let pq = ChainIdentifier::ChainPq;
///
/// // Act
/// let base_public_free = base.admits_base_catalog_pricing(
///     Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice),
///     false,
///     PlaintextRootDisclosureMode::Public,
/// );
/// let base_dogfood_priced = base.admits_base_catalog_pricing(
///     Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof),
///     true,
///     PlaintextRootDisclosureMode::Public,
/// );
/// let base_non_dogfood_priced = base.admits_base_catalog_pricing(
///     Some(BaseCatalogPricingPolicy::PublicPlaintextZeroPrice),
///     true,
///     PlaintextRootDisclosureMode::Public,
/// );
/// let base_confidential = base.admits_base_catalog_pricing(
///     Some(BaseCatalogPricingPolicy::ProjectDogfoodFlowProof),
///     true,
///     PlaintextRootDisclosureMode::Keyed,
/// );
/// let pq_confidential_paid = pq.admits_base_catalog_pricing(
///     None,
///     true,
///     PlaintextRootDisclosureMode::Keyed,
/// );
///
/// // Assert
/// assert_eq!(base.principal_byte_width(), 20);
/// assert_eq!(base.entitlement_byte_width(), 32);
/// assert!(!base.requires_ct_jmt_and_receipt_proofs());
/// assert!(base_public_free);
/// assert!(base_dogfood_priced);
/// assert!(!base_non_dogfood_priced);
/// assert!(!base_confidential);
/// assert_eq!(pq.principal_byte_width(), 64);
/// assert_eq!(pq.entitlement_byte_width(), 64);
/// assert!(pq.requires_ct_jmt_and_receipt_proofs());
/// assert!(pq_confidential_paid);
/// assert!(!pq.admits_capability_choice(AlgebraicCapabilityChoice::Bls12_381));
/// assert!(pq.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat5));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainIdentifier {
    /// Stage-1 classical-launch `Base` EVM chain member (`"base"`, wire code `1_u8`).
    Base,
    /// Stage-2 post-quantum `512`-bit `QRVM` `Chain_PQ` chain member (`"chain_pq"`, wire code `2_u8`).
    ChainPq,
}

/// Two-arm boundary admission return type for [`ChainIdentifier`].
pub type ChainIdentifierAdmissionReturn = Result<ChainIdentifier, ChainLedgerViewError>;

/// Closed `Base` catalog pricing policy distinguishing `$0.00` public-plaintext records from the open-source project dogfood flow proof (`LC-03`, `S23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BaseCatalogPricingPolicy {
    /// `$0.00` public-plaintext First-Finder or publisher catalog record (`"public_plaintext_zero_price"`, wire code `1_u8`).
    PublicPlaintextZeroPrice,
    /// Already-public open-source project dogfood package admitted for priced primary/secondary Transaction Flow Proof (`"project_dogfood_flow_proof"`, wire code `2_u8`).
    ProjectDogfoodFlowProof,
}

/// Two-arm boundary admission return type for [`BaseCatalogPricingPolicy`].
pub type BaseCatalogPricingPolicyAdmissionReturn =
    Result<BaseCatalogPricingPolicy, ChainLedgerViewError>;

/// Closed `Chain_PQ` pairing precompile posture recording disabled standalone classical authority slots (`BS29`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqPairingPrecompileMode {
    /// Standalone classical authority and relocated `0x10`–`0x19` pairing precompiles disabled (`"disabled_standalone_classical"`, wire code `1_u8`).
    DisabledStandaloneClassical,
    /// Relocated `0x10`–`0x19` pairing precompiles admissible solely inside `Alternative D` verifiers requiring `0x0A` `ctMlweDeliverVerify` (`"conjunctive_alternative_d_only"`, wire code `2_u8`).
    ConjunctiveAlternativeDOnly,
}

/// Two-arm boundary admission return type for [`PqPairingPrecompileMode`].
pub type PqPairingPrecompileModeAdmissionReturn =
    Result<PqPairingPrecompileMode, ChainLedgerViewError>;

/// Closed pre-work engineering disposition gate over inherited `0x02`/`0x04`/`0x05` utility precompiles on `512`-bit `QRVM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqUtilityPrecompilePosture {
    /// Disposition pending the pre-work engineering gate (`"pending_pre_work_gate"`, wire code `1_u8`).
    PendingPreWorkGate,
    /// Retained and adapted to `512`-bit `QRVM` word semantics (`"retained_qrvm_512_adapted"`, wire code `2_u8`).
    RetainedQrvm512Adapted,
    /// Removed from `Chain_PQ` genesis (`"removed_from_genesis"`, wire code `3_u8`).
    RemovedFromGenesis,
}

/// Two-arm boundary admission return type for [`PqUtilityPrecompilePosture`].
pub type PqUtilityPrecompilePostureAdmissionReturn =
    Result<PqUtilityPrecompilePosture, ChainLedgerViewError>;

/// Closed posture for the `0x0C` `pqStarkVerify` Category-5 `cSHAKE256-512` FRI-STARK verifier seam on `Chain_PQ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PqStarkVerifierPosture {
    /// Reserved future seam inactive at genesis (`"reserved_future_seam_inactive"`, wire code `1_u8`).
    ReservedFutureSeamInactive,
    /// Active hash-based Category-5 `cSHAKE256-512` FRI-STARK verifier (`"active_hash_based_fri_stark"`, wire code `2_u8`).
    ActiveHashBasedFriStark,
}

/// Two-arm boundary admission return type for [`PqStarkVerifierPosture`].
pub type PqStarkVerifierPostureAdmissionReturn =
    Result<PqStarkVerifierPosture, ChainLedgerViewError>;

/// Closed `B_freeze` cutover continuity posture distinguishing pre-cutover `Base` execution from imported `HARD`-finalized `Chain_PQ` genesis snapshots (`LC09`, `S43`, `R11`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BFreezeContinuityPosture {
    /// Pre-cutover `Base` execution requiring `ML-DSA-87` `pq_key_commitment` anchors (`"pre_cutover_base_live"`, wire code `1_u8`).
    PreCutoverBaseLive,
    /// Canonical `HARD`-finalized `B_freeze` snapshot continuity at `Chain_PQ` genesis (`"imported_hard_b_freeze_snapshot"`, wire code `2_u8`).
    ImportedHardBFreezeSnapshot,
}

/// Two-arm boundary admission return type for [`BFreezeContinuityPosture`].
pub type BFreezeContinuityPostureAdmissionReturn =
    Result<BFreezeContinuityPosture, ChainLedgerViewError>;

/// Closed three-state `BS36` per-attempt authorization decision (`BS36`, `LC-04`, `LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorizationDecision {
    /// Attempt authorized for decryption at the matched active interval (`"authorized"`, wire code `1_u8`).
    Authorized,
    /// Settlement reference has not yet reached the deployment's minimum finality tier (`"pending_settlement"`, wire code `2_u8`).
    PendingSettlement,
    /// Attempt refused with a closed [`AuthorizationDenialReason`] (`"denied"`, wire code `3_u8`).
    Denied,
}

/// Two-arm boundary admission return type for [`AuthorizationDecision`].
pub type AuthorizationDecisionAdmissionReturn = Result<AuthorizationDecision, ChainLedgerViewError>;

/// Closed `BS36` per-attempt authorization denial reason (`1_u8..=9_u8`, `LC-02`, `LC-06`, `LC-11`–`LC-13`, `BS36`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorizationDenialReason {
    /// Entitlement's bound asset root disagreed with the requested asset root (`"asset_mismatch"`, wire code `1_u8`).
    AssetMismatch,
    /// Requested deployment ID is not registered under the target asset (`"deployment_unregistered_for_asset"`, wire code `2_u8`).
    DeploymentUnregisteredForAsset,
    /// Requested entitlement ID does not exist under the entitlement contract (`"unknown_entitlement"`, wire code `3_u8`).
    UnknownEntitlement,
    /// Presenting principal is not the current holder of the entitlement (`"principal_not_current_holder"`, wire code `4_u8`).
    PrincipalNotCurrentHolder,
    /// Presented handshake key commitment is not active or admitted on the holder account (`"handshake_key_not_admitted"`, wire code `5_u8`).
    HandshakeKeyNotAdmitted,
    /// Presented credential interval does not match the entitlement's current active interval (`"stale_or_mismatched_interval"`, wire code `6_u8`).
    StaleOrMismatchedInterval,
    /// Active entitlement interval lacks a recorded `E_n` envelope digest (`"missing_recorded_interval_envelope"`, wire code `7_u8`).
    MissingRecordedIntervalEnvelope,
    /// Presenter holds only an open grant request, which confers zero decryption authority (`"open_grant_request_confers_zero_authority"`, wire code `8_u8`).
    OpenGrantRequestConfersZeroAuthority,
    /// Entitlement's bounded license window has expired at the referenced block timestamp (`"license_window_expired"`, wire code `9_u8`).
    LicenseWindowExpired,
}

/// Two-arm boundary admission return type for [`AuthorizationDenialReason`].
pub type AuthorizationDenialReasonAdmissionReturn =
    Result<AuthorizationDenialReason, ChainLedgerViewError>;

/// Closed registered parameter-set lifecycle state (`LC-01`, `LC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParameterSetLifecycleState {
    /// Active live parameter set admitting issuance and sidecar bindings (`"live"`, wire code `1_u8`).
    Live,
    /// Retired parameter set carrying zero live entitlements (`"retired_zero_live_entitlements"`, wire code `2_u8`).
    RetiredZeroLiveEntitlements,
}

/// Two-arm boundary admission return type for [`ParameterSetLifecycleState`].
pub type ParameterSetLifecycleStateAdmissionReturn =
    Result<ParameterSetLifecycleState, ChainLedgerViewError>;

/// Closed delivery-only entitlement settlement transition kind (`LC-05`, `LC-11`).
///
/// # Examples
///
/// ```
/// // Covers: LC-05, LC-11, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-POLICY-IDENTIFIER-PROJECTIONS
/// // Contract: EntitlementTransitionKind maps bijectively to DeliveryPurpose and exposes canonical snake-case spellings and nonzero wire codes.
/// // Arrange: EntitlementTransitionKind::ALL.
/// // Act: project name(), wire_code(), try_from_name(), delivery_purpose(), and from_delivery_purpose().
/// // Assert: every variant round-trips both boundary admission and DeliveryPurpose bijection.
/// use chain_port::ledger_views::{ChainLedgerViewError, EntitlementTransitionKind};
///
/// // Arrange
/// let all = EntitlementTransitionKind::ALL;
///
/// // Act & Assert
/// for kind in all {
///     let admitted = EntitlementTransitionKind::try_from_name(kind.name())?;
///     let purpose = kind.delivery_purpose();
///     assert_eq!(admitted, kind);
///     assert_ne!(kind.wire_code(), 0_u8);
///     assert_eq!(EntitlementTransitionKind::from_delivery_purpose(purpose), kind);
/// }
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntitlementTransitionKind {
    /// Primary mint delivery transition at interval `0` (`"mint_delivery"`, wire code `1_u8`).
    Mint,
    /// Holder-assisted grant delivery transition creating a distinct entitlement at interval `0` (`"holder_grant_delivery"`, wire code `2_u8`).
    HolderGrant,
    /// Escrowed resale lock delivery transition advancing `interval + 1` (`"resale_lock_delivery"`, wire code `3_u8`).
    ResaleLock,
    /// Same-holder replacement parameter-set delivery transition advancing `interval + 1` (`"replacement_set_delivery"`, wire code `4_u8`).
    ReplacementSet,
}

/// Two-arm boundary admission return type for [`EntitlementTransitionKind`].
pub type EntitlementTransitionKindAdmissionReturn =
    Result<EntitlementTransitionKind, ChainLedgerViewError>;

/// Closed bound secondary payment-lock settlement status (`LC-05`, `LC-10`, `LC09`, `R11`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymentLockStatus {
    /// Funds actively escrowed awaiting verifiable delivery or expiry (`"active_escrowed"`, wire code `1_u8`).
    ActiveEscrowed,
    /// Funds released to seller upon verified `T3` delivery settlement (`"released_on_delivery"`, wire code `2_u8`).
    ReleasedOnDelivery,
    /// Funds refunded to buyer at or after published `expires_at_unix_seconds` (`"refunded_at_expiry"`, wire code `3_u8`).
    RefundedAtExpiry,
    /// Active undelivered `Base` payment lock automatically refunded at `HARD` `B_freeze` cutover (`"auto_refunded_at_b_freeze"`, wire code `4_u8`).
    AutoRefundedAtBFreeze,
}

/// Two-arm boundary admission return type for [`PaymentLockStatus`].
pub type PaymentLockStatusAdmissionReturn = Result<PaymentLockStatus, ChainLedgerViewError>;

/// Closed durable zero-authority grant-request lifecycle status (`LC-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GrantRequestStatus {
    /// Open grant request conferring zero decryption authority (`"open_zero_authority"`, wire code `1_u8`).
    OpenZeroAuthority,
    /// Closed by a settled holder-assisted or publisher grant entitlement (`"fulfilled_by_settled_grant"`, wire code `2_u8`).
    FulfilledBySettledGrant,
    /// Withdrawn by the requesting principal (`"withdrawn_by_requester"`, wire code `3_u8`).
    WithdrawnByRequester,
}

/// Two-arm boundary admission return type for [`GrantRequestStatus`].
pub type GrantRequestStatusAdmissionReturn = Result<GrantRequestStatus, ChainLedgerViewError>;

/// Closed fee-sponsorship cap evaluation outcome (`LC-07`, `LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SponsorshipQuotaStatus {
    /// Requested sponsorship cost fits within global, liability, and per-identity caps (`"admitted_within_cap"`, wire code `1_u8`).
    AdmittedWithinCap,
    /// Global rolling window sponsorship budget exhausted (`"global_window_exhausted"`, wire code `2_u8`).
    GlobalWindowExhausted,
    /// Maximum outstanding unsettled liability ceiling reached (`"liability_ceiling_reached"`, wire code `3_u8`).
    LiabilityCeilingReached,
    /// Per-identity rolling window sponsorship cap exhausted (`"identity_window_exhausted"`, wire code `4_u8`).
    IdentityWindowExhausted,
}

/// Two-arm boundary admission return type for [`SponsorshipQuotaStatus`].
pub type SponsorshipQuotaStatusAdmissionReturn =
    Result<SponsorshipQuotaStatus, ChainLedgerViewError>;

/// Closed archive `E_n` envelope recovery source classification (`LC-05`, `LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArchiveEnvelopeSourceKind {
    /// Recovered from `Base` transaction calldata or receipt event log (`"base_calldata_or_event_log"`, wire code `1_u8`).
    BaseCalldataOrEventLog,
    /// Recovered from `Chain_PQ` segregated `tx_envelope_root_64B` archive tree (`"chain_pq_segregated_tx_envelope_tree"`, wire code `2_u8`).
    ChainPqSegregatedTxEnvelopeTree,
}

/// Two-arm boundary admission return type for [`ArchiveEnvelopeSourceKind`].
pub type ArchiveEnvelopeSourceKindAdmissionReturn =
    Result<ArchiveEnvelopeSourceKind, ChainLedgerViewError>;
