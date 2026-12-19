//! Monotonic settlement-tier and header-root references, reference-tier inspection views, and per-attempt `BS36` authorization contexts for [`super`].

use std::num::NonZeroU64;

use chain_forms_port::declaration::{EVM_TRANSCRIPT_DIGEST_BYTES, PQ_TRANSCRIPT_DIGEST_BYTES};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, EntitlementId, IntervalIndex, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::key_commitment::HandshakeKeyCommitment;
use protocol_products::merkle_commitment::MerkleRoot;

use super::interface::ChainIdentifier;
use super::interface_error::ChainLedgerViewError;

/// Stage-2 `Chain_PQ` multi-root `64`-byte block hash and seven `64`-byte consensus header roots (`LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqMultiRootHeaderParams {
    /// Non-zero `64`-byte `Chain_PQ` block hash.
    pub block_hash: [u8; PQ_TRANSCRIPT_DIGEST_BYTES],
    /// Non-zero `64`-byte `CT-JMT-512` state root.
    pub state_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte `FlyClient` MMR ancestry root.
    pub ancestry_mmr_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte execution receipts root.
    pub receipts_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte segregated transaction-envelope tree root.
    pub tx_envelope_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte transient witness commitment root.
    pub witness_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte active validator-set commitment hash.
    pub validators_hash_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte next validator-set commitment hash.
    pub next_validators_hash_64b: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Boundary constructor input for [`SettlementHeaderRoots::try_new`] (`LC-04`, `LC-06`, `LC04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettlementHeaderRootsConstructorParams {
    /// Stage-1 `Base` EVM `32`-byte block hash and `32`-byte execution state root.
    BaseEvm {
        /// Non-zero `32`-byte `Base` block hash.
        block_hash: [u8; EVM_TRANSCRIPT_DIGEST_BYTES],
        /// Non-zero `32`-byte `Base` world state root.
        state_root: [u8; EVM_TRANSCRIPT_DIGEST_BYTES],
    },
    /// Stage-2 `Chain_PQ` multi-root `64`-byte block hash and seven `64`-byte header roots (`LC-06`), boxed to bound variant stack delta.
    ChainPqMultiRoot(Box<ChainPqMultiRootHeaderParams>),
}

/// Two-arm boundary constructor return type for [`SettlementHeaderRoots::try_new`].
pub type SettlementHeaderRootsTryNewReturn = Result<SettlementHeaderRoots, ChainLedgerViewError>;

/// Validated non-zero chain-aligned consensus header root commitment (`LC-04`, `LC-06`, `LC04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettlementHeaderRoots {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) block_hash_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) state_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) ancestry_mmr_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) receipts_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) tx_envelope_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) witness_root_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) validators_hash_64b: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) next_validators_hash_64b: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Boundary constructor parameters for [`SettlementReference::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettlementReferenceConstructorParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Non-zero numeric chain identifier (`>= 1`).
    pub chain_id_number: u64,
    /// Consensus block height (`0..=u64::MAX`).
    pub block_height: u64,
    /// Observed settlement finality tier (`Included < Soft < Hard < Settled`).
    pub settlement_tier: SettlementTierIdentifier,
    /// Non-zero consensus block Unix timestamp in seconds (`>= 1`).
    pub block_timestamp_unix_seconds: u64,
    /// Validated non-zero header roots matching `chain_identifier`.
    pub header_roots: SettlementHeaderRoots,
}

/// Validated parameters consumed by infallible [`SettlementReference::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedSettlementReferenceParams {
    /// Non-zero numeric chain identifier.
    pub chain_id_number: NonZeroU64,
    /// Consensus block height.
    pub block_height: u64,
    /// Observed settlement finality tier.
    pub settlement_tier: SettlementTierIdentifier,
    /// Non-zero consensus block Unix timestamp in seconds.
    pub block_timestamp_unix_seconds: NonZeroU64,
    /// Validated non-zero header roots fixing `chain_identifier`.
    pub header_roots: SettlementHeaderRoots,
}

/// Two-arm boundary constructor return type for [`SettlementReference::try_new`].
pub type SettlementReferenceTryNewReturn = Result<SettlementReference, ChainLedgerViewError>;

/// Two-arm elapsed-age return type for [`SettlementReference::age_seconds_at`].
pub type SettlementReferenceAgeReturn = Result<u64, ChainLedgerViewError>;

/// Monotonically ordered consensus snapshot reference binding chain, height, finality tier, timestamp, and non-zero header roots (`LC-04`, `LC-06`, `LC04`).
///
/// # Examples
///
/// ```
/// // Covers: LC-04, LC04, BRANCH-SETTLEMENT-REFERENCE-VALID-AND-INFALLIBLE, BRANCH-SETTLEMENT-REFERENCE-AGE-AND-TIER-CHECKS
/// // Contract: SettlementReference::from_validated constructs a monotonic reference with zero runtime checks, computes checked elapsed age, checks Hard destruction finality, and narrows by chain.
/// // Arrange: non-zero Chain_PQ SettlementHeaderRoots at Hard tier and timestamp 1_700_000_000.
/// // Act: construct SettlementReference via from_validated, check satisfies_minimum_tier(Soft), has_reached_hard_destruction_tier(), age_seconds_at(1_700_000_045), caip2_chain_id(), and into_chain_narrowing().
/// // Assert: satisfies Soft and Hard, age equals 45, CAIP-2 ID equals "chainpq:9001", and narrowing round-trips ChainPqSettlementReference.
/// use std::num::NonZeroU64;
/// use chain_port::ledger_views::{
///     ChainLedgerViewError, ChainPqMultiRootHeaderParams, SettlementHeaderRoots,
///     SettlementHeaderRootsConstructorParams, SettlementReference,
///     SettlementReferenceChainNarrowing, ValidatedSettlementReferenceParams,
/// };
/// use protocol_products::deployment_identity::SettlementTierIdentifier;
///
/// // Arrange
/// let roots = SettlementHeaderRoots::try_new(
///     SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
///         ChainPqMultiRootHeaderParams {
///             block_hash: [0x11_u8; 64],
///             state_root_64b: [0x22_u8; 64],
///             ancestry_mmr_root_64b: [0x33_u8; 64],
///             receipts_root_64b: [0x44_u8; 64],
///             tx_envelope_root_64b: [0x55_u8; 64],
///             witness_root_64b: [0x66_u8; 64],
///             validators_hash_64b: [0x77_u8; 64],
///             next_validators_hash_64b: [0x88_u8; 64],
///         },
///     )),
/// )?;
/// let chain_id = NonZeroU64::new(9_001).ok_or(ChainLedgerViewError::ZeroChainIdNumber)?;
/// let ts = NonZeroU64::new(1_700_000_000).ok_or(ChainLedgerViewError::ZeroTimestamp)?;
///
/// // Act
/// let reference = SettlementReference::from_validated(ValidatedSettlementReferenceParams {
///     chain_id_number: chain_id,
///     block_height: 512,
///     settlement_tier: SettlementTierIdentifier::Hard,
///     block_timestamp_unix_seconds: ts,
///     header_roots: roots,
/// });
/// let age = reference.age_seconds_at(1_700_000_045)?;
/// let caip2 = reference.caip2_chain_id().map_err(ChainLedgerViewError::IntentAndVoucherForms)?;
///
/// // Assert
/// assert!(reference.satisfies_minimum_tier(SettlementTierIdentifier::Soft));
/// assert!(reference.has_reached_hard_destruction_tier());
/// assert_eq!(age, 45);
/// assert_eq!(caip2.as_caip2_text(), "chainpq:9001");
/// match reference.into_chain_narrowing() {
///     SettlementReferenceChainNarrowing::ChainPq(narrowed) => {
///         assert_eq!(narrowed.into_settlement_reference(), reference);
///     }
///     SettlementReferenceChainNarrowing::Base(_) => {
///         return Err(ChainLedgerViewError::ZeroChainIdNumber);
///     }
/// }
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettlementReference {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) chain_id_number: u64,
    pub(super) block_height: u64,
    pub(super) settlement_tier: SettlementTierIdentifier,
    pub(super) block_timestamp_unix_seconds: u64,
    pub(super) header_roots: SettlementHeaderRoots,
}

/// Validated [`SettlementReference`] narrowed to [`ChainIdentifier::Base`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseSettlementReference {
    pub(super) inner: SettlementReference,
}

/// Validated [`SettlementReference`] narrowed to [`ChainIdentifier::ChainPq`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqSettlementReference {
    pub(super) inner: SettlementReference,
}

/// Closed consuming chain-narrowing sum returned by [`SettlementReference::into_chain_narrowing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettlementReferenceChainNarrowing {
    /// Narrowed `Base` EVM settlement reference.
    Base(BaseSettlementReference),
    /// Narrowed `Chain_PQ` post-quantum settlement reference.
    ChainPq(ChainPqSettlementReference),
}

/// Constructor parameters for [`ReferenceTierInspectionView::try_new`] (`LC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReferenceTierInspectionViewConstructorParams {
    /// Whether the inspected deployment is priced (`true` requires `Soft` or higher).
    pub is_priced: bool,
    /// Deployment-declared minimum settlement tier.
    pub declared_minimum_tier: SettlementTierIdentifier,
    /// Optional stricter local client tier floor (`>= declared_minimum_tier` when `Some`).
    pub stricter_local_tier_floor: Option<SettlementTierIdentifier>,
    /// Read snapshot reference satisfying the effective read tier.
    pub read_reference: SettlementReference,
    /// Optional `Hard`-or-higher reference governing irreversible credential zeroization.
    pub hard_destruction_reference: Option<SettlementReference>,
    /// Attempt freshness window `tau_soft` in seconds (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`).
    pub tau_soft_seconds: u32,
    /// Monotonic Unix timestamp in seconds when the reference was inspected.
    pub observed_at_unix_seconds: u64,
}

/// Two-arm boundary constructor return type for [`ReferenceTierInspectionView::try_new`].
pub type ReferenceTierInspectionViewTryNewReturn =
    Result<ReferenceTierInspectionView, ChainLedgerViewError>;

/// Validated settlement-tier inspection view pairing pricing floor, effective read tier, `Hard` destruction reference, and `tau_soft` freshness (`LC-04`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ReferenceTierInspectionView {
    pub(super) is_priced: bool,
    pub(super) declared_minimum_tier: SettlementTierIdentifier,
    pub(super) stricter_local_tier_floor: Option<SettlementTierIdentifier>,
    pub(super) effective_read_tier: SettlementTierIdentifier,
    pub(super) read_reference: SettlementReference,
    pub(super) hard_destruction_reference: Option<SettlementReference>,
    pub(super) tau_soft_seconds: u32,
    pub(super) observed_at_unix_seconds: u64,
    pub(super) reference_age_seconds: u64,
    pub(super) is_within_tau_soft: bool,
}

/// Constructor parameters for [`AttemptContext::try_new`] (`LC-02`, `LC-04`, `LC-06`, `LC-11`–`LC-13`, `BS29`, `BS36`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AttemptContextConstructorParams {
    /// Target asset Merkle root.
    pub asset_root: MerkleRoot,
    /// Target registry deployment identifier.
    pub deployment_id: DeploymentId,
    /// Target single-asset entitlement contract principal.
    pub entitlement_contract: PrincipalId,
    /// Target bearer entitlement identifier.
    pub entitlement_id: EntitlementId,
    /// Presenting holder account principal.
    pub holder_principal: PrincipalId,
    /// Presenting device handshake key commitment.
    pub bound_handshake_key: HandshakeKeyCommitment,
    /// Presenting credential interval index.
    pub credential_interval: IntervalIndex,
    /// Consensus snapshot reference governing this authorization attempt.
    pub settlement_reference: SettlementReference,
}

/// Two-arm boundary constructor return type for [`AttemptContext::try_new`].
pub type AttemptContextTryNewReturn = Result<AttemptContext, ChainLedgerViewError>;

/// Validated per-attempt authorization context preserving full identity, handshake-key, interval, and settlement-reference bindings (`LC-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AttemptContext {
    pub(super) asset_root: MerkleRoot,
    pub(super) deployment_id: DeploymentId,
    pub(super) entitlement_contract: PrincipalId,
    pub(super) entitlement_id: EntitlementId,
    pub(super) holder_principal: PrincipalId,
    pub(super) bound_handshake_key: HandshakeKeyCommitment,
    pub(super) credential_interval: IntervalIndex,
    pub(super) settlement_reference: SettlementReference,
}
