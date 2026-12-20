//! Public `2`-of-`3` quorum decision-table refusal payloads, validated quorum proof values, infallible [`ValidChainQuorumRefusal`], and [`ChainQuorumRefusal`] for [`super`].

use std::num::NonZeroU8;

use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::ChainOperation;
use crate::ledger_views::{ChainIdentifier, SettlementReference};

use super::interface::ChainErrorInvariantViolation;

/// Closed cryptographic proof target carried by [`ChainQuorumRefusalDetail::InvalidProofAgainstHeader`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainQuorumProofTarget {
    /// `Chain_PQ` `CT-JMT-512` state proof verified against `state_root`.
    CtJmtStateRoot {
        /// Committed `CtMerkle512_4kV1` state root.
        state_root: MerkleRoot,
        /// Byte length of the rejected proof packet.
        proof_byte_length: usize,
    },
    /// `Chain_PQ` `receipts_root_64B` event-log proof verified against `receipts_root`.
    ReceiptsEventLog {
        /// Committed `CtMerkle512_4kV1` receipts root.
        receipts_root: MerkleRoot,
        /// Byte length of the rejected proof packet.
        proof_byte_length: usize,
    },
}

/// Closed `2`-of-`3` read-quorum refusal payload matching [`super::ChainQuorumFailureKind`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ChainQuorumRefusalDetail {
    /// Fewer than `2` agreeing endpoints or fewer than `3` configured endpoints (`XA-06`).
    InsufficientReachableAgreement {
        /// Total configured independent RPC endpoints (`>= 1`).
        configured_endpoint_count: u8,
        /// Endpoints reachable during the query (`<= configured_endpoint_count`).
        reachable_endpoint_count: u8,
        /// Largest agreeing subset count (`<= reachable_endpoint_count`).
        highest_agreement_count: u8,
    },
    /// Same settlement reference produced irreconcilable state across endpoints (`XA-06`).
    DivergentStateAtReference {
        /// Disputed settlement reference.
        reference: SettlementReference,
        /// Nonzero agreeing endpoint count (`>= 1`).
        agreeing_endpoint_count: u8,
        /// Nonzero dissenting endpoint count (`>= 1`).
        dissenting_endpoint_count: u8,
    },
    /// `Chain_PQ` cryptographic state or receipt proof failed header verification (`XA-06`).
    InvalidProofAgainstHeader {
        /// `Chain_PQ` settlement reference whose committed root rejected the proof.
        reference: SettlementReference,
        /// `CtMerkle512_4kV1` proof target that failed verification.
        proof_target: ChainQuorumProofTarget,
    },
    /// Observed reference age strictly exceeded the configured `tau_soft` freshness ceiling (`XA-06`).
    StaleBeyondTauSoft {
        /// Stale settlement reference.
        reference: SettlementReference,
        /// Observed reference age in seconds (`> u64::from(tau_soft_seconds)`).
        observed_age_seconds: u64,
        /// Configured `tau_soft` freshness window in seconds (`1..=86_400`).
        tau_soft_seconds: u32,
    },
    /// Previously observed reference was superseded by a chain reorganization (`XA-06`).
    ReferenceSupersededByReorg {
        /// Superseded settlement reference.
        superseded_reference: SettlementReference,
        /// Optional distinct same-chain replacement reference (boxed to bound variant stack delta).
        replacement_reference: Option<Box<SettlementReference>>,
    },
    /// Observed reference finality tier fell below `required_minimum_tier` (`XA-06`).
    InsufficientSettlementTier {
        /// Observed settlement reference whose tier fell short.
        reference: SettlementReference,
        /// Required minimum settlement finality tier.
        required_minimum_tier: SettlementTierIdentifier,
    },
}

/// Boundary constructor parameters for [`VerifiedInsufficientQuorumAgreement::try_new`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedInsufficientQuorumAgreementConstructorParams {
    /// Total configured independent endpoints (`>= 1`).
    pub configured_endpoint_count: u8,
    /// Reachable endpoints (`<= configured_endpoint_count`).
    pub reachable_endpoint_count: u8,
    /// Largest agreeing subset (`<= reachable_endpoint_count`, violating `>= 3` configured and `>= 2` agreeing).
    pub highest_agreement_count: u8,
}

/// Two-arm boundary constructor return type for [`VerifiedInsufficientQuorumAgreement::try_new`].
pub type VerifiedInsufficientQuorumAgreementTryNewReturn =
    Result<VerifiedInsufficientQuorumAgreement, ChainErrorInvariantViolation>;

/// Infallible parameters constructing a zero-reachable [`VerifiedInsufficientQuorumAgreement`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ZeroReachableQuorumParams {
    /// Nonzero configured endpoint count mapped with zero reachable and agreeing endpoints.
    pub configured_endpoint_count: NonZeroU8,
}

/// Validated proof that configured/reachable/agreeing endpoint counts fail `2`-of-`3` quorum (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedInsufficientQuorumAgreement {
    pub(super) configured_endpoint_count: u8,
    pub(super) reachable_endpoint_count: u8,
    pub(super) highest_agreement_count: u8,
}

/// Boundary constructor parameters for [`VerifiedChainPqProofTarget::try_new`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedChainPqProofTargetConstructorParams {
    /// `Chain_PQ` settlement reference (`requires_ct_jmt_and_receipt_proofs() == true`).
    pub reference: SettlementReference,
    /// `CtMerkle512_4kV1` state or receipts proof target.
    pub proof_target: ChainQuorumProofTarget,
}

/// Two-arm boundary constructor return type for [`VerifiedChainPqProofTarget::try_new`].
pub type VerifiedChainPqProofTargetTryNewReturn =
    Result<VerifiedChainPqProofTarget, ChainErrorInvariantViolation>;

/// Validated proof pairing a `Chain_PQ` [`SettlementReference`] with a `CtMerkle512_4kV1` [`ChainQuorumProofTarget`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedChainPqProofTarget {
    pub(super) reference: SettlementReference,
    pub(super) proof_target: ChainQuorumProofTarget,
}

/// Boundary constructor parameters for [`VerifiedStaleQuorumReference::try_new`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedStaleQuorumReferenceConstructorParams {
    /// Stale settlement reference.
    pub reference: SettlementReference,
    /// Observed reference age in seconds (`> u64::from(tau_soft_seconds)`).
    pub observed_age_seconds: u64,
    /// Configured `tau_soft` window in seconds (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`).
    pub tau_soft_seconds: u32,
}

/// Two-arm boundary constructor return type for [`VerifiedStaleQuorumReference::try_new`].
pub type VerifiedStaleQuorumReferenceTryNewReturn =
    Result<VerifiedStaleQuorumReference, ChainErrorInvariantViolation>;

/// Validated proof that `reference` strictly exceeded a bounded `tau_soft` freshness window (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedStaleQuorumReference {
    pub(super) reference: SettlementReference,
    pub(super) observed_age_seconds: u64,
    pub(super) tau_soft_seconds: u32,
}

/// Boundary constructor parameters for [`VerifiedReorgReplacement::try_new`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedReorgReplacementConstructorParams {
    /// Superseded settlement reference.
    pub superseded_reference: SettlementReference,
    /// Distinct same-chain replacement settlement reference.
    pub replacement_reference: SettlementReference,
}

/// Two-arm boundary constructor return type for [`VerifiedReorgReplacement::try_new`].
pub type VerifiedReorgReplacementTryNewReturn =
    Result<VerifiedReorgReplacement, ChainErrorInvariantViolation>;

/// Validated proof pairing a superseded [`SettlementReference`] with a distinct same-chain replacement (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedReorgReplacement {
    pub(super) superseded_reference: SettlementReference,
    pub(super) replacement_reference: Box<SettlementReference>,
}

/// Closed compile-time-valid reorganization evidence for [`ValidChainQuorumRefusal::SupersededByReorg`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ValidQuorumReorg {
    /// Superseded reference with no replacement reference yet observed.
    Unreplaced {
        /// Superseded settlement reference.
        superseded_reference: SettlementReference,
    },
    /// Superseded reference paired with a verified distinct same-chain replacement.
    Replaced(VerifiedReorgReplacement),
}

/// Boundary constructor parameters for [`VerifiedInsufficientSettlementTier::try_new`] (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedInsufficientSettlementTierConstructorParams {
    /// Observed settlement reference whose tier does not satisfy `required_minimum_tier`.
    pub reference: SettlementReference,
    /// Required minimum settlement finality tier.
    pub required_minimum_tier: SettlementTierIdentifier,
}

/// Two-arm boundary constructor return type for [`VerifiedInsufficientSettlementTier::try_new`].
pub type VerifiedInsufficientSettlementTierTryNewReturn =
    Result<VerifiedInsufficientSettlementTier, ChainErrorInvariantViolation>;

/// Validated proof that `reference` falls strictly below `required_minimum_tier` (`XA-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedInsufficientSettlementTier {
    pub(super) reference: SettlementReference,
    pub(super) required_minimum_tier: SettlementTierIdentifier,
}

/// Closed compile-time-valid sum reaching every valid [`ChainQuorumRefusal`] state without runtime checks (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ValidChainQuorumRefusal {
    /// Validated insufficient `2`-of-`3` endpoint agreement.
    InsufficientAgreement {
        /// Target chain member.
        chain_identifier: ChainIdentifier,
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Validated failing endpoint counts.
        counts: VerifiedInsufficientQuorumAgreement,
    },
    /// Validated same-reference state divergence across nonzero agreeing and dissenting subsets.
    DivergentState {
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Disputed settlement reference (fixes `chain_identifier`).
        reference: SettlementReference,
        /// Nonzero agreeing endpoint count.
        agreeing_endpoint_count: NonZeroU8,
        /// Nonzero dissenting endpoint count.
        dissenting_endpoint_count: NonZeroU8,
    },
    /// Validated `Chain_PQ` `CtMerkle512_4kV1` proof-verification failure.
    InvalidProof {
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Validated `Chain_PQ` proof target (fixes `chain_identifier` to `ChainPq`).
        target: VerifiedChainPqProofTarget,
    },
    /// Validated `> tau_soft` staleness refusal.
    StaleReference {
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Validated stale reference and freshness bounds.
        staleness: VerifiedStaleQuorumReference,
    },
    /// Validated chain-reorganization refusal.
    SupersededByReorg {
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Validated unreplaced or replaced reorganization evidence.
        reorg: ValidQuorumReorg,
    },
    /// Validated settlement-tier deficit refusal.
    InsufficientTier {
        /// Target `IChainPort` operation.
        operation: ChainOperation,
        /// Validated settlement-tier deficit.
        deficit: VerifiedInsufficientSettlementTier,
    },
}

/// Pre-validated parameters consumed by infallible [`ChainQuorumRefusal::from_valid`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidChainQuorumRefusalParams {
    /// Compile-time-valid quorum refusal arm.
    pub refusal: ValidChainQuorumRefusal,
}

/// Boundary constructor parameters for [`ChainQuorumRefusal::try_new`] (`XA-06`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainQuorumRefusalConstructorParams {
    /// Target chain member (`Base` or `ChainPq`).
    pub chain_identifier: ChainIdentifier,
    /// Target `IChainPort` operation.
    pub operation: ChainOperation,
    /// Candidate `2`-of-`3` quorum refusal payload.
    pub detail: ChainQuorumRefusalDetail,
}

/// Two-arm boundary constructor return type for [`ChainQuorumRefusal::try_new`].
pub type ChainQuorumRefusalTryNewReturn = Result<ChainQuorumRefusal, ChainErrorInvariantViolation>;

/// Validated `2`-of-`3` quorum decision-table refusal binding chain, operation, and invariant-checked failure detail (`XA-04`, `XA-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04, XA-06, BRANCH-QUORUM-REFUSAL-TRY-NEW-AND-FROM-VALID, BRANCH-QUORUM-REFUSAL-INVARIANT-VIOLATION
/// // Contract: ChainQuorumRefusal::from_valid constructs an insufficient-agreement refusal infallibly, while try_new refuses an already-satisfied 2-of-3 quorum.
/// // Arrange: ZeroReachableQuorumParams for 3 endpoints and a satisfied 2-of-3 InsufficientReachableAgreement payload.
/// // Act: build a valid refusal via from_valid and attempt try_new on the satisfied 2-of-3 counts.
/// // Assert: from_valid maps to RefreshHealthyQuorumEndpoints, while try_new fails with QuorumEndpointCountsInconsistent.
/// use std::num::NonZeroU8;
/// use chain_port::declaration::ChainOperation;
/// use chain_port::error::{
///     ChainErrorInvariantViolation, ChainQuorumFailureKind, ChainQuorumRefusal,
///     ChainQuorumRefusalConstructorParams, ChainQuorumRefusalDetail, ChainSafeRecoveryAction,
///     ValidChainQuorumRefusal, ValidChainQuorumRefusalParams,
///     VerifiedInsufficientQuorumAgreement, ZeroReachableQuorumParams,
/// };
/// use chain_port::ledger_views::ChainIdentifier;
///
/// // Arrange
/// let three = NonZeroU8::new(3_u8).ok_or(ChainErrorInvariantViolation::QuorumEndpointCountsInconsistent)?;
/// let counts = VerifiedInsufficientQuorumAgreement::from_valid(ZeroReachableQuorumParams {
///     configured_endpoint_count: three,
/// });
///
/// // Act
/// let refusal = ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
///     refusal: ValidChainQuorumRefusal::InsufficientAgreement {
///         chain_identifier: ChainIdentifier::Base,
///         operation: ChainOperation::CurrentSettlementReference,
///         counts,
///     },
/// });
/// let satisfied_attempt = ChainQuorumRefusal::try_new(ChainQuorumRefusalConstructorParams {
///     chain_identifier: ChainIdentifier::Base,
///     operation: ChainOperation::CurrentSettlementReference,
///     detail: ChainQuorumRefusalDetail::InsufficientReachableAgreement {
///         configured_endpoint_count: 3,
///         reachable_endpoint_count: 2,
///         highest_agreement_count: 2,
///     },
/// });
///
/// // Assert
/// assert_eq!(refusal.failure_kind(), ChainQuorumFailureKind::InsufficientReachableAgreement);
/// assert_eq!(refusal.recovery_action(), ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints);
/// assert_eq!(
///     satisfied_attempt,
///     Err(ChainErrorInvariantViolation::QuorumEndpointCountsInconsistent)
/// );
/// # Ok::<(), ChainErrorInvariantViolation>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChainQuorumRefusal {
    pub(super) chain_identifier: ChainIdentifier,
    pub(super) operation: ChainOperation,
    pub(super) detail: Box<ChainQuorumRefusalDetail>,
}
