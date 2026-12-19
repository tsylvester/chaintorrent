//! Zero-gas zero-session-lock paginated `BS36` authorization batch requests, freshness windows, outcome witnesses, per-attempt evaluations, and batch response pages for [`super`].

use std::num::NonZeroU64;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, IntervalIndex, SettlementTierIdentifier,
};

use super::interface::AuthorizationDenialReason;
use super::interface_error::ChainLedgerViewError;
use super::interface_proofs_and_resources::CtJmtStateProofPacket;
use super::interface_references_and_auth::{AttemptContext, SettlementReference};

/// Constructor parameters for [`AuthorizationEvaluationBatchRequest::try_new`] (`LC-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthorizationEvaluationBatchRequestConstructorParams {
    /// Common consensus snapshot shared by every `AttemptContext` in `contexts`.
    pub settlement_reference: SettlementReference,
    /// Zero-based batch pagination offset.
    pub page_offset: u32,
    /// Per-page evaluation ceiling (`1..=256`).
    pub max_page_items: u16,
    /// Non-empty per-attempt contexts (`1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS`).
    pub contexts: Vec<AttemptContext>,
}

/// Two-arm boundary constructor return type for [`AuthorizationEvaluationBatchRequest::try_new`].
pub type AuthorizationEvaluationBatchRequestTryNewReturn =
    Result<AuthorizationEvaluationBatchRequest, ChainLedgerViewError>;

/// Zero-gas zero-session-lock paginated `BS36` authorization evaluation request (`LC-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthorizationEvaluationBatchRequest {
    pub(super) settlement_reference: SettlementReference,
    pub(super) page_offset: u32,
    pub(super) max_page_items: u16,
    pub(super) contexts: Vec<AttemptContext>,
}

/// Constructor parameters for [`DeclaredFreshnessWindowSeconds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclaredFreshnessWindowSecondsConstructorParams {
    /// Candidate freshness window in seconds (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`).
    pub seconds: u32,
}

/// Two-arm boundary constructor return type for [`DeclaredFreshnessWindowSeconds::try_new`].
pub type DeclaredFreshnessWindowSecondsTryNewReturn =
    Result<DeclaredFreshnessWindowSeconds, ChainLedgerViewError>;

/// Validated attempt freshness window in `1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS` (`LC-04`, `BS36`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclaredFreshnessWindowSeconds {
    pub(super) seconds: u32,
}

/// Constructor parameters for [`VerifiedAuthorizedAttemptOutcome::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedAuthorizedAttemptOutcomeConstructorParams {
    /// Complete per-attempt context being authorized.
    pub attempt_context: AttemptContext,
    /// Optional non-zero license expiry timestamp (`>= block_timestamp_unix_seconds` when `Some`).
    pub valid_until_unix_seconds: Option<u64>,
    /// Active entitlement interval (`== attempt_context.credential_interval()`).
    pub active_interval: IntervalIndex,
    /// Non-zero recorded `E_n` envelope digest for `active_interval` (`LC-11`).
    pub recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Two-arm boundary constructor return type for [`VerifiedAuthorizedAttemptOutcome::try_new`].
pub type VerifiedAuthorizedAttemptOutcomeTryNewReturn =
    Result<VerifiedAuthorizedAttemptOutcome, ChainLedgerViewError>;

/// Validated `Authorized` outcome witness binding `AttemptContext`, unexpired optional window, matching interval, and non-zero envelope digest.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedAuthorizedAttemptOutcome {
    pub(super) attempt_context: AttemptContext,
    pub(super) valid_until_unix_seconds: Option<u64>,
    pub(super) active_interval: IntervalIndex,
    pub(super) recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
}

/// Constructor parameters for [`VerifiedPendingSettlementAttempt::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedPendingSettlementAttemptConstructorParams {
    /// Complete per-attempt context awaiting higher finality.
    pub attempt_context: AttemptContext,
    /// Optional non-zero license expiry timestamp.
    pub valid_until_unix_seconds: Option<u64>,
    /// Deployment-required minimum settlement tier not yet satisfied by `attempt_context.settlement_reference()`.
    pub required_minimum_tier: SettlementTierIdentifier,
}

/// Two-arm boundary constructor return type for [`VerifiedPendingSettlementAttempt::try_new`].
pub type VerifiedPendingSettlementAttemptTryNewReturn =
    Result<VerifiedPendingSettlementAttempt, ChainLedgerViewError>;

/// Validated `PendingSettlement` outcome witness proving `attempt_context.settlement_reference()` has not yet reached `required_minimum_tier` (`LC-04`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedPendingSettlementAttempt {
    pub(super) attempt_context: AttemptContext,
    pub(super) valid_until_unix_seconds: Option<u64>,
    pub(super) required_minimum_tier: SettlementTierIdentifier,
}

/// Typed `Denied` outcome parameters requiring zero runtime checks in [`AuthorizationItemEvaluation::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeniedAuthorizationAttemptParams {
    /// Complete per-attempt context that was denied.
    pub attempt_context: AttemptContext,
    /// Optional non-zero license expiry timestamp.
    pub valid_until_unix_seconds: Option<NonZeroU64>,
    /// Closed `BS36` authorization denial reason.
    pub reason: AuthorizationDenialReason,
    /// Optional observed active interval on the ledger when known.
    pub active_interval: Option<IntervalIndex>,
}

/// Closed validated outcome sum consumed by infallible [`AuthorizationItemEvaluation::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ValidatedAuthorizationOutcome {
    /// Verified `Authorized` attempt outcome.
    Authorized(VerifiedAuthorizedAttemptOutcome),
    /// Verified `PendingSettlement` attempt outcome.
    PendingSettlement(VerifiedPendingSettlementAttempt),
    /// Typed `Denied` attempt outcome.
    Denied(DeniedAuthorizationAttemptParams),
}

/// Closed three-state `BS36` evaluation outcome carried on [`AuthorizationItemEvaluation`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AuthorizationEvaluationOutcome {
    /// Attempt authorized for decryption at `active_interval` with non-zero `recorded_envelope_digest`.
    Authorized {
        /// Active interval matching `attempt_context.credential_interval()`.
        active_interval: IntervalIndex,
        /// Non-zero `64`-byte recorded `E_n` envelope digest (`LC-11`).
        recorded_envelope_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// Attempt deferred until settlement reference reaches `required_minimum_tier` (`LC-04`).
    PendingSettlement {
        /// Minimum settlement tier required before decryption is authorized.
        required_minimum_tier: SettlementTierIdentifier,
    },
    /// Attempt denied with closed `reason` (`BS36`).
    Denied {
        /// Closed denial reason.
        reason: AuthorizationDenialReason,
        /// Optional current active interval observed on-chain.
        active_interval: Option<IntervalIndex>,
    },
}

/// Boundary constructor parameters for [`AuthorizationItemEvaluation::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthorizationItemEvaluationConstructorParams {
    /// Complete evaluated per-attempt context (`LC-06`).
    pub attempt_context: AttemptContext,
    /// Declared `tau_soft` freshness window in seconds (`1..=MAX_ATTEMPT_FRESHNESS_WINDOW_SECONDS`).
    pub declared_tau_soft_seconds: u32,
    /// Optional non-zero license expiry timestamp (`>= block_timestamp_unix_seconds` on `Authorized`).
    pub valid_until_unix_seconds: Option<u64>,
    /// Closed three-state `BS36` authorization evaluation outcome.
    pub outcome: AuthorizationEvaluationOutcome,
}

/// Validated parameters consumed by infallible [`AuthorizationItemEvaluation::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedAuthorizationItemEvaluationParams {
    /// Validated `tau_soft` freshness window.
    pub declared_tau_soft_seconds: DeclaredFreshnessWindowSeconds,
    /// Validated three-state authorization outcome carrying its `AttemptContext`.
    pub outcome: ValidatedAuthorizationOutcome,
}

/// Two-arm boundary constructor return type for [`AuthorizationItemEvaluation::try_new`].
pub type AuthorizationItemEvaluationTryNewReturn =
    Result<AuthorizationItemEvaluation, ChainLedgerViewError>;

/// Single per-attempt `BS36` authorization evaluation preserving full [`AttemptContext`] fidelity (`LC-02`, `LC-04`, `LC-06`, `LC-11`–`LC-13`, `BS36`).
///
/// # Examples
///
/// ```
/// // Covers: LC-02, LC-04, LC-06, LC-11, LC-12, LC-13, BS36, BRANCH-ATTEMPT-CONTEXT-VALID, BRANCH-AUTH-ITEM-VALID-AND-INFALLIBLE
/// // Contract: AuthorizationItemEvaluation::from_validated preserves the full AttemptContext and authorizes decryption solely on Authorized outcomes with non-zero envelope digests.
/// // Arrange: Chain_PQ AttemptContext with MlDsa87 HandshakeKeyCommitment and VerifiedAuthorizedAttemptOutcome at interval 0.
/// // Act: construct AuthorizationItemEvaluation via from_validated and inspect decision().authorizes_decryption_attempt().
/// // Assert: decision is Authorized, authorizes_decryption_attempt() is true, and attempt_context matches.
/// use chain_port::ledger_views::{
///     AttemptContext, AttemptContextConstructorParams, AuthorizationDecision,
///     AuthorizationItemEvaluation, ChainIdentifier, ChainLedgerViewError,
///     ChainPqMultiRootHeaderParams, DeclaredFreshnessWindowSeconds,
///     DeclaredFreshnessWindowSecondsConstructorParams, SettlementHeaderRoots,
///     SettlementHeaderRootsConstructorParams, SettlementReference,
///     SettlementReferenceConstructorParams, ValidatedAuthorizationItemEvaluationParams,
///     ValidatedAuthorizationOutcome, VerifiedAuthorizedAttemptOutcome,
///     VerifiedAuthorizedAttemptOutcomeConstructorParams,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentId, DeploymentIdConstructorParams, DeploymentIdFormDescriptor, DeploymentIdView,
///     EntitlementId, EntitlementIdConstructorParams, EntitlementIdFormDescriptor,
///     EntitlementIdView, IntervalIndex, IntervalIndexConstructorParams,
///     IntervalIndexFormDescriptor, IntervalIndexView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64EntitlementView,
///     ProtocolBytes64PrincipalView, SettlementTierIdentifier,
/// };
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParams,
///     HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentView, SignatureSchemeId,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
/// };
///
/// // Arrange
/// let roots = SettlementHeaderRoots::try_new(
///     SettlementHeaderRootsConstructorParams::ChainPqMultiRoot(Box::new(
///         ChainPqMultiRootHeaderParams {
///             block_hash: [0x11_u8; 64],
///             state_root_64b: [0x12_u8; 64],
///             ancestry_mmr_root_64b: [0x13_u8; 64],
///             receipts_root_64b: [0x14_u8; 64],
///             tx_envelope_root_64b: [0x15_u8; 64],
///             witness_root_64b: [0x16_u8; 64],
///             validators_hash_64b: [0x17_u8; 64],
///             next_validators_hash_64b: [0x18_u8; 64],
///         },
///     )),
/// )?;
/// let reference = SettlementReference::try_new(SettlementReferenceConstructorParams {
///     chain_identifier: ChainIdentifier::ChainPq,
///     chain_id_number: 9_001,
///     block_height: 100,
///     settlement_tier: SettlementTierIdentifier::Soft,
///     block_timestamp_unix_seconds: 1_700_000_000,
///     header_roots: roots,
/// })?;
/// let asset_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x21_u8; 64],
/// }).map_err(ChainLedgerViewError::MerkleCommitment)?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView { bytes: [0x22_u8; 64] },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let mk_principal = |b: u8| PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: [b; 64] }),
/// }).map_err(ChainLedgerViewError::DeploymentIdentity);
/// let entitlement_id = EntitlementId::try_new(EntitlementIdConstructorParams {
///     form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
///     view: EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
///         bytes: [0x25_u8; 64],
///     }),
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let handshake_key = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
///     form_descriptor: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///     view: HandshakeKeyCommitmentView {
///         scheme_id: SignatureSchemeId::MlDsa87,
///         commitment: [0x26_u8; 64],
///     },
/// }).map_err(ChainLedgerViewError::KeyCommitment)?;
/// let interval = IntervalIndex::try_new(IntervalIndexConstructorParams {
///     form_descriptor: IntervalIndexFormDescriptor::GenesisZero,
///     view: IntervalIndexView { interval: 0 },
/// }).map_err(ChainLedgerViewError::DeploymentIdentity)?;
/// let ctx = AttemptContext::try_new(AttemptContextConstructorParams {
///     asset_root,
///     deployment_id,
///     entitlement_contract: mk_principal(0x23)?,
///     entitlement_id,
///     holder_principal: mk_principal(0x24)?,
///     bound_handshake_key: handshake_key,
///     credential_interval: interval.clone(),
///     settlement_reference: reference,
/// })?;
/// let tau = DeclaredFreshnessWindowSeconds::try_new(
///     DeclaredFreshnessWindowSecondsConstructorParams { seconds: 300 },
/// )?;
/// let verified = VerifiedAuthorizedAttemptOutcome::try_new(
///     VerifiedAuthorizedAttemptOutcomeConstructorParams {
///         attempt_context: ctx.clone(),
///         valid_until_unix_seconds: Some(1_700_000_600),
///         active_interval: interval,
///         recorded_envelope_digest: [0x99_u8; 64],
///     },
/// )?;
///
/// // Act
/// let eval = AuthorizationItemEvaluation::from_validated(
///     ValidatedAuthorizationItemEvaluationParams {
///         declared_tau_soft_seconds: tau,
///         outcome: ValidatedAuthorizationOutcome::Authorized(verified),
///     },
/// );
///
/// // Assert
/// assert_eq!(eval.decision(), AuthorizationDecision::Authorized);
/// assert!(eval.decision().authorizes_decryption_attempt());
/// assert_eq!(eval.attempt_context(), &ctx);
/// # Ok::<(), ChainLedgerViewError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthorizationItemEvaluation {
    pub(super) attempt_context: AttemptContext,
    pub(super) declared_tau_soft_seconds: u32,
    pub(super) valid_until_unix_seconds: Option<u64>,
    pub(super) outcome: AuthorizationEvaluationOutcome,
}

/// Constructor parameters for [`AuthorizationBatchPageView::try_new`] (`LC-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthorizationBatchPageViewConstructorParams {
    /// Common consensus snapshot shared across all evaluated items and any `Chain_PQ` state proof.
    pub settlement_reference: SettlementReference,
    /// Zero-based starting page offset.
    pub page_offset: u32,
    /// Total requested items across the logical evaluation batch.
    pub total_requested_items: u32,
    /// Next zero-based page offset (`Some(page_offset + evaluations.len())` when `< total_requested_items`, `None` at end).
    pub next_page_offset: Option<u32>,
    /// Non-empty per-item evaluations (`1..=MAX_AUTHORIZATION_BATCH_PAGE_ITEMS`).
    pub evaluations: Vec<AuthorizationItemEvaluation>,
    /// Optional `< 4 KiB` `Chain_PQ` `CT-JMT-512` state proof (`None` on `Base`).
    pub state_proof: Option<CtJmtStateProofPacket>,
}

/// Two-arm boundary constructor return type for [`AuthorizationBatchPageView::try_new`].
pub type AuthorizationBatchPageViewTryNewReturn =
    Result<AuthorizationBatchPageView, ChainLedgerViewError>;

/// Validated zero-gas paginated `BS36` authorization evaluation response page (`LC-06`, `BS36`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AuthorizationBatchPageView {
    pub(super) settlement_reference: SettlementReference,
    pub(super) page_offset: u32,
    pub(super) total_requested_items: u32,
    pub(super) next_page_offset: Option<u32>,
    pub(super) evaluations: Vec<AuthorizationItemEvaluation>,
    pub(super) state_proof: Option<CtJmtStateProofPacket>,
}
