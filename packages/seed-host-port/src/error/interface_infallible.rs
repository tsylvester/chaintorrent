//! Closed-sum infallible constructor parameter types for [`super::SeedHostCustodyChallengeFailureDetail`], [`super::SeedHostHoldingConflictDetail`], and [`super::SeedHostError`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, SettlementOutcomeEnvelope, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};
use protocol_products::piece_geometry::PieceGeometryForm;

use crate::declaration::{
    SeedHostCapacityQuota, SeedHostHoldingKind, SeedHostIdentifier, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputSlot, SeedHostSingleUseTicket,
};

use super::interface::{SeedHostCustodyChallengeFailureDetail, SeedHostHoldingConflictDetail};
use super::interface_identifiers::{
    SeedHostBoundaryError, SeedHostChallengePacketShape, SeedHostCustodyChallengeFailureState,
    SeedHostExpectedLocatorShape, SeedHostHoldingConflictState, SeedHostPostOrInFlightDisposition,
    SeedHostPreEffectDisposition, SeedHostReplayDisposition, SeedHostSlotBoundary,
};

/// Infallible constructor parameters for [`SeedHostCustodyChallengeFailureDetail::new`] (`SW-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostCustodyChallengeFailureDetailParams {
    /// Challenged ciphertext or header-sidecar object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Canonical `64`-byte target Merkle root commitment under challenge.
    pub target_root: MerkleRoot,
    /// Optional closed custody-challenge packet shape inheriting `target_root.scheme_id()`.
    pub challenge_shape: Option<SeedHostChallengePacketShape>,
    /// Optional zero-based challenged leaf index.
    pub challenged_leaf_index: Option<u64>,
    /// Closed failure classification paired only with valid observed custody states.
    pub failure_state: SeedHostCustodyChallengeFailureState,
}

/// Closed sum pairing each [`SeedHostObjectRole`] with only its role-compatible metadata slot (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostHoldingRoleMetadata {
    /// Ciphertext holding carrying optional `PieceGeometryForm` and zero `ParameterSetDigest`.
    Ciphertext {
        /// Optional expected `PieceGeometryForm` for the ciphertext holding.
        expected_geometry_form: Option<PieceGeometryForm>,
    },
    /// Header-sidecar holding carrying optional `ParameterSetDigest` and zero `PieceGeometryForm`.
    Sidecar {
        /// Optional bound `ParameterSetDigest` for the sidecar holding.
        parameter_set_digest: Option<ParameterSetDigest>,
    },
}

/// Infallible constructor parameters for [`SeedHostHoldingConflictDetail::new`] (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostHoldingConflictDetailParams {
    /// Closed object-role and role-specific metadata pairing.
    pub role_metadata: SeedHostHoldingRoleMetadata,
    /// Canonical `64`-byte target Merkle root commitment.
    pub target_root: MerkleRoot,
    /// Optional bound `DeploymentId`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional expected swarm-locator shape inheriting `target_root.scheme_id()`.
    pub expected_locator_shape: Option<SeedHostExpectedLocatorShape>,
    /// Closed holding-conflict classification paired only with valid retention and custody states.
    pub conflict_state: SeedHostHoldingConflictState,
}

/// Closed sum pairing failure disposition with single-use ticket custody so post-effect and ambiguous in-flight dispositions never hold a ticket (`SW-03`).
#[derive(Debug)]
pub enum SeedHostDispositionCustody {
    /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`) admitting optional single-use ticket recovery.
    PreEffect {
        /// Narrowed pre-effect failure disposition.
        disposition: SeedHostPreEffectDisposition,
        /// Optional unconsumed public single-use stage ticket preserved by move.
        unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
    },
    /// Settled post-effect or ambiguous in-flight failure disposition carrying zero single-use ticket.
    PostOrInFlight {
        /// Narrowed post-effect or ambiguous in-flight failure disposition.
        disposition: SeedHostPostOrInFlightDisposition,
    },
}

/// Closed sum pairing [`super::SeedHostRefusalDetail::SupersededLeaseToken`] with its three admitted failure dispositions and pre-effect ticket custody (`SW-03`).
#[derive(Debug)]
pub enum SeedHostLeaseTokenFailurePhase {
    /// Pre-effect lease check or write failure preserving any unconsumed single-use stage ticket.
    PreEffect {
        /// Optional unconsumed public single-use stage ticket preserved by move.
        unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
    },
    /// Settled post-effect write rejection carrying zero single-use ticket.
    SettledPostEffect,
    /// Ambiguous in-flight lease renewal rejection carrying zero single-use ticket.
    AmbiguousInFlight,
}

/// Owned payload record for [`SeedHostRecoverableValueRefusal::KeyPayloadMismatch`] (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostKeyPayloadMismatch {
    /// Stage idempotency key whose input fingerprint was previously recorded.
    pub stage_key: StageIdempotencyKey,
    /// Originally recorded `64`-byte keyed input fingerprint.
    pub recorded_fingerprint: InputFingerprint,
    /// Conflicting `64`-byte keyed input fingerprint presented by the retry.
    pub presented_fingerprint: InputFingerprint,
}

/// Closed sum of `ValueRefusal`-only family-level refusal details admitting pre-effect single-use ticket recovery (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostRecoverableValueRefusal {
    /// Pre-invocation stage input product form descriptor was refused.
    InputReceiptForm {
        /// Typed stage input slot whose form descriptor was refused.
        slot: SeedHostInputSlot,
    },
    /// Holder-scoped least-authority capability bounds denied the requested stage operation or metadata.
    AuthorityScopeDenied {
        /// Requested stage operation denied by holder authority bounds.
        operation: SeedHostOperationKind,
        /// Optional target object role denied by holder authority bounds.
        object_role: Option<SeedHostObjectRole>,
        /// Optional holding retention class denied by holder authority bounds.
        holding_kind: Option<SeedHostHoldingKind>,
        /// Commitment scheme denied by holder authority bounds.
        scheme_id: CommitmentSchemeId,
    },
    /// Retry presented an input payload fingerprint disagreeing with the recorded stage fingerprint.
    KeyPayloadMismatch(Box<SeedHostKeyPayloadMismatch>),
    /// Requested custody admission exceeded the active byte-capacity ceiling.
    CapacityQuotaExceeded {
        /// Active byte-capacity ceiling that refused the additional bytes.
        quota: SeedHostCapacityQuota,
        /// Currently held non-evictable `Obligated` byte total.
        obligated_bytes: u64,
        /// Currently held `Voluntary` byte total.
        voluntary_bytes: u64,
        /// Requested additional bytes that exceeded `quota`.
        requested_additional_bytes: u64,
    },
}

/// Closed sum of pre-effect lease and resume refusal details admitting `ValueRefusal` or `PreEffectFailure` with optional single-use ticket recovery (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostPreEffectRefusal {
    /// Concurrent call collided with an unexpired in-flight lease under `stage_key`.
    LiveLeaseConflict {
        /// Stage idempotency key currently held under an active lease.
        stage_key: StageIdempotencyKey,
        /// Monotonic fencing token of the active lease holder.
        active_fencing_token: FencingToken,
    },
    /// Resume-by-key or reconciliation call found no in-flight or settled custody record for `stage_key`.
    ResumeCustodyNotFound {
        /// Unknown stage idempotency key lacking durable store custody.
        stage_key: StageIdempotencyKey,
    },
}

/// Closed sum of family-level refusal details admitted across all four [`super::SeedHostDisposition`] variants (`SW-03`, `SW-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostAnyDispositionRefusal {
    /// Post-invocation stage output product form descriptor was refused.
    OutputReceiptForm {
        /// Typed stage output slot whose form descriptor was refused.
        slot: SeedHostOutputSlot,
    },
    /// Upstream declaration, wrapper, or boundary-product validation or receipt decode failed.
    BoundaryValidation {
        /// Optional input or output slot where boundary validation failed.
        slot: Option<SeedHostSlotBoundary>,
        /// Unchanged upstream boundary-validation error.
        source: Box<SeedHostBoundaryError>,
    },
    /// Validated holding lifecycle or obligated-retention invariant conflict.
    HoldingStateConflict(Box<SeedHostHoldingConflictDetail>),
    /// Validated random verified-streaming Merkle custody challenge failure.
    CustodyChallengeFailed(Box<SeedHostCustodyChallengeFailureDetail>),
}

/// Closed sum pairing every [`super::SeedHostErrorCause`] arm with only its valid disposition, member attribution, and single-use ticket custody (`SW-03`, `SW-04`).
#[derive(Debug)]
pub enum SeedHostInfallibleCause {
    /// Uniquely owned concrete or adapter member error paired with required member attribution and phase-gated ticket custody.
    MemberSource {
        /// Attributed selectable seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Uniquely owned thread-safe member error carried unchanged without `Arc` or `Rc`.
        source: Box<dyn Error + Send + Sync + 'static>,
        /// Disposition and single-use ticket custody.
        custody: SeedHostDispositionCustody,
    },
    /// Unselected member identifier refusal (`ValueRefusal`, with `member_id` either `None` or matching `identifier`).
    UnselectedIdentifier {
        /// Unselected or unwired seed-host member identifier.
        identifier: SeedHostIdentifier,
        /// When `true`, sets `member_id` to `Some(identifier)`; when `false`, sets `member_id` to `None`.
        attribute_member_id: bool,
        /// Optional unconsumed public single-use stage ticket preserved by move.
        unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
    },
    /// `ValueRefusal`-only family-level refusal admitting optional single-use ticket recovery.
    RecoverableValueRefusal {
        /// Optional selected member attribution.
        member_id: Option<SeedHostIdentifier>,
        /// Closed `ValueRefusal`-only refusal payload.
        refusal: SeedHostRecoverableValueRefusal,
        /// Optional unconsumed public single-use stage ticket preserved by move.
        unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
    },
    /// Duplicate claim refusal (`ValueRefusal`) carrying zero single-use ticket by construction.
    AlreadyClaimedSingleUseOutput {
        /// Optional selected member attribution.
        member_id: Option<SeedHostIdentifier>,
        /// Stage idempotency key whose single-use output was already delivered and erased.
        stage_key: StageIdempotencyKey,
        /// Closed single-use form descriptor of the already-claimed output ticket.
        ticket_form: SingleUseFormDescriptor,
    },
    /// Replayed settled failure (`ValueRefusal` or `SettledPostEffectFailure`) carrying zero single-use ticket by construction.
    ReplayedFailure {
        /// Narrowed replay disposition (`ValueRefusal` or `SettledPostEffect`).
        disposition: SeedHostReplayDisposition,
        /// Optional selected member attribution.
        member_id: Option<SeedHostIdentifier>,
        /// Stage idempotency key under which the settled outcome was recorded.
        stage_key: StageIdempotencyKey,
        /// Data-only durable settlement outcome envelope.
        outcome: Box<SettlementOutcomeEnvelope>,
    },
    /// Pre-effect lease or resume refusal (`ValueRefusal` or `PreEffectFailure`) admitting optional single-use ticket recovery.
    PreEffectRefusal {
        /// Narrowed pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: SeedHostPreEffectDisposition,
        /// Optional selected member attribution.
        member_id: Option<SeedHostIdentifier>,
        /// Closed pre-effect lease or resume refusal payload.
        refusal: SeedHostPreEffectRefusal,
        /// Optional unconsumed public single-use stage ticket preserved by move.
        unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
    },
    /// Stale fencing-token refusal paired with its three admitted dispositions and pre-effect ticket custody.
    SupersededLeaseToken {
        /// Optional selected member attribution.
        member_id: Option<SeedHostIdentifier>,
        /// Stage idempotency key governed by the lease grant.
        stage_key: StageIdempotencyKey,
        /// Stale fencing token presented by the superseded caller.
        presented_token: FencingToken,
        /// Authoritative active fencing token recorded by the durable store.
        current_grant: FencingToken,
        /// Failure disposition phase and pre-effect single-use ticket custody.
        phase: SeedHostLeaseTokenFailurePhase,
    },
    /// Family-level refusal admitted across all four dispositions with phase-gated single-use ticket custody.
    AnyDispositionRefusal {
        /// Optional selected member attribution.
        member_id: Option<SeedHostIdentifier>,
        /// Closed all-disposition refusal payload.
        refusal: SeedHostAnyDispositionRefusal,
        /// Disposition and single-use ticket custody.
        custody: SeedHostDispositionCustody,
    },
}

/// Move-only infallible constructor parameters for [`super::SeedHostError::new`] (`SW-03`, `SW-04`).
#[derive(Debug)]
pub struct SeedHostErrorParams {
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Closed-sum cause pairing every valid disposition, member attribution, refusal or member error, and single-use ticket custody.
    pub cause: SeedHostInfallibleCause,
}
