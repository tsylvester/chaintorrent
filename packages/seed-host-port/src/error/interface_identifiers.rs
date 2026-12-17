//! Closed-set failure-disposition and refusal-domain identifiers, typed slot-boundary selector, and upstream boundary-validation error wrapper for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleCommitmentError};
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorKind, SwarmLocatorScope, SwarmLocatorsError,
};

use crate::declaration::{
    SeedHostCustodyState, SeedHostDeclarationError, SeedHostHoldingKind, SeedHostInputSlot,
    SeedHostOutputSlot,
};

use super::interface::SeedHostValidationError;

pub(super) type InternalIdentifierAdmissionReturn<T> = Result<T, SeedHostValidationError>;

/// Closed identifier classifying every closed-set identifier domain in [`super`] so boundary refusals never hold domain names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostErrorDomain {
    /// Closed [`SeedHostErrorDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`SeedHostDisposition`] domain (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Closed [`SeedHostSlotDirection`] domain (`"slot_direction"`, wire code `3_u8`).
    SlotDirection,
    /// Closed [`SeedHostCustodyChallengeFailureKind`] domain (`"challenge_failure_kind"`, wire code `4_u8`).
    ChallengeFailureKind,
    /// Closed [`SeedHostHoldingConflictKind`] domain (`"holding_conflict_kind"`, wire code `5_u8`).
    HoldingConflictKind,
    /// Closed [`SeedHostErrorCauseKind`] domain (`"cause_kind"`, wire code `6_u8`).
    CauseKind,
}

/// Two-arm boundary admission return alias for [`SeedHostErrorDomain`].
pub type SeedHostErrorDomainAdmissionReturn = Result<SeedHostErrorDomain, SeedHostValidationError>;

/// Concrete-independent failure disposition classifying pre-effect, settled post-effect, and ambiguous in-flight seed-host failures (`SW-03`).
///
/// # Examples
///
/// ```
/// // Covers: SW-03, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-RECOVERY-AND-RECONCILIATION
/// // Contract: SeedHostDisposition maps each closed variant to canonical snake-case text, nonzero wire codes, single-use recovery admissibility, and reconciliation flags.
/// // Arrange: SeedHostDisposition::PreEffectFailure and SeedHostDisposition::AmbiguousInFlightFailure.
/// // Act: inspect name, wire_code, admits_single_use_recovery, requires_reconciliation, try_from_name, and try_from_wire_code.
/// // Assert: PreEffectFailure reports ("pre_effect_failure", 2_u8, true, false), AmbiguousInFlightFailure reports ("ambiguous_in_flight_failure", 4_u8, false, true), and name and wire-code admissions round-trip.
/// use seed_host_port::error::{SeedHostDisposition, SeedHostValidationError};
///
/// // Arrange
/// let pre_effect = SeedHostDisposition::PreEffectFailure;
/// let ambiguous = SeedHostDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let admitted_by_name = SeedHostDisposition::try_from_name("pre_effect_failure")?;
/// let admitted_by_code = SeedHostDisposition::try_from_wire_code(4_u8)?;
///
/// // Assert
/// assert_eq!(
///     (
///         pre_effect.name(),
///         pre_effect.wire_code(),
///         pre_effect.admits_single_use_recovery(),
///         pre_effect.requires_reconciliation(),
///     ),
///     ("pre_effect_failure", 2_u8, true, false)
/// );
/// assert_eq!(
///     (
///         ambiguous.name(),
///         ambiguous.wire_code(),
///         ambiguous.admits_single_use_recovery(),
///         ambiguous.requires_reconciliation(),
///     ),
///     ("ambiguous_in_flight_failure", 4_u8, false, true)
/// );
/// assert_eq!(admitted_by_name, pre_effect);
/// assert_eq!(admitted_by_code, ambiguous);
/// # Ok::<(), SeedHostValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostDisposition {
    /// Payload, boundary, authority, or service refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure before an irreversible seed-host custody mutation enters in-flight durable store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an irreversible custody mutation settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible custody mutation is in flight and unsettled, requiring lease reconciliation (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return alias for [`SeedHostDisposition`].
pub type SeedHostDispositionAdmissionReturn = Result<SeedHostDisposition, SeedHostValidationError>;

/// Closed direction selector distinguishing pre-invocation input-receipt refusals from post-invocation output-receipt refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostSlotDirection {
    /// Pre-invocation stage input product slot (`"input"`, wire code `1_u8`).
    Input,
    /// Post-invocation stage output product slot (`"output"`, wire code `2_u8`).
    Output,
}

/// Two-arm boundary admission return alias for [`SeedHostSlotDirection`].
pub type SeedHostSlotDirectionAdmissionReturn =
    Result<SeedHostSlotDirection, SeedHostValidationError>;

/// Closed random verified-streaming Merkle custody-challenge failure classification (`SW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostCustodyChallengeFailureKind {
    /// Delegated or local seed host reported possession while lacking the challenged object (`"false_possession_missing_object"`, wire code `1_u8`).
    FalsePossessionMissingObject,
    /// External delegated host had no swarm locator mapping for the challenged holding (`"external_locator_unmapped"`, wire code `2_u8`).
    ExternalLocatorUnmapped,
    /// Returned challenge audit packet disagreed with the issued challenge request (`"challenge_response_relation_mismatch"`, wire code `3_u8`).
    ChallengeResponseRelationMismatch,
    /// Single-leaf Bao Merkle authentication path failed against the target `bytes64` root (`"merkle_authentication_invalid"`, wire code `4_u8`).
    MerkleAuthenticationInvalid,
    /// Holding remained in an unverified or incomplete custody state (`"unverified_custody_state"`, wire code `5_u8`).
    UnverifiedCustodyState,
}

/// Two-arm boundary admission return alias for [`SeedHostCustodyChallengeFailureKind`].
pub type SeedHostCustodyChallengeFailureKindAdmissionReturn =
    Result<SeedHostCustodyChallengeFailureKind, SeedHostValidationError>;

/// Closed `bytes64`-root custody-lifecycle and obligated-retention conflict classification (`SW-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostHoldingConflictKind {
    /// Target `bytes64`-root holding was absent from custody (`"holding_not_found"`, wire code `1_u8`).
    HoldingNotFound,
    /// Eviction targeted a non-evictable `Obligated` holding (`"obligated_holding_non_evictable"`, wire code `2_u8`).
    ObligatedHoldingNonEvictable,
    /// Policy update attempted to downgrade an `Obligated` holding (`"obligated_holding_downgrade_forbidden"`, wire code `3_u8`).
    ObligatedHoldingDowngradeForbidden,
    /// Requested custody lifecycle transition was invalid from the current custody state (`"invalid_custody_state_transition"`, wire code `4_u8`).
    InvalidCustodyStateTransition,
    /// Supplied role, deployment, digest, geometry, or locator metadata disagreed with an existing immutable holding (`"immutable_metadata_mismatch"`, wire code `5_u8`).
    ImmutableMetadataMismatch,
}

/// Two-arm boundary admission return alias for [`SeedHostHoldingConflictKind`].
pub type SeedHostHoldingConflictKindAdmissionReturn =
    Result<SeedHostHoldingConflictKind, SeedHostValidationError>;

/// Closed discriminant classifying the two arms of [`super::SeedHostErrorCause`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostErrorCauseKind {
    /// Opaque uniquely owned adapter or concrete member error (`"member_source"`, wire code `1_u8`).
    MemberSource,
    /// Closed family-level refusal detail (`"refusal_detail"`, wire code `2_u8`).
    RefusalDetail,
}

/// Two-arm boundary admission return alias for [`SeedHostErrorCauseKind`].
pub type SeedHostErrorCauseKindAdmissionReturn =
    Result<SeedHostErrorCauseKind, SeedHostValidationError>;

/// Typed input-or-output product slot boundary selector carrying zero raw slot-name strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostSlotBoundary {
    /// Pre-invocation stage input product slot ([`SeedHostInputSlot`]).
    Input(SeedHostInputSlot),
    /// Post-invocation stage output product slot ([`SeedHostOutputSlot`]).
    Output(SeedHostOutputSlot),
}

/// Narrowed closed subset of [`SeedHostCustodyState`] admitting only non-archive-visible unverified holding states (`Provisional` and `ResumingTransfer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostUnverifiedCustodyState {
    /// Unfinalized provisional saga custody state.
    Provisional,
    /// Incomplete resuming transfer custody state.
    ResumingTransfer,
}

/// Closed custody-challenge packet shape inheriting its [`protocol_products::merkle_commitment::CommitmentSchemeId`] from `target_root` by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostChallengePacketShape {
    /// Custody-challenge request form shape parameterized by wire codec.
    Request {
        /// Canonical Merkle product wire codec selector.
        codec_kind: MerkleCodecKind,
    },
    /// Custody-challenge audit-packet form shape parameterized by wire codec.
    AuditPacket {
        /// Canonical Merkle product wire codec selector.
        codec_kind: MerkleCodecKind,
    },
}

/// Closed sum pairing each [`SeedHostCustodyChallengeFailureKind`] with only its valid observed custody states (`SW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostCustodyChallengeFailureState {
    /// Delegated or local seed host reported possession while lacking the challenged object.
    FalsePossessionMissingObject {
        /// Optional observed holding custody state when challenge verification failed.
        observed_custody_state: Option<SeedHostCustodyState>,
    },
    /// External delegated host had no swarm locator mapping for the challenged holding.
    ExternalLocatorUnmapped {
        /// Optional observed holding custody state when challenge verification failed.
        observed_custody_state: Option<SeedHostCustodyState>,
    },
    /// Returned challenge audit packet disagreed with the issued challenge request.
    ChallengeResponseRelationMismatch {
        /// Optional observed holding custody state when challenge verification failed.
        observed_custody_state: Option<SeedHostCustodyState>,
    },
    /// Single-leaf Bao Merkle authentication path failed against the target `bytes64` root.
    MerkleAuthenticationInvalid {
        /// Optional observed holding custody state when challenge verification failed.
        observed_custody_state: Option<SeedHostCustodyState>,
    },
    /// Holding remained in an unverified or incomplete custody state, excluding archive-visible verified states by construction.
    UnverifiedCustodyState {
        /// Optional non-archive-visible unverified custody state.
        observed_custody_state: Option<SeedHostUnverifiedCustodyState>,
    },
}

/// Closed expected swarm-locator shape inheriting its [`protocol_products::merkle_commitment::CommitmentSchemeId`] from `target_root` by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostExpectedLocatorShape {
    /// Transport locator kind (`BitTorrentV1` or `MerkleStreamNative`).
    pub locator_kind: SwarmLocatorKind,
    /// Locator binding scope (`RootOnly`, `DeploymentCiphertext`, or `DeploymentSidecar`).
    pub scope: SwarmLocatorScope,
    /// Canonical swarm product wire codec selector.
    pub codec_kind: SwarmCodecKind,
}

/// Closed sum pairing each [`SeedHostHoldingConflictKind`] with only its valid holding-retention and custody-state fields (`SW-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostHoldingConflictState {
    /// Target `bytes64`-root holding was absent from custody, carrying zero current holding or custody state by construction.
    HoldingNotFound,
    /// Eviction targeted a non-evictable `Obligated` holding (`current_holding_kind` fixed to `Some(Obligated)`).
    ObligatedHoldingNonEvictable {
        /// Optional current custody lifecycle state of the obligated holding.
        current_custody_state: Option<SeedHostCustodyState>,
    },
    /// Policy update attempted to downgrade an `Obligated` holding (`current_holding_kind` fixed to `Some(Obligated)`).
    ObligatedHoldingDowngradeForbidden {
        /// Optional current custody lifecycle state of the obligated holding.
        current_custody_state: Option<SeedHostCustodyState>,
    },
    /// Requested custody lifecycle transition was invalid from the current custody state.
    InvalidCustodyStateTransition {
        /// Optional current holding retention class.
        current_holding_kind: Option<SeedHostHoldingKind>,
        /// Optional current custody lifecycle state.
        current_custody_state: Option<SeedHostCustodyState>,
    },
    /// Supplied role, deployment, digest, geometry, or locator metadata disagreed with an existing immutable holding.
    ImmutableMetadataMismatch {
        /// Optional current holding retention class.
        current_holding_kind: Option<SeedHostHoldingKind>,
        /// Optional current custody lifecycle state.
        current_custody_state: Option<SeedHostCustodyState>,
    },
}

/// Narrowed closed subset of [`SeedHostDisposition`] admitting pre-effect single-use ticket recovery (`ValueRefusal` and `PreEffectFailure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostPreEffectDisposition {
    /// Payload, boundary, authority, or service refusal with zero irreversible effect performed.
    ValueRefusal,
    /// Failure before an irreversible custody mutation enters in-flight durable store custody.
    PreEffectFailure,
}

/// Narrowed closed subset of [`SeedHostDisposition`] forbidding single-use ticket recovery (`SettledPostEffectFailure` and `AmbiguousInFlightFailure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostPostOrInFlightDisposition {
    /// Observed failure after an irreversible custody mutation settled.
    SettledPostEffect,
    /// Failure while an irreversible custody mutation is in flight and unsettled.
    AmbiguousInFlight,
}

/// Closed partition returned by [`SeedHostDisposition::classify_phase`] narrowing a [`SeedHostDisposition`] into its pre-effect or post/in-flight subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostDispositionPhase {
    /// Disposition admitting pre-effect single-use ticket recovery.
    PreEffect(SeedHostPreEffectDisposition),
    /// Disposition forbidding single-use ticket recovery.
    PostOrInFlight(SeedHostPostOrInFlightDisposition),
}

/// Narrowed closed subset of [`SeedHostDisposition`] admitted by [`super::SeedHostRefusalDetail::ReplayedFailure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostReplayDisposition {
    /// Replayed definitive pre-effect value or service refusal (`ValueRefusal`).
    ValueRefusal,
    /// Replayed settled post-effect failure (`SettledPostEffectFailure`).
    SettledPostEffect,
}

/// Closed narrowing sum returned by [`SeedHostDisposition::narrow_for_replay`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostReplayDispositionNarrowing {
    /// Disposition admitted for [`super::SeedHostRefusalDetail::ReplayedFailure`].
    Admitted(SeedHostReplayDisposition),
    /// Unchanged wider disposition not admitted for `ReplayedFailure` (`PreEffectFailure` or `AmbiguousInFlightFailure`).
    Unchanged(SeedHostDisposition),
}

/// Uniquely owned thread-safe upstream declaration, wrapper, and product boundary-validation error wrapper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostBoundaryError {
    /// Upstream [`SeedHostDeclarationError`] surfaced unchanged.
    Declaration(SeedHostDeclarationError),
    /// Upstream [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Upstream [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream [`PieceGeometryError`] surfaced unchanged.
    PieceGeometry(PieceGeometryError),
    /// Upstream [`MerkleCommitmentError`] surfaced unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Upstream [`SwarmLocatorsError`] surfaced unchanged.
    SwarmLocators(SwarmLocatorsError),
}
