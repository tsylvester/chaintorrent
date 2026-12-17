//! Validated custody-challenge and holding-conflict detail records, closed family-level refusal detail, opaque member-error cause, move-only [`SeedHostError`] with single-use input recovery, and validation/construction error types for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, SettlementOutcomeEnvelope, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCustodyChallengeForm, MerkleRoot,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::SwarmLocatorForm;

use crate::declaration::{
    SeedHostCapacityQuota, SeedHostCustodyState, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostMoveRecoveryError, SeedHostObjectRole, SeedHostOperationKind, SeedHostSingleUseTicket,
};

pub use super::interface_identifiers::{
    SeedHostBoundaryError, SeedHostChallengePacketShape, SeedHostCustodyChallengeFailureKind,
    SeedHostCustodyChallengeFailureKindAdmissionReturn, SeedHostCustodyChallengeFailureState,
    SeedHostDisposition, SeedHostDispositionAdmissionReturn, SeedHostDispositionPhase,
    SeedHostErrorCauseKind, SeedHostErrorCauseKindAdmissionReturn, SeedHostErrorDomain,
    SeedHostErrorDomainAdmissionReturn, SeedHostExpectedLocatorShape, SeedHostHoldingConflictKind,
    SeedHostHoldingConflictKindAdmissionReturn, SeedHostHoldingConflictState,
    SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition, SeedHostReplayDisposition,
    SeedHostReplayDispositionNarrowing, SeedHostSlotBoundary, SeedHostSlotDirection,
    SeedHostSlotDirectionAdmissionReturn, SeedHostUnverifiedCustodyState,
};
pub use super::interface_infallible::{
    SeedHostAnyDispositionRefusal, SeedHostCustodyChallengeFailureDetailParams,
    SeedHostDispositionCustody, SeedHostErrorParams, SeedHostHoldingConflictDetailParams,
    SeedHostHoldingRoleMetadata, SeedHostInfallibleCause, SeedHostKeyPayloadMismatch,
    SeedHostLeaseTokenFailurePhase, SeedHostPreEffectRefusal, SeedHostRecoverableValueRefusal,
};

/// Constructor parameters for [`SeedHostCustodyChallengeFailureDetail::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostCustodyChallengeFailureDetailConstructorParams {
    /// Challenged ciphertext or header-sidecar object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Canonical `64`-byte target Merkle root commitment under challenge.
    pub target_root: MerkleRoot,
    /// Optional closed custody-challenge product form descriptor aligned with `target_root.scheme_id()`.
    pub challenge_form: Option<MerkleCustodyChallengeForm>,
    /// Optional zero-based challenged leaf index.
    pub challenged_leaf_index: Option<u64>,
    /// Optional observed holding custody state when challenge verification failed.
    pub observed_custody_state: Option<SeedHostCustodyState>,
    /// Closed custody-challenge failure classification (`SW-04`).
    pub failure_kind: SeedHostCustodyChallengeFailureKind,
}

/// Validated random streaming Merkle custody-challenge refusal detail (`SW-04`).
///
/// # Examples
///
/// ```
/// // Covers: SW-04, BRANCH-CHALLENGE-FAILURE-DETAIL-NEW-INFALLIBLE, BRANCH-CHALLENGE-FAILURE-DETAIL-TRY-NEW-VALID, BRANCH-CHALLENGE-FAILURE-DETAIL-SCHEME-MISMATCH-REFUSED
/// // Contract: SeedHostCustodyChallengeFailureDetail constructs valid metadata infallibly via new and admits aligned forms while refusing scheme mismatches via try_new.
/// // Arrange: a CtMerkle512_4kV1 MerkleRoot paired with infallible SeedHostCustodyChallengeFailureDetailParams, an aligned try_new parameter record, and a mismatched Blake3Bao1k try_new parameter record.
/// // Act: call SeedHostCustodyChallengeFailureDetail::new and SeedHostCustodyChallengeFailureDetail::try_new.
/// // Assert: infallible new and aligned try_new produce identical CtMerkle512_4kV1 details with challenged_leaf_index Some(3_u64), while mismatched try_new fails with ChallengeDetailSchemeMismatch.
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleCustodyChallengeForm,
///     MerkleRoot, MerkleRootConstructorParams,
/// };
/// use seed_host_port::declaration::{SeedHostCustodyState, SeedHostObjectRole};
/// use seed_host_port::error::{
///     SeedHostChallengePacketShape, SeedHostCustodyChallengeFailureDetail,
///     SeedHostCustodyChallengeFailureDetailConstructorParams,
///     SeedHostCustodyChallengeFailureDetailParams, SeedHostCustodyChallengeFailureKind,
///     SeedHostCustodyChallengeFailureState, SeedHostValidationError,
/// };
///
/// // Arrange
/// let target_root = MerkleRoot::try_new(MerkleRootConstructorParams {
///     scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     bytes: [0x42_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let infallible_params = SeedHostCustodyChallengeFailureDetailParams {
///     object_role: SeedHostObjectRole::Ciphertext,
///     target_root,
///     challenge_shape: Some(SeedHostChallengePacketShape::Request {
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     challenged_leaf_index: Some(3_u64),
///     failure_state: SeedHostCustodyChallengeFailureState::MerkleAuthenticationInvalid {
///         observed_custody_state: Some(SeedHostCustodyState::Provisional),
///     },
/// };
/// let aligned_params = SeedHostCustodyChallengeFailureDetailConstructorParams {
///     object_role: SeedHostObjectRole::Ciphertext,
///     target_root,
///     challenge_form: Some(MerkleCustodyChallengeForm::Request {
///         scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     challenged_leaf_index: Some(3_u64),
///     observed_custody_state: Some(SeedHostCustodyState::Provisional),
///     failure_kind: SeedHostCustodyChallengeFailureKind::MerkleAuthenticationInvalid,
/// };
/// let mismatched_params = SeedHostCustodyChallengeFailureDetailConstructorParams {
///     object_role: SeedHostObjectRole::Ciphertext,
///     target_root,
///     challenge_form: Some(MerkleCustodyChallengeForm::Request {
///         scheme_id: CommitmentSchemeId::Blake3Bao1k,
///         codec_kind: MerkleCodecKind::FieldFrame,
///     }),
///     challenged_leaf_index: Some(3_u64),
///     observed_custody_state: Some(SeedHostCustodyState::Provisional),
///     failure_kind: SeedHostCustodyChallengeFailureKind::MerkleAuthenticationInvalid,
/// };
///
/// // Act
/// let infallible_detail = SeedHostCustodyChallengeFailureDetail::new(infallible_params);
/// let detail = SeedHostCustodyChallengeFailureDetail::try_new(aligned_params)?;
/// let mismatch = SeedHostCustodyChallengeFailureDetail::try_new(mismatched_params);
///
/// // Assert
/// assert_eq!(infallible_detail, detail);
/// assert_eq!(detail.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
/// assert_eq!(detail.challenged_leaf_index(), Some(3_u64));
/// assert_eq!(
///     mismatch,
///     Err(SeedHostValidationError::ChallengeDetailSchemeMismatch {
///         root_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///         challenge_form_scheme_id: CommitmentSchemeId::Blake3Bao1k,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostCustodyChallengeFailureDetail {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) target_root: MerkleRoot,
    pub(super) challenge_form: Option<MerkleCustodyChallengeForm>,
    pub(super) challenged_leaf_index: Option<u64>,
    pub(super) observed_custody_state: Option<SeedHostCustodyState>,
    pub(super) failure_kind: SeedHostCustodyChallengeFailureKind,
}

/// Two-arm return alias for [`SeedHostCustodyChallengeFailureDetail::try_new`].
pub type SeedHostCustodyChallengeFailureDetailTryNewReturn =
    Result<SeedHostCustodyChallengeFailureDetail, SeedHostValidationError>;

/// Constructor parameters for [`SeedHostHoldingConflictDetail::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostHoldingConflictDetailConstructorParams {
    /// Target ciphertext or header-sidecar object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Canonical `64`-byte target Merkle root commitment.
    pub target_root: MerkleRoot,
    /// Optional bound `DeploymentId`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional bound `ParameterSetDigest` (`Sidecar` holdings only).
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional expected `PieceGeometryForm` (`Ciphertext` holdings only).
    pub expected_geometry_form: Option<PieceGeometryForm>,
    /// Optional expected `SwarmLocatorForm` aligned with `target_root.scheme_id()`.
    pub expected_locator_form: Option<SwarmLocatorForm>,
    /// Current holding retention class (`None` on `HoldingNotFound`, `Some(Obligated)` on obligated conflicts).
    pub current_holding_kind: Option<SeedHostHoldingKind>,
    /// Current holding custody lifecycle state (`None` on `HoldingNotFound`).
    pub current_custody_state: Option<SeedHostCustodyState>,
    /// Closed holding-lifecycle conflict classification (`SW-03`).
    pub conflict_kind: SeedHostHoldingConflictKind,
}

/// Validated `bytes64`-root custody-lifecycle and obligated-retention conflict detail (`SW-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostHoldingConflictDetail {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) target_root: MerkleRoot,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) expected_geometry_form: Option<PieceGeometryForm>,
    pub(super) expected_locator_form: Option<SwarmLocatorForm>,
    pub(super) current_holding_kind: Option<SeedHostHoldingKind>,
    pub(super) current_custody_state: Option<SeedHostCustodyState>,
    pub(super) conflict_kind: SeedHostHoldingConflictKind,
}

/// Two-arm return alias for [`SeedHostHoldingConflictDetail::try_new`].
pub type SeedHostHoldingConflictDetailTryNewReturn =
    Result<SeedHostHoldingConflictDetail, SeedHostValidationError>;

/// Closed family-level refusal detail where no live concrete or adapter member error exists (`SW-03`, `SW-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostRefusalDetail {
    /// Product form descriptor on `slot` was refused by acceptance or boundary receipt inspection.
    ReceiptFormRefusal {
        /// Typed input or output product slot whose form descriptor was refused.
        slot: SeedHostSlotBoundary,
    },
    /// Upstream declaration, wrapper, or boundary-product validation or receipt decode failed.
    BoundaryValidation {
        /// Optional input or output slot where boundary validation failed.
        slot: Option<SeedHostSlotBoundary>,
        /// Unchanged upstream boundary-validation error.
        source: SeedHostBoundaryError,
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
    /// Stage plan selected a [`SeedHostIdentifier`] absent from the wired port map.
    UnselectedIdentifier {
        /// Unselected or unwired seed-host member identifier.
        identifier: SeedHostIdentifier,
    },
    /// Idempotent retry encountered a previously settled failure recorded as an additive-versioned data-only outcome envelope (`SW-03`).
    ReplayedFailure {
        /// Stage idempotency key under which the settled outcome was recorded.
        stage_key: StageIdempotencyKey,
        /// Data-only durable settlement outcome envelope carrying zero error objects or error codes.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Concurrent call collided with an unexpired in-flight lease under `stage_key` (`SW-03`).
    LiveLeaseConflict {
        /// Stage idempotency key currently held under an active lease.
        stage_key: StageIdempotencyKey,
        /// Monotonic fencing token of the active lease holder.
        active_fencing_token: FencingToken,
    },
    /// Renewal, custody update, or settlement write presented a stale fencing token superseded by `current_grant` (`SW-03`).
    SupersededLeaseToken {
        /// Stage idempotency key governed by the lease grant.
        stage_key: StageIdempotencyKey,
        /// Stale fencing token presented by the superseded caller.
        presented_token: FencingToken,
        /// Authoritative active fencing token recorded by the durable store.
        current_grant: FencingToken,
    },
    /// Resume-by-key or reconciliation call found no in-flight or settled custody record for `stage_key` (`SW-03`).
    ResumeCustodyNotFound {
        /// Unknown stage idempotency key lacking durable store custody.
        stage_key: StageIdempotencyKey,
    },
    /// Retry under `stage_key` presented an input payload fingerprint disagreeing with the recorded stage fingerprint (`SW-03`).
    KeyPayloadMismatch {
        /// Stage idempotency key whose input fingerprint was previously recorded.
        stage_key: StageIdempotencyKey,
        /// Originally recorded `64`-byte keyed input fingerprint.
        recorded_fingerprint: InputFingerprint,
        /// Conflicting `64`-byte keyed input fingerprint presented by the retry.
        presented_fingerprint: InputFingerprint,
    },
    /// Duplicate claim attempted to re-extract a claim-once single-use output under `stage_key` (`SW-03`).
    AlreadyClaimedSingleUseOutput {
        /// Stage idempotency key whose single-use output was already delivered and erased.
        stage_key: StageIdempotencyKey,
        /// Closed single-use form descriptor of the already-claimed output ticket.
        ticket_form: SingleUseFormDescriptor,
    },
    /// Requested custody admission exceeded the active byte-capacity ceiling (`SW-03`).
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
    /// Holding lifecycle or obligated-retention invariant conflict (`SW-03`).
    HoldingStateConflict(SeedHostHoldingConflictDetail),
    /// Random verified-streaming Merkle custody challenge failed (`SW-04`).
    CustodyChallengeFailed(SeedHostCustodyChallengeFailureDetail),
}

/// Closed uniquely owned thread-safe `seed-host-port` failure cause pairing opaque member errors with [`SeedHostRefusalDetail`].
#[derive(Debug)]
pub enum SeedHostErrorCause {
    /// Uniquely owned thread-safe concrete or adapter member error carried unchanged without `Arc` or `Rc`.
    MemberSource(Box<dyn Error + Send + Sync + 'static>),
    /// Closed family-level refusal detail boxed under unique ownership where no live member error exists.
    RefusalDetail(Box<SeedHostRefusalDetail>),
}

/// Parameters translating a pre-effect [`SeedHostMoveRecoveryError`] from [`crate::declaration`] into [`SeedHostErrorConstructorParams`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostMoveRecoveryParams {
    /// Optional member attribution when pre-effect request validation occurred under a selected member.
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional stage operation under which pre-effect request validation failed.
    pub operation: Option<SeedHostOperationKind>,
    /// Optional input or output slot associated with the declaration refusal.
    pub slot: Option<SeedHostSlotBoundary>,
    /// Pre-effect move-recovery refusal preserving any unconsumed [`SeedHostSingleUseTicket`].
    pub error: SeedHostMoveRecoveryError,
}

/// Move-only constructor parameters for [`SeedHostError::try_new`].
#[derive(Debug)]
pub struct SeedHostErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: SeedHostDisposition,
    /// Optional selected member attribution (`Some` required whenever `cause` is [`SeedHostErrorCause::MemberSource`]).
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Uniquely owned member-source or family-level refusal cause.
    pub cause: SeedHostErrorCause,
    /// Optional unconsumed move-only public single-use stage ticket preserved on pre-effect refusals.
    pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Decomposed owned fields extracted by consuming [`SeedHostError::into_parts`].
pub struct SeedHostErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: SeedHostDisposition,
    /// Optional selected member attribution.
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional stage operation context.
    pub operation: Option<SeedHostOperationKind>,
    /// Uniquely owned member-source or family-level refusal cause.
    pub cause: SeedHostErrorCause,
    /// Optional unconsumed move-only public single-use stage ticket.
    pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

pub(super) struct SeedHostErrorInner {
    pub(super) disposition: SeedHostDisposition,
    pub(super) member_id: Option<SeedHostIdentifier>,
    pub(super) operation: Option<SeedHostOperationKind>,
    pub(super) cause: SeedHostErrorCause,
    pub(super) unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Move-only uniquely owned thread-safe `seed-host-port` family error with opaque member-source downcasting and pre-effect single-use ticket recovery (`SW-03`, `SW-04`).
///
/// # Examples
///
/// ```
/// // Covers: SW-03, SW-04, BRANCH-CAUSE-OPAQUE-MEMBER-SOURCE-AND-DOWNCAST, BRANCH-ERROR-NEW-INFALLIBLE, BRANCH-ERROR-INSPECTION-AND-OPAQUE-SOURCE-DOWNCAST, BRANCH-ERROR-CONSUMING-SINGLE-USE-RECOVERY
/// // Contract: SeedHostError::new infallibly constructs a move-only family error from typed closed-sum parameters, boxing an opaque thread-safe member error recoverable via downcast_member_source while preserving and returning an unconsumed SeedHostSingleUseTicket by value on PreEffectFailure.
/// // Arrange: a custom thread-safe member error and a move-only DeploymentAllocation SeedHostSingleUseTicket.
/// // Act: construct SeedHostError::new under PreEffectFailure, downcast the member error by reference, and recover the unconsumed ticket via into_unconsumed_single_use_ticket.
/// // Assert: disposition is PreEffectFailure, downcast_member_source recovers the exact member error while non-matching types return None, has_unconsumed_single_use_ticket is true, and the recovered ticket form matches DeploymentId.
/// use std::fmt::{Display, Formatter};
/// use boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdView,
///     SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
/// };
/// use seed_host_port::declaration::{
///     SeedHostIdentifier, SeedHostOperationKind, SeedHostSingleUseTicket,
///     SeedHostSingleUseTicketConstructorParams, SeedHostSingleUseTicketPayload,
/// };
/// use seed_host_port::error::{
///     SeedHostDisposition, SeedHostDispositionCustody, SeedHostError, SeedHostErrorParams,
///     SeedHostInfallibleCause, SeedHostPreEffectDisposition, SeedHostValidationError,
/// };
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// struct ExampleAdapterError(&'static str);
/// impl Display for ExampleAdapterError {
///     fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
///         f.write_str(self.0)
///     }
/// }
/// impl std::error::Error for ExampleAdapterError {}
///
/// // Arrange
/// let allocation = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let ticket = SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
///     payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation),
/// })
/// .map_err(|err| err.reason().clone())?;
/// let expected_form = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::DeploymentId,
///     declared_byte_length: 65,
/// };
///
/// // Act
/// let error = SeedHostError::new(SeedHostErrorParams {
///     operation: Some(SeedHostOperationKind::PinCustody),
///     cause: SeedHostInfallibleCause::from_member_source(
///         SeedHostIdentifier::Rqbit,
///         ExampleAdapterError("rpc transport timeout"),
///         SeedHostDispositionCustody::PreEffect {
///             disposition: SeedHostPreEffectDisposition::PreEffectFailure,
///             unconsumed_single_use_ticket: Some(ticket),
///         },
///     ),
/// });
/// let disposition = error.disposition();
/// let downcast_match = error
///     .downcast_member_source::<ExampleAdapterError>()
///     .copied();
/// let downcast_miss = error
///     .downcast_member_source::<SeedHostValidationError>()
///     .is_none();
/// let has_ticket = error.has_unconsumed_single_use_ticket();
/// let recovered_ticket = error.into_unconsumed_single_use_ticket();
///
/// // Assert
/// assert_eq!(disposition, SeedHostDisposition::PreEffectFailure);
/// assert_eq!(
///     downcast_match,
///     Some(ExampleAdapterError("rpc transport timeout"))
/// );
/// assert!(downcast_miss);
/// assert!(has_ticket);
/// assert_eq!(
///     recovered_ticket.as_ref().map(SeedHostSingleUseTicket::single_use_form_descriptor),
///     Some(expected_form)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SeedHostError {
    pub(super) inner: Box<SeedHostErrorInner>,
}

/// Two-arm return alias for [`SeedHostError::try_new`].
pub type SeedHostErrorTryNewReturn = Result<SeedHostError, SeedHostErrorConstructionError>;

/// Secret-free uniquely owned thread-safe validation error for [`super`] identifiers, detail records, and [`SeedHostError`] construction invariants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostValidationError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: SeedHostErrorDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain that rejected `wire_code`.
        domain: SeedHostErrorDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// [`SeedHostCustodyChallengeFailureDetail`] carried a `challenge_form` whose [`CommitmentSchemeId`] disagreed with `target_root.scheme_id()`.
    ChallengeDetailSchemeMismatch {
        /// Commitment scheme of `target_root`.
        root_scheme_id: CommitmentSchemeId,
        /// Conflicting commitment scheme of `challenge_form`.
        challenge_form_scheme_id: CommitmentSchemeId,
    },
    /// [`SeedHostCustodyChallengeFailureKind::UnverifiedCustodyState`] was paired with an archive-visible verified holding state.
    UnverifiedChallengeCarriesVerifiedCustodyState {
        /// Archive-visible verified custody state (`VerifiedSeeding` or `VerifiedPaused`).
        custody_state: SeedHostCustodyState,
    },
    /// [`SeedHostHoldingConflictKind::HoldingNotFound`] carried a present `current_holding_kind` or `current_custody_state`.
    AbsentHoldingCarriesCurrentState,
    /// [`SeedHostHoldingConflictKind::ObligatedHoldingNonEvictable`] or [`SeedHostHoldingConflictKind::ObligatedHoldingDowngradeForbidden`] omitted `Some(SeedHostHoldingKind::Obligated)`.
    ObligatedConflictRequiresObligatedHoldingKind {
        /// Non-`Obligated` or absent holding kind supplied.
        actual_holding_kind: Option<SeedHostHoldingKind>,
    },
    /// [`SeedHostHoldingConflictDetail`] carried role-incompatible metadata (`parameter_set_digest` on `Ciphertext` or `expected_geometry_form` on `Sidecar`).
    ConflictMetadataIncompatibleWithObjectRole {
        /// Target object role rejecting the incompatible metadata slot.
        object_role: SeedHostObjectRole,
    },
    /// [`SeedHostHoldingConflictDetail`] carried an `expected_locator_form` whose [`CommitmentSchemeId`] disagreed with `target_root.scheme_id()`.
    ConflictLocatorSchemeMismatch {
        /// Commitment scheme of `target_root`.
        root_scheme_id: CommitmentSchemeId,
        /// Conflicting commitment scheme of `expected_locator_form`.
        locator_scheme_id: CommitmentSchemeId,
    },
    /// Unconsumed [`SeedHostSingleUseTicket`] was attached to a disposition forbidding single-use recovery (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
    SingleUseRecoveryForbiddenForDisposition {
        /// Settled or ambiguous in-flight failure disposition.
        disposition: SeedHostDisposition,
    },
    /// Unconsumed [`SeedHostSingleUseTicket`] was attached to [`SeedHostRefusalDetail::ReplayedFailure`].
    ReplayedFailureCarriesSingleUseTicket,
    /// Unconsumed [`SeedHostSingleUseTicket`] was attached to [`SeedHostRefusalDetail::AlreadyClaimedSingleUseOutput`].
    AlreadyClaimedOutputCarriesSingleUseTicket,
    /// [`SeedHostErrorCause::MemberSource`] omitted explicit `Some(SeedHostIdentifier)` attribution.
    MissingMemberIdForMemberSource,
    /// [`SeedHostRefusalDetail::UnselectedIdentifier`] carried a conflicting `Some(attributed_member_id)`.
    ContradictoryUnselectedMemberId {
        /// Conflicting member identifier attributed on [`SeedHostErrorConstructorParams::member_id`].
        attributed_member_id: SeedHostIdentifier,
        /// Unselected member identifier carried inside [`SeedHostRefusalDetail::UnselectedIdentifier`].
        unselected_identifier: SeedHostIdentifier,
    },
    /// [`SeedHostRefusalDetail`] did not admit `disposition`.
    DispositionIncompatibleWithRefusalDetail {
        /// Incompatible failure disposition rejected by [`SeedHostRefusalDetail::admits_disposition`].
        disposition: SeedHostDisposition,
    },
}

/// Decomposed owned fields extracted by consuming [`SeedHostErrorConstructionError::into_parts`].
pub struct SeedHostErrorConstructionErrorParts {
    /// Secret-free typed validation reason explaining why [`SeedHostError::try_new`] refused construction.
    pub reason: SeedHostValidationError,
    /// Unconsumed move-only [`SeedHostSingleUseTicket`] preserved intact on refused construction.
    pub unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

pub(super) struct SeedHostErrorConstructionErrorInner {
    pub(super) reason: SeedHostValidationError,
    pub(super) unconsumed_single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Move-only construction-refusal error returning any unconsumed [`SeedHostSingleUseTicket`] alongside its [`SeedHostValidationError`].
pub struct SeedHostErrorConstructionError {
    pub(super) inner: Box<SeedHostErrorConstructionErrorInner>,
}
