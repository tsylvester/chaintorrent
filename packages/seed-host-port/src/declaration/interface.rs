//! Public constants, closed-set identifiers, capability bounds, form descriptors, move-only single-use tickets, per-operation requests, invocation envelopes, archive outputs, and typed error surface for [`super`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseCommitReceipt};
use protocol_products::deployment_identity::{DeploymentId, ParameterSetDigest};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCustodyChallengeProduct, MerkleOutboardProduct, MerkleRootProduct,
    MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

pub use super::interface_error::SeedHostDeclarationError;
pub use super::interface_forms::{
    SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams,
    SeedHostAuthorityScopeTryNewReturn, SeedHostCapacityQuota,
    SeedHostCapacityQuotaConstructorParams, SeedHostCapacityQuotaTryNewReturn,
    SeedHostComputedOutputFormReturn, SeedHostDeclaration, SeedHostDeclarationConstructorParams,
    SeedHostDeclarationTryNewReturn, SeedHostFinalityDeclaration,
    SeedHostFinalityDeclarationConstructorParams, SeedHostFinalityDeclarationTryNewReturn,
    SeedHostInputForm, SeedHostInputFormConstructorParams, SeedHostInputFormTryNewReturn,
    SeedHostOutputForm, SeedHostOutputFormConstructorParams, SeedHostOutputFormTryNewReturn,
    SeedHostPlanParams, SeedHostPlanParamsConstructorParams, SeedHostPlanParamsTryNewReturn,
    SeedHostQuotaAdditionParams, SeedHostQuotaAdditionReturn, SeedHostSlotInheritance,
};
pub use super::interface_identifiers::{
    MAX_ARCHIVE_HOLDING_RECORDS, MAX_EVICTED_ROOTS_PER_CALL, MAX_OBJECT_SWARM_LOCATORS,
    MAX_PIN_VERIFIED_SLICES, MIN_BOUNDED_QUOTA_BYTES, ObjectSeedingDirective,
    ObjectSeedingDirectiveAdmissionReturn, SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION,
    SEED_HOST_DEDUP_CUSTOMIZATION, SEED_HOST_DEDUPLICATION_ID_BYTES,
    SEED_HOST_FINGERPRINT_CUSTOMIZATION, SEED_HOST_TICKET_DIGEST_CUSTOMIZATION,
    SeedHostCrashRepetitionBehavior, SeedHostCrashRepetitionBehaviorAdmissionReturn,
    SeedHostCustodyAuditStatus, SeedHostCustodyAuditStatusAdmissionReturn, SeedHostCustodyState,
    SeedHostCustodyStateAdmissionReturn, SeedHostDomain, SeedHostDomainAdmissionReturn,
    SeedHostEvictionPolicy, SeedHostEvictionPolicyAdmissionReturn, SeedHostFinalityMode,
    SeedHostFinalityModeAdmissionReturn, SeedHostHoldingKind, SeedHostHoldingKindAdmissionReturn,
    SeedHostIdentifier, SeedHostIdentifierAdmissionReturn, SeedHostInnerFamilyKind,
    SeedHostInnerFamilyKindAdmissionReturn, SeedHostInputSlot, SeedHostInputSlotAdmissionReturn,
    SeedHostObjectRole, SeedHostObjectRoleAdmissionReturn, SeedHostObjectRoleFromMerkleReturn,
    SeedHostOperationKind, SeedHostOperationKindAdmissionReturn, SeedHostOutputSlot,
    SeedHostOutputSlotAdmissionReturn, SeedHostQuotaMode, SeedHostQuotaModeAdmissionReturn,
    VoluntaryHoldingPolicy, VoluntaryHoldingPolicyAdmissionReturn,
};
pub use super::interface_tickets_and_records::{
    SeedHostCapacitySnapshot, SeedHostCapacitySnapshotConstructorParams,
    SeedHostCapacitySnapshotTryNewReturn, SeedHostCommittedTicket, SeedHostDeduplicationIdentity,
    SeedHostDeduplicationIdentityConstructorParams, SeedHostDeduplicationIdentityTryNewReturn,
    SeedHostHoldingRecord, SeedHostHoldingRecordConstructorParams,
    SeedHostHoldingRecordTryNewReturn, SeedHostMoveRecoveryError, SeedHostMoveRecoveryParts,
    SeedHostSingleUseTicket, SeedHostSingleUseTicketConstructorParams,
    SeedHostSingleUseTicketError, SeedHostSingleUseTicketPayload,
    SeedHostSingleUseTicketTryNewReturn, SeedHostTicketCommitError, SeedHostTicketCommitReturn,
    SeedHostTicketDigestParams, SeedHostTicketKeyedDigestReturn,
};

pub(super) type InternalAdmissionReturn<T> = Result<T, SeedHostDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), SeedHostDeclarationError>;
pub(super) type InternalPublicMaterialReturn =
    Result<PublicSingleUseMaterialKind, SeedHostDeclarationError>;
pub(super) type InternalCommitmentSchemeReturn =
    Result<CommitmentSchemeId, SeedHostDeclarationError>;
pub(super) type InternalLocatorScopeReturn = Result<SwarmLocatorScope, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostPinCustodyRequest::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostPinCustodyRequestConstructorParams {
    /// Target ciphertext or header-sidecar object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Authenticated `bytes64` target Merkle root wrapper.
    pub target_root: MerkleRootProduct,
    /// Optional multi-use `DeploymentId` binding (mutually exclusive with a `DeploymentId` single-use ticket).
    pub deployment_id: Option<DeploymentId>,
    /// Required `ParameterSetDigest` on `Sidecar` holdings (`None` on `Ciphertext`).
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Required `PieceGeometryProduct` on `Ciphertext` holdings (`None` on `Sidecar`).
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional full pre-order Bao outboard product (at least one of `outboard` or `verified_slices` is required).
    pub outboard: Option<MerkleOutboardProduct>,
    /// Bounded verified-streaming Merkle slice chunks (`0..=MAX_PIN_VERIFIED_SLICES`).
    pub verified_slices: Vec<MerkleVerifiedSliceProduct>,
    /// Obligated or voluntary retention reason for this holding.
    pub holding_kind: SeedHostHoldingKind,
    /// Initial swarm seeding directive (`Seed` or `DoNotSeed`).
    pub seeding_directive: ObjectSeedingDirective,
    /// Bounded multi-homed swarm locators (`0..=MAX_OBJECT_SWARM_LOCATORS`).
    pub locators: Vec<SwarmLocatorProduct>,
    /// Optional move-only public single-use stage ticket.
    pub single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Validated move-only request for [`SeedHostOperationKind::PinCustody`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostPinCustodyRequest {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) target_root: MerkleRootProduct,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) outboard: Option<MerkleOutboardProduct>,
    pub(super) verified_slices: Vec<MerkleVerifiedSliceProduct>,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Two-arm return alias for [`SeedHostPinCustodyRequest::try_new`].
pub type SeedHostPinCustodyRequestTryNewReturn =
    Result<SeedHostPinCustodyRequest, SeedHostMoveRecoveryError>;

/// Constructor parameters for [`SeedHostSettlementRequest::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostSettlementRequestConstructorParams {
    /// Saga settlement operation (`FinalizeCustody` or `CompensateCustody`).
    pub operation: SeedHostOperationKind,
    /// Target ciphertext or header-sidecar object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Authenticated `bytes64` target Merkle root wrapper.
    pub target_root: MerkleRootProduct,
}

/// Validated saga settlement request for [`SeedHostOperationKind::FinalizeCustody`] or [`SeedHostOperationKind::CompensateCustody`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostSettlementRequest {
    pub(super) operation: SeedHostOperationKind,
    pub(super) object_role: SeedHostObjectRole,
    pub(super) target_root: MerkleRootProduct,
}

/// Two-arm return alias for [`SeedHostSettlementRequest::try_new`].
pub type SeedHostSettlementRequestTryNewReturn =
    Result<SeedHostSettlementRequest, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostUpdatePolicyRequest::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostUpdatePolicyRequestConstructorParams {
    /// Target ciphertext or header-sidecar object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Authenticated `bytes64` target Merkle root wrapper.
    pub target_root: MerkleRootProduct,
    /// Optional multi-use `DeploymentId` binding (mutually exclusive with a `DeploymentId` single-use ticket).
    pub deployment_id: Option<DeploymentId>,
    /// Optional `ParameterSetDigest` on `Sidecar` holdings (`None` on `Ciphertext`).
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional `PieceGeometryProduct` on `Ciphertext` holdings (`None` on `Sidecar`).
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Updated obligated or voluntary retention reason.
    pub holding_kind: SeedHostHoldingKind,
    /// Updated swarm seeding directive (`Seed` or `DoNotSeed`).
    pub seeding_directive: ObjectSeedingDirective,
    /// Bounded multi-homed swarm locators (`0..=MAX_OBJECT_SWARM_LOCATORS`).
    pub locators: Vec<SwarmLocatorProduct>,
    /// Optional move-only public single-use stage ticket.
    pub single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Validated move-only request for [`SeedHostOperationKind::UpdateHoldingPolicy`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostUpdatePolicyRequest {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) target_root: MerkleRootProduct,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) locators: Vec<SwarmLocatorProduct>,
    pub(super) single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Two-arm return alias for [`SeedHostUpdatePolicyRequest::try_new`].
pub type SeedHostUpdatePolicyRequestTryNewReturn =
    Result<SeedHostUpdatePolicyRequest, SeedHostMoveRecoveryError>;

/// Constructor parameters for [`SeedHostEvictVoluntaryRequest::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostEvictVoluntaryRequestConstructorParams {
    /// Optional specific voluntary `Ciphertext` or `Sidecar` holding root to evict (`None` selects LRU voluntary eviction).
    pub target_root: Option<MerkleRootProduct>,
    /// Optional move-only public single-use stage ticket.
    pub single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Validated move-only request for [`SeedHostOperationKind::EvictVoluntary`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostEvictVoluntaryRequest {
    pub(super) target_root: Option<MerkleRootProduct>,
    pub(super) single_use_ticket: Option<SeedHostSingleUseTicket>,
}

/// Two-arm return alias for [`SeedHostEvictVoluntaryRequest::try_new`].
pub type SeedHostEvictVoluntaryRequestTryNewReturn =
    Result<SeedHostEvictVoluntaryRequest, SeedHostMoveRecoveryError>;

/// Constructor parameters for [`SeedHostChallengeCustodyRequest::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostChallengeCustodyRequestConstructorParams {
    /// Challenged object role (`Ciphertext` or `Sidecar`).
    pub object_role: SeedHostObjectRole,
    /// Authenticated `bytes64` target Merkle root wrapper.
    pub target_root: MerkleRootProduct,
    /// `Request`-phase random streaming Merkle custody challenge product.
    pub challenge_request: MerkleCustodyChallengeProduct,
    /// Optional bounded swarm locators (`0..=MAX_OBJECT_SWARM_LOCATORS`) identifying the challenged holding.
    pub locators: Vec<SwarmLocatorProduct>,
}

/// Validated read-only request for [`SeedHostOperationKind::ChallengeCustody`] (`SW-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostChallengeCustodyRequest {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) target_root: MerkleRootProduct,
    pub(super) challenge_request: MerkleCustodyChallengeProduct,
    pub(super) locators: Vec<SwarmLocatorProduct>,
}

/// Two-arm return alias for [`SeedHostChallengeCustodyRequest::try_new`].
pub type SeedHostChallengeCustodyRequestTryNewReturn =
    Result<SeedHostChallengeCustodyRequest, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostInspectArchiveRequest::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostInspectArchiveRequestConstructorParams {
    /// Optional filter restricting archive inspection to `Ciphertext` or `Sidecar` holdings.
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional filter restricting archive inspection to a single `Ciphertext` or `Sidecar` Merkle root.
    pub target_root: Option<MerkleRootProduct>,
    /// Optional filter restricting archive inspection to a single `DeploymentId`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional filter restricting archive inspection to `Obligated` or `Voluntary` holdings.
    pub holding_kind: Option<SeedHostHoldingKind>,
}

/// Validated read-only request for [`SeedHostOperationKind::InspectArchive`] (`PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostInspectArchiveRequest {
    pub(super) object_role: Option<SeedHostObjectRole>,
    pub(super) target_root: Option<MerkleRootProduct>,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) holding_kind: Option<SeedHostHoldingKind>,
}

/// Two-arm return alias for [`SeedHostInspectArchiveRequest::try_new`].
pub type SeedHostInspectArchiveRequestTryNewReturn =
    Result<SeedHostInspectArchiveRequest, SeedHostDeclarationError>;

/// Closed move-only per-operation payload wrapped by [`SeedHostInput`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum SeedHostOperationPayload {
    /// Custody-pin request (`SeedHostOperationKind::PinCustody`).
    PinCustody(SeedHostPinCustodyRequest),
    /// Saga settlement request (`FinalizeCustody` or `CompensateCustody`).
    Settlement(SeedHostSettlementRequest),
    /// Holding-policy update request (`SeedHostOperationKind::UpdateHoldingPolicy`).
    UpdateHoldingPolicy(SeedHostUpdatePolicyRequest),
    /// Voluntary eviction request (`SeedHostOperationKind::EvictVoluntary`).
    EvictVoluntary(SeedHostEvictVoluntaryRequest),
    /// Random streaming Merkle custody-challenge request (`SeedHostOperationKind::ChallengeCustody`).
    ChallengeCustody(SeedHostChallengeCustodyRequest),
    /// Visible archive inspection request (`SeedHostOperationKind::InspectArchive`).
    InspectArchive(SeedHostInspectArchiveRequest),
}

/// Constructor parameters moving a [`SeedHostOperationPayload`] into [`SeedHostInput::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostInputConstructorParams {
    /// Validated per-operation request payload.
    pub payload: SeedHostOperationPayload,
}

/// Move-only family boundary input pairing a [`SeedHostOperationPayload`] with its descriptor-derived [`SeedHostInputForm`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostInput {
    pub(super) payload: Box<SeedHostOperationPayload>,
    pub(super) input_form: SeedHostInputForm,
}

/// Two-arm return alias for [`SeedHostInput::try_new`].
pub type SeedHostInputTryNewReturn = Result<SeedHostInput, SeedHostMoveRecoveryError>;

/// Pre-effect `NIST SP 800-185` `KMAC256` input-fingerprinting parameters for [`SeedHostInput::compute_input_fingerprint`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostFingerprintParams<'a> {
    /// Enclosing stage idempotency key framed ahead of decoded slot views.
    pub stage_key: &'a StageIdempotencyKey,
    /// Borrowed zeroize-on-drop [`SecretWrapper`] passed to [`SeedHostSingleUseTicket::keyed_digest`].
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
}

/// Two-arm return alias for [`SeedHostInput::compute_input_fingerprint`].
pub type SeedHostInputFingerprintReturn = Result<InputFingerprint, SeedHostDeclarationError>;

/// Pre-effect external service deduplication-identity derivation parameters for [`SeedHostInput::derive_deduplication_identity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeedHostDeduplicationParams<'a> {
    /// Enclosing stage idempotency key from which the `64`-byte child deduplication identity is derived.
    pub stage_key: &'a StageIdempotencyKey,
}

/// Two-arm return alias for [`SeedHostInput::derive_deduplication_identity`].
pub type SeedHostDeduplicationIdentityReturn =
    Result<SeedHostDeduplicationIdentity, SeedHostDeclarationError>;

/// Move-only stage invocation envelope distinguishing a fresh stage input from an in-flight store-custody resume by key (`SW-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum SeedHostInvocationEnvelope {
    /// Fresh invocation carrying a move-only [`SeedHostInput`].
    Fresh(SeedHostInput),
    /// Key-only resumption for an in-flight or lapsed-lease stage whose single-use inputs reside in store custody.
    ResumeByKey,
}

/// Closed per-operation output payload carried inside [`SeedHostOutput`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostOutputPayload {
    /// Outcome of [`SeedHostOperationKind::PinCustody`].
    CustodyPinned {
        /// Resulting provisional or verified holding record.
        holding: SeedHostHoldingRecord,
        /// Optional single-use ticket consumption receipt when a stage ticket was committed.
        commit_receipt: Option<SingleUseCommitReceipt>,
    },
    /// Outcome of [`SeedHostOperationKind::FinalizeCustody`] (forbidding `Provisional` custody state).
    CustodyFinalized {
        /// Finalized non-provisional holding record.
        holding: SeedHostHoldingRecord,
    },
    /// Outcome of [`SeedHostOperationKind::CompensateCustody`].
    CustodyCompensated {
        /// Role of the compensated provisional holding.
        object_role: SeedHostObjectRole,
        /// `Ciphertext` or `Sidecar` Merkle root reclaimed during saga compensation.
        compensated_root: MerkleRootProduct,
        /// Reclaimed byte extent returned to available capacity.
        reclaimed_bytes: u64,
    },
    /// Outcome of [`SeedHostOperationKind::UpdateHoldingPolicy`].
    HoldingPolicyUpdated {
        /// Updated holding record.
        holding: SeedHostHoldingRecord,
        /// Optional single-use ticket consumption receipt when a stage ticket was committed.
        commit_receipt: Option<SingleUseCommitReceipt>,
    },
    /// Outcome of [`SeedHostOperationKind::EvictVoluntary`] (`0..=MAX_EVICTED_ROOTS_PER_CALL`).
    VoluntaryEvicted {
        /// Bounded list of evicted `Voluntary` `Ciphertext` or `Sidecar` Merkle roots.
        evicted_voluntary_roots: Vec<MerkleRootProduct>,
        /// Total voluntary bytes reclaimed by this eviction call.
        reclaimed_bytes: u64,
        /// Optional single-use ticket consumption receipt when a stage ticket was committed.
        commit_receipt: Option<SingleUseCommitReceipt>,
    },
    /// Outcome of [`SeedHostOperationKind::ChallengeCustody`] (`SW-04`).
    CustodyChallengeVerified {
        /// Verified holding record carrying `Some` `audit_status`.
        holding: SeedHostHoldingRecord,
        /// `AuditPacket`-phase random streaming Merkle custody-challenge proof product.
        audit_packet: MerkleCustodyChallengeProduct,
    },
    /// Outcome of [`SeedHostOperationKind::InspectArchive`] (`0..=MAX_ARCHIVE_HOLDING_RECORDS`, visible states only).
    ArchiveSnapshot {
        /// Bounded visible verified holdings (`VerifiedSeeding` or `VerifiedPaused` only).
        holdings: Vec<SeedHostHoldingRecord>,
    },
}

/// Constructor parameters for [`SeedHostOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostOutputConstructorParams {
    /// Operation-specific output payload.
    pub payload: SeedHostOutputPayload,
    /// Post-operation obligated and voluntary capacity accounting snapshot.
    pub capacity_snapshot: SeedHostCapacitySnapshot,
}

/// Validated family boundary output pairing a [`SeedHostOutputPayload`] with a [`SeedHostCapacitySnapshot`].
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, PR-05, BRANCH-OUTPUT-TRY-NEW-VALID
/// // Contract: SeedHostOutput::try_new admits an ArchiveSnapshot containing visible verified holdings and reports InspectArchive operation_kind.
/// // Arrange: an empty visible ArchiveSnapshot payload and an exact 0-byte SeedHostCapacitySnapshot.
/// // Act: construct SeedHostOutput::try_new and inspect operation_kind and capacity_snapshot.
/// // Assert: operation_kind equals InspectArchive and total_held_bytes equals 0.
/// use seed_host_port::declaration::{
///     SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostCapacitySnapshot,
///     SeedHostCapacitySnapshotConstructorParams, SeedHostDeclarationError, SeedHostEvictionPolicy,
///     SeedHostOperationKind, SeedHostOutput, SeedHostOutputConstructorParams,
///     SeedHostOutputPayload, SeedHostQuotaMode, VoluntaryHoldingPolicy,
/// };
///
/// // Arrange
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let snapshot = SeedHostCapacitySnapshot::try_new(SeedHostCapacitySnapshotConstructorParams {
///     capacity_quota: quota,
///     eviction_policy: SeedHostEvictionPolicy::EvictVoluntaryLru,
///     voluntary_policy: VoluntaryHoldingPolicy::NothingBeyondObligation,
///     obligated_bytes: 0,
///     voluntary_bytes: 0,
///     total_held_bytes: 0,
///     obligated_object_count: 0,
///     voluntary_object_count: 0,
/// })?;
///
/// // Act
/// let output = SeedHostOutput::try_new(SeedHostOutputConstructorParams {
///     payload: SeedHostOutputPayload::ArchiveSnapshot {
///         holdings: Vec::new(),
///     },
///     capacity_snapshot: snapshot,
/// })?;
///
/// // Assert
/// assert_eq!(output.operation_kind(), SeedHostOperationKind::InspectArchive);
/// assert_eq!(output.capacity_snapshot().total_held_bytes(), 0);
/// # Ok::<(), SeedHostDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostOutput {
    pub(super) payload: SeedHostOutputPayload,
    pub(super) capacity_snapshot: SeedHostCapacitySnapshot,
}

/// Two-arm return alias for [`SeedHostOutput::try_new`].
pub type SeedHostOutputTryNewReturn = Result<SeedHostOutput, SeedHostDeclarationError>;
