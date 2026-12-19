//! Move-only public single-use stage tickets, single-use move-recovery errors, holding records, capacity snapshots, and `bytes64` deduplication identities for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::deployment_identity::{
    DeploymentId, ParameterSetDigest, SingleUseDeploymentId,
};
use protocol_products::merkle_commitment::MerkleRootProduct;
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::SeedHostDeclarationError;
use super::interface_forms::SeedHostCapacityQuota;
use super::interface_identifiers::{
    ObjectSeedingDirective, SEED_HOST_DEDUPLICATION_ID_BYTES, SeedHostCustodyAuditStatus,
    SeedHostCustodyState, SeedHostEvictionPolicy, SeedHostHoldingKind, SeedHostObjectRole,
    VoluntaryHoldingPolicy,
};

/// Move-only public single-use payload wrapped inside [`SeedHostSingleUseTicket`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum SeedHostSingleUseTicketPayload {
    /// Non-reusable registry-assigned `deployment_id` allocation token ([`SingleUseDeploymentId`]).
    DeploymentAllocation(SingleUseDeploymentId),
    /// Non-secret operator or device `PresenceConfirmationNonce` single-use token ([`SingleUseWrapper`]).
    PresenceConfirmation(SingleUseWrapper),
}

/// Constructor parameters moving a [`SeedHostSingleUseTicketPayload`] into [`SeedHostSingleUseTicket::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostSingleUseTicketConstructorParams {
    /// Move-only public single-use stage ticket payload.
    pub payload: SeedHostSingleUseTicketPayload,
}

/// Move-only public single-use stage ticket forbidding secret-backed single-use wrappers (`SW-03`, `SW-07`).
///
/// # Examples
///
/// ```
/// // Covers: SW-03@v2, SW-07, BRANCH-TICKET-TRY-NEW-VALID, BRANCH-TICKET-COMMIT-SUCCESS
/// // Contract: SeedHostSingleUseTicket wraps a SingleUseDeploymentId allocation and commits once under DurableStoreCustody into a recorded DeploymentId.
/// // Arrange: a non-zero 64-byte SingleUseDeploymentId under CanonicalBytes64.
/// // Act: construct SeedHostSingleUseTicket and consume via commit_for_custody_or_emission(DurableStoreCustody).
/// // Assert: commit receipt records DurableStoreCustody and emitted_deployment_id is Some matching CanonicalBytes64.
/// use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor, DeploymentIdView,
///     SingleUseDeploymentId, SingleUseDeploymentIdConstructorParams,
/// };
/// use seed_host_port::declaration::{
///     SeedHostSingleUseTicket, SeedHostSingleUseTicketConstructorParams,
///     SeedHostSingleUseTicketPayload,
/// };
///
/// // Arrange
/// let allocation = SingleUseDeploymentId::try_new(SingleUseDeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let ticket = SeedHostSingleUseTicket::try_new(SeedHostSingleUseTicketConstructorParams {
///     payload: SeedHostSingleUseTicketPayload::DeploymentAllocation(allocation),
/// })
/// .map_err(|err| err.reason().clone())?;
///
/// // Act
/// let committed = ticket
///     .commit_for_custody_or_emission(SingleUseCommitParams {
///         mode: SingleUseCommitMode::DurableStoreCustody,
///     })
///     .map_err(|err| err.reason().clone())?;
///
/// // Assert
/// assert_eq!(committed.commit_receipt.commit_mode, SingleUseCommitMode::DurableStoreCustody);
/// assert_eq!(
///     committed.emitted_deployment_id.as_ref().map(DeploymentId::form_descriptor),
///     Some(DeploymentIdFormDescriptor::CanonicalBytes64)
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SeedHostSingleUseTicket {
    pub(super) payload: SeedHostSingleUseTicketPayload,
}

/// Move-only pre-effect construction refusal returning an unconsumed [`SingleUseWrapper`] alongside its typed [`SeedHostDeclarationError`].
pub struct SeedHostSingleUseTicketError {
    pub(super) reason: Box<SeedHostDeclarationError>,
    pub(super) unconsumed_wrapper: Option<Box<SingleUseWrapper>>,
}

/// Two-arm return alias for [`SeedHostSingleUseTicket::try_new`].
pub type SeedHostSingleUseTicketTryNewReturn =
    Result<SeedHostSingleUseTicket, SeedHostSingleUseTicketError>;

/// Domain-separated `NIST SP 800-185` `KMAC256` fingerprinting parameters for [`SeedHostSingleUseTicket::keyed_digest`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostTicketDigestParams<'a> {
    /// Borrowed zeroize-on-drop [`SecretWrapper`] used when fingerprinting [`SingleUseDeploymentId`] allocations.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Public stage transcript context slice.
    pub context: &'a [u8],
}

/// Two-arm `64`-byte `KMAC256` digest return alias for [`SeedHostSingleUseTicket::keyed_digest`].
pub type SeedHostTicketKeyedDigestReturn = Result<KeyedDigest, SeedHostDeclarationError>;

/// Secret-free single-use commit receipt paired with any recorded [`DeploymentId`] emitted upon consuming [`SeedHostSingleUseTicket`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SeedHostCommittedTicket {
    /// Secret-free consumption receipt recording form descriptor and admitted commit mode.
    pub commit_receipt: SingleUseCommitReceipt,
    /// Recorded [`DeploymentId`] when a `DeploymentAllocation` ticket was consumed, or `None` for `PresenceConfirmation`.
    pub emitted_deployment_id: Option<DeploymentId>,
}

/// Move-only pre-effect commit refusal pairing a typed [`SeedHostDeclarationError`] with the unconsumed [`SeedHostSingleUseTicket`].
pub struct SeedHostTicketCommitError {
    pub(super) reason: Box<SeedHostDeclarationError>,
    pub(super) unconsumed: Box<SeedHostSingleUseTicket>,
}

/// Two-arm consuming transition return alias for [`SeedHostSingleUseTicket::commit_for_custody_or_emission`].
pub type SeedHostTicketCommitReturn = Result<SeedHostCommittedTicket, SeedHostTicketCommitError>;

/// Decomposed owned parts of a [`SeedHostMoveRecoveryError`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SeedHostMoveRecoveryParts {
    /// Secret-free typed declaration or request validation error.
    pub reason: SeedHostDeclarationError,
    /// Unconsumed move-only [`SeedHostSingleUseTicket`] preserved across failed pre-effect request construction.
    pub unconsumed_ticket: Option<SeedHostSingleUseTicket>,
}

/// Move-only pre-effect validation refusal preserving any handed [`SeedHostSingleUseTicket`] (`SW-07`).
pub struct SeedHostMoveRecoveryError {
    pub(super) reason: Box<SeedHostDeclarationError>,
    pub(super) unconsumed_ticket: Option<Box<SeedHostSingleUseTicket>>,
}

/// Constructor parameters for [`SeedHostHoldingRecord::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostHoldingRecordConstructorParams {
    /// Ciphertext or header-sidecar role of the held object.
    pub object_role: SeedHostObjectRole,
    /// Authenticated `bytes64` object Merkle root wrapper.
    pub object_root: MerkleRootProduct,
    /// Optional bound `DeploymentId`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional bound `ParameterSetDigest` (`Sidecar` holdings only).
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional validated `PieceGeometryProduct` (`Ciphertext` holdings only, matching `total_byte_length`).
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Total committed object byte length.
    pub total_byte_length: u64,
    /// Obligated or voluntary retention reason.
    pub holding_kind: SeedHostHoldingKind,
    /// Active swarm seeding directive (`Seed` or `DoNotSeed`).
    pub seeding_directive: ObjectSeedingDirective,
    /// Current custody lifecycle state.
    pub custody_state: SeedHostCustodyState,
    /// Custody verification provenance (`Some` on `VerifiedSeeding`/`VerifiedPaused`, `None` on `Provisional`/`ResumingTransfer`).
    pub audit_status: Option<SeedHostCustodyAuditStatus>,
    /// Bounded swarm locators attached to this holding (`0..=MAX_OBJECT_SWARM_LOCATORS`).
    pub locators: Vec<SwarmLocatorProduct>,
}

/// Validated `bytes64`-root-keyed ciphertext or header-sidecar holding record (`SW-03`, `SW-04`, `SW-05`, `PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedHostHoldingRecord {
    pub(super) object_role: SeedHostObjectRole,
    pub(super) object_root: MerkleRootProduct,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) parameter_set_digest: Option<ParameterSetDigest>,
    pub(super) piece_geometry: Option<PieceGeometryProduct>,
    pub(super) total_byte_length: u64,
    pub(super) holding_kind: SeedHostHoldingKind,
    pub(super) seeding_directive: ObjectSeedingDirective,
    pub(super) custody_state: SeedHostCustodyState,
    pub(super) audit_status: Option<SeedHostCustodyAuditStatus>,
    pub(super) locators: Vec<SwarmLocatorProduct>,
}

/// Two-arm return alias for [`SeedHostHoldingRecord::try_new`].
pub type SeedHostHoldingRecordTryNewReturn =
    Result<SeedHostHoldingRecord, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostCapacitySnapshot::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeedHostCapacitySnapshotConstructorParams {
    /// Active capacity ceiling governing the store.
    pub capacity_quota: SeedHostCapacityQuota,
    /// Active over-quota eviction policy.
    pub eviction_policy: SeedHostEvictionPolicy,
    /// Active voluntary post-use retention policy.
    pub voluntary_policy: VoluntaryHoldingPolicy,
    /// Total bytes occupied by `Obligated` holdings.
    pub obligated_bytes: u64,
    /// Total bytes occupied by `Voluntary` holdings.
    pub voluntary_bytes: u64,
    /// Exact overflow-checked sum `obligated_bytes + voluntary_bytes`.
    pub total_held_bytes: u64,
    /// Count of held `Obligated` objects.
    pub obligated_object_count: u64,
    /// Count of held `Voluntary` objects.
    pub voluntary_object_count: u64,
}

/// Validated byte-and-object accounting snapshot across obligated and voluntary holdings (`SW-05`, `PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SeedHostCapacitySnapshot {
    pub(super) capacity_quota: SeedHostCapacityQuota,
    pub(super) eviction_policy: SeedHostEvictionPolicy,
    pub(super) voluntary_policy: VoluntaryHoldingPolicy,
    pub(super) obligated_bytes: u64,
    pub(super) voluntary_bytes: u64,
    pub(super) total_held_bytes: u64,
    pub(super) obligated_object_count: u64,
    pub(super) voluntary_object_count: u64,
}

/// Two-arm return alias for [`SeedHostCapacitySnapshot::try_new`].
pub type SeedHostCapacitySnapshotTryNewReturn =
    Result<SeedHostCapacitySnapshot, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostDeduplicationIdentity::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostDeduplicationIdentityConstructorParams {
    /// Non-zero `64`-byte (`512`-bit) pre-effect external deduplication digest.
    pub bytes: [u8; SEED_HOST_DEDUPLICATION_ID_BYTES],
}

/// Validated non-zero `64`-byte pre-effect external service deduplication identity (`SW-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostDeduplicationIdentity {
    pub(super) bytes: [u8; SEED_HOST_DEDUPLICATION_ID_BYTES],
}

/// Two-arm return alias for [`SeedHostDeduplicationIdentity::try_new`].
pub type SeedHostDeduplicationIdentityTryNewReturn =
    Result<SeedHostDeduplicationIdentity, SeedHostDeclarationError>;
