//! Concrete-independent family-level refusal details and narrowed refusal subsets for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, IdempotencyScopeKind, ObservedSettlementOutcome,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleRootForm};

use crate::declaration::{
    CasCiphertextIsolationForm, CasEvictionWarningKind, CasHitAccessBoundaryForm, CasIdentifier,
    CasInputSlotName, CasPinFormDescriptor, CasProjectPinId, CasQuotaBytes, CasSymlinkPolicyForm,
    CasTarballByteLimit,
};

/// Narrowed subset of the fifteen refusal causes eligible to return an unconsumed single-use wrapper on [`super::CasPreEffectDisposition`] and observable without a ticket on [`super::CasPostCustodyDisposition`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasTicketEligibleRefusalDetail {
    /// Receipt form check failed for `expected_slot`.
    ReceiptFormRefusal {
        /// Named CAS input slot whose receipt form failed validation.
        expected_slot: CasInputSlotName,
    },
    /// Reused idempotency key was presented with a distinct payload fingerprint.
    KeyPayloadMismatch,
    /// Presented idempotency key carried an invalid execution scope for this CAS operation.
    InvalidIdempotencyScope {
        /// Rejected [`IdempotencyScopeKind`] observed on the envelope.
        actual_scope: IdempotencyScopeKind,
    },
    /// Computed `CT-MERKLE-512-4K-V1` plaintext root disagreed with the declared `expected_root` (`PR-04`).
    MerkleRootMismatch {
        /// Expected `CT-MERKLE-512-4K-V1` root commitment.
        expected_root: CtMerkle512Root,
        /// Computed `CT-MERKLE-512-4K-V1` root commitment over received bytes.
        computed_root: CtMerkle512Root,
    },
    /// Non-`PlaintextPublic` `CT-MERKLE-512-4K-V1` root form was refused by plaintext CAS (`PR-04`).
    NonPlaintextPublicRootRejected {
        /// Rejected Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Artifact tarball stream ended before supplying `declared_total_bytes` (`PR-04`).
    IncompleteArtifactStream {
        /// Total tarball byte length declared up front.
        declared_total_bytes: u64,
        /// Actual byte count received prior to stream termination.
        received_bytes: u64,
    },
    /// Tarball payload length exceeded the declared `max_tarball_bytes` ceiling (`PR-04`).
    TarballByteLengthExceedsLimit {
        /// Actual or declared tarball byte length that exceeded the ceiling.
        actual_bytes: u64,
        /// Bounded per-tarball ceiling enforced by the member.
        max_tarball_bytes: CasTarballByteLimit,
    },
    /// Tarball contained a symlink entry refused under zero-symlink policy (`PR-04`).
    SymlinkEntryRejected,
    /// Secret-bearing payload or form was refused from plaintext CAS storage (`PR-04`).
    SecretMaterialForbiddenInPlaintextCas {
        /// Closed form descriptor identifying the rejected secret material without leaking raw bytes.
        secret_form: SecretFormDescriptor,
    },
    /// Authorized ciphertext decryption commit failed deployment provenance form validation (`PR-04`).
    DeploymentProvenanceRefusal {
        /// Rejected deployment identity form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Plaintext CAS retention quota ceiling could not accommodate `required_bytes` (`PR-05`).
    QuotaExceeded {
        /// Positive plaintext CAS quota ceiling in bytes.
        quota_ceiling: CasQuotaBytes,
        /// Bytes currently pinned by live projects.
        pinned_bytes: u64,
        /// Bytes required to commit the incoming tarball.
        required_bytes: u64,
        /// Evictable unpinned bytes available under current policy.
        available_evictable_bytes: u64,
    },
    /// Evicting an unpinned non-re-authorizable plaintext entry was refused under policy (`PR-05`).
    NonReauthorizableEvictionRefused {
        /// Candidate `CT-MERKLE-512-4K-V1` root whose eviction was refused.
        candidate_root: CtMerkle512Root,
        /// Eviction warning classification identifying the non-re-authorizable hazard.
        warning_kind: CasEvictionWarningKind,
    },
    /// Live-project pin state conflicted with the requested pin, unpin, or eviction action (`PR-05`).
    LiveProjectPinConflict {
        /// Target `CT-MERKLE-512-4K-V1` root involved in the pin conflict.
        target_root: CtMerkle512Root,
        /// Non-zero `64`-byte live-project pin identifier.
        project_pin_id: CasProjectPinId,
        /// Pin disposition form descriptor governing the conflicting request.
        pin_form: CasPinFormDescriptor,
    },
    /// Requested or observed CAS policy flags violated zero-symlink, ciphertext-isolation, or local-hit guarantees (`PR-04`, `PR-05`, `PR-06`).
    PolicyViolation {
        /// Observed symlink policy descriptor.
        symlink_policy: CasSymlinkPolicyForm,
        /// Observed ciphertext-store isolation descriptor.
        ciphertext_isolation: CasCiphertextIsolationForm,
        /// Observed local hit access-boundary descriptor.
        hit_access_boundary: CasHitAccessBoundaryForm,
    },
    /// Target plaintext artifact was absent from local CAS without accessing swarm, chain, entitlement, or decryption paths (`PR-06`).
    ArtifactNotFound {
        /// Target `CT-MERKLE-512-4K-V1` root not found in local CAS.
        target_root: CtMerkle512Root,
    },
}

/// Narrowed subset of the three mutating-operation saga-custody refusals that must carry zero unconsumed single-use wrapper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasTicketlessIrreversibleRefusalDetail {
    /// Idempotency store replayed a previously settled external-service failure as a data-only observation.
    ReplayedFailure {
        /// Narrowed data-only observed settlement outcome carrying zero stored error objects or secrets.
        outcome: ObservedSettlementOutcome,
    },
    /// Single-use settled output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput,
    /// `ResumeByKey` referenced an execution idempotency key with no durable store record.
    UnknownResumeKey {
        /// Narrowed non-`SagaRun` execution idempotency key that was not found.
        idempotency_key: ExecutionStageIdempotencyKey,
    },
}

/// Narrowed refusal selector admitted under [`super::CasPostCustodyDisposition`] during mutating-operation reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasPostCustodyEligibleRefusalDetail {
    /// Any of the fifteen ticket-eligible refusal causes observed post-custody with zero residual ticket.
    TicketEligible(CasTicketEligibleRefusalDetail),
    /// Active lease held by another worker conflicted with post-custody reconciliation or settlement.
    LiveLeaseConflict,
}

/// Closed concrete-independent family-level refusal detail covering all twenty-one CAS refusal causes (`PR-04`, `PR-05`, `PR-06`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: PR-04, PR-05, PR-06, XA-04, BRANCH-REFUSAL-SUBSET-WIDEN, BRANCH-REFUSAL-RECOVERY-DISCARD-AND-REFETCH, BRANCH-REFUSAL-RECOVERY-QUOTA-AND-PINNING, BRANCH-REFUSAL-RECOVERY-ADVANCE-SOURCE
/// // Contract: narrowed refusal subsets widen infallibly to CasRefusalDetail and map to safe recovery actions without insecure bypasses.
/// // Arrange: SymlinkEntryRejected (PR-04), NonReauthorizableEvictionRefused (PR-05), and ArtifactNotFound (PR-06) ticket-eligible refusal details.
/// // Act: widen all three to CasRefusalDetail and read recovery_action().
/// // Assert: SymlinkEntryRejected maps to DiscardStagedBytesAndRefetchVerifiedSource, NonReauthorizableEvictionRefused maps to AdjustPlaintextQuotaOrUnpinInactiveProjects, and ArtifactNotFound maps to AdvanceToNextResolutionSource.
/// use cas_port::declaration::CasEvictionWarningKind;
/// use cas_port::error::{CasRecoveryAction, CasTicketEligibleRefusalDetail};
/// use protocol_products::merkle_commitment::{
///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x5A_u8; MERKLE_ROOT_BYTE_LENGTH],
/// })?;
/// let symlink = CasTicketEligibleRefusalDetail::SymlinkEntryRejected.into_refusal_detail();
/// let eviction = CasTicketEligibleRefusalDetail::NonReauthorizableEvictionRefused {
///     candidate_root: root,
///     warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
/// }
/// .into_refusal_detail();
/// let missing =
///     CasTicketEligibleRefusalDetail::ArtifactNotFound { target_root: root }.into_refusal_detail();
///
/// // Act
/// let symlink_action = symlink.recovery_action();
/// let eviction_action = eviction.recovery_action();
/// let missing_action = missing.recovery_action();
///
/// // Assert
/// assert_eq!(
///     symlink_action,
///     CasRecoveryAction::DiscardStagedBytesAndRefetchVerifiedSource
/// );
/// assert_eq!(
///     eviction_action,
///     CasRecoveryAction::AdjustPlaintextQuotaOrUnpinInactiveProjects
/// );
/// assert_eq!(
///     missing_action,
///     CasRecoveryAction::AdvanceToNextResolutionSource
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasRefusalDetail {
    /// Requested CAS member identifier was not selected in the active family wiring.
    UnselectedIdentifier {
        /// Unselected CAS member identifier.
        identifier: CasIdentifier,
    },
    /// `ResumeByKey` envelope was presented to a side-effect-free read-only CAS operation.
    ResumeByKeyRefusedOnReadOnlyOperation,
    /// Active lease held by another worker conflicted with this mutating CAS operation.
    LiveLeaseConflict,
    /// Idempotency store replayed a previously settled external-service failure as a data-only observation.
    ReplayedFailure {
        /// Narrowed data-only observed settlement outcome carrying zero stored error objects or secrets.
        outcome: ObservedSettlementOutcome,
    },
    /// Single-use settled output was already claimed once and erased.
    AlreadyClaimedSingleUseOutput,
    /// `ResumeByKey` referenced an execution idempotency key with no durable store record.
    UnknownResumeKey {
        /// Narrowed non-`SagaRun` execution idempotency key that was not found.
        idempotency_key: ExecutionStageIdempotencyKey,
    },
    /// Receipt form check failed for `expected_slot`.
    ReceiptFormRefusal {
        /// Named CAS input slot whose receipt form failed validation.
        expected_slot: CasInputSlotName,
    },
    /// Reused idempotency key was presented with a distinct payload fingerprint.
    KeyPayloadMismatch,
    /// Presented idempotency key carried an invalid execution scope for this CAS operation.
    InvalidIdempotencyScope {
        /// Rejected [`IdempotencyScopeKind`] observed on the envelope.
        actual_scope: IdempotencyScopeKind,
    },
    /// Computed `CT-MERKLE-512-4K-V1` plaintext root disagreed with the declared `expected_root` (`PR-04`).
    MerkleRootMismatch {
        /// Expected `CT-MERKLE-512-4K-V1` root commitment.
        expected_root: CtMerkle512Root,
        /// Computed `CT-MERKLE-512-4K-V1` root commitment over received bytes.
        computed_root: CtMerkle512Root,
    },
    /// Non-`PlaintextPublic` `CT-MERKLE-512-4K-V1` root form was refused by plaintext CAS (`PR-04`).
    NonPlaintextPublicRootRejected {
        /// Rejected Merkle root form descriptor.
        actual_form: MerkleRootForm,
    },
    /// Artifact tarball stream ended before supplying `declared_total_bytes` (`PR-04`).
    IncompleteArtifactStream {
        /// Total tarball byte length declared up front.
        declared_total_bytes: u64,
        /// Actual byte count received prior to stream termination.
        received_bytes: u64,
    },
    /// Tarball payload length exceeded the declared `max_tarball_bytes` ceiling (`PR-04`).
    TarballByteLengthExceedsLimit {
        /// Actual or declared tarball byte length that exceeded the ceiling.
        actual_bytes: u64,
        /// Bounded per-tarball ceiling enforced by the member.
        max_tarball_bytes: CasTarballByteLimit,
    },
    /// Tarball contained a symlink entry refused under zero-symlink policy (`PR-04`).
    SymlinkEntryRejected,
    /// Secret-bearing payload or form was refused from plaintext CAS storage (`PR-04`).
    SecretMaterialForbiddenInPlaintextCas {
        /// Closed form descriptor identifying the rejected secret material without leaking raw bytes.
        secret_form: SecretFormDescriptor,
    },
    /// Authorized ciphertext decryption commit failed deployment provenance form validation (`PR-04`).
    DeploymentProvenanceRefusal {
        /// Rejected deployment identity form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Plaintext CAS retention quota ceiling could not accommodate `required_bytes` (`PR-05`).
    QuotaExceeded {
        /// Positive plaintext CAS quota ceiling in bytes.
        quota_ceiling: CasQuotaBytes,
        /// Bytes currently pinned by live projects.
        pinned_bytes: u64,
        /// Bytes required to commit the incoming tarball.
        required_bytes: u64,
        /// Evictable unpinned bytes available under current policy.
        available_evictable_bytes: u64,
    },
    /// Evicting an unpinned non-re-authorizable plaintext entry was refused under policy (`PR-05`).
    NonReauthorizableEvictionRefused {
        /// Candidate `CT-MERKLE-512-4K-V1` root whose eviction was refused.
        candidate_root: CtMerkle512Root,
        /// Eviction warning classification identifying the non-re-authorizable hazard.
        warning_kind: CasEvictionWarningKind,
    },
    /// Live-project pin state conflicted with the requested pin, unpin, or eviction action (`PR-05`).
    LiveProjectPinConflict {
        /// Target `CT-MERKLE-512-4K-V1` root involved in the pin conflict.
        target_root: CtMerkle512Root,
        /// Non-zero `64`-byte live-project pin identifier.
        project_pin_id: CasProjectPinId,
        /// Pin disposition form descriptor governing the conflicting request.
        pin_form: CasPinFormDescriptor,
    },
    /// Requested or observed CAS policy flags violated zero-symlink, ciphertext-isolation, or local-hit guarantees (`PR-04`, `PR-05`, `PR-06`).
    PolicyViolation {
        /// Observed symlink policy descriptor.
        symlink_policy: CasSymlinkPolicyForm,
        /// Observed ciphertext-store isolation descriptor.
        ciphertext_isolation: CasCiphertextIsolationForm,
        /// Observed local hit access-boundary descriptor.
        hit_access_boundary: CasHitAccessBoundaryForm,
    },
    /// Target plaintext artifact was absent from local CAS without accessing swarm, chain, entitlement, or decryption paths (`PR-06`).
    ArtifactNotFound {
        /// Target `CT-MERKLE-512-4K-V1` root not found in local CAS.
        target_root: CtMerkle512Root,
    },
}

/// Closed consuming narrowing sum partitioning [`CasRefusalDetail`] into its five invariant-preserving subsets without re-validating fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasRefusalDetailNarrowing {
    /// Unselected CAS member identifier refusal.
    UnselectedIdentifier {
        /// Unselected CAS member identifier.
        identifier: CasIdentifier,
    },
    /// `ResumeByKey` refusal on a read-only CAS operation.
    ResumeByKeyRefusedOnReadOnlyOperation,
    /// Active lease conflict on a mutating CAS operation.
    LiveLeaseConflict,
    /// Any of the fifteen ticket-eligible refusal details.
    TicketEligible(CasTicketEligibleRefusalDetail),
    /// Any of the three ticketless irreversible saga-custody refusal details.
    TicketlessIrreversible(CasTicketlessIrreversibleRefusalDetail),
}
