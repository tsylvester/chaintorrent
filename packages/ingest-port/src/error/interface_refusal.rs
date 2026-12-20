//! Closed family-level refusal detail enums and narrowed recoverable versus non-recoverable subsets for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, InputFingerprint, ObservedSettlementOutcome,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use crate::declaration::{
    IngestAttestationSchemePolicy, IngestCallBudget, IngestDeclarationError, IngestIdentifier,
    IngestTransientFailureKind, UpstreamTarballSizeCeiling,
};

use super::interface_identifiers::{
    IngestBoundarySlot, IngestDisposition, IngestFailedCapability, IngestRecoveryAction,
    PreEffectIngestDisposition,
};

/// Closed family-level refusal detail carrying zero concrete or vendor types (`FF-01`, `PC-02`, `XA-04`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, XA-04, LC08, S30, BRANCH-REFUSAL-DETAIL-UPSTREAM-FETCH-AND-TARBALL-CLASSIFICATION, BRANCH-REFUSAL-DETAIL-ATTESTATION-AND-ESCROW-CLASSIFICATION
/// // Contract: IngestRefusalDetail projects deterministic canonical disposition, failed capability, safe recovery action, and lossless narrowing across fetch, attestation, and escrow refusals.
/// // Arrange: UpstreamPackageNotFound and DisallowedAttestationScheme refusal details.
/// // Act: project canonical_disposition, failed_capability, recovery_action, admits_single_use_recovery, and into_narrowing.
/// // Assert: each refusal projects its exact concrete-independent classification and round-trips through RecoverableIngestRefusalDetail.
/// use ingest_port::declaration::{IngestAttestationSchemePolicy, IngestIdentifier};
/// use ingest_port::error::{
///     IngestDisposition, IngestFailedCapability, IngestRecoveryAction, IngestRefusalDetail,
///     IngestRefusalDetailNarrowing,
/// };
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let not_found = IngestRefusalDetail::UpstreamPackageNotFound {
///     source_id: IngestIdentifier::Npm,
/// };
/// let bad_scheme = IngestRefusalDetail::DisallowedAttestationScheme {
///     policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///     scheme_id: SignatureSchemeId::MlDsa87,
/// };
///
/// // Act
/// let nf_class = (
///     not_found.canonical_disposition(),
///     not_found.failed_capability(),
///     not_found.recovery_action(),
///     not_found.admits_single_use_recovery(),
/// );
/// let bs_class = (
///     bad_scheme.canonical_disposition(),
///     bad_scheme.failed_capability(),
///     bad_scheme.recovery_action(),
///     bad_scheme.admits_single_use_recovery(),
/// );
/// let narrowed = bad_scheme.clone().into_narrowing();
///
/// // Assert
/// assert_eq!(
///     nf_class,
///     (
///         IngestDisposition::ValueRefusal,
///         IngestFailedCapability::UpstreamTransport,
///         IngestRecoveryAction::FallbackToSwarmGrantOrCache,
///         true,
///     )
/// );
/// assert_eq!(
///     bs_class,
///     (
///         IngestDisposition::ValueRefusal,
///         IngestFailedCapability::AttestationVerification,
///         IngestRecoveryAction::InspectPackageSpecifierAndLockfile,
///         true,
///     )
/// );
/// match narrowed {
///     IngestRefusalDetailNarrowing::Recoverable(recoverable) => {
///         assert_eq!(recoverable.into_refusal_detail(), bad_scheme);
///     }
///     IngestRefusalDetailNarrowing::NonRecoverable(_) => {
///         assert!(!bad_scheme.admits_single_use_recovery());
///     }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestRefusalDetail {
    /// Boundary receipt failed form conformance for `slot`.
    ReceiptFormRefusal {
        /// Boundary input or output slot whose receipt failed form validation.
        slot: IngestBoundarySlot,
    },
    /// Declaration or boundary product validation refusal propagated unchanged from [`crate::declaration`].
    DeclarationOrProductValidation {
        /// Underlying [`IngestDeclarationError`] preserved unchanged for `Error::source`.
        error: IngestDeclarationError,
    },
    /// Call targeted an [`IngestIdentifier`] not admitted by the active plan selection.
    UnselectedIdentifier {
        /// Unselected upstream ingest member identifier.
        identifier: IngestIdentifier,
    },
    /// Stage idempotency key carried a disallowed `SagaRun`, `SagaCompensation`, or `SagaFinalizer` scope.
    DisallowedIdempotencyScope {
        /// Rejected [`IdempotencyScopeKind`].
        scope_kind: IdempotencyScopeKind,
    },
    /// Replayed data-only settled failure outcome from durable execution records.
    ReplayedFailure {
        /// Data-only [`ObservedSettlementOutcome`] carrying zero stored error objects.
        outcome: ObservedSettlementOutcome,
    },
    /// Active lease conflict prevented starting or taking over execution.
    LiveLeaseConflict {
        /// Optional fencing token of the conflicting active lease.
        active_fencing_token: Option<FencingToken>,
    },
    /// Idempotency key was reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch {
        /// Recorded expected [`InputFingerprint`].
        expected_fingerprint: InputFingerprint,
        /// Presented mismatched [`InputFingerprint`].
        actual_fingerprint: InputFingerprint,
    },
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
    /// Non-retryable upstream HTTP `404` package or version absence (`FF-01`).
    UpstreamPackageNotFound {
        /// Upstream ingest source reporting package absence.
        source_id: IngestIdentifier,
    },
    /// Transient upstream timeouts, `429` rate limits, or `5xx` outages exhausted the declared retry/deadline budget (`FF-01`).
    TransientUpstreamExhausted {
        /// Final transient upstream failure kind observed when the budget ran out.
        last_failure: IngestTransientFailureKind,
        /// Total fetch attempts performed before exhaustion.
        attempts_made: u8,
        /// Declared deadline and retry budget that was exhausted.
        budget: IngestCallBudget,
    },
    /// Upstream fetch profile was not `TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` (`FF-01`).
    DisallowedTlsProfile {
        /// Rejected TLS profile form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Upstream response violated immutable tarball mutability posture (`FF-01`).
    MutableUpstreamResponse {
        /// Upstream ingest source returning a mutable response.
        source_id: IngestIdentifier,
    },
    /// Upstream tarball payload was `0` bytes, disagreed with `Content-Length`, or exceeded `ceiling` ahead of CAS commit (`FF-01`).
    TarballByteBoundViolation {
        /// Observed raw tarball byte count.
        actual_bytes: u64,
        /// Optional declared HTTP `Content-Length` header value.
        declared_content_length: Option<u64>,
        /// Enforced upstream tarball byte ceiling.
        ceiling: UpstreamTarballSizeCeiling,
    },
    /// Corrupted tarball or non-`CtMerkle512_4kV1` commitment root refused before CAS commit (`FF-01`, `PC-02`).
    TarballCommitmentMismatch {
        /// Optional expected Option C1 `CT-MERKLE-512-4K-V1` plaintext root.
        expected_root: Option<CtMerkle512Root>,
        /// Computed Option C1 `CT-MERKLE-512-4K-V1` plaintext root.
        computed_root: CtMerkle512Root,
        /// Required commitment scheme identifier.
        required_scheme: CommitmentSchemeId,
    },
    /// Candidate upstream release-attestation signature scheme violated `LC08`/`S30` policy.
    DisallowedAttestationScheme {
        /// Enforced upstream attestation signature-scheme policy.
        policy: IngestAttestationSchemePolicy,
        /// Disallowed cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Governance `SourceKey` was unpublished, not yet active, or revoked at `observed_at_unix_millis` (`PC-02`, `LC08`).
    UntrustedOrInactiveSourceKey {
        /// Rejected `64`-byte `SourceKey` identifier.
        source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Observation timestamp in Unix milliseconds.
        observed_at_unix_millis: u64,
    },
    /// Forged `ECDSA P-256` / `P-384` release-attestation signature or mismatched `name@version:integrity` preimage (`FF-01`, `LC08`).
    InvalidReleaseAttestationSignature {
        /// Signature scheme claimed by the rejected attestation.
        scheme_id: SignatureSchemeId,
        /// `64`-byte `SourceKey` identifier claimed by the rejected attestation.
        source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// `PC-02` escrow provenance record listed its live `asset_root` inside `superseded_dead_roots`.
    EscrowDeadRootConflict {
        /// Offending Option C1 `CT-MERKLE-512-4K-V1` root appearing in both live and dead positions.
        offending_root: CtMerkle512Root,
    },
    /// `PC-02` escrow identity descriptors deviated from canonical `bytes64` forms.
    EscrowIdentityFormMismatch {
        /// Observed `DeploymentId` form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Observed `ParameterSetDigest` form descriptor.
        parameter_set_form: ParameterSetDigestFormDescriptor,
    },
}

/// Narrowed pre-effect subset of [`IngestRefusalDetail`] admitting single-use wrapper recovery by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoverableIngestRefusalDetail {
    /// Boundary receipt failed form conformance for `slot`.
    ReceiptFormRefusal {
        /// Boundary input or output slot whose receipt failed form validation.
        slot: IngestBoundarySlot,
    },
    /// Declaration or boundary product validation refusal propagated unchanged from [`crate::declaration`].
    DeclarationOrProductValidation {
        /// Underlying [`IngestDeclarationError`] preserved unchanged for `Error::source`.
        error: IngestDeclarationError,
    },
    /// Call targeted an [`IngestIdentifier`] not admitted by the active plan selection.
    UnselectedIdentifier {
        /// Unselected upstream ingest member identifier.
        identifier: IngestIdentifier,
    },
    /// Stage idempotency key carried a disallowed `SagaRun`, `SagaCompensation`, or `SagaFinalizer` scope.
    DisallowedIdempotencyScope {
        /// Rejected [`IdempotencyScopeKind`].
        scope_kind: IdempotencyScopeKind,
    },
    /// Active lease conflict prevented starting or taking over execution.
    LiveLeaseConflict {
        /// Optional fencing token of the conflicting active lease.
        active_fencing_token: Option<FencingToken>,
    },
    /// Idempotency key was reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch {
        /// Recorded expected [`InputFingerprint`].
        expected_fingerprint: InputFingerprint,
        /// Presented mismatched [`InputFingerprint`].
        actual_fingerprint: InputFingerprint,
    },
    /// Non-retryable upstream HTTP `404` package or version absence (`FF-01`).
    UpstreamPackageNotFound {
        /// Upstream ingest source reporting package absence.
        source_id: IngestIdentifier,
    },
    /// Transient upstream timeouts, `429` rate limits, or `5xx` outages exhausted the declared retry/deadline budget (`FF-01`).
    TransientUpstreamExhausted {
        /// Final transient upstream failure kind observed when the budget ran out.
        last_failure: IngestTransientFailureKind,
        /// Total fetch attempts performed before exhaustion.
        attempts_made: u8,
        /// Declared deadline and retry budget that was exhausted.
        budget: IngestCallBudget,
    },
    /// Upstream fetch profile was not `TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` (`FF-01`).
    DisallowedTlsProfile {
        /// Rejected TLS profile form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Upstream response violated immutable tarball mutability posture (`FF-01`).
    MutableUpstreamResponse {
        /// Upstream ingest source returning a mutable response.
        source_id: IngestIdentifier,
    },
    /// Upstream tarball payload was `0` bytes, disagreed with `Content-Length`, or exceeded `ceiling` ahead of CAS commit (`FF-01`).
    TarballByteBoundViolation {
        /// Observed raw tarball byte count.
        actual_bytes: u64,
        /// Optional declared HTTP `Content-Length` header value.
        declared_content_length: Option<u64>,
        /// Enforced upstream tarball byte ceiling.
        ceiling: UpstreamTarballSizeCeiling,
    },
    /// Corrupted tarball or non-`CtMerkle512_4kV1` commitment root refused before CAS commit (`FF-01`, `PC-02`).
    TarballCommitmentMismatch {
        /// Optional expected Option C1 `CT-MERKLE-512-4K-V1` plaintext root.
        expected_root: Option<CtMerkle512Root>,
        /// Computed Option C1 `CT-MERKLE-512-4K-V1` plaintext root.
        computed_root: CtMerkle512Root,
        /// Required commitment scheme identifier.
        required_scheme: CommitmentSchemeId,
    },
    /// Candidate upstream release-attestation signature scheme violated `LC08`/`S30` policy.
    DisallowedAttestationScheme {
        /// Enforced upstream attestation signature-scheme policy.
        policy: IngestAttestationSchemePolicy,
        /// Disallowed cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Governance `SourceKey` was unpublished, not yet active, or revoked at `observed_at_unix_millis` (`PC-02`, `LC08`).
    UntrustedOrInactiveSourceKey {
        /// Rejected `64`-byte `SourceKey` identifier.
        source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
        /// Observation timestamp in Unix milliseconds.
        observed_at_unix_millis: u64,
    },
    /// Forged `ECDSA P-256` / `P-384` release-attestation signature or mismatched `name@version:integrity` preimage (`FF-01`, `LC08`).
    InvalidReleaseAttestationSignature {
        /// Signature scheme claimed by the rejected attestation.
        scheme_id: SignatureSchemeId,
        /// `64`-byte `SourceKey` identifier claimed by the rejected attestation.
        source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    },
    /// `PC-02` escrow provenance record listed its live `asset_root` inside `superseded_dead_roots`.
    EscrowDeadRootConflict {
        /// Offending Option C1 `CT-MERKLE-512-4K-V1` root appearing in both live and dead positions.
        offending_root: CtMerkle512Root,
    },
    /// `PC-02` escrow identity descriptors deviated from canonical `bytes64` forms.
    EscrowIdentityFormMismatch {
        /// Observed `DeploymentId` form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Observed `ParameterSetDigest` form descriptor.
        parameter_set_form: ParameterSetDigestFormDescriptor,
    },
}

/// Narrowed non-recoverable subset of [`IngestRefusalDetail`] forbidding single-use wrapper attachment by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NonRecoverableIngestRefusalDetail {
    /// Replayed data-only settled failure outcome from durable execution records.
    ReplayedFailure {
        /// Data-only [`ObservedSettlementOutcome`] carrying zero stored error objects.
        outcome: ObservedSettlementOutcome,
    },
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
}

/// Closed consuming narrowing sum partitioning [`IngestRefusalDetail`] into recoverable versus non-recoverable subsets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestRefusalDetailNarrowing {
    /// Pre-effect refusal detail admitting single-use input recovery.
    Recoverable(RecoverableIngestRefusalDetail),
    /// Replayed or already-claimed refusal detail forbidding single-use input attachment.
    NonRecoverable(NonRecoverableIngestRefusalDetail),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DeclarationErrorClassification {
    pub(super) failed_capability: IngestFailedCapability,
    pub(super) recovery_action: IngestRecoveryAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IngestRefusalClassification {
    pub(super) disposition: IngestDisposition,
    pub(super) failed_capability: IngestFailedCapability,
    pub(super) recovery_action: IngestRecoveryAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RecoverableRefusalClassification {
    pub(super) disposition: PreEffectIngestDisposition,
    pub(super) failed_capability: IngestFailedCapability,
    pub(super) recovery_action: IngestRecoveryAction,
}
