//! Closed family-level refusal detail enums (`PreEffectPackageHostRefusalDetail`, `PackageHostRefusalDetail`, and `PackageHostRefusalDetailNarrowing`) for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::deployment_identity::{DeploymentId, DeploymentIdFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use crate::declaration::{
    AliasEvidencePolicy, CompetingAssetRoots, PackageAliasKey, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostIdentifier, PackageName, PackageNamespaceIdentifier,
    PreParseRequestCeiling, UpstreamRegistryAvailability,
};

use super::interface_identifiers::{
    PackageHostAuthorityViolation, PackageHostSlot, PackumentSynthesisFailureReason,
};

/// Closed 13-variant pre-effect family refusal detail admitting unconsumed single-use input recovery by construction (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreEffectPackageHostRefusalDetail {
    /// Boundary receipt failed form conformance for `expected_slot`.
    ReceiptFormRefusal {
        /// Boundary input or output slot whose receipt failed form validation.
        expected_slot: PackageHostSlot,
    },
    /// Call targeted a [`PackageHostIdentifier`] not admitted by the active plan selection.
    UnselectedIdentifier {
        /// Unselected package-host member identifier.
        identifier: PackageHostIdentifier,
    },
    /// Active lease conflict prevented starting execution before any irreversible effect entered custody.
    LiveLeaseConflict,
    /// Idempotency key was reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch,
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
    /// Declaration or boundary product validation refusal propagated unchanged from [`crate::declaration`].
    Declaration(PackageHostDeclarationError),
    /// Inbound raw loopback HTTP request breached the pre-parse byte ceiling (`XA-01`).
    PreParseRequestSizeBounds {
        /// Observed raw inbound byte count.
        actual_bytes: usize,
        /// Enforced pre-parse request byte ceiling.
        ceiling: PreParseRequestCeiling,
    },
    /// Caller violated the `XA-02` read-only package-host least-authority scope.
    LeastAuthorityViolation {
        /// Enforced read-only package-host authority scope.
        scope: PackageHostAuthorityScope,
        /// Closed least-authority boundary violation classification.
        violation: PackageHostAuthorityViolation,
    },
    /// Request or declaration presented an unsupported commitment scheme or deployment-ID form descriptor.
    UnsupportedCommitmentOrDeploymentForm {
        /// Target package namespace identifier.
        namespace: PackageNamespaceIdentifier,
        /// Rejected Merkle commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Rejected `DeploymentId` form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Fail-closed `PR-02` client-evidence alias refusal across competing or unverified asset roots.
    CompetingAliasRoots {
        /// Target package alias key whose lookup failed closed.
        alias_key: PackageAliasKey,
        /// Enforced client-held alias evidence policy.
        evidence_policy: AliasEvidencePolicy,
        /// Deterministic canonical ordered set of competing or unverified `CtMerkle512Root` values.
        competing_roots: CompetingAssetRoots,
    },
    /// Requested package alias key has no registered append-only ledger entry (`PR-01`, `PR-02`).
    UnregisteredPackageAlias {
        /// Unregistered package alias key.
        alias_key: PackageAliasKey,
    },
    /// Verified tarball payload root disagreed with the expected Option C1 `CtMerkle512Root` (`PR-01`, `PR-02`).
    VerifiedTarballRootMismatch {
        /// Target package alias key.
        alias_key: PackageAliasKey,
        /// Expected Option C1 `CT-MERKLE-512-4K-V1` plaintext root.
        expected_root: CtMerkle512Root,
        /// Deployment identifier bound to the verified tarball fetch.
        deployment_id: DeploymentId,
    },
    /// Zero-metadata-store portable packument synthesis refusal (`PR-09`).
    PackumentSynthesis {
        /// Target canonical npm package name.
        package_name: PackageName,
        /// Observed upstream registry availability posture.
        upstream_availability: UpstreamRegistryAvailability,
        /// Closed packument synthesis failure reason.
        reason: PackumentSynthesisFailureReason,
    },
}

/// Closed 14-variant family-level refusal detail carrying zero concrete or vendor error variants and zero raw secret bytes (`XA-01`, `XA-02`, `XA-04@v2`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-REFUSAL-DETAIL-NAME, BRANCH-REFUSAL-DETAIL-VALUE-REFUSAL-DISPOSITION, BRANCH-REFUSAL-DETAIL-LIVE-LEASE-PRE-EFFECT-DISPOSITION, BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW
/// // Contract: PackageHostRefusalDetail exposes canonical detail names, disposition classifications, and lossless narrowing against PreEffectPackageHostRefusalDetail.
/// // Arrange: PreEffectPackageHostRefusalDetail::LiveLeaseConflict and PreEffectPackageHostRefusalDetail::KeyPayloadMismatch.
/// // Act: project pre_effect_disposition, widen via into_refusal_detail, inspect detail_name and disposition, and narrow back via into_narrowing.
/// // Assert: LiveLeaseConflict maps to PreEffectFailure, KeyPayloadMismatch maps to ValueRefusal, detail names match, and narrowing round-trips identically.
/// use package_host_port::error::{
///     PackageHostDisposition, PackageHostRefusalDetailNarrowing, PreEffectPackageHostDisposition,
///     PreEffectPackageHostRefusalDetail,
/// };
///
/// // Arrange
/// let lease = PreEffectPackageHostRefusalDetail::LiveLeaseConflict;
/// let mismatch = PreEffectPackageHostRefusalDetail::KeyPayloadMismatch;
///
/// // Act
/// let lease_pre_disp = lease.pre_effect_disposition();
/// let lease_wide = lease.clone().into_refusal_detail();
/// let mismatch_wide = mismatch.clone().into_refusal_detail();
/// let lease_narrowed = lease_wide.clone().into_narrowing();
///
/// // Assert
/// assert_eq!(lease_pre_disp, PreEffectPackageHostDisposition::PreEffectFailure);
/// assert_eq!(lease_wide.detail_name(), "live_lease_conflict");
/// assert_eq!(lease_wide.disposition(), PackageHostDisposition::PreEffectFailure);
/// assert_eq!(mismatch_wide.detail_name(), "key_payload_mismatch");
/// assert_eq!(mismatch_wide.disposition(), PackageHostDisposition::ValueRefusal);
/// assert_eq!(
///     lease_narrowed,
///     PackageHostRefusalDetailNarrowing::PreEffect(lease)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostRefusalDetail {
    /// Boundary receipt failed form conformance for `expected_slot`.
    ReceiptFormRefusal {
        /// Boundary input or output slot whose receipt failed form validation.
        expected_slot: PackageHostSlot,
    },
    /// Call targeted a [`PackageHostIdentifier`] not admitted by the active plan selection.
    UnselectedIdentifier {
        /// Unselected package-host member identifier.
        identifier: PackageHostIdentifier,
    },
    /// Replayed data-only settled failure outcome record from durable execution custody.
    ReplayedFailure {
        /// Data-only [`ObservedSettlementOutcome`] carrying zero stored error objects.
        outcome: ObservedSettlementOutcome,
    },
    /// Active lease conflict prevented starting execution before any irreversible effect entered custody.
    LiveLeaseConflict,
    /// Idempotency key was reused with a mismatched input payload fingerprint.
    KeyPayloadMismatch,
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
    /// Declaration or boundary product validation refusal propagated unchanged from [`crate::declaration`].
    Declaration(PackageHostDeclarationError),
    /// Inbound raw loopback HTTP request breached the pre-parse byte ceiling (`XA-01`).
    PreParseRequestSizeBounds {
        /// Observed raw inbound byte count.
        actual_bytes: usize,
        /// Enforced pre-parse request byte ceiling.
        ceiling: PreParseRequestCeiling,
    },
    /// Caller violated the `XA-02` read-only package-host least-authority scope.
    LeastAuthorityViolation {
        /// Enforced read-only package-host authority scope.
        scope: PackageHostAuthorityScope,
        /// Closed least-authority boundary violation classification.
        violation: PackageHostAuthorityViolation,
    },
    /// Request or declaration presented an unsupported commitment scheme or deployment-ID form descriptor.
    UnsupportedCommitmentOrDeploymentForm {
        /// Target package namespace identifier.
        namespace: PackageNamespaceIdentifier,
        /// Rejected Merkle commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Rejected `DeploymentId` form descriptor.
        deployment_id_form: DeploymentIdFormDescriptor,
    },
    /// Fail-closed `PR-02` client-evidence alias refusal across competing or unverified asset roots.
    CompetingAliasRoots {
        /// Target package alias key whose lookup failed closed.
        alias_key: PackageAliasKey,
        /// Enforced client-held alias evidence policy.
        evidence_policy: AliasEvidencePolicy,
        /// Deterministic canonical ordered set of competing or unverified `CtMerkle512Root` values.
        competing_roots: CompetingAssetRoots,
    },
    /// Requested package alias key has no registered append-only ledger entry (`PR-01`, `PR-02`).
    UnregisteredPackageAlias {
        /// Unregistered package alias key.
        alias_key: PackageAliasKey,
    },
    /// Verified tarball payload root disagreed with the expected Option C1 `CtMerkle512Root` (`PR-01`, `PR-02`).
    VerifiedTarballRootMismatch {
        /// Target package alias key.
        alias_key: PackageAliasKey,
        /// Expected Option C1 `CT-MERKLE-512-4K-V1` plaintext root.
        expected_root: CtMerkle512Root,
        /// Deployment identifier bound to the verified tarball fetch.
        deployment_id: DeploymentId,
    },
    /// Zero-metadata-store portable packument synthesis refusal (`PR-09`).
    PackumentSynthesis {
        /// Target canonical npm package name.
        package_name: PackageName,
        /// Observed upstream registry availability posture.
        upstream_availability: UpstreamRegistryAvailability,
        /// Closed packument synthesis failure reason.
        reason: PackumentSynthesisFailureReason,
    },
}

/// Closed consuming narrowing sum partitioning [`PackageHostRefusalDetail`] into pre-effect refusals versus replayed settled outcomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostRefusalDetailNarrowing {
    /// Narrowed pre-effect refusal detail admitting single-use input recovery.
    PreEffect(PreEffectPackageHostRefusalDetail),
    /// Replayed data-only settled failure outcome forbidding single-use input attachment.
    ReplayedFailure(ObservedSettlementOutcome),
}
