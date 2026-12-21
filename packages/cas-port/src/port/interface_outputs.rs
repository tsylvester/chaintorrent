//! Boundary output records, cache-policy telemetry report, per-operation output structs, and closed eight-arm `CasOutput` union for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleOutboardProduct, MerkleRootProduct, MerkleVerifiedSliceProduct,
};

use crate::declaration::{
    CasEvictionFormDescriptor, CasEvictionWarningKind, CasIndependentCiphertextGuarantee,
    CasLocalHitBoundaryGuarantee, CasProjectPinId, CasQuotaFormDescriptor, CasRootFormDescriptor,
    CasZeroSymlinkGuarantee,
};

use super::interface::{CasCommitVisibility, CasCompensationOutcomeKind};

/// Verified `CT-MERKLE-512-4K-V1` plaintext tarball commit record emitted by `CommitArtifact` and `FinalizeCommit` (`PR-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasCommittedArtifact {
    /// Committed `PlaintextPublic` Merkle root boundary product.
    pub committed_root: MerkleRootProduct,
    /// Verified non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub verified_root: CtMerkle512Root,
    /// Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form descriptor.
    pub root_form: CasRootFormDescriptor,
    /// Verified tarball length in bytes (`<= MAX_CAS_TARBALL_BYTE_LENGTH`).
    pub tarball_byte_length: u64,
    /// Atomic visibility state (`ServeableFinalized` or `ProvisionalAwaitingFinalizer`).
    pub commit_visibility: CasCommitVisibility,
    /// Whether the artifact deduplicated an already-retained plaintext entry.
    pub deduplicated_existing: bool,
    /// Active live-project pin count protecting this committed root.
    pub active_pin_count: u64,
}

/// Verified locally retained plaintext tarball bundle emitted by `ServeHit` (`PR-04`, `PR-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasServedTarball {
    /// Committed `PlaintextPublic` Merkle root boundary product.
    pub committed_root: MerkleRootProduct,
    /// Verified non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub verified_root: CtMerkle512Root,
    /// Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form descriptor.
    pub root_form: CasRootFormDescriptor,
    /// Pre-order Bao outboard boundary product aligned with `root_form` and `tarball_byte_length`.
    pub tarball_outboard: MerkleOutboardProduct,
    /// Contiguous zero-gap verified streaming slices spanning `[0, tarball_byte_length)`.
    pub tarball_slices: Vec<MerkleVerifiedSliceProduct>,
    /// Verified tarball byte length (`<= MAX_CAS_TARBALL_BYTE_LENGTH`).
    pub tarball_byte_length: u64,
    /// Single-variant local hit access boundary guarantee (`LocalRetainedZeroRemoteZeroAuth`).
    pub hit_access_boundary: CasLocalHitBoundaryGuarantee,
    /// Single-variant zero-symlink guarantee (`ZeroSymlinks`).
    pub symlink_policy: CasZeroSymlinkGuarantee,
}

/// Deterministic warning record emitted when an unpinned non-re-authorizable plaintext artifact is evicted (`PR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasEvictionWarningRecord {
    /// Evicted artifact's verified `CT-MERKLE-512-4K-V1` root.
    pub evicted_root: CtMerkle512Root,
    /// Plaintext byte length reclaimed by evicting `evicted_root`.
    pub evicted_bytes: u64,
    /// Closed warning classification (`NonReauthorizablePlaintextEvicted`).
    pub warning_kind: CasEvictionWarningKind,
}

/// Complete seven-dimension `PR-05` plaintext CAS cache-policy, pinning, quota, eviction, and reuse report isolated from `seed-host-port` ciphertext obligations.
///
/// # Examples
///
/// ```
/// // Covers: PR-05, BRANCH-HIT-RATE-BASIS-POINTS-COMPUTED, BRANCH-CACHE-POLICY-VALIDATE-VALID
/// // Contract: CasCachePolicyReport computes overflow-free integer basis-point hit rate and validates consistent quota, pin, byte-partition, and warning invariants.
/// // Arrange: BoundedBytes CasCachePolicyReport with 1_000_000-byte ceiling, 4_096 retained bytes (1_024 pinned + 3_072 unpinned), 995_904 headroom, 3 hits, and 1 miss.
/// // Act: compute hit_rate_basis_points(), project form_descriptor(), and call validate().
/// // Assert: hit_rate_basis_points returns Some(7_500), form_descriptor reports BoundedBytes and ZeroSymlinks, and validate returns Ok(()).
/// use cas_port::declaration::{
///     CasEvictionFormDescriptor, CasIndependentCiphertextGuarantee, CasQuotaBytes,
///     CasQuotaBytesConstructorParams, CasQuotaFormDescriptor, CasQuotaMode, CasSymlinkPolicyForm,
///     CasZeroSymlinkGuarantee,
/// };
/// use cas_port::port::CasCachePolicyReport;
///
/// // Arrange
/// let ceiling = CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
///     max_retained_bytes: 1_000_000,
/// })?;
/// let report = CasCachePolicyReport {
///     quota_form: CasQuotaFormDescriptor::BoundedBytes {
///         max_retained_bytes: ceiling,
///     },
///     eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
///     symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
///     ciphertext_isolation: CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
///     exposes_eviction_warnings: true,
///     retained_artifact_count: 2,
///     retained_plaintext_bytes: 4_096,
///     available_quota_headroom_bytes: Some(995_904),
///     pinned_artifact_count: 1,
///     pinned_plaintext_bytes: 1_024,
///     unpinned_evictable_bytes: 3_072,
///     active_project_pin_count: 1,
///     evicted_artifact_count: 0,
///     evicted_plaintext_bytes: 0,
///     hit_count: 3,
///     miss_count: 1,
///     cross_project_shared_artifact_count: 1,
///     cross_project_reuse_count: 2,
///     eviction_warnings: Vec::new(),
/// };
///
/// // Act
/// let hit_rate = report.hit_rate_basis_points();
/// let form = report.form_descriptor();
/// let validated = report.validate();
///
/// // Assert
/// assert_eq!(hit_rate, Some(7_500));
/// assert_eq!(form.quota_mode, CasQuotaMode::BoundedBytes);
/// assert_eq!(form.symlink_policy, CasSymlinkPolicyForm::ZeroSymlinks);
/// assert_eq!(validated, Ok(()));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasCachePolicyReport {
    /// Active plaintext CAS quota form descriptor.
    pub quota_form: CasQuotaFormDescriptor,
    /// Active unpinned eviction policy descriptor.
    pub eviction_form: CasEvictionFormDescriptor,
    /// Single-variant zero-symlink storage guarantee (`ZeroSymlinks`).
    pub symlink_policy: CasZeroSymlinkGuarantee,
    /// Single-variant ciphertext-store isolation guarantee (`IndependentFromSeedHostObligations`).
    pub ciphertext_isolation: CasIndependentCiphertextGuarantee,
    /// Whether this report exposes non-re-authorizable eviction warnings.
    pub exposes_eviction_warnings: bool,
    /// Total count of plaintext artifacts retained in local CAS.
    pub retained_artifact_count: u64,
    /// Total retained plaintext bytes across pinned and unpinned entries.
    pub retained_plaintext_bytes: u64,
    /// Remaining plaintext byte headroom (`None` under `UnboundedRetention`, `Some(max - retained)` under `BoundedBytes`).
    pub available_quota_headroom_bytes: Option<u64>,
    /// Count of retained artifacts pinned by at least one live project.
    pub pinned_artifact_count: u64,
    /// Retained plaintext bytes currently protected by live-project pins.
    pub pinned_plaintext_bytes: u64,
    /// Retained plaintext bytes currently unpinned and eligible for eviction.
    pub unpinned_evictable_bytes: u64,
    /// Total count of active live-project pin associations across retained artifacts.
    pub active_project_pin_count: u64,
    /// Cumulative count of unpinned plaintext artifacts evicted under quota enforcement.
    pub evicted_artifact_count: u64,
    /// Cumulative plaintext bytes reclaimed by unpinned eviction.
    pub evicted_plaintext_bytes: u64,
    /// Cumulative local CAS hit count.
    pub hit_count: u64,
    /// Cumulative local CAS miss count.
    pub miss_count: u64,
    /// Count of retained plaintext artifacts shared across multiple live projects.
    pub cross_project_shared_artifact_count: u64,
    /// Cumulative cross-project reuse count.
    pub cross_project_reuse_count: u64,
    /// Bounded list (`<= MAX_CAS_EVICTION_WARNING_RECORDS`) of non-re-authorizable eviction warnings.
    pub eviction_warnings: Vec<CasEvictionWarningRecord>,
}

/// Per-operation boundary output for `CommitArtifact`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasCommitArtifactOutput {
    /// Verified committed artifact record.
    pub committed_artifact: CasCommittedArtifact,
    /// Updated plaintext CAS policy and eviction report.
    pub cache_policy_report: CasCachePolicyReport,
    /// Authoritative monotonic fencing token under which the mutation settled.
    pub settled_fencing_token: FencingToken,
}

/// Per-operation boundary output for `FinalizeCommit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasFinalizeCommitOutput {
    /// Verified finalized artifact record (must carry `ServeableFinalized` visibility).
    pub committed_artifact: CasCommittedArtifact,
    /// Authoritative monotonic fencing token under which finalization settled.
    pub settled_fencing_token: FencingToken,
}

/// Per-operation boundary output for `CompensateCommit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CasCompensateCommitOutput {
    /// Target `CT-MERKLE-512-4K-V1` root rolled back or confirmed absent.
    pub compensated_root: CtMerkle512Root,
    /// Settlement classification distinguishing active removal from idempotent replay.
    pub disposition: CasCompensationOutcomeKind,
    /// Authoritative monotonic fencing token under which compensation settled.
    pub settled_fencing_token: FencingToken,
}

/// Per-operation boundary output for `ServeHit` (strictly fencing-token-free read-only outcome, `PR-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasServeHitOutput {
    /// Verified locally retained plaintext tarball bundle.
    pub served_tarball: CasServedTarball,
}

/// Per-operation boundary output for `PinProject` (`PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasPinProjectOutput {
    /// Committed `PlaintextPublic` Merkle root boundary product.
    pub committed_root: MerkleRootProduct,
    /// Verified non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub verified_root: CtMerkle512Root,
    /// Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form descriptor.
    pub root_form: CasRootFormDescriptor,
    /// Non-zero `64`-byte live-project pin identifier added to `resolving_projects`.
    pub project_pin_id: CasProjectPinId,
    /// Ordered set of live projects pinning `verified_root` after settlement (must contain `project_pin_id`).
    pub resolving_projects: BTreeSet<CasProjectPinId>,
    /// Authoritative monotonic fencing token under which the pin settled.
    pub settled_fencing_token: FencingToken,
}

/// Per-operation boundary output for `UnpinProject` (`PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasUnpinProjectOutput {
    /// Committed `PlaintextPublic` Merkle root boundary product.
    pub committed_root: MerkleRootProduct,
    /// Verified non-zero `64`-byte `CT-MERKLE-512-4K-V1` root commitment.
    pub verified_root: CtMerkle512Root,
    /// Option C1 `CT-MERKLE-512-4K-V1` `PlaintextPublic` root form descriptor.
    pub root_form: CasRootFormDescriptor,
    /// Non-zero `64`-byte live-project pin identifier removed from `resolving_projects`.
    pub project_pin_id: CasProjectPinId,
    /// Ordered set of live projects still pinning `verified_root` after settlement (must omit `project_pin_id`).
    pub resolving_projects: BTreeSet<CasProjectPinId>,
    /// Authoritative monotonic fencing token under which the unpin settled.
    pub settled_fencing_token: FencingToken,
}

/// Per-operation boundary output for `EnforceQuotaEviction` (`PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasEnforceQuotaEvictionOutput {
    /// Post-eviction plaintext CAS policy and warning report.
    pub cache_policy_report: CasCachePolicyReport,
    /// Authoritative monotonic fencing token under which eviction settled.
    pub settled_fencing_token: FencingToken,
}

/// Per-operation boundary output for `InspectCachePolicy` (strictly fencing-token-free read-only outcome, `PR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasInspectCachePolicyOutput {
    /// Current plaintext CAS policy and telemetry report.
    pub cache_policy_report: CasCachePolicyReport,
}

/// Closed eight-arm family boundary output union returned directly by [`super::ICasPort::invoke`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasOutput {
    /// Settled verified atomic plaintext tarball commit output.
    CommitArtifact(CasCommitArtifactOutput),
    /// Settled post-refusal-window finalizer output.
    FinalizeCommit(CasFinalizeCommitOutput),
    /// Settled reverse-topological compensation output.
    CompensateCommit(CasCompensateCommitOutput),
    /// Local plaintext CAS hit serve output.
    ServeHit(CasServeHitOutput),
    /// Settled live-project retention pin output.
    PinProject(CasPinProjectOutput),
    /// Settled live-project retention unpin output.
    UnpinProject(CasUnpinProjectOutput),
    /// Settled quota enforcement and unpinned eviction output.
    EnforceQuotaEviction(CasEnforceQuotaEvictionOutput),
    /// Side-effect-free cache policy inspection output.
    InspectCachePolicy(CasInspectCachePolicyOutput),
}
