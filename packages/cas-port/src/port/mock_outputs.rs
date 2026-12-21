//! Reusable `test-support` builders for [`super`] boundary output records and per-operation output structs.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, MerkleCodecKind, MerkleOutboardProduct, MerkleRootProduct,
    MerkleVerifiedSliceProduct, build_ct_merkle_512_root, build_merkle_root_product,
};

use crate::declaration::{
    CasEvictionFormDescriptor, CasEvictionWarningKind, CasIndependentCiphertextGuarantee,
    CasLocalHitBoundaryGuarantee, CasProjectPinId, CasQuotaFormDescriptor, CasRootFormDescriptor,
    CasZeroSymlinkGuarantee, build_cas_project_pin_id,
};

use super::interface::{
    CasCachePolicyReport, CasCommitArtifactOutput, CasCommitVisibility, CasCommittedArtifact,
    CasCompensateCommitOutput, CasCompensationOutcomeKind, CasEnforceQuotaEvictionOutput,
    CasEvictionWarningRecord, CasFinalizeCommitOutput, CasInspectCachePolicyOutput,
    CasPinProjectOutput, CasServeHitOutput, CasServedTarball, CasUnpinProjectOutput,
};
use super::mock::{
    DEFAULT_TARBALL_BYTES, default_aligned_outboard_product, default_aligned_slice_product,
};

const DEFAULT_ROOT_FORM: CasRootFormDescriptor =
    CasRootFormDescriptor::CtMerkle512PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };

/// Optional field overrides for [`build_cas_committed_artifact`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasCommittedArtifactOverrides {
    /// Optional replacement committed [`MerkleRootProduct`].
    pub committed_root: Option<MerkleRootProduct>,
    /// Optional replacement verified [`CtMerkle512Root`].
    pub verified_root: Option<CtMerkle512Root>,
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
    /// Optional replacement verified tarball byte length.
    pub tarball_byte_length: Option<u64>,
    /// Optional replacement [`CasCommitVisibility`].
    pub commit_visibility: Option<CasCommitVisibility>,
    /// Optional replacement deduplication flag.
    pub deduplicated_existing: Option<bool>,
    /// Optional replacement active pin count.
    pub active_pin_count: Option<u64>,
}

/// Builds a valid receipt-conforming [`CasCommittedArtifact`] defaulting to `ServeableFinalized`.
#[must_use]
pub fn build_cas_committed_artifact(
    overrides: CasCommittedArtifactOverrides,
) -> CasCommittedArtifact {
    CasCommittedArtifact {
        committed_root: overrides
            .committed_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
        verified_root: overrides
            .verified_root
            .unwrap_or_else(|| build_ct_merkle_512_root(Default::default())),
        root_form: overrides.root_form.unwrap_or(DEFAULT_ROOT_FORM),
        tarball_byte_length: overrides
            .tarball_byte_length
            .unwrap_or(DEFAULT_TARBALL_BYTES),
        commit_visibility: overrides
            .commit_visibility
            .unwrap_or(CasCommitVisibility::ServeableFinalized),
        deduplicated_existing: overrides.deduplicated_existing.unwrap_or(false),
        active_pin_count: overrides.active_pin_count.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_cas_served_tarball`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasServedTarballOverrides {
    /// Optional replacement committed [`MerkleRootProduct`].
    pub committed_root: Option<MerkleRootProduct>,
    /// Optional replacement verified [`CtMerkle512Root`].
    pub verified_root: Option<CtMerkle512Root>,
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
    /// Optional replacement [`MerkleOutboardProduct`].
    pub tarball_outboard: Option<MerkleOutboardProduct>,
    /// Optional replacement contiguous verified slices.
    pub tarball_slices: Option<Vec<MerkleVerifiedSliceProduct>>,
    /// Optional replacement verified tarball byte length.
    pub tarball_byte_length: Option<u64>,
    /// Optional replacement [`CasLocalHitBoundaryGuarantee`].
    pub hit_access_boundary: Option<CasLocalHitBoundaryGuarantee>,
    /// Optional replacement [`CasZeroSymlinkGuarantee`].
    pub symlink_policy: Option<CasZeroSymlinkGuarantee>,
}

/// Builds a valid receipt-conforming [`CasServedTarball`] with contiguous `[0, 4_096)` coverage.
#[must_use]
pub fn build_cas_served_tarball(overrides: CasServedTarballOverrides) -> CasServedTarball {
    CasServedTarball {
        committed_root: overrides
            .committed_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
        verified_root: overrides
            .verified_root
            .unwrap_or_else(|| build_ct_merkle_512_root(Default::default())),
        root_form: overrides.root_form.unwrap_or(DEFAULT_ROOT_FORM),
        tarball_outboard: overrides
            .tarball_outboard
            .unwrap_or_else(default_aligned_outboard_product),
        tarball_slices: overrides
            .tarball_slices
            .unwrap_or_else(|| vec![default_aligned_slice_product()]),
        tarball_byte_length: overrides
            .tarball_byte_length
            .unwrap_or(DEFAULT_TARBALL_BYTES),
        hit_access_boundary: overrides
            .hit_access_boundary
            .unwrap_or(CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth),
        symlink_policy: overrides
            .symlink_policy
            .unwrap_or(CasZeroSymlinkGuarantee::ZeroSymlinks),
    }
}

/// Optional field overrides for [`build_cas_eviction_warning_record`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasEvictionWarningRecordOverrides {
    /// Optional replacement evicted [`CtMerkle512Root`].
    pub evicted_root: Option<CtMerkle512Root>,
    /// Optional replacement evicted byte count.
    pub evicted_bytes: Option<u64>,
    /// Optional replacement [`CasEvictionWarningKind`].
    pub warning_kind: Option<CasEvictionWarningKind>,
}

/// Builds a valid [`CasEvictionWarningRecord`].
#[must_use]
pub fn build_cas_eviction_warning_record(
    overrides: CasEvictionWarningRecordOverrides,
) -> CasEvictionWarningRecord {
    CasEvictionWarningRecord {
        evicted_root: overrides
            .evicted_root
            .unwrap_or_else(|| build_ct_merkle_512_root(Default::default())),
        evicted_bytes: overrides.evicted_bytes.unwrap_or(DEFAULT_TARBALL_BYTES),
        warning_kind: overrides
            .warning_kind
            .unwrap_or(CasEvictionWarningKind::NonReauthorizablePlaintextEvicted),
    }
}

/// Optional field overrides for [`build_cas_cache_policy_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasCachePolicyReportOverrides {
    /// Optional replacement [`CasQuotaFormDescriptor`].
    pub quota_form: Option<CasQuotaFormDescriptor>,
    /// Optional replacement [`CasEvictionFormDescriptor`].
    pub eviction_form: Option<CasEvictionFormDescriptor>,
    /// Optional replacement [`CasZeroSymlinkGuarantee`].
    pub symlink_policy: Option<CasZeroSymlinkGuarantee>,
    /// Optional replacement [`CasIndependentCiphertextGuarantee`].
    pub ciphertext_isolation: Option<CasIndependentCiphertextGuarantee>,
    /// Optional replacement warning-disclosure flag.
    pub exposes_eviction_warnings: Option<bool>,
    /// Optional replacement retained artifact count.
    pub retained_artifact_count: Option<u64>,
    /// Optional replacement retained plaintext byte total.
    pub retained_plaintext_bytes: Option<u64>,
    /// Optional replacement `Option<u64>` quota headroom.
    pub available_quota_headroom_bytes: Option<Option<u64>>,
    /// Optional replacement pinned artifact count.
    pub pinned_artifact_count: Option<u64>,
    /// Optional replacement pinned plaintext bytes.
    pub pinned_plaintext_bytes: Option<u64>,
    /// Optional replacement unpinned evictable plaintext bytes.
    pub unpinned_evictable_bytes: Option<u64>,
    /// Optional replacement active live-project pin count.
    pub active_project_pin_count: Option<u64>,
    /// Optional replacement cumulative evicted artifact count.
    pub evicted_artifact_count: Option<u64>,
    /// Optional replacement cumulative evicted plaintext bytes.
    pub evicted_plaintext_bytes: Option<u64>,
    /// Optional replacement local hit count.
    pub hit_count: Option<u64>,
    /// Optional replacement local miss count.
    pub miss_count: Option<u64>,
    /// Optional replacement cross-project shared artifact count.
    pub cross_project_shared_artifact_count: Option<u64>,
    /// Optional replacement cumulative cross-project reuse count.
    pub cross_project_reuse_count: Option<u64>,
    /// Optional replacement eviction warning vector.
    pub eviction_warnings: Option<Vec<CasEvictionWarningRecord>>,
}

/// Builds a valid self-consistent [`CasCachePolicyReport`] passing [`CasCachePolicyReport::validate`].
#[must_use]
pub fn build_cas_cache_policy_report(
    overrides: CasCachePolicyReportOverrides,
) -> CasCachePolicyReport {
    CasCachePolicyReport {
        quota_form: overrides
            .quota_form
            .unwrap_or(CasQuotaFormDescriptor::UnboundedRetention),
        eviction_form: overrides
            .eviction_form
            .unwrap_or(CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning),
        symlink_policy: overrides
            .symlink_policy
            .unwrap_or(CasZeroSymlinkGuarantee::ZeroSymlinks),
        ciphertext_isolation: overrides
            .ciphertext_isolation
            .unwrap_or(CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations),
        exposes_eviction_warnings: overrides.exposes_eviction_warnings.unwrap_or(true),
        retained_artifact_count: overrides.retained_artifact_count.unwrap_or(1),
        retained_plaintext_bytes: overrides
            .retained_plaintext_bytes
            .unwrap_or(DEFAULT_TARBALL_BYTES),
        available_quota_headroom_bytes: overrides.available_quota_headroom_bytes.unwrap_or(None),
        pinned_artifact_count: overrides.pinned_artifact_count.unwrap_or(0),
        pinned_plaintext_bytes: overrides.pinned_plaintext_bytes.unwrap_or(0),
        unpinned_evictable_bytes: overrides
            .unpinned_evictable_bytes
            .unwrap_or(DEFAULT_TARBALL_BYTES),
        active_project_pin_count: overrides.active_project_pin_count.unwrap_or(0),
        evicted_artifact_count: overrides.evicted_artifact_count.unwrap_or(0),
        evicted_plaintext_bytes: overrides.evicted_plaintext_bytes.unwrap_or(0),
        hit_count: overrides.hit_count.unwrap_or(1),
        miss_count: overrides.miss_count.unwrap_or(1),
        cross_project_shared_artifact_count: overrides
            .cross_project_shared_artifact_count
            .unwrap_or(0),
        cross_project_reuse_count: overrides.cross_project_reuse_count.unwrap_or(0),
        eviction_warnings: overrides.eviction_warnings.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cas_commit_artifact_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasCommitArtifactOutputOverrides {
    /// Optional replacement [`CasCommittedArtifact`].
    pub committed_artifact: Option<CasCommittedArtifact>,
    /// Optional replacement [`CasCachePolicyReport`].
    pub cache_policy_report: Option<CasCachePolicyReport>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`CasCommitArtifactOutput`].
#[must_use]
pub fn build_cas_commit_artifact_output(
    overrides: CasCommitArtifactOutputOverrides,
) -> CasCommitArtifactOutput {
    CasCommitArtifactOutput {
        committed_artifact: overrides
            .committed_artifact
            .unwrap_or_else(|| build_cas_committed_artifact(Default::default())),
        cache_policy_report: overrides
            .cache_policy_report
            .unwrap_or_else(|| build_cas_cache_policy_report(Default::default())),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(FencingToken::initial),
    }
}

/// Optional field overrides for [`build_cas_finalize_commit_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasFinalizeCommitOutputOverrides {
    /// Optional replacement [`CasCommittedArtifact`].
    pub committed_artifact: Option<CasCommittedArtifact>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`CasFinalizeCommitOutput`] with `ServeableFinalized` visibility.
#[must_use]
pub fn build_cas_finalize_commit_output(
    overrides: CasFinalizeCommitOutputOverrides,
) -> CasFinalizeCommitOutput {
    CasFinalizeCommitOutput {
        committed_artifact: overrides
            .committed_artifact
            .unwrap_or_else(|| build_cas_committed_artifact(Default::default())),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(FencingToken::initial),
    }
}

/// Optional field overrides for [`build_cas_compensate_commit_output`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasCompensateCommitOutputOverrides {
    /// Optional replacement compensated [`CtMerkle512Root`].
    pub compensated_root: Option<CtMerkle512Root>,
    /// Optional replacement [`CasCompensationOutcomeKind`].
    pub disposition: Option<CasCompensationOutcomeKind>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`CasCompensateCommitOutput`].
#[must_use]
pub fn build_cas_compensate_commit_output(
    overrides: CasCompensateCommitOutputOverrides,
) -> CasCompensateCommitOutput {
    CasCompensateCommitOutput {
        compensated_root: overrides
            .compensated_root
            .unwrap_or_else(|| build_ct_merkle_512_root(Default::default())),
        disposition: overrides
            .disposition
            .unwrap_or(CasCompensationOutcomeKind::ProvisionalRemoved),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(FencingToken::initial),
    }
}

/// Optional field overrides for [`build_cas_serve_hit_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasServeHitOutputOverrides {
    /// Optional replacement [`CasServedTarball`].
    pub served_tarball: Option<CasServedTarball>,
}

/// Builds a valid [`CasServeHitOutput`].
#[must_use]
pub fn build_cas_serve_hit_output(overrides: CasServeHitOutputOverrides) -> CasServeHitOutput {
    CasServeHitOutput {
        served_tarball: overrides
            .served_tarball
            .unwrap_or_else(|| build_cas_served_tarball(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_pin_project_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasPinProjectOutputOverrides {
    /// Optional replacement committed [`MerkleRootProduct`].
    pub committed_root: Option<MerkleRootProduct>,
    /// Optional replacement verified [`CtMerkle512Root`].
    pub verified_root: Option<CtMerkle512Root>,
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
    /// Optional replacement [`CasProjectPinId`].
    pub project_pin_id: Option<CasProjectPinId>,
    /// Optional replacement resolving project pin set.
    pub resolving_projects: Option<BTreeSet<CasProjectPinId>>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`CasPinProjectOutput`] whose `resolving_projects` includes `project_pin_id`.
#[must_use]
pub fn build_cas_pin_project_output(
    overrides: CasPinProjectOutputOverrides,
) -> CasPinProjectOutput {
    let project_pin_id = overrides
        .project_pin_id
        .unwrap_or_else(|| build_cas_project_pin_id(Default::default()));
    CasPinProjectOutput {
        committed_root: overrides
            .committed_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
        verified_root: overrides
            .verified_root
            .unwrap_or_else(|| build_ct_merkle_512_root(Default::default())),
        root_form: overrides.root_form.unwrap_or(DEFAULT_ROOT_FORM),
        project_pin_id,
        resolving_projects: overrides
            .resolving_projects
            .unwrap_or_else(|| BTreeSet::from([project_pin_id])),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(FencingToken::initial),
    }
}

/// Optional field overrides for [`build_cas_unpin_project_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasUnpinProjectOutputOverrides {
    /// Optional replacement committed [`MerkleRootProduct`].
    pub committed_root: Option<MerkleRootProduct>,
    /// Optional replacement verified [`CtMerkle512Root`].
    pub verified_root: Option<CtMerkle512Root>,
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
    /// Optional replacement [`CasProjectPinId`].
    pub project_pin_id: Option<CasProjectPinId>,
    /// Optional replacement resolving project pin set.
    pub resolving_projects: Option<BTreeSet<CasProjectPinId>>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`CasUnpinProjectOutput`] whose `resolving_projects` omits `project_pin_id`.
#[must_use]
pub fn build_cas_unpin_project_output(
    overrides: CasUnpinProjectOutputOverrides,
) -> CasUnpinProjectOutput {
    CasUnpinProjectOutput {
        committed_root: overrides
            .committed_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
        verified_root: overrides
            .verified_root
            .unwrap_or_else(|| build_ct_merkle_512_root(Default::default())),
        root_form: overrides.root_form.unwrap_or(DEFAULT_ROOT_FORM),
        project_pin_id: overrides
            .project_pin_id
            .unwrap_or_else(|| build_cas_project_pin_id(Default::default())),
        resolving_projects: overrides.resolving_projects.unwrap_or_default(),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(FencingToken::initial),
    }
}

/// Optional field overrides for [`build_cas_enforce_quota_eviction_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasEnforceQuotaEvictionOutputOverrides {
    /// Optional replacement [`CasCachePolicyReport`].
    pub cache_policy_report: Option<CasCachePolicyReport>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`CasEnforceQuotaEvictionOutput`].
#[must_use]
pub fn build_cas_enforce_quota_eviction_output(
    overrides: CasEnforceQuotaEvictionOutputOverrides,
) -> CasEnforceQuotaEvictionOutput {
    CasEnforceQuotaEvictionOutput {
        cache_policy_report: overrides
            .cache_policy_report
            .unwrap_or_else(|| build_cas_cache_policy_report(Default::default())),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(FencingToken::initial),
    }
}

/// Optional field overrides for [`build_cas_inspect_cache_policy_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasInspectCachePolicyOutputOverrides {
    /// Optional replacement [`CasCachePolicyReport`].
    pub cache_policy_report: Option<CasCachePolicyReport>,
}

/// Builds a valid [`CasInspectCachePolicyOutput`].
#[must_use]
pub fn build_cas_inspect_cache_policy_output(
    overrides: CasInspectCachePolicyOutputOverrides,
) -> CasInspectCachePolicyOutput {
    CasInspectCachePolicyOutput {
        cache_policy_report: overrides
            .cache_policy_report
            .unwrap_or_else(|| build_cas_cache_policy_report(Default::default())),
    }
}
