//! Bounded binary cursor and `CasCachePolicyReport` / `CasCommittedArtifact` V1 frame codecs for [`super::outcome_codec`].

use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::declaration::{
    CasEvictionFormDescriptor, CasEvictionWarningKind, CasIndependentCiphertextGuarantee,
    CasQuotaBytes, CasQuotaBytesConstructorParams, CasQuotaFormDescriptor, CasQuotaMode,
    CasRootFormDescriptor, CasZeroSymlinkGuarantee,
};
use crate::port::{
    CasCachePolicyReport, CasCommitVisibility, CasCommittedArtifact, CasEvictionWarningRecord,
    MAX_CAS_EVICTION_WARNING_RECORDS,
};

use super::interface::CasReconcileOutcomeCodecError;
use super::interface_errors::InternalCodecReturn;

pub(super) struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(super) const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub(super) fn read_u8(&mut self) -> InternalCodecReturn<u8> {
        let slice = self.read_exact(1)?;
        Ok(slice[0])
    }

    pub(super) fn read_bool(&mut self) -> InternalCodecReturn<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            raw_byte => Err(CasReconcileOutcomeCodecError::InvalidBooleanFlag { raw_byte }),
        }
    }

    pub(super) fn read_u32_le(&mut self) -> InternalCodecReturn<u32> {
        let slice = self.read_exact(4)?;
        let mut buf = [0_u8; 4];
        buf.copy_from_slice(slice);
        Ok(u32::from_le_bytes(buf))
    }

    pub(super) fn read_u64_le(&mut self) -> InternalCodecReturn<u64> {
        let slice = self.read_exact(8)?;
        let mut buf = [0_u8; 8];
        buf.copy_from_slice(slice);
        Ok(u64::from_le_bytes(buf))
    }

    pub(super) fn read_bytes64(&mut self) -> InternalCodecReturn<[u8; MERKLE_ROOT_BYTE_LENGTH]> {
        let slice = self.read_exact(MERKLE_ROOT_BYTE_LENGTH)?;
        let mut buf = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
        buf.copy_from_slice(slice);
        Ok(buf)
    }

    fn read_exact(&mut self, len: usize) -> InternalCodecReturn<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(CasReconcileOutcomeCodecError::TruncatedOutcomeFrame)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(CasReconcileOutcomeCodecError::TruncatedOutcomeFrame)?;
        self.pos = end;
        Ok(slice)
    }
}

pub(super) fn push_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
}

pub(super) fn push_u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn push_u64_le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn read_root_form(
    cursor: &mut ByteCursor<'_>,
) -> InternalCodecReturn<CasRootFormDescriptor> {
    let codec_code = cursor.read_u8()?;
    let codec_kind = MerkleCodecKind::try_from_wire_code(codec_code)
        .map_err(|err| CasReconcileOutcomeCodecError::MerkleCommitment(Box::new(err)))?;
    Ok(CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind })
}

pub(super) fn read_ct_root(cursor: &mut ByteCursor<'_>) -> InternalCodecReturn<CtMerkle512Root> {
    let bytes = cursor.read_bytes64()?;
    CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes })
        .map_err(|err| CasReconcileOutcomeCodecError::MerkleCommitment(Box::new(err)))
}

pub(super) fn build_root_product(
    root_form: CasRootFormDescriptor,
    verified_root: CtMerkle512Root,
) -> InternalCodecReturn<MerkleRootProduct> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: root_form.into_merkle_root_form(),
        view: MerkleRootView::PlaintextPublic {
            root: verified_root.into_merkle_root(),
        },
    })
    .map_err(|err| CasReconcileOutcomeCodecError::MerkleCommitment(Box::new(err)))
}

pub(super) fn encode_committed_artifact(out: &mut Vec<u8>, artifact: &CasCommittedArtifact) {
    out.push(artifact.root_form.codec_kind().wire_code());
    out.extend_from_slice(artifact.verified_root.as_bytes());
    push_u64_le(out, artifact.tarball_byte_length);
    out.push(artifact.commit_visibility.wire_code());
    push_bool(out, artifact.deduplicated_existing);
    push_u64_le(out, artifact.active_pin_count);
}

pub(super) fn decode_committed_artifact(
    cursor: &mut ByteCursor<'_>,
) -> InternalCodecReturn<CasCommittedArtifact> {
    let root_form = read_root_form(cursor)?;
    let verified_root = read_ct_root(cursor)?;
    let committed_root = build_root_product(root_form, verified_root)?;
    let tarball_byte_length = cursor.read_u64_le()?;
    let visibility_code = cursor.read_u8()?;
    let commit_visibility = CasCommitVisibility::try_from_wire_code(visibility_code)
        .map_err(|err| CasReconcileOutcomeCodecError::PortValidation(Box::new(err)))?;
    let deduplicated_existing = cursor.read_bool()?;
    let active_pin_count = cursor.read_u64_le()?;
    Ok(CasCommittedArtifact {
        committed_root,
        verified_root,
        root_form,
        tarball_byte_length,
        commit_visibility,
        deduplicated_existing,
        active_pin_count,
    })
}

pub(super) fn encode_cache_policy_report(
    out: &mut Vec<u8>,
    report: &CasCachePolicyReport,
) -> InternalCodecReturn<()> {
    out.push(report.quota_form.mode().wire_code());
    match report.quota_form {
        CasQuotaFormDescriptor::UnboundedRetention => {}
        CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => {
            push_u64_le(out, max_retained_bytes.get());
        }
    }
    out.push(report.eviction_form.wire_code());
    push_bool(out, report.exposes_eviction_warnings);
    push_u64_le(out, report.retained_artifact_count);
    push_u64_le(out, report.retained_plaintext_bytes);
    match report.available_quota_headroom_bytes {
        None => push_bool(out, false),
        Some(headroom) => {
            push_bool(out, true);
            push_u64_le(out, headroom);
        }
    }
    push_u64_le(out, report.pinned_artifact_count);
    push_u64_le(out, report.pinned_plaintext_bytes);
    push_u64_le(out, report.unpinned_evictable_bytes);
    push_u64_le(out, report.active_project_pin_count);
    push_u64_le(out, report.evicted_artifact_count);
    push_u64_le(out, report.evicted_plaintext_bytes);
    push_u64_le(out, report.hit_count);
    push_u64_le(out, report.miss_count);
    push_u64_le(out, report.cross_project_shared_artifact_count);
    push_u64_le(out, report.cross_project_reuse_count);
    let warning_count = report.eviction_warnings.len();
    if warning_count > MAX_CAS_EVICTION_WARNING_RECORDS {
        return Err(
            CasReconcileOutcomeCodecError::EvictionWarningCountExceedsMaximum {
                actual_count: warning_count,
                max_count: MAX_CAS_EVICTION_WARNING_RECORDS,
            },
        );
    }
    let warning_len_u32 = u32::try_from(warning_count).map_err(|_| {
        CasReconcileOutcomeCodecError::EvictionWarningCountExceedsMaximum {
            actual_count: warning_count,
            max_count: MAX_CAS_EVICTION_WARNING_RECORDS,
        }
    })?;
    push_u32_le(out, warning_len_u32);
    for warning in &report.eviction_warnings {
        out.extend_from_slice(warning.evicted_root.as_bytes());
        push_u64_le(out, warning.evicted_bytes);
        out.push(warning.warning_kind.wire_code());
    }
    Ok(())
}

pub(super) fn decode_cache_policy_report(
    cursor: &mut ByteCursor<'_>,
) -> InternalCodecReturn<CasCachePolicyReport> {
    let quota_mode_code = cursor.read_u8()?;
    let quota_mode = CasQuotaMode::try_from_wire_code(quota_mode_code)
        .map_err(|err| CasReconcileOutcomeCodecError::Declaration(Box::new(err)))?;
    let quota_form = match quota_mode {
        CasQuotaMode::UnboundedRetention => CasQuotaFormDescriptor::UnboundedRetention,
        CasQuotaMode::BoundedBytes => {
            let max_retained_bytes = cursor.read_u64_le()?;
            let ceiling =
                CasQuotaBytes::try_new(CasQuotaBytesConstructorParams { max_retained_bytes })
                    .map_err(|err| CasReconcileOutcomeCodecError::Declaration(Box::new(err)))?;
            CasQuotaFormDescriptor::BoundedBytes {
                max_retained_bytes: ceiling,
            }
        }
    };
    let eviction_code = cursor.read_u8()?;
    let eviction_form = CasEvictionFormDescriptor::try_from_wire_code(eviction_code)
        .map_err(|err| CasReconcileOutcomeCodecError::Declaration(Box::new(err)))?;
    let exposes_eviction_warnings = cursor.read_bool()?;
    let retained_artifact_count = cursor.read_u64_le()?;
    let retained_plaintext_bytes = cursor.read_u64_le()?;
    let available_quota_headroom_bytes = if cursor.read_bool()? {
        Some(cursor.read_u64_le()?)
    } else {
        None
    };
    let pinned_artifact_count = cursor.read_u64_le()?;
    let pinned_plaintext_bytes = cursor.read_u64_le()?;
    let unpinned_evictable_bytes = cursor.read_u64_le()?;
    let active_project_pin_count = cursor.read_u64_le()?;
    let evicted_artifact_count = cursor.read_u64_le()?;
    let evicted_plaintext_bytes = cursor.read_u64_le()?;
    let hit_count = cursor.read_u64_le()?;
    let miss_count = cursor.read_u64_le()?;
    let cross_project_shared_artifact_count = cursor.read_u64_le()?;
    let cross_project_reuse_count = cursor.read_u64_le()?;
    let warning_count_u32 = cursor.read_u32_le()?;
    let warning_count = usize::try_from(warning_count_u32).map_err(|_| {
        CasReconcileOutcomeCodecError::EvictionWarningCountExceedsMaximum {
            actual_count: usize::MAX,
            max_count: MAX_CAS_EVICTION_WARNING_RECORDS,
        }
    })?;
    if warning_count > MAX_CAS_EVICTION_WARNING_RECORDS {
        return Err(
            CasReconcileOutcomeCodecError::EvictionWarningCountExceedsMaximum {
                actual_count: warning_count,
                max_count: MAX_CAS_EVICTION_WARNING_RECORDS,
            },
        );
    }
    let mut eviction_warnings = Vec::with_capacity(warning_count);
    for _ in 0..warning_count {
        let evicted_root = read_ct_root(cursor)?;
        let evicted_bytes = cursor.read_u64_le()?;
        let warning_code = cursor.read_u8()?;
        let warning_kind = CasEvictionWarningKind::try_from_wire_code(warning_code)
            .map_err(|err| CasReconcileOutcomeCodecError::Declaration(Box::new(err)))?;
        eviction_warnings.push(CasEvictionWarningRecord {
            evicted_root,
            evicted_bytes,
            warning_kind,
        });
    }
    Ok(CasCachePolicyReport {
        quota_form,
        eviction_form,
        symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
        ciphertext_isolation: CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
        exposes_eviction_warnings,
        retained_artifact_count,
        retained_plaintext_bytes,
        available_quota_headroom_bytes,
        pinned_artifact_count,
        pinned_plaintext_bytes,
        unpinned_evictable_bytes,
        active_project_pin_count,
        evicted_artifact_count,
        evicted_plaintext_bytes,
        hit_count,
        miss_count,
        cross_project_shared_artifact_count,
        cross_project_reuse_count,
        eviction_warnings,
    })
}
