//! Storage, quota pre-check, deterministic LRU eviction, cross-codec re-encoding, and cache-policy report helpers for [`super::CasPortSubstitute`].

use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleOutboardParams, DecodeMerkleVerifiedSliceParams,
    MerkleOutboardProduct, MerkleOutboardProductConstructorParams, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams,
};

use crate::declaration::{
    CasEvictionFormDescriptor, CasEvictionWarningKind, CasIndependentCiphertextGuarantee,
    CasInputSlotName, CasLocalHitBoundaryGuarantee, CasOperationKind, CasQuotaFormDescriptor,
    CasRootFormDescriptor, CasZeroSymlinkGuarantee,
};
use crate::error::CasTicketEligibleRefusalDetail;
use crate::port::{
    CasCachePolicyReport, CasCommitVisibility, CasEvictionWarningRecord, CasServedTarball,
    MAX_CAS_EVICTION_WARNING_RECORDS,
};

use super::interface::CasSubstituteMemberError;
use super::interface_substitute::{CasSubstituteInnerState, RetainedCasArtifact};
use super::invoke_intake::emit_setting_event;

pub(super) enum QuotaPlanFailure {
    Refusal(Box<CasTicketEligibleRefusalDetail>),
    Overflow(CasSubstituteMemberError),
}

pub(super) struct FinalizedStorageTotals {
    pub(super) retained_artifact_count: u64,
    pub(super) retained_plaintext_bytes: u64,
    pub(super) pinned_artifact_count: u64,
    pub(super) pinned_plaintext_bytes: u64,
    pub(super) unpinned_evictable_bytes: u64,
    pub(super) active_project_pin_count: u64,
    pub(super) cross_project_shared_artifact_count: u64,
}

pub(super) fn compute_finalized_totals(
    state: &CasSubstituteInnerState,
    operation: CasOperationKind,
) -> Result<FinalizedStorageTotals, CasSubstituteMemberError> {
    let mut totals = FinalizedStorageTotals {
        retained_artifact_count: 0_u64,
        retained_plaintext_bytes: 0_u64,
        pinned_artifact_count: 0_u64,
        pinned_plaintext_bytes: 0_u64,
        unpinned_evictable_bytes: 0_u64,
        active_project_pin_count: 0_u64,
        cross_project_shared_artifact_count: 0_u64,
    };
    for entry in state.artifacts.values() {
        if entry.visibility != CasCommitVisibility::ServeableFinalized {
            continue;
        }
        totals.retained_artifact_count = totals.retained_artifact_count.saturating_add(1_u64);
        totals.retained_plaintext_bytes = totals
            .retained_plaintext_bytes
            .checked_add(entry.tarball_byte_length)
            .ok_or(CasSubstituteMemberError::ByteAccountingOverflow { operation })?;
        let pin_count = u64::try_from(entry.resolving_projects.len()).unwrap_or(u64::MAX);
        if pin_count > 0 {
            totals.pinned_artifact_count = totals.pinned_artifact_count.saturating_add(1_u64);
            totals.pinned_plaintext_bytes = totals
                .pinned_plaintext_bytes
                .checked_add(entry.tarball_byte_length)
                .ok_or(CasSubstituteMemberError::ByteAccountingOverflow { operation })?;
            totals.active_project_pin_count =
                totals.active_project_pin_count.saturating_add(pin_count);
        } else {
            totals.unpinned_evictable_bytes = totals
                .unpinned_evictable_bytes
                .checked_add(entry.tarball_byte_length)
                .ok_or(CasSubstituteMemberError::ByteAccountingOverflow { operation })?;
        }
        if pin_count >= 2 {
            totals.cross_project_shared_artifact_count = totals
                .cross_project_shared_artifact_count
                .saturating_add(1_u64);
        }
    }
    Ok(totals)
}

pub(super) fn build_cache_policy_report(
    state: &CasSubstituteInnerState,
    operation: CasOperationKind,
    quota_form: CasQuotaFormDescriptor,
    eviction_form: CasEvictionFormDescriptor,
    exposes_eviction_warnings: bool,
) -> Result<CasCachePolicyReport, CasSubstituteMemberError> {
    let totals = compute_finalized_totals(state, operation)?;
    let available_quota_headroom_bytes = match quota_form {
        CasQuotaFormDescriptor::UnboundedRetention => None,
        CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => Some(
            max_retained_bytes
                .get()
                .saturating_sub(totals.retained_plaintext_bytes),
        ),
    };
    let eviction_warnings = if exposes_eviction_warnings {
        state.eviction_warnings.clone()
    } else {
        Vec::new()
    };
    Ok(CasCachePolicyReport {
        quota_form,
        eviction_form,
        symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
        ciphertext_isolation: CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations,
        exposes_eviction_warnings,
        retained_artifact_count: totals.retained_artifact_count,
        retained_plaintext_bytes: totals.retained_plaintext_bytes,
        available_quota_headroom_bytes,
        pinned_artifact_count: totals.pinned_artifact_count,
        pinned_plaintext_bytes: totals.pinned_plaintext_bytes,
        unpinned_evictable_bytes: totals.unpinned_evictable_bytes,
        active_project_pin_count: totals.active_project_pin_count,
        evicted_artifact_count: state.evicted_artifact_count,
        evicted_plaintext_bytes: state.evicted_plaintext_bytes,
        hit_count: state.hit_count,
        miss_count: state.miss_count,
        cross_project_shared_artifact_count: totals.cross_project_shared_artifact_count,
        cross_project_reuse_count: state.cross_project_reuse_count,
        eviction_warnings,
    })
}

pub(super) fn plan_eviction_prefix(
    state: &CasSubstituteInnerState,
    operation: CasOperationKind,
    quota_form: CasQuotaFormDescriptor,
    eviction_form: CasEvictionFormDescriptor,
    required_additional_bytes: u64,
    exclude_root: Option<CtMerkle512Root>,
) -> Result<Vec<CtMerkle512Root>, QuotaPlanFailure> {
    let CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } = quota_form else {
        return Ok(Vec::new());
    };
    let totals = compute_finalized_totals(state, operation).map_err(QuotaPlanFailure::Overflow)?;
    let projected_bytes = totals
        .retained_plaintext_bytes
        .checked_add(required_additional_bytes)
        .ok_or(QuotaPlanFailure::Overflow(
            CasSubstituteMemberError::ByteAccountingOverflow { operation },
        ))?;
    if projected_bytes <= max_retained_bytes.get() {
        return Ok(Vec::new());
    }
    emit_setting_event("plan_params.quota_form", "bounded_quota_pressure");
    let shortfall = projected_bytes
        .checked_sub(max_retained_bytes.get())
        .ok_or(QuotaPlanFailure::Overflow(
            CasSubstituteMemberError::ByteAccountingOverflow { operation },
        ))?;

    let mut unpinned_candidates: Vec<(u64, CtMerkle512Root, u64, bool)> = state
        .artifacts
        .values()
        .filter(|entry| {
            entry.visibility == CasCommitVisibility::ServeableFinalized
                && entry.resolving_projects.is_empty()
                && Some(entry.verified_root) != exclude_root
        })
        .map(|entry| {
            (
                entry.last_used_sequence,
                entry.verified_root,
                entry.tarball_byte_length,
                entry.reauthorizable_after_eviction,
            )
        })
        .collect();
    unpinned_candidates.sort_by_key(|&(seq, root, _, _)| (seq, root));

    match eviction_form {
        CasEvictionFormDescriptor::RefuseOnQuotaExceeded => Err(QuotaPlanFailure::Refusal(
            Box::new(CasTicketEligibleRefusalDetail::QuotaExceeded {
                quota_ceiling: max_retained_bytes,
                pinned_bytes: totals.pinned_plaintext_bytes,
                required_bytes: required_additional_bytes,
                available_evictable_bytes: totals.unpinned_evictable_bytes,
            }),
        )),
        CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly => {
            let mut chosen = Vec::new();
            let mut freed = 0_u64;
            let mut first_non_reauthorizable_blocker: Option<CtMerkle512Root> = None;
            for &(_, root, byte_len, reauthorizable) in &unpinned_candidates {
                if freed >= shortfall {
                    break;
                }
                if reauthorizable {
                    chosen.push(root);
                    freed = freed.saturating_add(byte_len);
                } else if first_non_reauthorizable_blocker.is_none() {
                    first_non_reauthorizable_blocker = Some(root);
                }
            }
            if freed >= shortfall {
                Ok(chosen)
            } else if let Some(candidate_root) = first_non_reauthorizable_blocker {
                Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::NonReauthorizableEvictionRefused {
                        candidate_root,
                        warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
                    },
                )))
            } else {
                Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::QuotaExceeded {
                        quota_ceiling: max_retained_bytes,
                        pinned_bytes: totals.pinned_plaintext_bytes,
                        required_bytes: required_additional_bytes,
                        available_evictable_bytes: totals.unpinned_evictable_bytes,
                    },
                )))
            }
        }
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning => {
            let mut chosen = Vec::new();
            let mut freed = 0_u64;
            for &(_, root, byte_len, _) in &unpinned_candidates {
                if freed >= shortfall {
                    break;
                }
                chosen.push(root);
                freed = freed.saturating_add(byte_len);
            }
            if freed >= shortfall {
                Ok(chosen)
            } else {
                Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::QuotaExceeded {
                        quota_ceiling: max_retained_bytes,
                        pinned_bytes: totals.pinned_plaintext_bytes,
                        required_bytes: required_additional_bytes,
                        available_evictable_bytes: totals.unpinned_evictable_bytes,
                    },
                )))
            }
        }
    }
}

pub(super) fn apply_eviction_prefix(
    state: &mut CasSubstituteInnerState,
    roots: &[CtMerkle512Root],
) {
    for root in roots {
        if let Some(removed) = state.artifacts.remove(root) {
            state.evicted_artifact_count = state.evicted_artifact_count.saturating_add(1_u64);
            state.evicted_plaintext_bytes = state
                .evicted_plaintext_bytes
                .saturating_add(removed.tarball_byte_length);
            if !removed.reauthorizable_after_eviction {
                if state.eviction_warnings.len() >= MAX_CAS_EVICTION_WARNING_RECORDS {
                    let _ = state.eviction_warnings.remove(0);
                }
                state.eviction_warnings.push(CasEvictionWarningRecord {
                    evicted_root: removed.verified_root,
                    evicted_bytes: removed.tarball_byte_length,
                    warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
                });
                emit_setting_event(
                    "MAX_CAS_EVICTION_WARNING_RECORDS",
                    "recorded_non_reauthorizable_eviction_warning",
                );
            }
        }
    }
}

pub(super) fn encode_root_product_for_form(
    verified_root: CtMerkle512Root,
    root_form: CasRootFormDescriptor,
) -> Result<MerkleRootProduct, Box<CasTicketEligibleRefusalDetail>> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: root_form.into_merkle_root_form(),
        view: MerkleRootView::PlaintextPublic {
            root: verified_root.into_merkle_root(),
        },
    })
    .map_err(|_| {
        Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
            expected_slot: CasInputSlotName::TargetRoot,
        })
    })
}

pub(super) fn build_served_tarball_for_codec(
    entry: &RetainedCasArtifact,
    requested_root_form: CasRootFormDescriptor,
) -> Result<CasServedTarball, Box<CasTicketEligibleRefusalDetail>> {
    let committed_root = encode_root_product_for_form(entry.verified_root, requested_root_form)?;
    let (tarball_outboard, tarball_slices) = if entry.root_form == requested_root_form {
        (entry.tarball_outboard.clone(), entry.tarball_slices.clone())
    } else {
        let decoded_outboard = entry
            .tarball_outboard
            .decode_receipt(DecodeMerkleOutboardParams {
                accepted_form: entry.root_form.into_merkle_outboard_form(),
            })
            .map_err(|_| {
                Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TarballOutboard,
                })
            })?;
        let reencoded_outboard =
            MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
                form: requested_root_form.into_merkle_outboard_form(),
                view: decoded_outboard.view,
            })
            .map_err(|_| {
                Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                    expected_slot: CasInputSlotName::TarballOutboard,
                })
            })?;
        let source_slice_form = entry.root_form.into_merkle_verified_slice_form();
        let target_slice_form = requested_root_form.into_merkle_verified_slice_form();
        let mut reencoded_slices = Vec::with_capacity(entry.tarball_slices.len());
        for slice in &entry.tarball_slices {
            let decoded_slice = slice
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: source_slice_form,
                })
                .map_err(|_| {
                    Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                        expected_slot: CasInputSlotName::TarballVerifiedSlice,
                    })
                })?;
            let reencoded =
                MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                    form: target_slice_form,
                    view: decoded_slice.view,
                })
                .map_err(|_| {
                    Box::new(CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                        expected_slot: CasInputSlotName::TarballVerifiedSlice,
                    })
                })?;
            reencoded_slices.push(reencoded);
        }
        (reencoded_outboard, reencoded_slices)
    };
    Ok(CasServedTarball {
        committed_root,
        verified_root: entry.verified_root,
        root_form: requested_root_form,
        tarball_outboard,
        tarball_slices,
        tarball_byte_length: entry.tarball_byte_length,
        hit_access_boundary: CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
        symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
    })
}
