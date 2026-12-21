//! Output receipt-conformance validation, cache-policy validation and integer basis-point hit rate, and `CasOutput` slot-form projections for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerifiedSliceParams, MerkleCommitmentError, MerkleRootProduct, MerkleRootView,
};

use crate::declaration::{
    CasAdmittedOutputFormsParams, CasCachePolicyReportFormDescriptor, CasCiphertextIsolationForm,
    CasCommitOutputFormsParams, CasEvictionFormDescriptor, CasFinalizeOutputFormsParams,
    CasHitAccessBoundaryForm, CasIndependentCiphertextGuarantee, CasLocalHitBoundaryGuarantee,
    CasOperationKind, CasOutputSlotForms, CasPinFormDescriptor, CasPinOperationKind,
    CasPinOutcomeFormDescriptor, CasPinOutputFormsParams, CasPolicyOperationKind,
    CasPolicyOutputFormsParams, CasQuotaFormDescriptor, CasRootFormDescriptor,
    CasServeHitOutputFormsParams, CasServedArtifactFormDescriptor, CasSymlinkPolicyForm,
    CasZeroSymlinkGuarantee, MAX_CAS_TARBALL_BYTE_LENGTH,
};

use super::interface::{
    CAS_HIT_RATE_BASIS_POINTS_SCALE, CasCachePolicyReport, CasCommitVisibility,
    CasCommittedArtifact, CasOutput, CasPinProjectOutput, CasPortUnitValidationReturn,
    CasPortValidationError, CasServedTarball, CasUnpinProjectOutput, MAX_CAS_COMMIT_SLICE_COUNT,
    MAX_CAS_EVICTION_WARNING_RECORDS,
};

fn validate_committed_root_product(
    committed_root: &MerkleRootProduct,
    root_form: CasRootFormDescriptor,
    verified_root: CtMerkle512Root,
) -> CasPortUnitValidationReturn {
    let expected_form = root_form.into_merkle_root_form();
    let actual_form = committed_root.form();
    if actual_form != expected_form {
        return Err(CasPortValidationError::CommittedRootFormMismatch {
            expected_form,
            actual_form,
        });
    }
    let decoded = committed_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: expected_form,
        })
        .map_err(CasPortValidationError::MerkleCommitment)?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => {
            if root != verified_root.into_merkle_root() {
                return Err(
                    CasPortValidationError::DecodedRootDoesNotMatchVerifiedRoot {
                        expected_root: Box::new(verified_root),
                        actual_root: Box::new(root),
                    },
                );
            }
            Ok(())
        }
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => Err(CasPortValidationError::MerkleCommitment(
            MerkleCommitmentError::ViewDoesNotMatchForm,
        )),
    }
}

impl CasCommittedArtifact {
    /// Validates tarball byte ceiling, `PlaintextPublic` root form alignment, canonical root receipt decoding, and equality with `self.verified_root` (`PR-04`).
    pub fn validate_receipt(&self) -> CasPortUnitValidationReturn {
        if self.tarball_byte_length > MAX_CAS_TARBALL_BYTE_LENGTH {
            return Err(CasPortValidationError::TarballByteLengthExceedsMaximum {
                actual_bytes: self.tarball_byte_length,
                max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
            });
        }
        validate_committed_root_product(&self.committed_root, self.root_form, self.verified_root)
    }
}

impl CasServedTarball {
    /// Projects the compliant [`CasServedArtifactFormDescriptor`] embedding `LocalRetainedZeroRemoteZeroAuth` and `ZeroSymlinks` (`PR-04`, `PR-06`).
    #[must_use]
    pub const fn form_descriptor(&self) -> CasServedArtifactFormDescriptor {
        let hit_access_boundary = match self.hit_access_boundary {
            CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth => {
                CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
            }
        };
        let symlink_policy = match self.symlink_policy {
            CasZeroSymlinkGuarantee::ZeroSymlinks => CasSymlinkPolicyForm::ZeroSymlinks,
        };
        CasServedArtifactFormDescriptor {
            root_form: self.root_form,
            hit_access_boundary,
            symlink_policy,
        }
    }

    /// Validates tarball byte ceiling, `1..=MAX_CAS_COMMIT_SLICE_COUNT` slice bounds, `PlaintextPublic` root/outboard/slice receipts, `verified_root` agreement, and contiguous zero-gap `[0, tarball_byte_length)` byte coverage (`PR-04`, `PR-06`).
    pub fn validate_receipt(&self) -> CasPortUnitValidationReturn {
        if self.tarball_byte_length > MAX_CAS_TARBALL_BYTE_LENGTH {
            return Err(CasPortValidationError::TarballByteLengthExceedsMaximum {
                actual_bytes: self.tarball_byte_length,
                max_bytes: MAX_CAS_TARBALL_BYTE_LENGTH,
            });
        }
        if self.tarball_slices.is_empty() {
            return Err(CasPortValidationError::EmptyServedSliceStream);
        }
        if self.tarball_slices.len() > MAX_CAS_COMMIT_SLICE_COUNT {
            return Err(CasPortValidationError::SliceCountExceedsMaximum {
                actual_count: self.tarball_slices.len(),
                max_count: MAX_CAS_COMMIT_SLICE_COUNT,
            });
        }
        validate_committed_root_product(&self.committed_root, self.root_form, self.verified_root)?;

        let expected_merkle_root = self.verified_root.into_merkle_root();
        let expected_outboard_form = self.root_form.into_merkle_outboard_form();
        let actual_outboard_form = self.tarball_outboard.form();
        if actual_outboard_form != expected_outboard_form {
            return Err(CasPortValidationError::OutboardFormMismatch {
                expected_form: expected_outboard_form,
                actual_form: actual_outboard_form,
            });
        }
        let decoded_outboard = self
            .tarball_outboard
            .decode_receipt(DecodeMerkleOutboardParams {
                accepted_form: expected_outboard_form,
            })
            .map_err(CasPortValidationError::MerkleCommitment)?;
        if decoded_outboard.view.root != expected_merkle_root {
            return Err(
                CasPortValidationError::DecodedRootDoesNotMatchVerifiedRoot {
                    expected_root: Box::new(self.verified_root),
                    actual_root: Box::new(decoded_outboard.view.root),
                },
            );
        }
        if decoded_outboard.view.total_byte_length != self.tarball_byte_length {
            return Err(CasPortValidationError::OutboardTotalLengthMismatch {
                expected_total_bytes: self.tarball_byte_length,
                actual_total_bytes: decoded_outboard.view.total_byte_length,
            });
        }

        let expected_slice_form = self.root_form.into_merkle_verified_slice_form();
        let mut expected_next_offset = 0_u64;
        for (slice_index, slice) in self.tarball_slices.iter().enumerate() {
            let actual_slice_form = slice.form();
            if actual_slice_form != expected_slice_form {
                return Err(CasPortValidationError::VerifiedSliceFormMismatch {
                    slice_index,
                    expected_form: expected_slice_form,
                    actual_form: actual_slice_form,
                });
            }
            let decoded_slice = slice
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: expected_slice_form,
                })
                .map_err(CasPortValidationError::MerkleCommitment)?;
            if decoded_slice.view.root != expected_merkle_root {
                return Err(
                    CasPortValidationError::DecodedRootDoesNotMatchVerifiedRoot {
                        expected_root: Box::new(self.verified_root),
                        actual_root: Box::new(decoded_slice.view.root),
                    },
                );
            }
            if decoded_slice.view.total_byte_length != self.tarball_byte_length {
                return Err(CasPortValidationError::SliceTotalLengthMismatch {
                    slice_index,
                    expected_total_bytes: self.tarball_byte_length,
                    actual_total_bytes: decoded_slice.view.total_byte_length,
                });
            }
            if self.tarball_byte_length == 0 {
                if slice_index > 0 || decoded_slice.view.slice_start != 0 {
                    return Err(CasPortValidationError::NonContiguousSliceOffset {
                        slice_index,
                        expected_offset: 0,
                        actual_offset: decoded_slice.view.slice_start,
                    });
                }
            } else {
                if decoded_slice.view.slice_start != expected_next_offset
                    || decoded_slice.view.slice_bytes.is_empty()
                {
                    return Err(CasPortValidationError::NonContiguousSliceOffset {
                        slice_index,
                        expected_offset: expected_next_offset,
                        actual_offset: decoded_slice.view.slice_start,
                    });
                }
                let slice_len = u64::try_from(decoded_slice.view.slice_bytes.len())
                    .map_err(|_| CasPortValidationError::TranscriptLengthOverflow)?;
                expected_next_offset = expected_next_offset
                    .checked_add(slice_len)
                    .ok_or(CasPortValidationError::TranscriptLengthOverflow)?;
            }
        }
        if expected_next_offset != self.tarball_byte_length {
            return Err(CasPortValidationError::IncompleteServedSliceStream {
                declared_total_bytes: self.tarball_byte_length,
                covered_bytes: expected_next_offset,
            });
        }
        Ok(())
    }
}

impl CasCachePolicyReport {
    /// Projects the compliant [`CasCachePolicyReportFormDescriptor`] embedding `ZeroSymlinks` and `IndependentFromSeedHostObligations` (`PR-04`, `PR-05`).
    #[must_use]
    pub const fn form_descriptor(&self) -> CasCachePolicyReportFormDescriptor {
        let symlink_policy = match self.symlink_policy {
            CasZeroSymlinkGuarantee::ZeroSymlinks => CasSymlinkPolicyForm::ZeroSymlinks,
        };
        let ciphertext_isolation = match self.ciphertext_isolation {
            CasIndependentCiphertextGuarantee::IndependentFromSeedHostObligations => {
                CasCiphertextIsolationForm::IndependentFromSeedHostObligations
            }
        };
        CasCachePolicyReportFormDescriptor {
            quota_mode: self.quota_form.mode(),
            eviction_form: self.eviction_form,
            symlink_policy,
            ciphertext_isolation,
            exposes_eviction_warnings: self.exposes_eviction_warnings,
        }
    }

    /// Computes overflow-free integer basis-point hit rate in `0..=CAS_HIT_RATE_BASIS_POINTS_SCALE` (`None` when both `hit_count` and `miss_count` are `0`, `PR-05`).
    #[must_use]
    pub fn hit_rate_basis_points(&self) -> Option<u16> {
        if self.hit_count == 0 && self.miss_count == 0 {
            return None;
        }
        let hits = u128::from(self.hit_count);
        let misses = u128::from(self.miss_count);
        let total = hits.checked_add(misses)?;
        let scaled = hits.checked_mul(u128::from(CAS_HIT_RATE_BASIS_POINTS_SCALE))?;
        let ratio = scaled.checked_div(total)?;
        u16::try_from(ratio).ok()
    }

    /// Validates eviction-warning bounds and disclosure consistency, pin-count inequalities, checked pinned-plus-unpinned byte conservation, and quota-headroom alignment (`PR-05`).
    pub fn validate(&self) -> CasPortUnitValidationReturn {
        if self.eviction_warnings.len() > MAX_CAS_EVICTION_WARNING_RECORDS {
            return Err(CasPortValidationError::EvictionWarningCountExceedsMaximum {
                actual_count: self.eviction_warnings.len(),
                max_count: MAX_CAS_EVICTION_WARNING_RECORDS,
            });
        }
        if !self.exposes_eviction_warnings
            && (!self.eviction_warnings.is_empty()
                || matches!(
                    self.eviction_form,
                    CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning
                ))
        {
            return Err(CasPortValidationError::EvictionWarningsDisabledWithActiveWarnings);
        }
        let warning_count = u64::try_from(self.eviction_warnings.len())
            .map_err(|_| CasPortValidationError::TranscriptLengthOverflow)?;
        if warning_count > self.evicted_artifact_count {
            return Err(
                CasPortValidationError::EvictionWarningCountExceedsEvictedCount {
                    warning_count,
                    evicted_artifact_count: self.evicted_artifact_count,
                },
            );
        }
        if self.pinned_artifact_count > self.retained_artifact_count
            || self.cross_project_shared_artifact_count > self.retained_artifact_count
            || (self.pinned_artifact_count > 0
                && self.active_project_pin_count < self.pinned_artifact_count)
        {
            return Err(CasPortValidationError::InvalidCachePolicyPinAccounting);
        }
        if self
            .pinned_plaintext_bytes
            .checked_add(self.unpinned_evictable_bytes)
            != Some(self.retained_plaintext_bytes)
        {
            return Err(CasPortValidationError::CachePolicyBytePartitionMismatch {
                retained_bytes: self.retained_plaintext_bytes,
                pinned_bytes: self.pinned_plaintext_bytes,
                unpinned_bytes: self.unpinned_evictable_bytes,
            });
        }
        match self.quota_form {
            CasQuotaFormDescriptor::UnboundedRetention => {
                if self.available_quota_headroom_bytes.is_some() {
                    return Err(CasPortValidationError::QuotaHeadroomMismatch);
                }
            }
            CasQuotaFormDescriptor::BoundedBytes { max_retained_bytes } => {
                if self.retained_plaintext_bytes > max_retained_bytes.get()
                    || self.available_quota_headroom_bytes
                        != max_retained_bytes
                            .get()
                            .checked_sub(self.retained_plaintext_bytes)
                {
                    return Err(CasPortValidationError::QuotaHeadroomMismatch);
                }
            }
        }
        Ok(())
    }
}

impl CasPinProjectOutput {
    /// Projects the settled [`CasPinOutcomeFormDescriptor`] fixed to `CasPinFormDescriptor::LiveProjectPinned`.
    #[must_use]
    pub const fn pin_outcome_form(&self) -> CasPinOutcomeFormDescriptor {
        CasPinOutcomeFormDescriptor {
            root_form: self.root_form,
            pin_form: CasPinFormDescriptor::LiveProjectPinned,
        }
    }
}

impl CasUnpinProjectOutput {
    /// Projects the settled [`CasPinOutcomeFormDescriptor`] fixed to `CasPinFormDescriptor::LiveProjectUnpin`.
    #[must_use]
    pub const fn pin_outcome_form(&self) -> CasPinOutcomeFormDescriptor {
        CasPinOutcomeFormDescriptor {
            root_form: self.root_form,
            pin_form: CasPinFormDescriptor::LiveProjectUnpin,
        }
    }
}

impl CasOutput {
    /// Projects the governing [`CasOperationKind`] via exhaustive eight-arm match.
    #[must_use]
    pub const fn operation_kind(&self) -> CasOperationKind {
        match self {
            Self::CommitArtifact(_) => CasOperationKind::CommitArtifact,
            Self::FinalizeCommit(_) => CasOperationKind::FinalizeCommit,
            Self::CompensateCommit(_) => CasOperationKind::CompensateCommit,
            Self::ServeHit(_) => CasOperationKind::ServeHit,
            Self::PinProject(_) => CasOperationKind::PinProject,
            Self::UnpinProject(_) => CasOperationKind::UnpinProject,
            Self::EnforceQuotaEviction(_) => CasOperationKind::EnforceQuotaEviction,
            Self::InspectCachePolicy(_) => CasOperationKind::InspectCachePolicy,
        }
    }

    /// Returns `Some(FencingToken)` on the six mutating CAS outcomes and `None` on read-only `ServeHit` and `InspectCachePolicy`.
    #[must_use]
    pub const fn settled_fencing_token(&self) -> Option<FencingToken> {
        match self {
            Self::CommitArtifact(out) => Some(out.settled_fencing_token),
            Self::FinalizeCommit(out) => Some(out.settled_fencing_token),
            Self::CompensateCommit(out) => Some(out.settled_fencing_token),
            Self::PinProject(out) => Some(out.settled_fencing_token),
            Self::UnpinProject(out) => Some(out.settled_fencing_token),
            Self::EnforceQuotaEviction(out) => Some(out.settled_fencing_token),
            Self::ServeHit(_) | Self::InspectCachePolicy(_) => None,
        }
    }

    /// Infallibly projects the canonical [`CasOutputSlotForms`] bundle via [`CasOutputSlotForms::from_admitted`].
    #[must_use]
    pub fn output_slot_forms(&self) -> CasOutputSlotForms {
        match self {
            Self::CommitArtifact(out) => CasOutputSlotForms::from_admitted(
                CasAdmittedOutputFormsParams::Commit(CasCommitOutputFormsParams {
                    root_form: out.committed_artifact.root_form,
                    quota_mode: out.cache_policy_report.quota_form.mode(),
                    eviction_form: out.cache_policy_report.eviction_form,
                    exposes_eviction_warnings: out.cache_policy_report.exposes_eviction_warnings,
                }),
            ),
            Self::FinalizeCommit(out) => CasOutputSlotForms::from_admitted(
                CasAdmittedOutputFormsParams::Finalize(CasFinalizeOutputFormsParams {
                    root_form: out.committed_artifact.root_form,
                }),
            ),
            Self::CompensateCommit(_) => {
                CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::Compensate)
            }
            Self::ServeHit(out) => CasOutputSlotForms::from_admitted(
                CasAdmittedOutputFormsParams::ServeHit(CasServeHitOutputFormsParams {
                    root_form: out.served_tarball.root_form,
                }),
            ),
            Self::PinProject(out) => CasOutputSlotForms::from_admitted(
                CasAdmittedOutputFormsParams::PinOrUnpin(CasPinOutputFormsParams {
                    operation: CasPinOperationKind::PinProject,
                    root_form: out.root_form,
                }),
            ),
            Self::UnpinProject(out) => CasOutputSlotForms::from_admitted(
                CasAdmittedOutputFormsParams::PinOrUnpin(CasPinOutputFormsParams {
                    operation: CasPinOperationKind::UnpinProject,
                    root_form: out.root_form,
                }),
            ),
            Self::EnforceQuotaEviction(out) => CasOutputSlotForms::from_admitted(
                CasAdmittedOutputFormsParams::EvictOrInspectPolicy(CasPolicyOutputFormsParams {
                    operation: CasPolicyOperationKind::EnforceQuotaEviction,
                    quota_mode: out.cache_policy_report.quota_form.mode(),
                    eviction_form: out.cache_policy_report.eviction_form,
                    exposes_eviction_warnings: out.cache_policy_report.exposes_eviction_warnings,
                }),
            ),
            Self::InspectCachePolicy(out) => CasOutputSlotForms::from_admitted(
                CasAdmittedOutputFormsParams::EvictOrInspectPolicy(CasPolicyOutputFormsParams {
                    operation: CasPolicyOperationKind::InspectCachePolicy,
                    quota_mode: out.cache_policy_report.quota_form.mode(),
                    eviction_form: out.cache_policy_report.eviction_form,
                    exposes_eviction_warnings: out.cache_policy_report.exposes_eviction_warnings,
                }),
            ),
        }
    }

    /// Validates all commitment receipts, contiguous slice coverage, `ServeableFinalized` finalizer visibility, pin-set membership, and cache-policy invariants across all eight `CasOutput` arms.
    pub fn validate_receipt(&self) -> CasPortUnitValidationReturn {
        match self {
            Self::CommitArtifact(out) => {
                out.committed_artifact.validate_receipt()?;
                out.cache_policy_report.validate()
            }
            Self::FinalizeCommit(out) => {
                out.committed_artifact.validate_receipt()?;
                match out.committed_artifact.commit_visibility {
                    CasCommitVisibility::ServeableFinalized => Ok(()),
                    CasCommitVisibility::ProvisionalAwaitingFinalizer => {
                        Err(CasPortValidationError::FinalizedCommitRemainsProvisional)
                    }
                }
            }
            Self::CompensateCommit(_) => Ok(()),
            Self::ServeHit(out) => out.served_tarball.validate_receipt(),
            Self::PinProject(out) => {
                validate_committed_root_product(
                    &out.committed_root,
                    out.root_form,
                    out.verified_root,
                )?;
                if !out.resolving_projects.contains(&out.project_pin_id) {
                    return Err(
                        CasPortValidationError::PinnedProjectMissingFromResolvingSet {
                            project_pin_id: out.project_pin_id,
                        },
                    );
                }
                Ok(())
            }
            Self::UnpinProject(out) => {
                validate_committed_root_product(
                    &out.committed_root,
                    out.root_form,
                    out.verified_root,
                )?;
                if out.resolving_projects.contains(&out.project_pin_id) {
                    return Err(
                        CasPortValidationError::UnpinnedProjectStillPresentInResolvingSet {
                            project_pin_id: out.project_pin_id,
                        },
                    );
                }
                Ok(())
            }
            Self::EnforceQuotaEviction(out) => out.cache_policy_report.validate(),
            Self::InspectCachePolicy(out) => out.cache_policy_report.validate(),
        }
    }
}
