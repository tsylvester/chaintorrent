//! Mutating CAS state-settlement execution (`CommitArtifact`, `FinalizeCommit`, `CompensateCommit`, `PinProject`, `UnpinProject`, `EnforceQuotaEviction`) for [`super::CasPortSubstitute`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::FencingToken;
use protocol_products::merkle_commitment::CtMerkle512Root;

use crate::declaration::{
    CasEvictionFormDescriptor, CasFinalityMode, CasOperationKind, CasPinFormDescriptor,
    CasProjectPinId, CasStagePlanParams,
};
use crate::port::{
    CasCommitArtifactOutput, CasCommitVisibility, CasCommittedArtifact, CasCompensateCommitOutput,
    CasCompensationOutcomeKind, CasEnforceQuotaEvictionOutput, CasFinalizeCommitOutput,
    CasOperationInput, CasOutput, CasPinProjectOutput, CasUnpinProjectOutput,
};

use super::interface::CasSubstituteMemberError;
use super::interface_substitute::{CasSubstituteInnerState, RetainedCasArtifact};
use super::invoke_intake::{decode_commit_artifact_receipts, decode_target_root_receipt};
use super::invoke_storage::{
    apply_eviction_prefix, build_cache_policy_report, encode_root_product_for_form,
};

pub(super) fn execute_mutating_settlement(
    state: &mut CasSubstituteInnerState,
    plan_params: CasStagePlanParams,
    op_input: &CasOperationInput,
    fencing_token: FencingToken,
    eviction_prefix: &[CtMerkle512Root],
) -> Result<CasOutput, CasSubstituteMemberError> {
    apply_eviction_prefix(state, eviction_prefix);
    match op_input {
        CasOperationInput::CommitArtifact(commit) => {
            let decoded = match decode_commit_artifact_receipts(commit) {
                Ok(d) => d,
                Err(_) => {
                    return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                        operation: CasOperationKind::CommitArtifact,
                    });
                }
            };
            let root = decoded.target.verified_root;
            let total_bytes = decoded.outboard_view.total_byte_length;
            let requested_visibility = match plan_params.requested_finality {
                Some(CasFinalityMode::Compensable) => {
                    CasCommitVisibility::ProvisionalAwaitingFinalizer
                }
                Some(CasFinalityMode::Resumable | CasFinalityMode::Terminal) | None => {
                    CasCommitVisibility::ServeableFinalized
                }
            };
            let reauthorizable = !commit
                .commit_provenance
                .requires_non_reauthorizable_eviction_warning();
            state.last_used_sequence = state.last_used_sequence.saturating_add(1_u64);
            let seq = state.last_used_sequence;

            let (deduplicated_existing, resulting_visibility, active_pin_count) =
                if let Some(existing) = state.artifacts.get_mut(&root) {
                    if requested_visibility == CasCommitVisibility::ServeableFinalized {
                        existing.visibility = CasCommitVisibility::ServeableFinalized;
                    }
                    existing.last_used_sequence = seq;
                    if let Some(pin_id) = commit.pin_slot.project_pin_id
                        && commit.pin_slot.pin_form == CasPinFormDescriptor::LiveProjectPinned
                    {
                        let had_prior_distinct = !existing.historical_projects.is_empty()
                            && !existing.historical_projects.contains(&pin_id);
                        existing.resolving_projects.insert(pin_id);
                        existing.historical_projects.insert(pin_id);
                        if had_prior_distinct {
                            state.cross_project_reuse_count =
                                state.cross_project_reuse_count.saturating_add(1_u64);
                        }
                    }
                    (
                        true,
                        existing.visibility,
                        u64::try_from(existing.resolving_projects.len()).unwrap_or(u64::MAX),
                    )
                } else {
                    let mut resolving = BTreeSet::new();
                    let mut historical = BTreeSet::new();
                    if let Some(pin_id) = commit.pin_slot.project_pin_id
                        && commit.pin_slot.pin_form == CasPinFormDescriptor::LiveProjectPinned
                    {
                        resolving.insert(pin_id);
                        historical.insert(pin_id);
                    }
                    let pin_count = u64::try_from(resolving.len()).unwrap_or(u64::MAX);
                    state.artifacts.insert(
                        root,
                        RetainedCasArtifact {
                            verified_root: root,
                            root_form: decoded.target.root_form,
                            tarball_byte_length: total_bytes,
                            tarball_outboard: commit.tarball_outboard.clone(),
                            tarball_slices: commit.tarball_slices.clone(),
                            visibility: requested_visibility,
                            reauthorizable_after_eviction: reauthorizable,
                            resolving_projects: resolving,
                            historical_projects: historical,
                            last_used_sequence: seq,
                        },
                    );
                    (false, requested_visibility, pin_count)
                };

            let exposes_eviction_warnings = commit
                .commit_provenance
                .requires_non_reauthorizable_eviction_warning()
                || matches!(
                    plan_params.eviction_form,
                    CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning
                );
            let cache_policy_report = build_cache_policy_report(
                state,
                CasOperationKind::CommitArtifact,
                plan_params.quota_form,
                plan_params.eviction_form,
                exposes_eviction_warnings,
            )?;
            Ok(CasOutput::CommitArtifact(CasCommitArtifactOutput {
                committed_artifact: CasCommittedArtifact {
                    committed_root: commit.target_root.clone(),
                    verified_root: root,
                    root_form: decoded.target.root_form,
                    tarball_byte_length: total_bytes,
                    commit_visibility: resulting_visibility,
                    deduplicated_existing,
                    active_pin_count,
                },
                cache_policy_report,
                settled_fencing_token: fencing_token,
            }))
        }
        CasOperationInput::FinalizeCommit(finalize) => {
            let decoded = match decode_target_root_receipt(&finalize.target_root) {
                Ok(d) => d,
                Err(_) => {
                    return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                        operation: CasOperationKind::FinalizeCommit,
                    });
                }
            };
            state.last_used_sequence = state.last_used_sequence.saturating_add(1_u64);
            let seq = state.last_used_sequence;
            let Some(entry) = state.artifacts.get_mut(&decoded.verified_root) else {
                return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                    operation: CasOperationKind::FinalizeCommit,
                });
            };
            let deduplicated_existing = entry.visibility == CasCommitVisibility::ServeableFinalized;
            entry.visibility = CasCommitVisibility::ServeableFinalized;
            entry.last_used_sequence = seq;
            let active_pin_count =
                u64::try_from(entry.resolving_projects.len()).unwrap_or(u64::MAX);
            let tarball_byte_length = entry.tarball_byte_length;
            Ok(CasOutput::FinalizeCommit(CasFinalizeCommitOutput {
                committed_artifact: CasCommittedArtifact {
                    committed_root: finalize.target_root.clone(),
                    verified_root: decoded.verified_root,
                    root_form: decoded.root_form,
                    tarball_byte_length,
                    commit_visibility: CasCommitVisibility::ServeableFinalized,
                    deduplicated_existing,
                    active_pin_count,
                },
                settled_fencing_token: fencing_token,
            }))
        }
        CasOperationInput::CompensateCommit(compensate) => {
            let decoded = match decode_target_root_receipt(&compensate.target_root) {
                Ok(d) => d,
                Err(_) => {
                    return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                        operation: CasOperationKind::CompensateCommit,
                    });
                }
            };
            let disposition = match state.artifacts.get(&decoded.verified_root) {
                Some(entry)
                    if entry.visibility == CasCommitVisibility::ProvisionalAwaitingFinalizer =>
                {
                    let _ = state.artifacts.remove(&decoded.verified_root);
                    CasCompensationOutcomeKind::ProvisionalRemoved
                }
                Some(_) | None => CasCompensationOutcomeKind::AlreadyAbsentOrCompensated,
            };
            Ok(CasOutput::CompensateCommit(CasCompensateCommitOutput {
                compensated_root: decoded.verified_root,
                disposition,
                settled_fencing_token: fencing_token,
            }))
        }
        CasOperationInput::PinProject(pin) => {
            let decoded = match decode_target_root_receipt(&pin.target_root) {
                Ok(d) => d,
                Err(_) => {
                    return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                        operation: CasOperationKind::PinProject,
                    });
                }
            };
            let Some(pin_id): Option<CasProjectPinId> = pin.pin_slot.project_pin_id else {
                return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                    operation: CasOperationKind::PinProject,
                });
            };
            let Some(entry) = state.artifacts.get_mut(&decoded.verified_root) else {
                return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                    operation: CasOperationKind::PinProject,
                });
            };
            let had_prior_distinct = !entry.historical_projects.is_empty()
                && !entry.historical_projects.contains(&pin_id);
            entry.resolving_projects.insert(pin_id);
            entry.historical_projects.insert(pin_id);
            let resolving_projects = entry.resolving_projects.clone();
            if had_prior_distinct {
                state.cross_project_reuse_count =
                    state.cross_project_reuse_count.saturating_add(1_u64);
            }
            let committed_root =
                match encode_root_product_for_form(decoded.verified_root, decoded.root_form) {
                    Ok(prod) => prod,
                    Err(_) => pin.target_root.clone(),
                };
            Ok(CasOutput::PinProject(CasPinProjectOutput {
                committed_root,
                verified_root: decoded.verified_root,
                root_form: decoded.root_form,
                project_pin_id: pin_id,
                resolving_projects,
                settled_fencing_token: fencing_token,
            }))
        }
        CasOperationInput::UnpinProject(unpin) => {
            let decoded = match decode_target_root_receipt(&unpin.target_root) {
                Ok(d) => d,
                Err(_) => {
                    return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                        operation: CasOperationKind::UnpinProject,
                    });
                }
            };
            let Some(pin_id): Option<CasProjectPinId> = unpin.pin_slot.project_pin_id else {
                return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                    operation: CasOperationKind::UnpinProject,
                });
            };
            let Some(entry) = state.artifacts.get_mut(&decoded.verified_root) else {
                return Err(CasSubstituteMemberError::AdapterPolicyRejected {
                    operation: CasOperationKind::UnpinProject,
                });
            };
            entry.resolving_projects.remove(&pin_id);
            let resolving_projects = entry.resolving_projects.clone();
            let committed_root =
                match encode_root_product_for_form(decoded.verified_root, decoded.root_form) {
                    Ok(prod) => prod,
                    Err(_) => unpin.target_root.clone(),
                };
            Ok(CasOutput::UnpinProject(CasUnpinProjectOutput {
                committed_root,
                verified_root: decoded.verified_root,
                root_form: decoded.root_form,
                project_pin_id: pin_id,
                resolving_projects,
                settled_fencing_token: fencing_token,
            }))
        }
        CasOperationInput::EnforceQuotaEviction(_) => {
            let exposes_eviction_warnings = matches!(
                plan_params.eviction_form,
                CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning
            );
            let cache_policy_report = build_cache_policy_report(
                state,
                CasOperationKind::EnforceQuotaEviction,
                plan_params.quota_form,
                plan_params.eviction_form,
                exposes_eviction_warnings,
            )?;
            Ok(CasOutput::EnforceQuotaEviction(
                CasEnforceQuotaEvictionOutput {
                    cache_policy_report,
                    settled_fencing_token: fencing_token,
                },
            ))
        }
        CasOperationInput::ServeHit(_) | CasOperationInput::InspectCachePolicy(_) => {
            Err(CasSubstituteMemberError::AdapterPolicyRejected {
                operation: plan_params.operation,
            })
        }
    }
}
