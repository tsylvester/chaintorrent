//! Mutating domain pre-checks, commit stream integrity validation, fencing-token helpers, and observed-fact encoding for [`super::CasPortSubstitute`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH, MerkleRootNarrowing,
};

use crate::declaration::{
    CasFinalityMode, CasInputSlotName, CasOperationKind, CasPrimaryIrreversibleOperationKind,
    CasStagePlanParams, CasTarballByteLimit, CasTarballByteLimitConstructorParams,
};
use crate::error::{CasIrreversibleOperationTarget, CasTicketEligibleRefusalDetail};
use crate::port::{CasCommitArtifactInput, CasCommitVisibility, CasOperationInput, CasOutput};
use crate::reconcile::{
    CasObservedFactFrame, CasRootTargetedOperationKind, CasValidObservedFactParams,
};

use super::interface::{CasSubstituteMemberError, CasSubstituteState};
use super::interface_substitute::CasSubstituteInnerState;
use super::invoke_intake::{
    decode_commit_artifact_receipts, decode_target_root_receipt, emit_setting_event,
};
use super::invoke_storage::{QuotaPlanFailure, plan_eviction_prefix};

pub(super) enum PreCheckDecision {
    Evict(Vec<CtMerkle512Root>),
    NoEviction,
}

pub(super) const fn irreversible_target(
    operation: CasOperationKind,
) -> Option<CasIrreversibleOperationTarget> {
    match operation {
        CasOperationKind::CommitArtifact => Some(CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::CommitArtifact,
        )),
        CasOperationKind::FinalizeCommit => Some(CasIrreversibleOperationTarget::FinalizeCommit),
        CasOperationKind::CompensateCommit => {
            Some(CasIrreversibleOperationTarget::CompensateCommit)
        }
        CasOperationKind::PinProject => Some(CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::PinProject,
        )),
        CasOperationKind::UnpinProject => Some(CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::UnpinProject,
        )),
        CasOperationKind::EnforceQuotaEviction => {
            Some(CasIrreversibleOperationTarget::EnforceQuotaEviction)
        }
        CasOperationKind::ServeHit | CasOperationKind::InspectCachePolicy => None,
    }
}

pub(super) fn stamp_output_fencing_token(output: &mut CasOutput, token: FencingToken) {
    match output {
        CasOutput::CommitArtifact(out) => out.settled_fencing_token = token,
        CasOutput::FinalizeCommit(out) => out.settled_fencing_token = token,
        CasOutput::CompensateCommit(out) => out.settled_fencing_token = token,
        CasOutput::PinProject(out) => out.settled_fencing_token = token,
        CasOutput::UnpinProject(out) => out.settled_fencing_token = token,
        CasOutput::EnforceQuotaEviction(out) => out.settled_fencing_token = token,
        CasOutput::ServeHit(_) | CasOutput::InspectCachePolicy(_) => {}
    }
}

pub(super) fn commit_ticket_to_durable_custody(ticket: Option<SingleUseWrapper>) {
    if let Some(wrapper) = ticket {
        let _ = wrapper.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        });
    }
}

fn flip_root_for_corruption(root: CtMerkle512Root) -> CtMerkle512Root {
    let mut bytes = *root.as_bytes();
    bytes[0] = bytes[0].wrapping_add(1_u8);
    if bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
        bytes[0] = 1_u8;
    }
    match CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes }) {
        Ok(corrupted) => corrupted,
        Err(_) => root,
    }
}

fn verify_commit_stream_and_integrity(
    state: &CasSubstituteInnerState,
    commit: &CasCommitArtifactInput,
    effective_limit: CasTarballByteLimit,
) -> Result<(CtMerkle512Root, u64), Box<CasTicketEligibleRefusalDetail>> {
    let decoded = decode_commit_artifact_receipts(commit)?;
    let expected_root = decoded.target.verified_root;
    let total_bytes = decoded.outboard_view.total_byte_length;
    if total_bytes > effective_limit.get() {
        emit_setting_event(
            "plan_params.declared_tarball_byte_ceiling",
            "tarball_length_exceeds_ceiling",
        );
        return Err(Box::new(
            CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                actual_bytes: total_bytes,
                max_tarball_bytes: effective_limit,
            },
        ));
    }
    for slice_view in &decoded.slice_views {
        if slice_view.total_byte_length > effective_limit.get() {
            emit_setting_event(
                "plan_params.declared_tarball_byte_ceiling",
                "slice_declared_length_exceeds_ceiling",
            );
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::TarballByteLengthExceedsLimit {
                    actual_bytes: slice_view.total_byte_length,
                    max_tarball_bytes: effective_limit,
                },
            ));
        }
    }
    if state.active_state == CasSubstituteState::SymlinkEntryDetected {
        return Err(Box::new(
            CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
        ));
    }
    let expected_merkle_root = expected_root.into_merkle_root();
    if decoded.outboard_view.root != expected_merkle_root {
        let computed = match decoded.outboard_view.root.into_narrowing() {
            MerkleRootNarrowing::CtMerkle512_4kV1(r) => r,
            MerkleRootNarrowing::Blake3Bao1k(_) => flip_root_for_corruption(expected_root),
        };
        return Err(Box::new(
            CasTicketEligibleRefusalDetail::MerkleRootMismatch {
                expected_root,
                computed_root: computed,
            },
        ));
    }
    for slice_view in &decoded.slice_views {
        if slice_view.root != expected_merkle_root {
            let computed = match slice_view.root.into_narrowing() {
                MerkleRootNarrowing::CtMerkle512_4kV1(r) => r,
                MerkleRootNarrowing::Blake3Bao1k(_) => flip_root_for_corruption(expected_root),
            };
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::MerkleRootMismatch {
                    expected_root,
                    computed_root: computed,
                },
            ));
        }
    }
    if state.active_state == CasSubstituteState::CorruptStagedTarballRoot {
        return Err(Box::new(
            CasTicketEligibleRefusalDetail::MerkleRootMismatch {
                expected_root,
                computed_root: flip_root_for_corruption(expected_root),
            },
        ));
    }
    let mut expected_next = 0_u64;
    for (idx, slice_view) in decoded.slice_views.iter().enumerate() {
        if slice_view.total_byte_length != total_bytes {
            return Err(Box::new(
                CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                    declared_total_bytes: total_bytes,
                    received_bytes: expected_next,
                },
            ));
        }
        if total_bytes == 0 {
            if idx > 0 || slice_view.slice_start != 0 || !slice_view.slice_bytes.is_empty() {
                return Err(Box::new(
                    CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                        declared_total_bytes: total_bytes,
                        received_bytes: expected_next,
                    },
                ));
            }
        } else {
            if slice_view.slice_start != expected_next || slice_view.slice_bytes.is_empty() {
                return Err(Box::new(
                    CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                        declared_total_bytes: total_bytes,
                        received_bytes: expected_next,
                    },
                ));
            }
            let chunk_len = u64::try_from(slice_view.slice_bytes.len()).unwrap_or(u64::MAX);
            expected_next = expected_next.saturating_add(chunk_len);
        }
    }
    if expected_next != total_bytes {
        return Err(Box::new(
            CasTicketEligibleRefusalDetail::IncompleteArtifactStream {
                declared_total_bytes: total_bytes,
                received_bytes: expected_next,
            },
        ));
    }
    Ok((expected_root, total_bytes))
}

pub(super) fn observed_fact_for_operation(
    operation: CasIrreversibleOperationTarget,
    op_input: &CasOperationInput,
) -> Vec<u8> {
    let target_root = match op_input {
        CasOperationInput::CommitArtifact(c) => decode_target_root_receipt(&c.target_root)
            .ok()
            .map(|d| d.verified_root),
        CasOperationInput::FinalizeCommit(f) => decode_target_root_receipt(&f.target_root)
            .ok()
            .map(|d| d.verified_root),
        CasOperationInput::CompensateCommit(c) => decode_target_root_receipt(&c.target_root)
            .ok()
            .map(|d| d.verified_root),
        CasOperationInput::PinProject(p) => decode_target_root_receipt(&p.target_root)
            .ok()
            .map(|d| d.verified_root),
        CasOperationInput::UnpinProject(u) => decode_target_root_receipt(&u.target_root)
            .ok()
            .map(|d| d.verified_root),
        CasOperationInput::EnforceQuotaEviction(_)
        | CasOperationInput::ServeHit(_)
        | CasOperationInput::InspectCachePolicy(_) => None,
    };
    let valid_params = match operation {
        CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::CommitArtifact,
        ) => CasValidObservedFactParams::RootTargeted {
            operation: CasRootTargetedOperationKind::CommitArtifact,
            target_root,
        },
        CasIrreversibleOperationTarget::FinalizeCommit => {
            CasValidObservedFactParams::RootTargeted {
                operation: CasRootTargetedOperationKind::FinalizeCommit,
                target_root,
            }
        }
        CasIrreversibleOperationTarget::CompensateCommit => {
            CasValidObservedFactParams::RootTargeted {
                operation: CasRootTargetedOperationKind::CompensateCommit,
                target_root,
            }
        }
        CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::PinProject,
        ) => CasValidObservedFactParams::RootTargeted {
            operation: CasRootTargetedOperationKind::PinProject,
            target_root,
        },
        CasIrreversibleOperationTarget::Primary(
            CasPrimaryIrreversibleOperationKind::UnpinProject,
        ) => CasValidObservedFactParams::RootTargeted {
            operation: CasRootTargetedOperationKind::UnpinProject,
            target_root,
        },
        CasIrreversibleOperationTarget::EnforceQuotaEviction => {
            CasValidObservedFactParams::EnforceQuotaEviction
        }
    };
    CasObservedFactFrame::from_valid(valid_params).encode_fact_bytes()
}

fn effective_tarball_limit(
    member_limit: CasTarballByteLimit,
    plan_params: CasStagePlanParams,
) -> CasTarballByteLimit {
    match plan_params.declared_tarball_byte_ceiling {
        Some(ceiling) => {
            match CasTarballByteLimit::try_new(CasTarballByteLimitConstructorParams {
                max_tarball_bytes: ceiling,
            }) {
                Ok(declared) if declared.get() < member_limit.get() => declared,
                Ok(_) | Err(_) => member_limit,
            }
        }
        None => member_limit,
    }
}

pub(super) fn allocate_fencing_token(
    state: &CasSubstituteInnerState,
    recovery_token: Option<FencingToken>,
) -> Result<FencingToken, CasSubstituteMemberError> {
    match recovery_token {
        Some(presented) => Ok(presented),
        None => match state.last_issued_fencing_token {
            None => Ok(FencingToken::initial()),
            Some(last) => {
                last.advance()
                    .map_err(|_| CasSubstituteMemberError::FencingSequenceExhausted {
                        last_issued_token: last,
                    })
            }
        },
    }
}

pub(super) fn update_high_water_token(state: &mut CasSubstituteInnerState, token: FencingToken) {
    state.last_issued_fencing_token = match state.last_issued_fencing_token {
        None => Some(token),
        Some(existing) if token > existing => Some(token),
        Some(existing) => Some(existing),
    };
}

pub(super) fn precheck_mutating_domain(
    state: &CasSubstituteInnerState,
    member_limit: CasTarballByteLimit,
    plan_params: CasStagePlanParams,
    op_input: &CasOperationInput,
) -> Result<PreCheckDecision, QuotaPlanFailure> {
    match op_input {
        CasOperationInput::CommitArtifact(commit) => {
            let limit = effective_tarball_limit(member_limit, plan_params);
            let (verified_root, total_bytes) =
                verify_commit_stream_and_integrity(state, commit, limit)
                    .map_err(QuotaPlanFailure::Refusal)?;
            let is_finalized_already = state
                .artifacts
                .get(&verified_root)
                .is_some_and(|e| e.visibility == CasCommitVisibility::ServeableFinalized);
            let will_be_finalized = plan_params.requested_finality
                == Some(CasFinalityMode::Resumable)
                || is_finalized_already;
            if will_be_finalized && !is_finalized_already {
                let evict = plan_eviction_prefix(
                    state,
                    CasOperationKind::CommitArtifact,
                    plan_params.quota_form,
                    plan_params.eviction_form,
                    total_bytes,
                    Some(verified_root),
                )?;
                Ok(PreCheckDecision::Evict(evict))
            } else {
                Ok(PreCheckDecision::NoEviction)
            }
        }
        CasOperationInput::FinalizeCommit(finalize) => {
            let target = decode_target_root_receipt(&finalize.target_root)
                .map_err(QuotaPlanFailure::Refusal)?;
            let Some(entry) = state.artifacts.get(&target.verified_root) else {
                return Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::ArtifactNotFound {
                        target_root: target.verified_root,
                    },
                )));
            };
            if entry.visibility == CasCommitVisibility::ProvisionalAwaitingFinalizer {
                let evict = plan_eviction_prefix(
                    state,
                    CasOperationKind::FinalizeCommit,
                    plan_params.quota_form,
                    plan_params.eviction_form,
                    entry.tarball_byte_length,
                    Some(target.verified_root),
                )?;
                Ok(PreCheckDecision::Evict(evict))
            } else {
                Ok(PreCheckDecision::NoEviction)
            }
        }
        CasOperationInput::CompensateCommit(_) => Ok(PreCheckDecision::NoEviction),
        CasOperationInput::PinProject(pin) => {
            let target =
                decode_target_root_receipt(&pin.target_root).map_err(QuotaPlanFailure::Refusal)?;
            let Some(pin_id) = pin.pin_slot.project_pin_id else {
                return Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                        expected_slot: CasInputSlotName::ProjectPin,
                    },
                )));
            };
            let Some(entry) = state.artifacts.get(&target.verified_root) else {
                return Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::ArtifactNotFound {
                        target_root: target.verified_root,
                    },
                )));
            };
            if entry.visibility != CasCommitVisibility::ServeableFinalized
                || state.active_state == CasSubstituteState::LiveProjectPinLocked
            {
                return Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::LiveProjectPinConflict {
                        target_root: target.verified_root,
                        project_pin_id: pin_id,
                        pin_form: pin.pin_slot.pin_form,
                    },
                )));
            }
            Ok(PreCheckDecision::NoEviction)
        }
        CasOperationInput::UnpinProject(unpin) => {
            let target = decode_target_root_receipt(&unpin.target_root)
                .map_err(QuotaPlanFailure::Refusal)?;
            let Some(pin_id) = unpin.pin_slot.project_pin_id else {
                return Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::ReceiptFormRefusal {
                        expected_slot: CasInputSlotName::ProjectPin,
                    },
                )));
            };
            let Some(entry) = state.artifacts.get(&target.verified_root) else {
                return Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::ArtifactNotFound {
                        target_root: target.verified_root,
                    },
                )));
            };
            if entry.visibility != CasCommitVisibility::ServeableFinalized
                || state.active_state == CasSubstituteState::LiveProjectPinLocked
            {
                return Err(QuotaPlanFailure::Refusal(Box::new(
                    CasTicketEligibleRefusalDetail::LiveProjectPinConflict {
                        target_root: target.verified_root,
                        project_pin_id: pin_id,
                        pin_form: unpin.pin_slot.pin_form,
                    },
                )));
            }
            Ok(PreCheckDecision::NoEviction)
        }
        CasOperationInput::EnforceQuotaEviction(evict_input) => {
            let evict = plan_eviction_prefix(
                state,
                CasOperationKind::EnforceQuotaEviction,
                plan_params.quota_form,
                plan_params.eviction_form,
                evict_input.required_headroom_bytes,
                None,
            )?;
            Ok(PreCheckDecision::Evict(evict))
        }
        CasOperationInput::ServeHit(_) | CasOperationInput::InspectCachePolicy(_) => {
            Ok(PreCheckDecision::NoEviction)
        }
    }
}
