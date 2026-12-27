//! Holder-scope gate, seed-staging execution, acquisition-output assembly, and disconnect window-progress helpers over [`super::TransportSimulatedSwarm`] for [`super::TransportPortSubstitute`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParams, LeafGeometryParams, MAX_VERIFIED_SLICE_BYTES, MerkleRoot,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams, MerkleVerifiedSliceView, SliceGeometryParams,
};
use protocol_products::piece_geometry::{PieceIndex, ResolvePieceSpanParams};
use protocol_products::swarm_locators::SwarmLocatorProduct;
use subtle::ConstantTimeEq;

use crate::declaration::{
    ObjectSeedingTransferEnvelope, SwarmObjectTarget, TransportCapabilityField,
    TransportDeclarationError, TransportFamilyOutput, TransportHolderScope, TransportIdentifier,
    TransportStagePlanParams, ValidateSwarmObjectTargetParams, VerifiedPieceAcquisitionOutput,
    VerifiedPieceAcquisitionOutputConstructorParams, VerifiedPieceBatchPayload,
    VerifiedSeedStagingOutput, VerifiedSeedStagingOutputConstructorParams, VerifiedTransportPiece,
    VerifiedTransportPieceConstructorParams,
};
use crate::error::{
    TransportDeclarationValidationRefusalParams, TransportError, TransportHolderScopeRefusalParams,
    TransportInterruptionReason, TransportNetworkOperationKind, TransportReceiptBoundary,
    TransportResumableTransferInterruptedParams, TransportResumableWindowProgress,
};
use crate::port::TransportPortParams;

use super::interface::{
    InternalBoxedPortReturn, InternalVerifiedPiecesReturn, InternalVerifiedSliceReturn,
    InternalVerifiedSlicesReturn,
};
use super::simulated_swarm::TransportSimulatedSwarm;
use super::substitute_faults::{build_interrupted_window_progress, project_object_error_scope};

pub(super) fn check_holder_scope_gate(
    holder_scope: Option<&TransportHolderScope>,
    member: TransportIdentifier,
    params: TransportPortParams,
    idempotency_key: StageIdempotencyKey,
) -> Option<TransportError> {
    let scope = holder_scope?;
    let plan = params.plan_params;
    let op = plan.operation_kind();
    let object_kind = plan.target_form().object_kind;
    let locator_kind = plan.locator_kind();
    let peer_dial_policy = plan.peer_dial_policy();

    let violated_field = if !scope.allowed_operations().contains(&op) {
        Some(TransportCapabilityField::AllowedOperations)
    } else if !scope.allowed_object_kinds().contains(&object_kind) {
        Some(TransportCapabilityField::AllowedObjectKinds)
    } else if !scope.allowed_locator_kinds().contains(&locator_kind) {
        Some(TransportCapabilityField::AllowedLocatorKinds)
    } else if let Some(policy) = peer_dial_policy
        && !scope.allowed_peer_dial_policies().contains(&policy)
    {
        Some(TransportCapabilityField::AllowedPeerDialPolicies)
    } else {
        None
    }?;

    Some(TransportError::holder_scope_refusal(
        TransportHolderScopeRefusalParams {
            member_identifier: Some(member),
            idempotency_key: Some(idempotency_key),
            violated_field,
            operation_kind: op,
            object_kind,
            locator_kind,
            peer_dial_policy,
        },
    ))
}

pub(super) struct BuildAcquisitionOutputInput<'a> {
    pub(super) member: TransportIdentifier,
    pub(super) plan: TransportStagePlanParams,
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) target: &'a SwarmObjectTarget,
    pub(super) active_locator: SwarmLocatorProduct,
    pub(super) verified_payload: VerifiedPieceBatchPayload,
    pub(super) cumulative_verified_count: u64,
}

pub(super) fn build_verified_acquisition_output(
    input: BuildAcquisitionOutputInput<'_>,
) -> InternalBoxedPortReturn {
    let remaining_unfetched_piece_count = input
        .target
        .piece_count()
        .checked_sub(input.cumulative_verified_count)
        .ok_or_else(|| {
            Box::new(TransportError::declaration_validation_refusal(
                TransportDeclarationValidationRefusalParams {
                    member_identifier: Some(input.member),
                    operation_kind: Some(input.plan.operation_kind()),
                    idempotency_key: Some(input.idempotency_key),
                    boundary: TransportReceiptBoundary::EmittedOutput,
                    error: TransportDeclarationError::CheckedArithmeticOverflow,
                },
            ))
        })?;
    let acquisition_output =
        VerifiedPieceAcquisitionOutput::try_new(VerifiedPieceAcquisitionOutputConstructorParams {
            form: input.plan.computed_output_form(),
            target: input.target.clone(),
            active_locator: input.active_locator,
            verified_payload: input.verified_payload,
            remaining_unfetched_piece_count,
        })
        .map_err(|error| {
            Box::new(TransportError::declaration_validation_refusal(
                TransportDeclarationValidationRefusalParams {
                    member_identifier: Some(input.member),
                    operation_kind: Some(input.plan.operation_kind()),
                    idempotency_key: Some(input.idempotency_key),
                    boundary: TransportReceiptBoundary::EmittedOutput,
                    error,
                },
            ))
        })?;
    Ok(TransportFamilyOutput::VerifiedPiecesAcquired(
        acquisition_output,
    ))
}

pub(super) fn build_seed_disconnect_progress(
    simulated_swarm: &TransportSimulatedSwarm,
    seed_env: &ObjectSeedingTransferEnvelope,
    requested_cap: usize,
) -> TransportResumableWindowProgress {
    let target = seed_env.target();
    match seed_env.verified_payload() {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { .. } => {
            build_interrupted_window_progress(target.form().geometry_form, 0, 0, None)
        }
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            let commit_len = requested_cap.min(pieces.len().saturating_sub(1));
            let cumulative_staged = if commit_len > 0 {
                simulated_swarm
                    .stage_pieces(target, seed_env.locators(), &pieces[..commit_len])
                    .staged_piece_count
            } else {
                simulated_swarm.inspect_target(target).staged_piece_count
            };
            let next_missing = pieces
                .get(commit_len)
                .map(VerifiedTransportPiece::piece_index);
            build_interrupted_window_progress(
                target.form().geometry_form,
                target.piece_count(),
                cumulative_staged,
                next_missing,
            )
        }
    }
}

pub(super) fn execute_seed_staging_on_swarm(
    simulated_swarm: &TransportSimulatedSwarm,
    member: TransportIdentifier,
    plan: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    seed_env: &ObjectSeedingTransferEnvelope,
) -> InternalBoxedPortReturn {
    let target = seed_env.target();
    let staging_progress = match seed_env.verified_payload() {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { root_leaf_slice } => simulated_swarm
            .stage_empty_root_leaf(target, seed_env.locators(), root_leaf_slice.clone()),
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            simulated_swarm.stage_pieces(target, seed_env.locators(), pieces)
        }
    };
    let staged_output =
        VerifiedSeedStagingOutput::try_new(VerifiedSeedStagingOutputConstructorParams {
            form: plan.computed_output_form(),
            target: target.clone(),
            registered_locators: seed_env.locators().to_vec(),
            staged_piece_count: staging_progress.staged_piece_count,
            complete_object_staged: staging_progress.complete_object_staged,
        })
        .map_err(|error: TransportDeclarationError| {
            Box::new(TransportError::declaration_validation_refusal(
                TransportDeclarationValidationRefusalParams {
                    member_identifier: Some(member),
                    operation_kind: Some(plan.operation_kind()),
                    idempotency_key: Some(idempotency_key),
                    boundary: TransportReceiptBoundary::EmittedOutput,
                    error,
                },
            ))
        })?;
    Ok(TransportFamilyOutput::ObjectStagedForSeeding(staged_output))
}

pub(super) fn build_missing_or_unseeded_error(
    member: TransportIdentifier,
    plan: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    target: &SwarmObjectTarget,
    cumulative_local: u64,
    earliest_missing_piece_index: Option<PieceIndex>,
) -> InternalBoxedPortReturn {
    let progress = build_interrupted_window_progress(
        target.form().geometry_form,
        target.piece_count(),
        cumulative_local,
        earliest_missing_piece_index,
    );
    Err(Box::new(TransportError::resumable_transfer_interrupted(
        TransportResumableTransferInterruptedParams {
            member_identifier: Some(member),
            idempotency_key: Some(idempotency_key),
            network_operation_kind: TransportNetworkOperationKind::AcquireVerifiedPieces,
            object_scope: project_object_error_scope(target),
            locator_kind: plan.locator_kind(),
            reason: TransportInterruptionReason::NoReachableCandidatePeers,
            progress,
        },
    )))
}

pub(super) fn synthesize_streaming_pieces_beyond_outboard_ceiling(
    target: &SwarmObjectTarget,
    piece_indices: &[PieceIndex],
) -> InternalVerifiedPiecesReturn {
    let target_view = target.validate_receipt(ValidateSwarmObjectTargetParams {
        accepted_form: target.form(),
    })?;
    let slice_form = target.form().merkle_verified_slice_form();
    let scheme_id = slice_form.scheme_id();
    let leaf_bytes_u64 = u64::try_from(scheme_id.leaf_byte_length())
        .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
    let total_byte_length = target.total_byte_length();
    let mut pieces = Vec::with_capacity(piece_indices.len());

    for &piece_index in piece_indices {
        let span = target_view
            .geometry
            .resolve_piece(ResolvePieceSpanParams { piece_index })
            .map_err(TransportDeclarationError::PieceGeometry)?;
        let piece_offset = u64::try_from(span.byte_offset)
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
        let total_piece_bytes = usize::try_from(span.byte_length)
            .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
        let mut verified_slices = Vec::new();
        let mut cursor_bytes: usize = 0;
        while cursor_bytes < total_piece_bytes {
            let remaining = total_piece_bytes
                .checked_sub(cursor_bytes)
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let chunk_len = remaining.min(MAX_VERIFIED_SLICE_BYTES);
            let cursor_u64 = u64::try_from(cursor_bytes)
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            let chunk_u64 = u64::try_from(chunk_len)
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            let slice_start = piece_offset
                .checked_add(cursor_u64)
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let slice_end_u128 = u128::from(slice_start)
                .checked_add(u128::from(chunk_u64))
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let last_byte_u128 = slice_end_u128
                .checked_sub(1_u128)
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let last_byte = u64::try_from(last_byte_u128)
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            let first_leaf_index = slice_start
                .checked_div(leaf_bytes_u64)
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let last_leaf_index = last_byte
                .checked_div(leaf_bytes_u64)
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let spanned_u64 = last_leaf_index
                .checked_sub(first_leaf_index)
                .and_then(|diff| diff.checked_add(1_u64))
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let spanned_leaf_count = u32::try_from(spanned_u64)
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            let final_leaf_byte_length = scheme_id
                .expected_leaf_byte_length(LeafGeometryParams {
                    total_byte_length,
                    leaf_index: last_leaf_index,
                })
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let proof_len = scheme_id
                .expected_slice_proof_byte_length(SliceGeometryParams {
                    total_byte_length,
                    first_leaf_index,
                    last_leaf_index,
                })
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let first_leaf_start_u128 = u128::from(first_leaf_index)
                .checked_mul(u128::from(leaf_bytes_u64))
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let leading_len_u128 = u128::from(slice_start)
                .checked_sub(first_leaf_start_u128)
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let leading_len = usize::try_from(leading_len_u128)
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            let last_leaf_end_u128 = u128::from(last_leaf_index)
                .checked_mul(u128::from(leaf_bytes_u64))
                .and_then(|start| start.checked_add(u128::from(final_leaf_byte_length)))
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let trailing_len_u128 = last_leaf_end_u128
                .checked_sub(slice_end_u128)
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
            let trailing_len = usize::try_from(trailing_len_u128)
                .map_err(|_| TransportDeclarationError::CheckedArithmeticOverflow)?;
            let mut proof_bytes = vec![0x63_u8; proof_len];
            if let Some(prefix) = proof_bytes.get_mut(..8) {
                prefix.copy_from_slice(&total_byte_length.to_le_bytes());
            }
            let slice =
                MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                    form: slice_form,
                    view: MerkleVerifiedSliceView {
                        scheme_id,
                        disclosure_mode: slice_form.disclosure_mode(),
                        root: target.decoded_root(),
                        total_byte_length,
                        slice_start,
                        first_leaf_index,
                        spanned_leaf_count,
                        final_leaf_byte_length,
                        proof_bytes,
                        slice_bytes: vec![0x42_u8; chunk_len],
                        leading_leaf_prefix_bytes: vec![0x21_u8; leading_len],
                        trailing_leaf_suffix_bytes: vec![0x24_u8; trailing_len],
                    },
                })
                .map_err(TransportDeclarationError::MerkleCommitment)?;
            verified_slices.push(slice);
            cursor_bytes = cursor_bytes
                .checked_add(chunk_len)
                .ok_or(TransportDeclarationError::CheckedArithmeticOverflow)?;
        }
        pieces.push(VerifiedTransportPiece::try_new(
            VerifiedTransportPieceConstructorParams {
                expected_target_form: target.form(),
                target: target.clone(),
                piece_index,
                verified_slices,
            },
        )?);
    }
    Ok(pieces)
}

pub(super) fn verify_and_adapt_single_slice(
    stored_slice: &MerkleVerifiedSliceProduct,
    target_slice_form: MerkleVerifiedSliceForm,
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
) -> InternalVerifiedSliceReturn {
    let decoded = stored_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: stored_slice.form(),
        })
        .map_err(TransportDeclarationError::MerkleCommitment)?;
    let roots_match = decoded.view.root.scheme_id() == expected_root.scheme_id()
        && bool::from(decoded.view.root.as_bytes().ct_eq(expected_root.as_bytes()));
    if !roots_match || decoded.view.total_byte_length != expected_total_bytes {
        return Err(
            TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                expected_total_bytes,
                actual_total_bytes: decoded.view.total_byte_length,
            },
        );
    }
    if stored_slice.form() == target_slice_form {
        Ok(stored_slice.clone())
    } else {
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: target_slice_form,
            view: decoded.view,
        })
        .map_err(TransportDeclarationError::MerkleCommitment)
    }
}

pub(super) fn verify_stored_slices_against_target(
    stored_slices: &[MerkleVerifiedSliceProduct],
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
) -> Result<(), TransportDeclarationError> {
    for slice in stored_slices {
        let decoded = slice
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: slice.form(),
            })
            .map_err(TransportDeclarationError::MerkleCommitment)?;
        let roots_match = decoded.view.root.scheme_id() == expected_root.scheme_id()
            && bool::from(decoded.view.root.as_bytes().ct_eq(expected_root.as_bytes()));
        if !roots_match || decoded.view.total_byte_length != expected_total_bytes {
            return Err(
                TransportDeclarationError::VerifiedSliceRootOrExtentDisagreement {
                    expected_total_bytes,
                    actual_total_bytes: decoded.view.total_byte_length,
                },
            );
        }
    }
    Ok(())
}

fn adapt_owned_slices(
    stored_slices: Vec<MerkleVerifiedSliceProduct>,
    target_slice_form: MerkleVerifiedSliceForm,
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
) -> InternalVerifiedSlicesReturn {
    if stored_slices
        .iter()
        .all(|slice| slice.form() == target_slice_form)
    {
        return Ok(stored_slices);
    }
    let mut adapted = Vec::with_capacity(stored_slices.len());
    for slice in stored_slices {
        if slice.form() == target_slice_form {
            adapted.push(slice);
        } else {
            adapted.push(verify_and_adapt_single_slice(
                &slice,
                target_slice_form,
                expected_root,
                expected_total_bytes,
            )?);
        }
    }
    Ok(adapted)
}

pub(super) fn build_verified_pieces_from_stored(
    target: &SwarmObjectTarget,
    target_slice_form: MerkleVerifiedSliceForm,
    expected_root: MerkleRoot,
    expected_total_bytes: u64,
    stored_pieces: Vec<VerifiedTransportPiece>,
) -> InternalVerifiedPiecesReturn {
    let mut pieces = Vec::with_capacity(stored_pieces.len());
    for stored_piece in stored_pieces {
        if stored_piece.target_form() == target.form() {
            pieces.push(stored_piece);
        } else {
            let piece_index = stored_piece.piece_index();
            let verified_slices = adapt_owned_slices(
                stored_piece.verified_slices().to_vec(),
                target_slice_form,
                expected_root,
                expected_total_bytes,
            )?;
            pieces.push(VerifiedTransportPiece::try_new(
                VerifiedTransportPieceConstructorParams {
                    expected_target_form: target.form(),
                    target: target.clone(),
                    piece_index,
                    verified_slices,
                },
            )?);
        }
    }
    Ok(pieces)
}
