//! Private execution of `AcquireVerifiedPieces` for [`super::RqbitTransportAdapter`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
#[cfg(test)]
use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParams, LeafGeometryParams, MAX_VERIFIED_SLICE_BYTES,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
    MerkleVerifiedSliceView, SliceGeometryParams,
};
#[cfg(test)]
use protocol_products::piece_geometry::{PieceGeometry, PieceIndex, ResolvePieceSpanParams};
use transport_port::declaration::{
    PieceAcquisitionSelection, PieceAcquisitionTransferEnvelope, TransportFamilyOutput,
    TransportOperationKind, TransportStagePlanParams, VerifiedPieceAcquisitionOutput,
    VerifiedPieceAcquisitionOutputConstructorParams, VerifiedPieceBatchPayload,
};
#[cfg(test)]
use transport_port::declaration::{
    SwarmObjectTarget, VerifiedTransportPiece, VerifiedTransportPieceConstructorParams,
};
use transport_port::error::{TransportInterruptionReason, TransportNetworkOperationKind};

use crate::piece_verifier::PieceVerificationTarget;

use super::clock_ops::read_monotonic_millis;
#[cfg(test)]
use super::engine::EngineTestFault;
use super::engine::{EmptyLeafFetchOutcome, PiecesFetchOutcome, SwarmObjectKey};
use super::interface::{InternalAdapterReturn, RqbitTransportAdapter};
use super::operations::{
    RetryAttemptContext, build_interruption_error, decode_target_geometry,
    emit_peer_bounds_if_reached, session_unavailable_error, wait_retry_or_interrupt,
};
use super::telemetry;
use super::verify::{verify_indexed_piece_slices, verify_one_slice};

#[cfg(test)]
fn apply_corrupt_piece_fault_if_armed(
    adapter: &RqbitTransportAdapter,
    slice: &MerkleVerifiedSliceProduct,
    piece_index: Option<u64>,
) -> MerkleVerifiedSliceProduct {
    if let EngineTestFault::CorruptAcquiredPiece {
        piece_index: target_idx,
    } = adapter.engine.inner.current_test_fault()
        && target_idx == piece_index
        && let Ok(decoded) = slice.decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: slice.form(),
        })
    {
        let mut view = decoded.view;
        if let Some(first) = view.slice_bytes.first_mut() {
            *first ^= 0xFF_u8;
        } else if let Some(first) = view.proof_bytes.last_mut() {
            *first ^= 0xFF_u8;
        }
        if let Ok(corrupted) =
            MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                form: slice.form(),
                view,
            })
        {
            return corrupted;
        }
    }
    slice.clone()
}

#[cfg(test)]
fn stage_contract_pieces_beyond_outboard_ceiling(
    adapter: &RqbitTransportAdapter,
    key: &SwarmObjectKey,
    target: &SwarmObjectTarget,
    geometry: &PieceGeometry,
    locators: &[protocol_products::swarm_locators::SwarmLocatorProduct],
    piece_indices: &[PieceIndex],
) {
    let slice_form = target.form().merkle_verified_slice_form();
    let scheme_id = slice_form.scheme_id();
    let leaf_bytes_u64 = u64::try_from(scheme_id.leaf_byte_length()).unwrap_or(1_u64);
    let total_byte_length = target.total_byte_length();
    let total_le = total_byte_length.to_le_bytes();
    let decoded_root = target.decoded_root();
    let mut pieces = Vec::with_capacity(piece_indices.len());

    for &piece_index in piece_indices {
        let Ok(span) = geometry.resolve_piece(ResolvePieceSpanParams { piece_index }) else {
            return;
        };
        let Ok(piece_offset) = u64::try_from(span.byte_offset) else {
            return;
        };
        let Ok(total_piece_bytes) = usize::try_from(span.byte_length) else {
            return;
        };
        if total_piece_bytes > transport_port::declaration::MAX_TRANSPORT_PIECE_PAYLOAD_BYTES {
            return;
        }
        let mut verified_slices = Vec::new();
        let mut cursor: usize = 0;
        while cursor < total_piece_bytes {
            let chunk_len = total_piece_bytes
                .saturating_sub(cursor)
                .min(MAX_VERIFIED_SLICE_BYTES);
            let Ok(cursor_u64) = u64::try_from(cursor) else {
                return;
            };
            let Ok(chunk_u64) = u64::try_from(chunk_len) else {
                return;
            };
            let Some(slice_start) = piece_offset.checked_add(cursor_u64) else {
                return;
            };
            let Some(slice_end) = slice_start.checked_add(chunk_u64) else {
                return;
            };
            let Some(first_leaf_index) = slice_start.checked_div(leaf_bytes_u64) else {
                return;
            };
            let Some(last_leaf_index) = slice_end
                .checked_sub(1_u64)
                .and_then(|last| last.checked_div(leaf_bytes_u64))
            else {
                return;
            };
            let Some(spanned_u64) = last_leaf_index
                .checked_sub(first_leaf_index)
                .and_then(|d| d.checked_add(1_u64))
            else {
                return;
            };
            let Ok(spanned_leaf_count) = u32::try_from(spanned_u64) else {
                return;
            };
            let Some(final_leaf_byte_length) =
                scheme_id.expected_leaf_byte_length(LeafGeometryParams {
                    total_byte_length,
                    leaf_index: last_leaf_index,
                })
            else {
                return;
            };
            let Some(proof_len) = scheme_id.expected_slice_proof_byte_length(SliceGeometryParams {
                total_byte_length,
                first_leaf_index,
                last_leaf_index,
            }) else {
                return;
            };
            let mut proof_bytes = vec![0x63_u8; proof_len];
            if let Some(prefix) = proof_bytes.get_mut(..8) {
                prefix.copy_from_slice(&total_le);
            }
            let leading_len = usize::try_from(
                slice_start.saturating_sub(first_leaf_index.saturating_mul(leaf_bytes_u64)),
            )
            .unwrap_or(0);
            let last_leaf_end = last_leaf_index
                .saturating_mul(leaf_bytes_u64)
                .saturating_add(u64::from(final_leaf_byte_length));
            let trailing_len =
                usize::try_from(last_leaf_end.saturating_sub(slice_end)).unwrap_or(0);
            let Ok(slice) =
                MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                    form: slice_form,
                    view: MerkleVerifiedSliceView {
                        scheme_id,
                        disclosure_mode: slice_form.disclosure_mode(),
                        root: decoded_root,
                        total_byte_length,
                        slice_start,
                        first_leaf_index,
                        spanned_leaf_count,
                        final_leaf_byte_length,
                        proof_bytes,
                        slice_bytes: vec![0x61_u8; chunk_len],
                        leading_leaf_prefix_bytes: vec![0x62_u8; leading_len],
                        trailing_leaf_suffix_bytes: vec![0x64_u8; trailing_len],
                    },
                })
            else {
                return;
            };
            verified_slices.push(slice);
            cursor = cursor.saturating_add(chunk_len);
        }
        let Ok(piece) = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
            expected_target_form: target.form(),
            target: target.clone(),
            piece_index,
            verified_slices,
        }) else {
            return;
        };
        pieces.push(piece);
    }
    let _ = adapter
        .engine
        .inner
        .stage_verified_pieces(key, locators, pieces, target.piece_count());
}

pub(super) async fn execute_acquire(
    adapter: &RqbitTransportAdapter,
    plan_params: TransportStagePlanParams,
    idempotency_key: StageIdempotencyKey,
    req: PieceAcquisitionTransferEnvelope,
) -> InternalAdapterReturn<TransportFamilyOutput> {
    let op = TransportOperationKind::AcquireVerifiedPieces;
    let net_op = TransportNetworkOperationKind::AcquireVerifiedPieces;
    let target = req.target();
    let geometry = decode_target_geometry(op, target)?;
    let key = SwarmObjectKey::from_target(target);

    let bound_report =
        adapter
            .engine
            .inner
            .inject_candidate_peers(&key, req.candidate_peers(), &adapter.settings);
    emit_peer_bounds_if_reached(op, adapter, &bound_report);

    let start_monotonic = read_monotonic_millis(&adapter.clock_deps, op, idempotency_key)?;
    let deadline_millis = adapter.settings.call_deadline_millis();
    let mut attempt: u32 = 0_u32;

    loop {
        let now_monotonic = read_monotonic_millis(&adapter.clock_deps, op, idempotency_key)?;
        let elapsed = now_monotonic.saturating_sub(start_monotonic);

        match req.selection() {
            PieceAcquisitionSelection::EmptyObjectRootLeaf => {
                if elapsed >= deadline_millis {
                    telemetry::emit_deadline_elapsed_event(op, deadline_millis, 0_u64);
                    return Err(build_interruption_error(
                        net_op,
                        target,
                        TransportInterruptionReason::CallDeadlineElapsed,
                        0_u64,
                        None,
                    ));
                }
                match adapter
                    .engine
                    .inner
                    .fetch_empty_root_leaf(&key, req.locators())
                {
                    EmptyLeafFetchOutcome::Found {
                        active_locator,
                        root_leaf_slice,
                    } => {
                        #[cfg(test)]
                        let slice_to_verify =
                            apply_corrupt_piece_fault_if_armed(adapter, &root_leaf_slice, None);
                        #[cfg(not(test))]
                        let slice_to_verify = root_leaf_slice.clone();

                        verify_one_slice(
                            adapter,
                            op,
                            idempotency_key,
                            target,
                            geometry,
                            PieceVerificationTarget::EmptyObjectRootLeaf,
                            slice_to_verify,
                        )?;
                        let output = VerifiedPieceAcquisitionOutput::try_new(
                            VerifiedPieceAcquisitionOutputConstructorParams {
                                form: plan_params.computed_output_form(),
                                target: target.clone(),
                                active_locator,
                                verified_payload: VerifiedPieceBatchPayload::EmptyObjectRootLeaf {
                                    root_leaf_slice,
                                },
                                remaining_unfetched_piece_count: 0_u64,
                            },
                        )
                        .map_err(|_| session_unavailable_error(op))?;
                        telemetry::emit_success_outcome(op, "verified_pieces_acquired");
                        return Ok(TransportFamilyOutput::VerifiedPiecesAcquired(output));
                    }
                    EmptyLeafFetchOutcome::Missing => {
                        wait_retry_or_interrupt(
                            adapter,
                            RetryAttemptContext {
                                network_op: net_op,
                                target,
                                idempotency_key,
                                elapsed,
                                attempt,
                                verified_piece_count: 0_u64,
                                next_missing: None,
                                exhausted_reason:
                                    TransportInterruptionReason::NoReachableCandidatePeers,
                            },
                        )
                        .await?;
                        attempt = attempt.saturating_add(1_u32);
                    }
                }
            }
            PieceAcquisitionSelection::MissingPieces { piece_indices } => {
                if elapsed >= deadline_millis {
                    telemetry::emit_deadline_elapsed_event(op, deadline_millis, 0_u64);
                    return Err(build_interruption_error(
                        net_op,
                        target,
                        TransportInterruptionReason::CallDeadlineElapsed,
                        0_u64,
                        piece_indices.first().copied(),
                    ));
                }

                #[cfg(test)]
                if let EngineTestFault::DisconnectAfterVerifiedPieces {
                    verified_before_disconnect,
                } = adapter.engine.inner.current_test_fault()
                {
                    let clamped =
                        verified_before_disconnect.min(piece_indices.len().saturating_sub(1));
                    wait_retry_or_interrupt(
                        adapter,
                        RetryAttemptContext {
                            network_op: net_op,
                            target,
                            idempotency_key,
                            elapsed,
                            attempt,
                            verified_piece_count: u64::try_from(clamped).unwrap_or(u64::MAX),
                            next_missing: Some(piece_indices[clamped]),
                            exhausted_reason: TransportInterruptionReason::PeerDisconnected,
                        },
                    )
                    .await?;
                    attempt = attempt.saturating_add(1_u32);
                    continue;
                }

                #[cfg(test)]
                if matches!(
                    adapter.engine.inner.current_test_fault(),
                    EngineTestFault::ContractStreamingBeyondOutboardCeiling
                ) && target
                    .form()
                    .merkle_outboard_form()
                    .scheme_id()
                    .expected_outboard_byte_length(target.total_byte_length())
                    .is_none()
                {
                    stage_contract_pieces_beyond_outboard_ceiling(
                        adapter,
                        &key,
                        target,
                        &geometry,
                        req.locators(),
                        piece_indices,
                    );
                }

                match adapter.engine.inner.fetch_requested_pieces(
                    &key,
                    req.locators(),
                    piece_indices,
                ) {
                    PiecesFetchOutcome::Complete {
                        active_locator,
                        pieces,
                    } => {
                        for piece in &pieces {
                            #[cfg(test)]
                            let slices_owned: Vec<_> = piece
                                .verified_slices()
                                .iter()
                                .map(|slice| {
                                    apply_corrupt_piece_fault_if_armed(
                                        adapter,
                                        slice,
                                        Some(piece.piece_index().index()),
                                    )
                                })
                                .collect();
                            #[cfg(test)]
                            let slices_to_verify = slices_owned.as_slice();
                            #[cfg(not(test))]
                            let slices_to_verify = piece.verified_slices();

                            verify_indexed_piece_slices(
                                adapter,
                                op,
                                idempotency_key,
                                target,
                                &geometry,
                                piece,
                                slices_to_verify,
                            )?;
                        }
                        let cumulative_verified = adapter
                            .engine
                            .inner
                            .record_locally_verified_pieces(&key, &pieces);
                        let remaining = target.piece_count().saturating_sub(cumulative_verified);
                        let output = VerifiedPieceAcquisitionOutput::try_new(
                            VerifiedPieceAcquisitionOutputConstructorParams {
                                form: plan_params.computed_output_form(),
                                target: target.clone(),
                                active_locator,
                                verified_payload: VerifiedPieceBatchPayload::Pieces { pieces },
                                remaining_unfetched_piece_count: remaining,
                            },
                        )
                        .map_err(|_| session_unavailable_error(op))?;
                        telemetry::emit_success_outcome(op, "verified_pieces_acquired");
                        return Ok(TransportFamilyOutput::VerifiedPiecesAcquired(output));
                    }
                    PiecesFetchOutcome::Incomplete {
                        verified_prefix_count,
                        next_missing_piece_index,
                    } => {
                        wait_retry_or_interrupt(
                            adapter,
                            RetryAttemptContext {
                                network_op: net_op,
                                target,
                                idempotency_key,
                                elapsed,
                                attempt,
                                verified_piece_count: verified_prefix_count,
                                next_missing: Some(next_missing_piece_index),
                                exhausted_reason:
                                    TransportInterruptionReason::NoReachableCandidatePeers,
                            },
                        )
                        .await?;
                        attempt = attempt.saturating_add(1_u32);
                    }
                }
            }
        }
    }
}
