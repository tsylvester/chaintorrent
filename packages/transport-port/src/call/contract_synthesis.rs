//! Pure `CandidatePeerEndpoint` encoding, locator deduplication, and streaming-Merkle outboard and piece-batch synthesis helpers for [`super::contract_staging`].

use std::borrow::Cow;
use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    LeafGeometryParams, MAX_VERIFIED_SLICE_BYTES, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams, MerkleVerifiedSliceView, SliceGeometryParams,
};
use protocol_products::piece_geometry::{
    PieceIndex, PieceIndexConstructorParams, ResolvePieceSpanParams,
};
use protocol_products::swarm_locators::{
    CandidatePeerDeduplicationKey, CandidatePeerEndpoint, CandidatePeerForm, CandidatePeerPolicy,
    CandidatePeerProduct, CandidatePeerProductConstructorParams, CandidatePeerView,
    DecodeCandidatePeerParams, DiscoverySourceId, SwarmCodecKind, SwarmLocatorProduct,
};

use crate::declaration::{
    MAX_TRANSPORT_CANDIDATE_PEERS, MAX_TRANSPORT_LOCATOR_SET_COUNT, SwarmObjectTarget,
    TransportDeclarationError, TransportVerifiedOutputForm, ValidateSwarmObjectTargetParams,
    VerifiedPieceBatchPayload, VerifiedTransportPiece, VerifiedTransportPieceConstructorParams,
};

use super::interface_contract::{
    InternalOutboardOptionReturn, InternalVerifiedPayloadReturn, TransportContractPhase,
    TransportContractViolation,
};

pub(super) fn merge_seed_peer_endpoints(
    target: &SwarmObjectTarget,
    policy: CandidatePeerPolicy,
    swarm_codec_kind: SwarmCodecKind,
    seed_endpoints: &[CandidatePeerEndpoint],
    existing_peers: &[CandidatePeerProduct],
) -> Vec<CandidatePeerProduct> {
    if seed_endpoints.is_empty() {
        return existing_peers.to_vec();
    }
    let peer_form = match policy {
        CandidatePeerPolicy::LocalNetworkAdmitted => CandidatePeerForm::LocalNetworkAdmitted {
            scheme_id: target.form().commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::GlobalUnicastAdmitted => CandidatePeerForm::GlobalUnicastAdmitted {
            scheme_id: target.form().commitment_scheme_id,
            codec_kind: swarm_codec_kind,
        },
        CandidatePeerPolicy::ObservedUnfiltered => return existing_peers.to_vec(),
    };

    let object_root = target.decoded_root();
    let mut seen_keys: BTreeSet<CandidatePeerDeduplicationKey> = BTreeSet::new();
    let mut merged: Vec<CandidatePeerProduct> = Vec::new();
    for endpoint in seed_endpoints {
        if merged.len() >= MAX_TRANSPORT_CANDIDATE_PEERS {
            break;
        }
        let key = CandidatePeerDeduplicationKey {
            object_root,
            endpoint: endpoint.clone(),
        };
        if seen_keys.contains(&key) {
            continue;
        }
        if let Ok(encoded) = CandidatePeerProduct::try_new(CandidatePeerProductConstructorParams {
            form: peer_form,
            view: CandidatePeerView {
                source_id: DiscoverySourceId::Local,
                object_root,
                endpoint: endpoint.clone(),
            },
        }) {
            seen_keys.insert(key);
            merged.push(encoded);
        }
    }

    let target_len = existing_peers
        .len()
        .max(merged.len())
        .min(MAX_TRANSPORT_CANDIDATE_PEERS);
    for existing in existing_peers {
        if merged.len() >= target_len {
            break;
        }
        if let Ok(decoded) = existing.decode_receipt(DecodeCandidatePeerParams {
            accepted_form: peer_form,
        }) && seen_keys.insert(decoded.view.deduplication_key())
        {
            merged.push(existing.clone());
        }
    }
    merged
}

pub(super) fn merge_translated_locator(
    translated: SwarmLocatorProduct,
    existing_locators: &[SwarmLocatorProduct],
) -> Vec<SwarmLocatorProduct> {
    let target_len = existing_locators
        .len()
        .clamp(1, MAX_TRANSPORT_LOCATOR_SET_COUNT);
    let mut merged = Vec::with_capacity(target_len);
    merged.push(translated);
    for locator in existing_locators {
        if merged.len() >= target_len {
            break;
        }
        if !merged.contains(locator) {
            merged.push(locator.clone());
        }
    }
    merged
}

pub(super) fn synthesize_outboard_if_fits(
    target: &SwarmObjectTarget,
    output_form: TransportVerifiedOutputForm,
) -> InternalOutboardOptionReturn {
    let outboard_form = target.form().merkle_outboard_form();
    let scheme_id = outboard_form.scheme_id();
    let Some(expected_len) = scheme_id.expected_outboard_byte_length(target.total_byte_length())
    else {
        return Ok(None);
    };
    let mut outboard_bytes = vec![0x71_u8; expected_len];
    if let Some(prefix) = outboard_bytes.get_mut(..8) {
        prefix.copy_from_slice(&target.total_byte_length().to_le_bytes());
    }
    MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
        form: outboard_form,
        view: MerkleOutboardView {
            scheme_id,
            disclosure_mode: outboard_form.disclosure_mode(),
            root: target.decoded_root(),
            total_byte_length: target.total_byte_length(),
            outboard_bytes,
        },
    })
    .map(Some)
    .map_err(
        |error| TransportContractViolation::OutputConformanceRejected {
            phase: TransportContractPhase::FixturePreparation,
            output_form,
            error: Box::new(TransportDeclarationError::MerkleCommitment(error)),
        },
    )
}

pub(super) fn synthesize_verified_payload_for_indices(
    target: &SwarmObjectTarget,
    piece_indices: Option<&[PieceIndex]>,
    output_form: TransportVerifiedOutputForm,
) -> InternalVerifiedPayloadReturn {
    let map_decl =
        |error: TransportDeclarationError| TransportContractViolation::OutputConformanceRejected {
            phase: TransportContractPhase::FixturePreparation,
            output_form,
            error: Box::new(error),
        };
    let slice_form = target.form().merkle_verified_slice_form();
    let scheme_id = slice_form.scheme_id();

    if target.piece_count() == 0 {
        let Some(proof_len) = scheme_id.expected_slice_proof_byte_length(SliceGeometryParams {
            total_byte_length: 0,
            first_leaf_index: 0,
            last_leaf_index: 0,
        }) else {
            return Err(map_decl(
                TransportDeclarationError::CheckedArithmeticOverflow,
            ));
        };
        let mut proof_bytes = vec![0x63_u8; proof_len];
        if let Some(prefix) = proof_bytes.get_mut(..8) {
            prefix.copy_from_slice(&0_u64.to_le_bytes());
        }
        let root_leaf_slice =
            MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                form: slice_form,
                view: MerkleVerifiedSliceView {
                    scheme_id,
                    disclosure_mode: slice_form.disclosure_mode(),
                    root: target.decoded_root(),
                    total_byte_length: 0,
                    slice_start: 0,
                    first_leaf_index: 0,
                    spanned_leaf_count: 1,
                    final_leaf_byte_length: 0,
                    proof_bytes,
                    slice_bytes: Vec::new(),
                    leading_leaf_prefix_bytes: Vec::new(),
                    trailing_leaf_suffix_bytes: Vec::new(),
                },
            })
            .map_err(|err| map_decl(TransportDeclarationError::MerkleCommitment(err)))?;
        return Ok(VerifiedPieceBatchPayload::EmptyObjectRootLeaf { root_leaf_slice });
    }

    let target_view = target
        .validate_receipt(ValidateSwarmObjectTargetParams {
            accepted_form: target.form(),
        })
        .map_err(map_decl)?;
    let indices: Cow<'_, [PieceIndex]> = match piece_indices {
        Some(explicit) => Cow::Borrowed(explicit),
        None => {
            let capacity = usize::try_from(target.piece_count()).unwrap_or(0);
            let mut all = Vec::with_capacity(capacity);
            let mut idx_u64: u64 = 0;
            while idx_u64 < target.piece_count() {
                let pi = PieceIndex::try_new(PieceIndexConstructorParams { index: idx_u64 })
                    .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
                all.push(pi);
                let Some(next) = idx_u64.checked_add(1) else {
                    break;
                };
                idx_u64 = next;
            }
            Cow::Owned(all)
        }
    };

    let leaf_bytes_u64 = u64::try_from(scheme_id.leaf_byte_length()).unwrap_or(1_u64);
    let total_byte_length = target.total_byte_length();
    let total_byte_length_le = total_byte_length.to_le_bytes();
    let decoded_root = target.decoded_root();
    let disclosure_mode = slice_form.disclosure_mode();
    let target_form = target.form();
    let mut pieces = Vec::with_capacity(indices.len());

    for &piece_index in indices.iter() {
        let span = target_view
            .geometry
            .resolve_piece(ResolvePieceSpanParams { piece_index })
            .map_err(|err| map_decl(TransportDeclarationError::PieceGeometry(err)))?;
        let Ok(piece_offset) = u64::try_from(span.byte_offset) else {
            return Err(map_decl(
                TransportDeclarationError::CheckedArithmeticOverflow,
            ));
        };
        let Ok(total_piece_bytes) = usize::try_from(span.byte_length) else {
            return Err(map_decl(
                TransportDeclarationError::CheckedArithmeticOverflow,
            ));
        };
        let mut verified_slices =
            Vec::with_capacity(total_piece_bytes.div_ceil(MAX_VERIFIED_SLICE_BYTES).max(1));
        let mut cursor_bytes: usize = 0;
        while cursor_bytes < total_piece_bytes {
            let Some(remaining) = total_piece_bytes.checked_sub(cursor_bytes) else {
                break;
            };
            let chunk_len = remaining.min(MAX_VERIFIED_SLICE_BYTES);
            let Ok(cursor_u64) = u64::try_from(cursor_bytes) else {
                break;
            };
            let Ok(chunk_u64) = u64::try_from(chunk_len) else {
                break;
            };
            let Some(slice_start) = piece_offset.checked_add(cursor_u64) else {
                break;
            };
            let Some(slice_end) = slice_start.checked_add(chunk_u64) else {
                break;
            };
            let Some(first_leaf_index) = slice_start.checked_div(leaf_bytes_u64) else {
                break;
            };
            let Some(last_byte) = slice_end.checked_sub(1) else {
                break;
            };
            let Some(last_leaf_index) = last_byte.checked_div(leaf_bytes_u64) else {
                break;
            };
            let Some(spanned_u64) = last_leaf_index
                .checked_sub(first_leaf_index)
                .and_then(|diff| diff.checked_add(1))
            else {
                break;
            };
            let Ok(spanned_leaf_count) = u32::try_from(spanned_u64) else {
                break;
            };
            let Some(final_leaf_byte_length) =
                scheme_id.expected_leaf_byte_length(LeafGeometryParams {
                    total_byte_length,
                    leaf_index: last_leaf_index,
                })
            else {
                break;
            };
            let Some(proof_len) = scheme_id.expected_slice_proof_byte_length(SliceGeometryParams {
                total_byte_length,
                first_leaf_index,
                last_leaf_index,
            }) else {
                break;
            };
            let mut proof_bytes = vec![0x63_u8; proof_len];
            if let Some(prefix) = proof_bytes.get_mut(..8) {
                prefix.copy_from_slice(&total_byte_length_le);
            }
            let Some(first_leaf_start) = first_leaf_index.checked_mul(leaf_bytes_u64) else {
                break;
            };
            let Some(leading_len_u64) = slice_start.checked_sub(first_leaf_start) else {
                break;
            };
            let Ok(leading_len) = usize::try_from(leading_len_u64) else {
                break;
            };
            let Some(last_leaf_end) = last_leaf_index
                .checked_mul(leaf_bytes_u64)
                .and_then(|start| start.checked_add(u64::from(final_leaf_byte_length)))
            else {
                break;
            };
            let Some(trailing_len_u64) = last_leaf_end.checked_sub(slice_end) else {
                break;
            };
            let Ok(trailing_len) = usize::try_from(trailing_len_u64) else {
                break;
            };
            let slice =
                MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
                    form: slice_form,
                    view: MerkleVerifiedSliceView {
                        scheme_id,
                        disclosure_mode,
                        root: decoded_root,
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
                .map_err(|err| map_decl(TransportDeclarationError::MerkleCommitment(err)))?;
            verified_slices.push(slice);
            let Some(next_cursor) = cursor_bytes.checked_add(chunk_len) else {
                break;
            };
            cursor_bytes = next_cursor;
        }
        let piece = VerifiedTransportPiece::try_new(VerifiedTransportPieceConstructorParams {
            expected_target_form: target_form,
            target: target.clone(),
            piece_index,
            verified_slices,
        })
        .map_err(map_decl)?;
        pieces.push(piece);
    }

    Ok(VerifiedPieceBatchPayload::Pieces { pieces })
}
