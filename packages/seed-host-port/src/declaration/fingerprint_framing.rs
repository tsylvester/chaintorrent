//! Receipt-decoded product transcript framing and chunk-reduced `KMAC256` buffer helpers for [`super::SeedHostInput::compute_input_fingerprint`].

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint, MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdReceiptParams, ParameterSetDigest, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{
    DecodeMerkleCustodyChallengeParams, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerifiedSliceParams, MerkleCustodyChallengeProduct, MerkleCustodyChallengeView,
    MerkleOutboardProduct, MerkleRootProduct, MerkleRootView, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::{
    DecodePieceGeometryReceiptParams, ExtentWireWidth, PieceGeometryProduct,
    PieceGeometryWireEncoding,
};
use protocol_products::swarm_locators::{
    DecodeSwarmLocatorParams, SwarmLocatorPayloadView, SwarmLocatorProduct, SwarmLocatorTargetView,
};

use super::interface::{
    InternalUnitReturn, SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION, SeedHostDeclarationError,
};

fn push_len_prefixed_bytes(transcript: &mut Vec<u8>, bytes: &[u8]) {
    let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    transcript.extend_from_slice(&len_u64.to_le_bytes());
    transcript.extend_from_slice(bytes);
}

fn append_chunk_reduced_buffer(
    transcript: &mut Vec<u8>,
    digest_key: &[u8],
    buffer: &[u8],
) -> InternalUnitReturn {
    let total_len_u64 = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
    transcript.extend_from_slice(&total_len_u64.to_le_bytes());
    let chunks: Vec<&[u8]> = buffer
        .chunks(MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH)
        .collect();
    let chunk_count_u32 = u32::try_from(chunks.len()).unwrap_or(u32::MAX);
    transcript.extend_from_slice(&chunk_count_u32.to_le_bytes());
    for chunk in chunks {
        let chunk_fp = InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key,
            customization: SEED_HOST_CHUNK_DIGEST_CUSTOMIZATION,
            public_input_bytes: chunk,
            secret_digests: &[],
        })
        .map_err(SeedHostDeclarationError::IdempotencyPrimitive)?;
        transcript.extend_from_slice(chunk_fp.as_bytes());
    }
    Ok(())
}

pub(super) fn frame_deployment_id(
    transcript: &mut Vec<u8>,
    dep: &DeploymentId,
) -> InternalUnitReturn {
    let view = dep
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: dep.form_descriptor(),
        })
        .map_err(SeedHostDeclarationError::DeploymentIdentity)?;
    transcript.push(dep.form_descriptor().wire_code());
    transcript.extend_from_slice(&view.bytes);
    Ok(())
}

pub(super) fn frame_parameter_set_digest(
    transcript: &mut Vec<u8>,
    psd: &ParameterSetDigest,
) -> InternalUnitReturn {
    let view = psd
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: psd.form_descriptor(),
        })
        .map_err(SeedHostDeclarationError::DeploymentIdentity)?;
    transcript.push(psd.form_descriptor().wire_code());
    transcript.extend_from_slice(&view.bytes);
    Ok(())
}

pub(super) fn frame_merkle_root(
    transcript: &mut Vec<u8>,
    root_prod: &MerkleRootProduct,
) -> InternalUnitReturn {
    let decoded = root_prod
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: root_prod.form(),
        })
        .map_err(SeedHostDeclarationError::MerkleCommitment)?;
    transcript.push(root_prod.form().role().wire_code());
    transcript.push(root_prod.form().codec_kind().wire_code());
    match decoded.view {
        MerkleRootView::Ciphertext { scheme_id, root }
        | MerkleRootView::Sidecar { scheme_id, root }
        | MerkleRootView::PlaintextKeyed { scheme_id, root } => {
            transcript.push(scheme_id.wire_code());
            transcript.extend_from_slice(root.as_bytes());
        }
        MerkleRootView::PlaintextPublic { root } | MerkleRootView::ClaimSet { root } => {
            transcript.push(root.scheme_id().wire_code());
            transcript.extend_from_slice(root.as_bytes());
        }
        MerkleRootView::PlaintextAbsent => {
            transcript.push(0_u8);
            transcript.extend_from_slice(&[0_u8; 64]);
        }
    }
    Ok(())
}

pub(super) fn frame_piece_geometry(
    transcript: &mut Vec<u8>,
    geom_prod: &PieceGeometryProduct,
) -> InternalUnitReturn {
    let decoded = geom_prod
        .decode_receipt(DecodePieceGeometryReceiptParams {
            accepted_form: geom_prod.form(),
        })
        .map_err(SeedHostDeclarationError::PieceGeometry)?;
    let wire_tag = match geom_prod.form().wire_encoding() {
        PieceGeometryWireEncoding::FieldFrame => 1_u8,
        PieceGeometryWireEncoding::EvmAbi => 2_u8,
    };
    let width_tag = match geom_prod.form().extent_width() {
        ExtentWireWidth::SixtyFour => 1_u8,
        ExtentWireWidth::TwoFiftySix => 2_u8,
    };
    transcript.push(wire_tag);
    transcript.push(width_tag);
    transcript.push(decoded.geometry.counter_layout().wire_code());
    transcript.extend_from_slice(&decoded.geometry.piece_size().bytes().to_le_bytes());
    transcript.extend_from_slice(&decoded.geometry.piece_group_size().bytes().to_le_bytes());
    transcript.extend_from_slice(
        &decoded
            .geometry
            .addressable_extent()
            .total_bytes()
            .to_le_bytes(),
    );
    transcript.extend_from_slice(&decoded.geometry.piece_count().to_le_bytes());
    transcript.extend_from_slice(&decoded.geometry.group_count().to_le_bytes());
    Ok(())
}

pub(super) fn frame_outboard(
    transcript: &mut Vec<u8>,
    digest_key: &[u8],
    outboard: &MerkleOutboardProduct,
) -> InternalUnitReturn {
    let decoded = outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: outboard.form(),
        })
        .map_err(SeedHostDeclarationError::MerkleCommitment)?;
    transcript.push(outboard.form().role().wire_code());
    transcript.push(outboard.form().codec_kind().wire_code());
    transcript.push(decoded.view.scheme_id.wire_code());
    transcript.extend_from_slice(decoded.view.root.as_bytes());
    transcript.extend_from_slice(&decoded.view.total_byte_length.to_le_bytes());
    append_chunk_reduced_buffer(transcript, digest_key, &decoded.view.outboard_bytes)
}

pub(super) fn frame_verified_slice(
    transcript: &mut Vec<u8>,
    digest_key: &[u8],
    slice: &MerkleVerifiedSliceProduct,
) -> InternalUnitReturn {
    let decoded = slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: slice.form(),
        })
        .map_err(SeedHostDeclarationError::MerkleCommitment)?;
    transcript.push(slice.form().role().wire_code());
    transcript.push(slice.form().codec_kind().wire_code());
    transcript.push(decoded.view.scheme_id.wire_code());
    transcript.extend_from_slice(decoded.view.root.as_bytes());
    transcript.extend_from_slice(&decoded.view.total_byte_length.to_le_bytes());
    transcript.extend_from_slice(&decoded.view.slice_start.to_le_bytes());
    transcript.extend_from_slice(&decoded.view.first_leaf_index.to_le_bytes());
    transcript.extend_from_slice(&decoded.view.spanned_leaf_count.to_le_bytes());
    transcript.extend_from_slice(&decoded.view.final_leaf_byte_length.to_le_bytes());
    append_chunk_reduced_buffer(transcript, digest_key, &decoded.view.proof_bytes)?;
    append_chunk_reduced_buffer(transcript, digest_key, &decoded.view.slice_bytes)?;
    append_chunk_reduced_buffer(
        transcript,
        digest_key,
        &decoded.view.leading_leaf_prefix_bytes,
    )?;
    append_chunk_reduced_buffer(
        transcript,
        digest_key,
        &decoded.view.trailing_leaf_suffix_bytes,
    )
}

pub(super) fn frame_locator(
    transcript: &mut Vec<u8>,
    locator: &SwarmLocatorProduct,
) -> InternalUnitReturn {
    let decoded = locator
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: locator.form(),
        })
        .map_err(SeedHostDeclarationError::SwarmLocators)?;
    transcript.push(locator.form().locator_kind().wire_code());
    transcript.push(locator.form().scope().wire_code());
    transcript.push(locator.form().scheme_id().wire_code());
    transcript.push(locator.form().codec_kind().wire_code());
    match decoded.view.target {
        SwarmLocatorTargetView::RootOnly { object_root } => {
            transcript.extend_from_slice(object_root.as_bytes());
        }
        SwarmLocatorTargetView::DeploymentCiphertext {
            deployment_id,
            object_root,
        } => {
            frame_deployment_id(transcript, &deployment_id)?;
            transcript.extend_from_slice(object_root.as_bytes());
        }
        SwarmLocatorTargetView::DeploymentSidecar {
            deployment_id,
            parameter_set_digest,
            object_root,
        } => {
            frame_deployment_id(transcript, &deployment_id)?;
            frame_parameter_set_digest(transcript, &parameter_set_digest)?;
            transcript.extend_from_slice(object_root.as_bytes());
        }
    }
    match decoded.view.addressing {
        SwarmLocatorPayloadView::BitTorrentV1(bt) => {
            transcript.extend_from_slice(&bt.btih);
            push_len_prefixed_bytes(transcript, bt.magnet_uri.as_bytes());
        }
        SwarmLocatorPayloadView::MerkleStreamNative(ms) => match ms.relay_hint_uri {
            Some(uri) => {
                transcript.push(1_u8);
                push_len_prefixed_bytes(transcript, uri.as_bytes());
            }
            None => transcript.push(0_u8),
        },
    }
    Ok(())
}

pub(super) fn frame_challenge(
    transcript: &mut Vec<u8>,
    digest_key: &[u8],
    challenge: &MerkleCustodyChallengeProduct,
) -> InternalUnitReturn {
    let decoded = challenge
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: challenge.form(),
            expected_request: None,
        })
        .map_err(SeedHostDeclarationError::MerkleCommitment)?;
    transcript.push(challenge.form().scheme_id().wire_code());
    transcript.push(challenge.form().codec_kind().wire_code());
    match decoded.view {
        MerkleCustodyChallengeView::Request(req) => {
            transcript.push(1_u8);
            transcript.extend_from_slice(&req.challenge_nonce);
            transcript.extend_from_slice(req.target_root.as_bytes());
            transcript.extend_from_slice(&req.total_byte_length.to_le_bytes());
            transcript.extend_from_slice(&req.challenged_leaf_index.to_le_bytes());
            transcript.extend_from_slice(&req.expected_leaf_byte_length.to_le_bytes());
        }
        MerkleCustodyChallengeView::AuditPacket(pkt) => {
            transcript.push(2_u8);
            transcript.extend_from_slice(&pkt.challenge_nonce);
            transcript.extend_from_slice(pkt.target_root.as_bytes());
            transcript.extend_from_slice(&pkt.total_byte_length.to_le_bytes());
            transcript.extend_from_slice(&pkt.challenged_leaf_index.to_le_bytes());
            append_chunk_reduced_buffer(transcript, digest_key, &pkt.leaf_bytes)?;
            append_chunk_reduced_buffer(transcript, digest_key, &pkt.merkle_path_bytes)?;
        }
    }
    Ok(())
}
