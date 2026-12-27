//! Private post-SHA-1 streaming Merkle piece and multi-slice verification helpers for
//! [`super::RqbitTransportAdapter`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use hashing_port::call::{HashingCallParams, call_hashing};
use hashing_port::declaration::{
    DecodeHashingVerifiedBytesParams, HashingInput, HashingOperationKind, HashingOutput,
    HashingStagePlanParams, HashingVerifiedBytesForm,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::merkle_commitment::{
    DecodeMerkleVerifiedSliceParams, MerkleObjectRole, MerkleVerifiedSliceProduct,
};
use protocol_products::piece_geometry::{PieceGeometry, ResolvePieceSpanParams};
use transport_port::declaration::{
    SwarmObjectTarget, TransportOperationKind, VerifiedPieceBatchPayload, VerifiedTransportPiece,
};

use crate::error::{
    RqbitHashingErrorParams, RqbitTransportError, RqbitVerificationDefectKind,
    RqbitVerificationDefectParams,
};
use crate::piece_verifier::{
    PieceVerificationTarget, VerifyPieceDeps, VerifyPieceParams, VerifyPiecePayload,
    hashing_identifier_for_scheme, verify_transport_piece,
};

use super::gates::{lift_piece_verifier_error, project_object_error_scope};
use super::interface::{InternalAdapterReturn, RqbitTransportAdapter};
use super::telemetry;

fn defect_err(
    operation_kind: TransportOperationKind,
    target: &SwarmObjectTarget,
    defect: RqbitVerificationDefectKind,
    offending_piece_index: Option<u64>,
) -> Box<transport_port::error::TransportError> {
    Box::new(
        RqbitTransportError::from_verification_defect(RqbitVerificationDefectParams {
            operation_kind: Some(operation_kind),
            defect,
            object_scope: project_object_error_scope(target),
            offending_piece_index,
        })
        .into_transport_error(),
    )
}

pub(super) fn verify_one_slice(
    adapter: &RqbitTransportAdapter,
    operation_kind: TransportOperationKind,
    idempotency_key: StageIdempotencyKey,
    target: &SwarmObjectTarget,
    piece_geometry: PieceGeometry,
    verification_target: PieceVerificationTarget,
    candidate_slice: MerkleVerifiedSliceProduct,
) -> InternalAdapterReturn<()> {
    let span =
        telemetry::verify_piece_span(operation_kind, verification_target.offending_piece_index());
    span.in_scope(|| {
        verify_transport_piece(
            &VerifyPieceDeps {
                hashing_deps: adapter.hashing_deps.clone(),
            },
            VerifyPieceParams {
                piece_geometry,
                target: verification_target,
            },
            VerifyPiecePayload {
                idempotency_key,
                expected_root: target.object_root_product().clone(),
                candidate_slice,
            },
        )
        .map(|_| ())
        .map_err(|err| lift_piece_verifier_error(operation_kind, target, err))
    })
}

pub(super) fn verify_indexed_piece_slices(
    adapter: &RqbitTransportAdapter,
    operation_kind: TransportOperationKind,
    idempotency_key: StageIdempotencyKey,
    target: &SwarmObjectTarget,
    piece_geometry: &PieceGeometry,
    piece: &VerifiedTransportPiece,
    slices: &[MerkleVerifiedSliceProduct],
) -> InternalAdapterReturn<()> {
    let piece_index = piece.piece_index();
    let offending = Some(piece_index.index());
    if slices.len() == 1 {
        return verify_one_slice(
            adapter,
            operation_kind,
            idempotency_key,
            target,
            *piece_geometry,
            PieceVerificationTarget::IndexedPiece { piece_index },
            slices[0].clone(),
        );
    }

    let piece_span = piece_geometry
        .resolve_piece(ResolvePieceSpanParams { piece_index })
        .map_err(|_| {
            defect_err(
                operation_kind,
                target,
                RqbitVerificationDefectKind::PieceSpanDivergence,
                offending,
            )
        })?;
    let mut cursor = u64::try_from(piece_span.byte_offset).map_err(|_| {
        defect_err(
            operation_kind,
            target,
            RqbitVerificationDefectKind::PieceSpanDivergence,
            offending,
        )
    })?;
    let piece_end = cursor
        .checked_add(u64::from(piece_span.byte_length))
        .ok_or_else(|| {
            defect_err(
                operation_kind,
                target,
                RqbitVerificationDefectKind::PieceSpanDivergence,
                offending,
            )
        })?;

    let scheme_id = target.form().commitment_scheme_id;
    let identifier = hashing_identifier_for_scheme(scheme_id);
    let object_role = target.form().object_kind.merkle_object_role();
    let expected_root = target.decoded_root();

    for slice in slices {
        let decoded = slice
            .decode_receipt(DecodeMerkleVerifiedSliceParams {
                accepted_form: slice.form(),
            })
            .map_err(|_| {
                defect_err(
                    operation_kind,
                    target,
                    RqbitVerificationDefectKind::OutboardHeaderDisagreement,
                    offending,
                )
            })?;
        if decoded.view.root != expected_root
            || decoded.view.total_byte_length != target.total_byte_length()
        {
            return Err(defect_err(
                operation_kind,
                target,
                RqbitVerificationDefectKind::OutboardHeaderDisagreement,
                offending,
            ));
        }
        let slice_len_u32 = u32::try_from(decoded.view.slice_bytes.len()).map_err(|_| {
            defect_err(
                operation_kind,
                target,
                RqbitVerificationDefectKind::PieceSpanDivergence,
                offending,
            )
        })?;
        if decoded.view.slice_start != cursor {
            return Err(defect_err(
                operation_kind,
                target,
                RqbitVerificationDefectKind::PieceSpanDivergence,
                offending,
            ));
        }

        let span = telemetry::verify_piece_span(operation_kind, offending);
        let output = span.in_scope(|| {
            call_hashing(
                &adapter.hashing_deps,
                HashingCallParams {
                    identifier,
                    plan_params: HashingStagePlanParams::VerifySliceProof {
                        max_slice_bytes: slice_len_u32,
                    },
                },
                HashingPortPayload {
                    idempotency_key,
                    envelope: HashingInvocationEnvelope::Fresh(HashingInput::VerifySliceProof {
                        expected_root: target.object_root_product().clone(),
                        candidate_slice: slice.clone(),
                        verification_secret: None,
                    }),
                },
            )
            .map_err(|source| {
                Box::new(
                    RqbitTransportError::from_hashing_error(RqbitHashingErrorParams {
                        transport_operation: Some(operation_kind),
                        hashing_operation: HashingOperationKind::VerifySliceProof,
                        source,
                    })
                    .into_transport_error(),
                )
            })
        })?;

        let HashingOutput::VerifySliceProof { verified_bytes } = output else {
            return Err(defect_err(
                operation_kind,
                target,
                RqbitVerificationDefectKind::MerkleProofMismatch,
                offending,
            ));
        };
        let accepted_form = match object_role {
            MerkleObjectRole::Ciphertext => HashingVerifiedBytesForm::Ciphertext {
                scheme_id,
                max_slice_bytes: slice_len_u32,
            },
            MerkleObjectRole::Sidecar => HashingVerifiedBytesForm::Sidecar {
                scheme_id,
                max_slice_bytes: slice_len_u32,
            },
            MerkleObjectRole::Plaintext | MerkleObjectRole::ClaimSet => {
                return Err(defect_err(
                    operation_kind,
                    target,
                    RqbitVerificationDefectKind::SchemeAlignmentBroken,
                    offending,
                ));
            }
        };
        if verified_bytes
            .decode_receipt(DecodeHashingVerifiedBytesParams { accepted_form })
            .is_err()
        {
            return Err(defect_err(
                operation_kind,
                target,
                RqbitVerificationDefectKind::MerkleProofMismatch,
                offending,
            ));
        }

        cursor = cursor
            .checked_add(u64::from(slice_len_u32))
            .ok_or_else(|| {
                defect_err(
                    operation_kind,
                    target,
                    RqbitVerificationDefectKind::PieceSpanDivergence,
                    offending,
                )
            })?;
    }

    if cursor != piece_end {
        return Err(defect_err(
            operation_kind,
            target,
            RqbitVerificationDefectKind::PieceSpanDivergence,
            offending,
        ));
    }
    Ok(())
}

pub(super) fn verify_piece_batch(
    adapter: &RqbitTransportAdapter,
    operation_kind: TransportOperationKind,
    idempotency_key: StageIdempotencyKey,
    target: &SwarmObjectTarget,
    piece_geometry: &PieceGeometry,
    batch: &VerifiedPieceBatchPayload,
) -> InternalAdapterReturn<()> {
    match batch {
        VerifiedPieceBatchPayload::EmptyObjectRootLeaf { root_leaf_slice } => verify_one_slice(
            adapter,
            operation_kind,
            idempotency_key,
            target,
            *piece_geometry,
            PieceVerificationTarget::EmptyObjectRootLeaf,
            root_leaf_slice.clone(),
        ),
        VerifiedPieceBatchPayload::Pieces { pieces } => {
            for piece in pieces {
                verify_indexed_piece_slices(
                    adapter,
                    operation_kind,
                    idempotency_key,
                    target,
                    piece_geometry,
                    piece,
                    piece.verified_slices(),
                )?;
            }
            Ok(())
        }
    }
}
