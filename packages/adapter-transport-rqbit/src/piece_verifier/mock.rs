//! `#[cfg(test)]` builders and standalone function mock for [`super`], composing upstream
//! `test-support` builders with zero panicking unwraps.

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use hashing_port::call::{HashingCallDeps, HashingCallDepsOverrides, build_hashing_call_deps};
use hashing_port::declaration::{
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParamsOverrides, build_hashing_verified_bytes_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRoot, MerkleRootConstructorParamsOverrides,
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParamsOverrides,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_merkle_root,
    build_merkle_root_product, build_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParamsOverrides,
    PieceIndexConstructorParamsOverrides, build_piece_geometry, build_piece_index,
};

use super::interface::{
    PieceVerificationTarget, RqbitVerifiedObjectRole, VerifiedPieceOutput, VerifiedPieceSpan,
    VerifyPieceDeps, VerifyPieceParams, VerifyPiecePayload, VerifyPieceReturn,
};

/// Optional field overrides for [`build_verify_piece_deps`].
#[derive(Clone, Debug, Default)]
pub(crate) struct VerifyPieceDepsOverrides {
    /// Optional replacement [`HashingCallDeps`].
    pub(crate) hashing_deps: Option<HashingCallDeps>,
}

/// Builds a valid [`VerifyPieceDeps`] composing [`build_hashing_call_deps`].
#[must_use]
pub(crate) fn build_verify_piece_deps(overrides: VerifyPieceDepsOverrides) -> VerifyPieceDeps {
    VerifyPieceDeps {
        hashing_deps: overrides
            .hashing_deps
            .unwrap_or_else(|| build_hashing_call_deps(HashingCallDepsOverrides::default())),
    }
}

/// Optional field overrides for [`build_verify_piece_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct VerifyPieceParamsOverrides {
    /// Optional replacement [`PieceGeometry`].
    pub(crate) piece_geometry: Option<PieceGeometry>,
    /// Optional replacement [`PieceVerificationTarget`].
    pub(crate) target: Option<PieceVerificationTarget>,
}

/// Builds a valid [`VerifyPieceParams`] defaulting to piece index `0` over default
/// [`build_piece_geometry`].
#[must_use]
pub(crate) fn build_verify_piece_params(
    overrides: VerifyPieceParamsOverrides,
) -> VerifyPieceParams {
    VerifyPieceParams {
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry(PieceGeometryConstructorParamsOverrides::default())
        }),
        target: overrides
            .target
            .unwrap_or(PieceVerificationTarget::IndexedPiece {
                piece_index: build_piece_index(PieceIndexConstructorParamsOverrides::default()),
            }),
    }
}

/// Optional field overrides for [`build_verify_piece_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct VerifyPiecePayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub(crate) idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`MerkleRootProduct`].
    pub(crate) expected_root: Option<MerkleRootProduct>,
    /// Optional replacement [`MerkleVerifiedSliceProduct`].
    pub(crate) candidate_slice: Option<MerkleVerifiedSliceProduct>,
}

/// Builds a valid [`VerifyPiecePayload`] defaulting to `Ciphertext` / `CtMerkle512_4kV1` /
/// `FieldFrame` products with matching roots.
#[must_use]
pub(crate) fn build_verify_piece_payload(
    overrides: VerifyPiecePayloadOverrides,
) -> VerifyPiecePayload {
    VerifyPiecePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        expected_root: overrides.expected_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            })
        }),
        candidate_slice: overrides.candidate_slice.unwrap_or_else(|| {
            build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            )
        }),
    }
}

/// Optional field overrides for [`build_verified_piece_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct VerifiedPieceOutputOverrides {
    /// Optional replacement [`HashingVerifiedBytesProduct`].
    pub(crate) verified_bytes: Option<HashingVerifiedBytesProduct>,
    /// Optional replacement [`MerkleRoot`].
    pub(crate) verified_root: Option<MerkleRoot>,
    /// Optional replacement [`RqbitVerifiedObjectRole`].
    pub(crate) object_role: Option<RqbitVerifiedObjectRole>,
    /// Optional replacement [`CommitmentSchemeId`].
    pub(crate) commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement [`VerifiedPieceSpan`].
    pub(crate) verified_span: Option<VerifiedPieceSpan>,
}

/// Builds a valid [`VerifiedPieceOutput`] defaulting to `Ciphertext` / `CtMerkle512_4kV1` over
/// piece index `0`.
#[must_use]
pub(crate) fn build_verified_piece_output(
    overrides: VerifiedPieceOutputOverrides,
) -> VerifiedPieceOutput {
    let commitment_scheme_id = overrides
        .commitment_scheme_id
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let object_role = overrides
        .object_role
        .unwrap_or(RqbitVerifiedObjectRole::Ciphertext);
    let verified_root = overrides.verified_root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(commitment_scheme_id),
            bytes: None,
        })
    });
    let verified_span = overrides
        .verified_span
        .unwrap_or(VerifiedPieceSpan::IndexedPiece {
            piece_index: build_piece_index(PieceIndexConstructorParamsOverrides::default()),
            byte_offset: 0_u64,
            byte_length: MIN_PIECE_SIZE_BYTES,
        });
    let max_slice_bytes = match verified_span {
        VerifiedPieceSpan::EmptyObjectRootLeaf => 0_u32,
        VerifiedPieceSpan::IndexedPiece { byte_length, .. } => byte_length,
    };
    let form = match object_role {
        RqbitVerifiedObjectRole::Ciphertext => HashingVerifiedBytesForm::Ciphertext {
            scheme_id: commitment_scheme_id,
            max_slice_bytes,
        },
        RqbitVerifiedObjectRole::Sidecar => HashingVerifiedBytesForm::Sidecar {
            scheme_id: commitment_scheme_id,
            max_slice_bytes,
        },
    };
    let verified_bytes = overrides.verified_bytes.unwrap_or_else(|| {
        build_hashing_verified_bytes_product(
            HashingVerifiedBytesProductConstructorParamsOverrides {
                form: Some(form),
                view: None,
            },
        )
    });
    VerifiedPieceOutput {
        verified_bytes,
        verified_root,
        object_role,
        commitment_scheme_id,
        verified_span,
    }
}

/// Standalone function mock conforming to [`super::VerifyPieceFn`].
pub(crate) fn mock_verify_transport_piece(
    _deps: &VerifyPieceDeps,
    _params: VerifyPieceParams,
    _payload: VerifyPiecePayload,
) -> VerifyPieceReturn {
    Ok(build_verified_piece_output(
        VerifiedPieceOutputOverrides::default(),
    ))
}
