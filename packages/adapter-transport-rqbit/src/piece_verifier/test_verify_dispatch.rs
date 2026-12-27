//! Unit tests for [`super::verify_transport_piece`] inner hashing dispatch failures, post-call
//! output conformance refusals, and end-to-end `EmptyObjectRootLeaf` and indexed-piece successes
//! across real `CT-MERKLE-512-4K-V1` and `BLAKE3`/`Bao` hashing concretes.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use concrete_hashing_blake3_bao::error::Blake3BaoError;
use concrete_hashing_ct_merkle::error::CtMerkleError;
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::{
    DecodeHashingVerifiedBytesParams, HashingIdentifier,
    HashingMemberDeclarationConstructorParamsOverrides, HashingOperationKind, HashingOutput,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesView,
    build_hashing_member_declaration,
};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleVerifiedSliceParams, MAX_VERIFIED_SLICE_BYTES,
    MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams,
};
use protocol_products::piece_geometry::{
    MIN_PIECE_SIZE_BYTES, PieceIndexConstructorParamsOverrides, build_piece_index,
};

use crate::error::RqbitVerificationDefectKind;

use super::test_verify::{
    CountingStubPort, build_geometry_for_total, build_real_hashing_deps, commit_and_extract_slice,
};
use super::{
    PieceVerificationTarget, PieceVerifierError, RqbitVerifiedObjectRole, VerifiedPieceSpan,
    VerifyPieceDeps, VerifyPieceParams, VerifyPiecePayload, verify_transport_piece,
};

/// Covers: SW-01@v3, EC-02@v3, BRANCH-VERIFY-HASHING-CALL-FAILED
/// Contract: verify_transport_piece preserves HashingError unchanged inside PieceVerifierError::Hashing when a hashing member is unwired or when CT-MERKLE-512-4K-V1 or BLAKE3/Bao rejects a tampered piece slice proof, allowing opaque member-source downcasting.
/// Arrange: unwired empty HashingCallDeps, plus real CT-MERKLE-512-4K-V1 and BLAKE3/Bao slices with flipped slice_bytes.
/// Act: invoke verify_transport_piece against unwired deps and against both real hashing concretes with tampered slice bytes.
/// Assert: unwired call returns UnselectedIdentifier HashingError, and tampered CT-MERKLE / BLAKE3-Bao proofs return PieceVerifierError::Hashing downcasting to CtMerkleError and Blake3BaoError respectively.
#[test]
fn verify_preserves_hashing_error_on_unwired_or_tampered_proof()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let hashing_deps = build_real_hashing_deps()?;
    let data = vec![0x33_u8; 20_000];
    let (ct_root, ct_slice) = commit_and_extract_slice(
        &hashing_deps,
        RqbitVerifiedObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        &data,
        0,
        MIN_PIECE_SIZE_BYTES,
    )?;
    let (bao_root, bao_slice) = commit_and_extract_slice(
        &hashing_deps,
        RqbitVerifiedObjectRole::Sidecar,
        CommitmentSchemeId::Blake3Bao1k,
        &data,
        0,
        MIN_PIECE_SIZE_BYTES,
    )?;

    let mut ct_view = ct_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: ct_slice.form(),
        })?
        .view;
    ct_view.slice_bytes[0] ^= 0xFF;
    let tampered_ct_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: ct_slice.form(),
            view: ct_view,
        })?;

    let mut bao_view = bao_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: bao_slice.form(),
        })?
        .view;
    bao_view.slice_bytes[0] ^= 0xFF;
    let tampered_bao_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: bao_slice.form(),
            view: bao_view,
        })?;

    let geom = build_geometry_for_total(20_000);
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let params = VerifyPieceParams {
        piece_geometry: geom,
        target: PieceVerificationTarget::IndexedPiece {
            piece_index: piece_zero,
        },
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let unwired_res = verify_transport_piece(
        &VerifyPieceDeps {
            hashing_deps: HashingCallDeps {
                members: BTreeMap::new(),
            },
        },
        params.clone(),
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: ct_root.clone(),
            candidate_slice: ct_slice,
        },
    );
    let ct_tampered_res = verify_transport_piece(
        &VerifyPieceDeps {
            hashing_deps: hashing_deps.clone(),
        },
        params.clone(),
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: ct_root,
            candidate_slice: tampered_ct_slice,
        },
    );
    let bao_tampered_res = verify_transport_piece(
        &VerifyPieceDeps { hashing_deps },
        params,
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: bao_root,
            candidate_slice: tampered_bao_slice,
        },
    );

    // Assert
    let expected_unwired = Err(PieceVerifierError::Hashing {
        operation: HashingOperationKind::VerifySliceProof,
        source: Box::new(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                    identifier: HashingIdentifier::CtMerkle,
                },
                unconsumed_single_use_inputs: Vec::new(),
            },
        })),
    });
    assert_eq!(unwired_res, expected_unwired);

    let Err(ct_err) = ct_tampered_res else {
        return Err("tampered CT-MERKLE slice must fail verification".into());
    };
    assert!(
        ct_err
            .hashing_error()
            .and_then(HashingError::downcast_member_source::<CtMerkleError>)
            .is_some()
    );

    let Err(bao_err) = bao_tampered_res else {
        return Err("tampered BLAKE3/Bao slice must fail verification".into());
    };
    assert!(
        bao_err
            .hashing_error()
            .and_then(HashingError::downcast_member_source::<Blake3BaoError>)
            .is_some()
    );
    Ok(())
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-VERIFY-POST-CALL-OUTPUT-CONFORMANCE-REFUSED
/// Contract: verify_transport_piece refuses post-call outputs whose HashingOutput variant or decoded HashingVerifiedBytesView disagrees on form, root, total_byte_length, slice_start, or byte length with MerkleProofMismatch.
/// Arrange: valid 0-byte CtMerkle inputs paired with a CountingStubPort returning a verified_bytes product carrying a different MerkleRoot.
/// Act: invoke verify_transport_piece through the stub hashing member.
/// Assert: returns Err(VerificationDefect { defect: MerkleProofMismatch, offending_piece_index: None }) after invoking call_hashing once.
#[test]
fn verify_refuses_non_conforming_post_call_hashing_output() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let real_deps = build_real_hashing_deps()?;
    let (empty_root, empty_slice) = commit_and_extract_slice(
        &real_deps,
        RqbitVerifiedObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        b"",
        0,
        0,
    )?;
    let wrong_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        bytes: [0x99_u8; MERKLE_ROOT_BYTE_LENGTH],
    })?;
    let wrong_verified =
        HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
            form: HashingVerifiedBytesForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                max_slice_bytes: 0,
            },
            view: HashingVerifiedBytesView::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                root: wrong_root,
                total_byte_length: 0,
                slice_start: 0,
                verified_bytes: Vec::new(),
            },
        })?;
    let calls = Arc::new(AtomicUsize::new(0));
    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: build_hashing_member_declaration(
                HashingMemberDeclarationConstructorParamsOverrides {
                    max_verified_slice_bytes: Some(MAX_VERIFIED_SLICE_BYTES),
                    ..Default::default()
                },
            ),
            port: Arc::new(CountingStubPort {
                calls: Arc::clone(&calls),
                response: HashingOutput::VerifySliceProof {
                    verified_bytes: wrong_verified,
                },
            }),
        },
    );
    let deps = VerifyPieceDeps {
        hashing_deps: HashingCallDeps { members },
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let res = verify_transport_piece(
        &deps,
        VerifyPieceParams {
            piece_geometry: build_geometry_for_total(0),
            target: PieceVerificationTarget::EmptyObjectRootLeaf,
        },
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: empty_root,
            candidate_slice: empty_slice,
        },
    );

    // Assert
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        res,
        Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::MerkleProofMismatch,
            offending_piece_index: None,
        })
    );
    Ok(())
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-VERIFY-EMPTY-LEAF-SUCCESS, BRANCH-VERIFY-INDEXED-PIECE-SUCCESS
/// Contract: verify_transport_piece authenticates 0-byte EmptyObjectRootLeaf and full/trailing indexed pieces across both CT-MERKLE-512-4K-V1 and BLAKE3/Bao and both Ciphertext and Sidecar roles, returning VerifiedPieceOutput with exact span and verified bytes.
/// Arrange: real CT-MERKLE-512-4K-V1 and BLAKE3/Bao hashing deps, 0-byte objects, and 20_000-byte objects spanning full piece 0 (16_384 B) and trailing piece 1 (3_616 B).
/// Act: invoke verify_transport_piece for empty leaf and indexed pieces across both schemes and roles and decode verified_bytes.
/// Assert: every call returns Ok(VerifiedPieceOutput) with matching role, scheme, span, and exact authenticated payload bytes.
#[test]
fn verify_succeeds_for_empty_leaf_and_indexed_pieces_across_schemes_and_roles()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let hashing_deps = build_real_hashing_deps()?;
    let deps = VerifyPieceDeps {
        hashing_deps: hashing_deps.clone(),
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let empty_geom = build_geometry_for_total(0);
    let data: Vec<u8> = (0_u32..20_000_u32)
        .map(|i| u8::try_from(i.checked_rem(251_u32).unwrap_or(0)).unwrap_or(0))
        .collect();
    let multi_geom = build_geometry_for_total(20_000);
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let piece_one = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(1) });

    let cases = [
        (
            RqbitVerifiedObjectRole::Ciphertext,
            CommitmentSchemeId::CtMerkle512_4kV1,
        ),
        (
            RqbitVerifiedObjectRole::Sidecar,
            CommitmentSchemeId::Blake3Bao1k,
        ),
    ];

    for (role, scheme_id) in cases {
        let (empty_root, empty_slice) =
            commit_and_extract_slice(&hashing_deps, role, scheme_id, b"", 0, 0)?;
        let (full_root, p0_slice) = commit_and_extract_slice(
            &hashing_deps,
            role,
            scheme_id,
            &data,
            0,
            MIN_PIECE_SIZE_BYTES,
        )?;
        let (_, p1_slice) = commit_and_extract_slice(
            &hashing_deps,
            role,
            scheme_id,
            &data,
            u64::from(MIN_PIECE_SIZE_BYTES),
            3_616,
        )?;

        // Act
        let empty_out = verify_transport_piece(
            &deps,
            VerifyPieceParams {
                piece_geometry: empty_geom,
                target: PieceVerificationTarget::EmptyObjectRootLeaf,
            },
            VerifyPiecePayload {
                idempotency_key: key,
                expected_root: empty_root,
                candidate_slice: empty_slice,
            },
        )?;
        let p0_out = verify_transport_piece(
            &deps,
            VerifyPieceParams {
                piece_geometry: multi_geom,
                target: PieceVerificationTarget::IndexedPiece {
                    piece_index: piece_zero,
                },
            },
            VerifyPiecePayload {
                idempotency_key: key,
                expected_root: full_root.clone(),
                candidate_slice: p0_slice,
            },
        )?;
        let p1_out = verify_transport_piece(
            &deps,
            VerifyPieceParams {
                piece_geometry: multi_geom,
                target: PieceVerificationTarget::IndexedPiece {
                    piece_index: piece_one,
                },
            },
            VerifyPiecePayload {
                idempotency_key: key,
                expected_root: full_root,
                candidate_slice: p1_slice,
            },
        )?;

        // Assert
        assert_eq!(empty_out.object_role(), role);
        assert_eq!(empty_out.commitment_scheme_id(), scheme_id);
        assert_eq!(
            empty_out.verified_span(),
            VerifiedPieceSpan::EmptyObjectRootLeaf
        );

        assert_eq!(p0_out.object_role(), role);
        assert_eq!(p0_out.commitment_scheme_id(), scheme_id);
        assert_eq!(
            p0_out.verified_span(),
            VerifiedPieceSpan::IndexedPiece {
                piece_index: piece_zero,
                byte_offset: 0,
                byte_length: MIN_PIECE_SIZE_BYTES,
            }
        );
        let p1_decoded = p1_out
            .verified_bytes()
            .decode_receipt(DecodeHashingVerifiedBytesParams {
                accepted_form: p1_out.verified_bytes().form(),
            })?
            .view;
        let extracted_bytes = match p1_decoded {
            HashingVerifiedBytesView::Ciphertext { verified_bytes, .. }
            | HashingVerifiedBytesView::Sidecar { verified_bytes, .. } => verified_bytes,
            HashingVerifiedBytesView::PlaintextPublic { .. }
            | HashingVerifiedBytesView::PlaintextKeyed { .. } => {
                return Err("unexpected plaintext view".into());
            }
        };
        assert_eq!(extracted_bytes, data[16_384..20_000]);
        assert_eq!(
            p1_out.verified_span(),
            VerifiedPieceSpan::IndexedPiece {
                piece_index: piece_one,
                byte_offset: u64::from(MIN_PIECE_SIZE_BYTES),
                byte_length: 3_616,
            }
        );
    }
    Ok(())
}

/// Covers: SW-01@v3, SW-06@v2, EC-02@v3, BRANCH-VERIFY-EMPTY-LEAF-CONTRACT-REFUSED, BRANCH-VERIFY-INDEXED-PIECE-EXTENT-OR-SPAN-REFUSED
/// Contract: verify_transport_piece enforces 0-byte EmptyObjectRootLeaf invariants (EmptyLeafLengthInvalid) and indexed-piece extent (OutboardHeaderDisagreement) and span coverage (PieceSpanDivergence) ahead of call_hashing.
/// Arrange: real CtMerkle 0-byte and 20_000-byte committed objects and slices.
/// Act: test EmptyObjectRootLeaf against non-empty geometry and non-empty slice, and test IndexedPiece against mismatched total extent, out-of-range piece index, shifted slice_start, and truncated slice_bytes.
/// Assert: each violation returns the exact VerificationDefect kind and offending_piece_index.
#[test]
fn verify_refuses_empty_leaf_and_indexed_piece_geometry_violations()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let hashing_deps = build_real_hashing_deps()?;
    let (empty_root, empty_slice) = commit_and_extract_slice(
        &hashing_deps,
        RqbitVerifiedObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        b"",
        0,
        0,
    )?;
    let payload_bytes = vec![0xA5_u8; 20_000];
    let (non_empty_root, piece0_slice) = commit_and_extract_slice(
        &hashing_deps,
        RqbitVerifiedObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        &payload_bytes,
        0,
        MIN_PIECE_SIZE_BYTES,
    )?;
    let (_, shifted_slice) = commit_and_extract_slice(
        &hashing_deps,
        RqbitVerifiedObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        &payload_bytes,
        4_096,
        MIN_PIECE_SIZE_BYTES.saturating_sub(4_096),
    )?;
    let (_, truncated_slice) = commit_and_extract_slice(
        &hashing_deps,
        RqbitVerifiedObjectRole::Ciphertext,
        CommitmentSchemeId::CtMerkle512_4kV1,
        &payload_bytes,
        0,
        4_096,
    )?;
    let deps = VerifyPieceDeps { hashing_deps };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let empty_geom = build_geometry_for_total(0);
    let non_empty_geom = build_geometry_for_total(20_000);
    let wrong_extent_geom = build_geometry_for_total(24_000);
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let piece_oob = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(5) });

    // Act
    let empty_on_non_empty_geom = verify_transport_piece(
        &deps,
        VerifyPieceParams {
            piece_geometry: non_empty_geom,
            target: PieceVerificationTarget::EmptyObjectRootLeaf,
        },
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: empty_root,
            candidate_slice: empty_slice,
        },
    );
    let empty_with_non_empty_slice = verify_transport_piece(
        &deps,
        VerifyPieceParams {
            piece_geometry: empty_geom,
            target: PieceVerificationTarget::EmptyObjectRootLeaf,
        },
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: non_empty_root.clone(),
            candidate_slice: piece0_slice.clone(),
        },
    );
    let extent_mismatch = verify_transport_piece(
        &deps,
        VerifyPieceParams {
            piece_geometry: wrong_extent_geom,
            target: PieceVerificationTarget::IndexedPiece {
                piece_index: piece_zero,
            },
        },
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: non_empty_root.clone(),
            candidate_slice: piece0_slice.clone(),
        },
    );
    let oob_piece = verify_transport_piece(
        &deps,
        VerifyPieceParams {
            piece_geometry: non_empty_geom,
            target: PieceVerificationTarget::IndexedPiece {
                piece_index: piece_oob,
            },
        },
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: non_empty_root.clone(),
            candidate_slice: piece0_slice,
        },
    );
    let shifted_res = verify_transport_piece(
        &deps,
        VerifyPieceParams {
            piece_geometry: non_empty_geom,
            target: PieceVerificationTarget::IndexedPiece {
                piece_index: piece_zero,
            },
        },
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: non_empty_root.clone(),
            candidate_slice: shifted_slice,
        },
    );
    let truncated_res = verify_transport_piece(
        &deps,
        VerifyPieceParams {
            piece_geometry: non_empty_geom,
            target: PieceVerificationTarget::IndexedPiece {
                piece_index: piece_zero,
            },
        },
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: non_empty_root,
            candidate_slice: truncated_slice,
        },
    );

    // Assert
    let expected_empty_err = Err(PieceVerifierError::VerificationDefect {
        defect: RqbitVerificationDefectKind::EmptyLeafLengthInvalid,
        offending_piece_index: None,
    });
    assert_eq!(empty_on_non_empty_geom, expected_empty_err);
    assert_eq!(empty_with_non_empty_slice, expected_empty_err);
    assert_eq!(
        extent_mismatch,
        Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement,
            offending_piece_index: Some(0_u64),
        })
    );
    assert_eq!(
        oob_piece,
        Err(PieceVerifierError::VerificationDefect {
            defect: RqbitVerificationDefectKind::PieceSpanDivergence,
            offending_piece_index: Some(5_u64),
        })
    );
    let expected_span_zero = Err(PieceVerifierError::VerificationDefect {
        defect: RqbitVerificationDefectKind::PieceSpanDivergence,
        offending_piece_index: Some(0_u64),
    });
    assert_eq!(shifted_res, expected_span_zero);
    assert_eq!(truncated_res, expected_span_zero);
    Ok(())
}
