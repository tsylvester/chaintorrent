//! Concrete `CommitMerkle`, `ExtractVerifiedSlice`, and `VerifySliceProof` operation handlers and
//! shared receipt-decoding helpers for [`super`].

use hashing_port::declaration::{
    DecodeHashingByteInputParams, DecodeHashingSliceRangeParams, HashingByteInputProduct,
    HashingDeclarationError, HashingOperationKind, HashingOutput, HashingSliceRangeProduct,
    HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesView,
};
use hashing_port::error::HashingRecoverableDisposition;
use protocol_products::merkle_commitment::{
    BLAKE3_BAO_1K_LEAF_BYTES, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerificationSecretParams, DecodeMerkleVerifiedSliceParams, LeafGeometryParams,
    MAX_OUTBOARD_PAYLOAD_BYTES, MerkleCommitmentError, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParams, MerkleOutboardView, MerkleRoot, MerkleRootForm,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
    MerkleVerificationSecretProduct, MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams, MerkleVerifiedSliceView,
};
use subtle::ConstantTimeEq;

use crate::declaration::BLAKE3_BAO_COMMITMENT_SCHEME_ID;
use crate::error::{Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorKind};

use super::bao_engine::{
    UnkeyedSliceExtractParams, UnkeyedSliceVerifyParams, canonical_root_32,
    unkeyed_commit_outboard, unkeyed_extract_proof_and_verify, unkeyed_verify_spanned_leaves,
};
use super::interface::ConcreteOperationReturn;
use super::keyed_engine::{
    KeyedSliceExtractParams, KeyedSliceVerifyParams, ZeroizingKey32, keyed_commit_outboard,
    keyed_extract_proof_and_verify, keyed_verify_spanned_leaves,
};

pub(super) fn value_refusal(
    operation: HashingOperationKind,
    kind: Blake3BaoErrorKind,
) -> Blake3BaoError {
    Blake3BaoError::new(Blake3BaoErrorConstructorParams {
        operation,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind,
        unconsumed_single_use_inputs: Vec::new(),
    })
}

pub(super) const fn map_merkle_err(err: MerkleCommitmentError) -> Blake3BaoErrorKind {
    Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::MerkleCommitment(err))
}

pub(super) fn decode_optional_verification_key(
    operation: HashingOperationKind,
    secret_product: Option<&MerkleVerificationSecretProduct>,
) -> Result<Option<ZeroizingKey32>, Blake3BaoError> {
    let Some(product) = secret_product else {
        return Ok(None);
    };
    let decoded = product
        .decode_receipt(DecodeMerkleVerificationSecretParams {
            accepted_form: product.form(),
        })
        .map_err(|err| value_refusal(operation, map_merkle_err(err)))?;
    let key =
        ZeroizingKey32::try_from_slice(decoded.view.verification_secret.expose_secret_bytes())
            .map_err(|kind| value_refusal(operation, kind))?;
    Ok(Some(key))
}

pub(super) struct CommitMerkleRequest {
    pub(super) emit_outboard: bool,
    pub(super) expected_root_form: MerkleRootForm,
    pub(super) expected_outboard_form: Option<MerkleOutboardForm>,
    pub(super) payload_bytes: HashingByteInputProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

pub(super) fn execute_commit_merkle(req: CommitMerkleRequest) -> ConcreteOperationReturn {
    let op = HashingOperationKind::CommitMerkle;
    let decoded_payload = req
        .payload_bytes
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: req.payload_bytes.form(),
        })
        .map_err(|err| value_refusal(op, Blake3BaoErrorKind::HashingDeclaration(err)))?;
    let key_opt = decode_optional_verification_key(op, req.verification_secret.as_ref())?;

    if matches!(
        req.expected_root_form,
        MerkleRootForm::PlaintextAbsent { .. }
    ) {
        let root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: req.expected_root_form,
            view: MerkleRootView::PlaintextAbsent,
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
        return Ok(HashingOutput::CommitMerkle {
            root,
            outboard: None,
        });
    }

    let payload = decoded_payload.view.payload_bytes.as_slice();
    let total_byte_length = u64::try_from(payload.len()).map_err(|_| {
        value_refusal(
            op,
            Blake3BaoErrorKind::OutboardLengthMismatch {
                object_byte_length: u64::MAX,
                expected_outboard_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
                actual_outboard_bytes: 0,
            },
        )
    })?;

    let (merkle_root, outboard_bytes) = match key_opt.as_ref() {
        Some(key) => keyed_commit_outboard(key, payload),
        None => unkeyed_commit_outboard(payload),
    }
    .map_err(|kind| value_refusal(op, kind))?;

    let root_view = match req.expected_root_form {
        MerkleRootForm::PlaintextKeyed { scheme_id, .. } => MerkleRootView::PlaintextKeyed {
            scheme_id,
            root: merkle_root,
        },
        MerkleRootForm::Ciphertext { scheme_id, .. } => MerkleRootView::Ciphertext {
            scheme_id,
            root: merkle_root,
        },
        MerkleRootForm::Sidecar { scheme_id, .. } => MerkleRootView::Sidecar {
            scheme_id,
            root: merkle_root,
        },
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::ClaimSet { .. } => {
            return Err(value_refusal(
                op,
                Blake3BaoErrorKind::HashingDeclaration(
                    HashingDeclarationError::ViewDoesNotMatchForm,
                ),
            ));
        }
    };
    let root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: req.expected_root_form,
        view: root_view,
    })
    .map_err(|err| value_refusal(op, map_merkle_err(err)))?;

    let outboard = match (req.emit_outboard, req.expected_outboard_form) {
        (true, Some(outboard_form)) => {
            let ob = MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
                form: outboard_form,
                view: MerkleOutboardView {
                    scheme_id: outboard_form.scheme_id(),
                    disclosure_mode: outboard_form.disclosure_mode(),
                    root: merkle_root,
                    total_byte_length,
                    outboard_bytes,
                },
            })
            .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
            Some(ob)
        }
        (false, None) | (false, Some(_)) | (true, None) => None,
    };

    Ok(HashingOutput::CommitMerkle { root, outboard })
}

pub(super) struct ExtractSliceRequest {
    pub(super) max_slice_bytes: u32,
    pub(super) expected_slice_form: MerkleVerifiedSliceForm,
    pub(super) object_bytes: HashingByteInputProduct,
    pub(super) outboard: MerkleOutboardProduct,
    pub(super) slice_range: HashingSliceRangeProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

struct SpannedSliceGeometry {
    total_byte_length: u64,
    first_leaf: u64,
    last_leaf: u64,
    spanned_leaf_count: u32,
    final_leaf_byte_length: u32,
    leading_prefix: Vec<u8>,
    slice_bytes: Vec<u8>,
    trailing_suffix: Vec<u8>,
    spanned_leaves: Vec<u8>,
}

fn compute_spanned_slice_geometry(
    object_bytes: &[u8],
    slice_start: u64,
    slice_byte_length: u32,
    max_slice_bytes: u32,
) -> Result<SpannedSliceGeometry, Blake3BaoErrorKind> {
    let total_byte_length = u64::try_from(object_bytes.len()).map_err(|_| {
        Blake3BaoErrorKind::SliceRangeOutOfBounds {
            object_byte_length: u64::MAX,
            slice_start,
            slice_byte_length,
        }
    })?;
    let oob = || Blake3BaoErrorKind::SliceRangeOutOfBounds {
        object_byte_length: total_byte_length,
        slice_start,
        slice_byte_length,
    };

    if slice_byte_length > max_slice_bytes {
        return Err(Blake3BaoErrorKind::VerifiedSliceLengthMismatch {
            expected_bytes: usize::try_from(max_slice_bytes).unwrap_or(usize::MAX),
            actual_bytes: usize::try_from(slice_byte_length).unwrap_or(usize::MAX),
        });
    }

    if total_byte_length == 0 {
        if slice_start != 0 || slice_byte_length != 0 {
            return Err(oob());
        }
        return Ok(SpannedSliceGeometry {
            total_byte_length: 0,
            first_leaf: 0,
            last_leaf: 0,
            spanned_leaf_count: 1,
            final_leaf_byte_length: 0,
            leading_prefix: Vec::new(),
            slice_bytes: Vec::new(),
            trailing_suffix: Vec::new(),
            spanned_leaves: Vec::new(),
        });
    }

    if slice_byte_length == 0 {
        return Err(oob());
    }
    let slice_len_u64 = u64::from(slice_byte_length);
    let slice_end = slice_start.checked_add(slice_len_u64).ok_or_else(oob)?;
    if slice_end > total_byte_length {
        return Err(oob());
    }

    let leaf_bytes_u64 = u64::try_from(BLAKE3_BAO_1K_LEAF_BYTES).unwrap_or(1_024);
    let first_leaf = slice_start.checked_div(leaf_bytes_u64).ok_or_else(oob)?;
    let last_byte = slice_end.checked_sub(1).ok_or_else(oob)?;
    let last_leaf = last_byte.checked_div(leaf_bytes_u64).ok_or_else(oob)?;
    let spanned_leaf_count = last_leaf
        .checked_sub(first_leaf)
        .and_then(|diff| diff.checked_add(1))
        .and_then(|cnt| u32::try_from(cnt).ok())
        .ok_or_else(oob)?;
    let final_leaf_byte_length = BLAKE3_BAO_COMMITMENT_SCHEME_ID
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length,
            leaf_index: last_leaf,
        })
        .ok_or_else(oob)?;

    let first_leaf_start_u64 = first_leaf.checked_mul(leaf_bytes_u64).ok_or_else(oob)?;
    let last_leaf_end_u64 = last_leaf
        .checked_mul(leaf_bytes_u64)
        .and_then(|start| start.checked_add(u64::from(final_leaf_byte_length)))
        .ok_or_else(oob)?;

    let first_leaf_start = usize::try_from(first_leaf_start_u64).map_err(|_| oob())?;
    let slice_start_usize = usize::try_from(slice_start).map_err(|_| oob())?;
    let slice_end_usize = usize::try_from(slice_end).map_err(|_| oob())?;
    let last_leaf_end = usize::try_from(last_leaf_end_u64).map_err(|_| oob())?;

    let leading_prefix = object_bytes
        .get(first_leaf_start..slice_start_usize)
        .ok_or_else(oob)?
        .to_vec();
    let slice_bytes = object_bytes
        .get(slice_start_usize..slice_end_usize)
        .ok_or_else(oob)?
        .to_vec();
    let trailing_suffix = object_bytes
        .get(slice_end_usize..last_leaf_end)
        .ok_or_else(oob)?
        .to_vec();
    let spanned_leaves = object_bytes
        .get(first_leaf_start..last_leaf_end)
        .ok_or_else(oob)?
        .to_vec();

    Ok(SpannedSliceGeometry {
        total_byte_length,
        first_leaf,
        last_leaf,
        spanned_leaf_count,
        final_leaf_byte_length,
        leading_prefix,
        slice_bytes,
        trailing_suffix,
        spanned_leaves,
    })
}

pub(super) fn execute_extract_verified_slice(req: ExtractSliceRequest) -> ConcreteOperationReturn {
    let op = HashingOperationKind::ExtractVerifiedSlice;
    let decoded_object = req
        .object_bytes
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: req.object_bytes.form(),
        })
        .map_err(|err| value_refusal(op, Blake3BaoErrorKind::HashingDeclaration(err)))?;
    let decoded_outboard = req
        .outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: req.outboard.form(),
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
    let decoded_range = req
        .slice_range
        .decode_receipt(DecodeHashingSliceRangeParams {
            accepted_form: req.slice_range.form(),
        })
        .map_err(|err| value_refusal(op, Blake3BaoErrorKind::HashingDeclaration(err)))?;
    let key_opt = decode_optional_verification_key(op, req.verification_secret.as_ref())?;

    let object_bytes = decoded_object.view.payload_bytes.as_slice();
    let object_len_u64 = u64::try_from(object_bytes.len()).map_err(|_| {
        value_refusal(
            op,
            Blake3BaoErrorKind::OutboardLengthMismatch {
                object_byte_length: u64::MAX,
                expected_outboard_bytes: MAX_OUTBOARD_PAYLOAD_BYTES,
                actual_outboard_bytes: decoded_outboard.view.outboard_bytes.len(),
            },
        )
    })?;
    let expected_outboard_bytes = BLAKE3_BAO_COMMITMENT_SCHEME_ID
        .expected_outboard_byte_length(object_len_u64)
        .unwrap_or(MAX_OUTBOARD_PAYLOAD_BYTES);
    if decoded_outboard.view.total_byte_length != object_len_u64
        || decoded_outboard.view.outboard_bytes.len() != expected_outboard_bytes
    {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::OutboardLengthMismatch {
                object_byte_length: object_len_u64,
                expected_outboard_bytes,
                actual_outboard_bytes: decoded_outboard.view.outboard_bytes.len(),
            },
        ));
    }

    let expected_root_32 =
        canonical_root_32(&decoded_outboard.view.root).map_err(|kind| value_refusal(op, kind))?;
    let geom = compute_spanned_slice_geometry(
        object_bytes,
        decoded_range.view.slice_start,
        decoded_range.view.slice_byte_length,
        req.max_slice_bytes,
    )
    .map_err(|kind| value_refusal(op, kind))?;

    let proof_bytes = match key_opt.as_ref() {
        Some(key) => keyed_extract_proof_and_verify(KeyedSliceExtractParams {
            key,
            outboard_bytes: &decoded_outboard.view.outboard_bytes,
            expected_root_32,
            total_byte_length: geom.total_byte_length,
            first_leaf: geom.first_leaf,
            last_leaf: geom.last_leaf,
            spanned_leaves: &geom.spanned_leaves,
        }),
        None => unkeyed_extract_proof_and_verify(UnkeyedSliceExtractParams {
            object_bytes,
            outboard_bytes: &decoded_outboard.view.outboard_bytes,
            expected_root_32,
            total_byte_length: geom.total_byte_length,
            first_leaf: geom.first_leaf,
            last_leaf: geom.last_leaf,
            expected_spanned_leaves: &geom.spanned_leaves,
        }),
    }
    .map_err(|kind| value_refusal(op, kind))?;

    let verified_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: req.expected_slice_form,
            view: MerkleVerifiedSliceView {
                scheme_id: req.expected_slice_form.scheme_id(),
                disclosure_mode: req.expected_slice_form.disclosure_mode(),
                root: decoded_outboard.view.root,
                total_byte_length: geom.total_byte_length,
                slice_start: decoded_range.view.slice_start,
                first_leaf_index: geom.first_leaf,
                spanned_leaf_count: geom.spanned_leaf_count,
                final_leaf_byte_length: geom.final_leaf_byte_length,
                proof_bytes,
                slice_bytes: geom.slice_bytes,
                leading_leaf_prefix_bytes: geom.leading_prefix,
                trailing_leaf_suffix_bytes: geom.trailing_suffix,
            },
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;

    Ok(HashingOutput::ExtractVerifiedSlice { verified_slice })
}

pub(super) struct VerifySliceRequest {
    pub(super) max_slice_bytes: u32,
    pub(super) expected_verified_bytes_form: HashingVerifiedBytesForm,
    pub(super) expected_root: MerkleRootProduct,
    pub(super) candidate_slice: MerkleVerifiedSliceProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

fn extract_merkle_root(view: MerkleRootView) -> Option<MerkleRoot> {
    match view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => Some(root),
        MerkleRootView::PlaintextAbsent => None,
    }
}

pub(super) fn execute_verify_slice_proof(req: VerifySliceRequest) -> ConcreteOperationReturn {
    let op = HashingOperationKind::VerifySliceProof;
    let decoded_root = req
        .expected_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: req.expected_root.form(),
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
    let decoded_slice = req
        .candidate_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: req.candidate_slice.form(),
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
    let key_opt = decode_optional_verification_key(op, req.verification_secret.as_ref())?;

    let slice_view = decoded_slice.view;
    let max_slice_usize = usize::try_from(req.max_slice_bytes).unwrap_or(usize::MAX);
    if slice_view.slice_bytes.len() > max_slice_usize {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::VerifiedSliceLengthMismatch {
                expected_bytes: max_slice_usize,
                actual_bytes: slice_view.slice_bytes.len(),
            },
        ));
    }

    let expected_root = extract_merkle_root(decoded_root.view).ok_or_else(|| {
        value_refusal(
            op,
            Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::ViewDoesNotMatchForm),
        )
    })?;
    let expected_root_32 =
        canonical_root_32(&expected_root).map_err(|kind| value_refusal(op, kind))?;
    let _candidate_root_32 =
        canonical_root_32(&slice_view.root).map_err(|kind| value_refusal(op, kind))?;

    if !bool::from(expected_root.as_bytes().ct_eq(slice_view.root.as_bytes())) {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::VerifiedSliceRootMismatch,
        ));
    }

    let last_leaf = slice_view
        .first_leaf_index
        .checked_add(u64::from(slice_view.spanned_leaf_count))
        .and_then(|end| end.checked_sub(1))
        .ok_or_else(|| value_refusal(op, Blake3BaoErrorKind::VerifiedSliceRootMismatch))?;

    let full_len = slice_view
        .leading_leaf_prefix_bytes
        .len()
        .checked_add(slice_view.slice_bytes.len())
        .and_then(|len| len.checked_add(slice_view.trailing_leaf_suffix_bytes.len()))
        .ok_or_else(|| value_refusal(op, Blake3BaoErrorKind::VerifiedSliceRootMismatch))?;
    let mut spanned_leaves = Vec::with_capacity(full_len);
    spanned_leaves.extend_from_slice(&slice_view.leading_leaf_prefix_bytes);
    spanned_leaves.extend_from_slice(&slice_view.slice_bytes);
    spanned_leaves.extend_from_slice(&slice_view.trailing_leaf_suffix_bytes);

    match key_opt.as_ref() {
        Some(key) => keyed_verify_spanned_leaves(KeyedSliceVerifyParams {
            key,
            expected_root_32,
            total_byte_length: slice_view.total_byte_length,
            first_leaf: slice_view.first_leaf_index,
            last_leaf,
            proof_bytes: &slice_view.proof_bytes,
            spanned_leaves: &spanned_leaves,
            for_custody: false,
        }),
        None => unkeyed_verify_spanned_leaves(UnkeyedSliceVerifyParams {
            expected_root_32,
            total_byte_length: slice_view.total_byte_length,
            first_leaf: slice_view.first_leaf_index,
            last_leaf,
            proof_bytes: &slice_view.proof_bytes,
            spanned_leaves: &spanned_leaves,
            for_custody: false,
        }),
    }
    .map_err(|kind| value_refusal(op, kind))?;

    let verified_view = match req.expected_verified_bytes_form {
        HashingVerifiedBytesForm::PlaintextKeyed { scheme_id, .. } => {
            HashingVerifiedBytesView::PlaintextKeyed {
                scheme_id,
                root: expected_root,
                total_byte_length: slice_view.total_byte_length,
                slice_start: slice_view.slice_start,
                verified_bytes: slice_view.slice_bytes,
            }
        }
        HashingVerifiedBytesForm::Ciphertext { scheme_id, .. } => {
            HashingVerifiedBytesView::Ciphertext {
                scheme_id,
                root: expected_root,
                total_byte_length: slice_view.total_byte_length,
                slice_start: slice_view.slice_start,
                verified_bytes: slice_view.slice_bytes,
            }
        }
        HashingVerifiedBytesForm::Sidecar { scheme_id, .. } => HashingVerifiedBytesView::Sidecar {
            scheme_id,
            root: expected_root,
            total_byte_length: slice_view.total_byte_length,
            slice_start: slice_view.slice_start,
            verified_bytes: slice_view.slice_bytes,
        },
        HashingVerifiedBytesForm::PlaintextPublic { .. } => {
            return Err(value_refusal(
                op,
                Blake3BaoErrorKind::HashingDeclaration(
                    HashingDeclarationError::ViewDoesNotMatchForm,
                ),
            ));
        }
    };
    let verified_bytes =
        HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
            form: req.expected_verified_bytes_form,
            view: verified_view,
        })
        .map_err(|err| value_refusal(op, Blake3BaoErrorKind::HashingDeclaration(err)))?;

    Ok(HashingOutput::VerifySliceProof { verified_bytes })
}
