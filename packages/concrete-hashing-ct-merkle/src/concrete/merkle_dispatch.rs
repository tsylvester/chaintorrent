//! Private concrete boundary translation and dispatch for `CommitMerkle`, `ExtractVerifiedSlice`, and
//! `VerifySliceProof` over [`crate::tree_engine`].

use hashing_port::declaration::{
    DecodeHashingByteInputParams, DecodeHashingSliceRangeParams, HashingByteInputProduct,
    HashingDeclarationError, HashingInputSlot, HashingOperationKind, HashingOutput,
    HashingSliceRangeProduct, HashingVerifiedBytesForm, HashingVerifiedBytesProduct,
    HashingVerifiedBytesProductConstructorParams, HashingVerifiedBytesView,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleOutboardParams, DecodeMerkleRootParams,
    DecodeMerkleVerificationSecretParams, DecodeMerkleVerifiedSliceParams, MerkleCommitmentError,
    MerkleOutboardForm, MerkleOutboardProduct, MerkleOutboardProductConstructorParams,
    MerkleOutboardView, MerkleRoot, MerkleRootForm, MerkleRootNarrowing, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerificationSecretProduct,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParams, MerkleVerifiedSliceView,
};

use crate::declaration::{
    AdmitCtMerkleVerificationSecretFormParams, CT_MERKLE_COMMITMENT_SCHEME_ID,
    CT_MERKLE_MAX_PUBLIC_INPUT_BYTES, CtMerkleDeclaration, CtMerkleDeclarationError,
    CtMerkleTreeCompressionMode, ResolveCtMerkleTreeCompressionParams,
};
use crate::error::CtMerkleError;
use crate::tree_engine::execute_ct_merkle_tree_engine;
use crate::tree_engine::interface::{
    CtMerkleBuildOutboardPayload, CtMerkleExtractSlicePayload, CtMerkleVerifySlicePayload,
    ExecuteCtMerkleTreeEngineDeps, ExecuteCtMerkleTreeEngineParams,
    ExecuteCtMerkleTreeEnginePayload, ExecuteCtMerkleTreeEngineSuccessReturn,
};

use super::interface::{ConcreteOperationReturn, OptionalVerificationSecretReturn};

pub(super) const fn map_merkle_err(err: MerkleCommitmentError) -> CtMerkleError {
    CtMerkleError::HashingDeclaration(HashingDeclarationError::MerkleCommitment(err))
}

pub(super) fn decode_optional_verification_secret(
    declaration: &CtMerkleDeclaration,
    secret_product: Option<&MerkleVerificationSecretProduct>,
) -> OptionalVerificationSecretReturn {
    let Some(product) = secret_product else {
        return Ok(None);
    };
    let decoded = product
        .decode_receipt(DecodeMerkleVerificationSecretParams {
            accepted_form: product.form(),
        })
        .map_err(map_merkle_err)?;
    let _ = declaration
        .admit_verification_secret_form(AdmitCtMerkleVerificationSecretFormParams {
            secret_form: decoded.view.verification_secret.form_descriptor(),
        })
        .map_err(CtMerkleError::Declaration)?;
    Ok(Some(decoded.view.verification_secret))
}

fn narrow_ct_merkle_root(root: MerkleRoot) -> Result<CtMerkle512Root, CtMerkleError> {
    match root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct_root) => Ok(ct_root),
        MerkleRootNarrowing::Blake3Bao1k(other) => Err(CtMerkleError::Declaration(
            CtMerkleDeclarationError::CommitmentSchemeMismatch {
                expected: CT_MERKLE_COMMITMENT_SCHEME_ID,
                actual: other.scheme_id(),
            },
        )),
    }
}

pub(super) struct CommitMerkleRequest {
    pub(super) target_root_form: MerkleRootForm,
    pub(super) emit_outboard: bool,
    pub(super) expected_root_form: MerkleRootForm,
    pub(super) expected_outboard_form: Option<MerkleOutboardForm>,
    pub(super) payload_bytes: HashingByteInputProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

pub(super) fn execute_commit_merkle(
    declaration: &CtMerkleDeclaration,
    req: CommitMerkleRequest,
) -> ConcreteOperationReturn {
    let compression_mode = declaration
        .resolve_tree_compression_mode(ResolveCtMerkleTreeCompressionParams {
            object_role: req.target_root_form.role(),
            disclosure_mode: req.target_root_form.disclosure_mode(),
        })
        .map_err(CtMerkleError::Declaration)?;

    let decoded_payload = req
        .payload_bytes
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: req.payload_bytes.form(),
        })
        .map_err(CtMerkleError::HashingDeclaration)?;
    let decoded_secret =
        decode_optional_verification_secret(declaration, req.verification_secret.as_ref())?;

    if compression_mode == CtMerkleTreeCompressionMode::AbsentSentinel {
        if decoded_secret.is_some() {
            return Err(CtMerkleError::UnexpectedVerificationSecret { compression_mode });
        }
        if req.emit_outboard {
            return Err(CtMerkleError::AbsentDisclosureForbidsTreeProof);
        }
        let root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: req.expected_root_form,
            view: MerkleRootView::PlaintextAbsent,
        })
        .map_err(map_merkle_err)?;
        return Ok(HashingOutput::CommitMerkle {
            root,
            outboard: None,
        });
    }

    let declared_total_bytes =
        u64::try_from(decoded_payload.view.payload_bytes.len()).map_err(|_| {
            CtMerkleError::PayloadExceedsCapacityCeiling {
                slot: HashingInputSlot::PayloadBytes,
                max_bytes: CT_MERKLE_MAX_PUBLIC_INPUT_BYTES,
                actual_bytes: decoded_payload.view.payload_bytes.len(),
            }
        })?;

    let engine_out = execute_ct_merkle_tree_engine(
        &ExecuteCtMerkleTreeEngineDeps {},
        ExecuteCtMerkleTreeEngineParams {},
        ExecuteCtMerkleTreeEnginePayload::BuildOutboard(CtMerkleBuildOutboardPayload {
            compression_mode,
            verification_secret: decoded_secret.as_ref(),
            declared_total_bytes,
            object_bytes: decoded_payload.view.payload_bytes.as_slice(),
        }),
    )?;

    let built = match engine_out {
        ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(built) => built,
        #[cfg(test)]
        ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::CommitMerkle,
                actual: HashingOperationKind::CommitMerkle,
            });
        }
        ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::CommitMerkle,
                actual: HashingOperationKind::CommitMerkle,
            });
        }
    };

    let merkle_root = built.root.into_merkle_root();
    let root_view = match req.expected_root_form {
        MerkleRootForm::PlaintextPublic { .. } => {
            MerkleRootView::PlaintextPublic { root: merkle_root }
        }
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
        MerkleRootForm::ClaimSet { .. } => MerkleRootView::ClaimSet { root: merkle_root },
        MerkleRootForm::PlaintextAbsent { .. } => {
            return Err(CtMerkleError::AbsentDisclosureForbidsTreeProof);
        }
    };
    let root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: req.expected_root_form,
        view: root_view,
    })
    .map_err(map_merkle_err)?;

    let outboard = match (req.emit_outboard, req.expected_outboard_form) {
        (true, Some(outboard_form)) => {
            let ob = MerkleOutboardProduct::try_new(MerkleOutboardProductConstructorParams {
                form: outboard_form,
                view: MerkleOutboardView {
                    scheme_id: outboard_form.scheme_id(),
                    disclosure_mode: outboard_form.disclosure_mode(),
                    root: merkle_root,
                    total_byte_length: built.total_byte_length,
                    outboard_bytes: built.outboard_bytes,
                },
            })
            .map_err(map_merkle_err)?;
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

pub(super) fn execute_extract_verified_slice(
    declaration: &CtMerkleDeclaration,
    req: ExtractSliceRequest,
) -> ConcreteOperationReturn {
    let outboard_form = req.outboard.form();
    let compression_mode = declaration
        .resolve_tree_compression_mode(ResolveCtMerkleTreeCompressionParams {
            object_role: outboard_form.role(),
            disclosure_mode: outboard_form.disclosure_mode(),
        })
        .map_err(CtMerkleError::Declaration)?;

    let decoded_object = req
        .object_bytes
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: req.object_bytes.form(),
        })
        .map_err(CtMerkleError::HashingDeclaration)?;
    let decoded_outboard = req
        .outboard
        .decode_receipt(DecodeMerkleOutboardParams {
            accepted_form: outboard_form,
        })
        .map_err(map_merkle_err)?;
    let decoded_range = req
        .slice_range
        .decode_receipt(DecodeHashingSliceRangeParams {
            accepted_form: req.slice_range.form(),
        })
        .map_err(CtMerkleError::HashingDeclaration)?;
    let decoded_secret =
        decode_optional_verification_secret(declaration, req.verification_secret.as_ref())?;

    if decoded_range.view.slice_byte_length > req.max_slice_bytes {
        return Err(CtMerkleError::SliceLengthExceedsBound {
            max_slice_bytes: req.max_slice_bytes,
            actual_slice_bytes: usize::try_from(decoded_range.view.slice_byte_length)
                .unwrap_or(usize::MAX),
        });
    }

    let expected_root = narrow_ct_merkle_root(decoded_outboard.view.root)?;
    let engine_out = execute_ct_merkle_tree_engine(
        &ExecuteCtMerkleTreeEngineDeps {},
        ExecuteCtMerkleTreeEngineParams {},
        ExecuteCtMerkleTreeEnginePayload::ExtractSlice(CtMerkleExtractSlicePayload {
            compression_mode,
            verification_secret: decoded_secret.as_ref(),
            expected_root,
            total_byte_length: decoded_outboard.view.total_byte_length,
            slice_start: decoded_range.view.slice_start,
            slice_byte_length: decoded_range.view.slice_byte_length,
            object_bytes: decoded_object.view.payload_bytes.as_slice(),
            outboard_bytes: decoded_outboard.view.outboard_bytes.as_slice(),
        }),
    )?;

    let extracted = match engine_out {
        ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(slice) => slice,
        #[cfg(test)]
        ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::ExtractVerifiedSlice,
                actual: HashingOperationKind::ExtractVerifiedSlice,
            });
        }
        ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::ExtractVerifiedSlice,
                actual: HashingOperationKind::ExtractVerifiedSlice,
            });
        }
    };

    let verified_slice =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: req.expected_slice_form,
            view: MerkleVerifiedSliceView {
                scheme_id: req.expected_slice_form.scheme_id(),
                disclosure_mode: req.expected_slice_form.disclosure_mode(),
                root: extracted.root.into_merkle_root(),
                total_byte_length: extracted.total_byte_length,
                slice_start: extracted.slice_start,
                first_leaf_index: extracted.first_leaf_index,
                spanned_leaf_count: extracted.spanned_leaf_count,
                final_leaf_byte_length: extracted.final_leaf_byte_length,
                proof_bytes: extracted.proof_bytes,
                slice_bytes: extracted.slice_bytes,
                leading_leaf_prefix_bytes: extracted.leading_leaf_prefix_bytes,
                trailing_leaf_suffix_bytes: extracted.trailing_leaf_suffix_bytes,
            },
        })
        .map_err(map_merkle_err)?;

    Ok(HashingOutput::ExtractVerifiedSlice { verified_slice })
}

pub(super) struct VerifySliceRequest {
    pub(super) max_slice_bytes: u32,
    pub(super) expected_verified_bytes_form: HashingVerifiedBytesForm,
    pub(super) expected_root: MerkleRootProduct,
    pub(super) candidate_slice: MerkleVerifiedSliceProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

pub(super) fn execute_verify_slice_proof(
    declaration: &CtMerkleDeclaration,
    req: VerifySliceRequest,
) -> ConcreteOperationReturn {
    let root_form = req.expected_root.form();
    let compression_mode = declaration
        .resolve_tree_compression_mode(ResolveCtMerkleTreeCompressionParams {
            object_role: root_form.role(),
            disclosure_mode: root_form.disclosure_mode(),
        })
        .map_err(CtMerkleError::Declaration)?;

    let decoded_root = req
        .expected_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: root_form,
        })
        .map_err(map_merkle_err)?;
    let decoded_slice = req
        .candidate_slice
        .decode_receipt(DecodeMerkleVerifiedSliceParams {
            accepted_form: req.candidate_slice.form(),
        })
        .map_err(map_merkle_err)?;
    let decoded_secret =
        decode_optional_verification_secret(declaration, req.verification_secret.as_ref())?;

    let max_slice_usize = usize::try_from(req.max_slice_bytes).unwrap_or(usize::MAX);
    let actual_slice_bytes = decoded_slice.view.slice_bytes.len();
    if actual_slice_bytes > max_slice_usize {
        return Err(CtMerkleError::SliceLengthExceedsBound {
            max_slice_bytes: req.max_slice_bytes,
            actual_slice_bytes,
        });
    }

    let raw_root = match decoded_root.view {
        MerkleRootView::PlaintextPublic { root }
        | MerkleRootView::PlaintextKeyed { root, .. }
        | MerkleRootView::Ciphertext { root, .. }
        | MerkleRootView::Sidecar { root, .. }
        | MerkleRootView::ClaimSet { root } => root,
        MerkleRootView::PlaintextAbsent => {
            return Err(CtMerkleError::AbsentDisclosureForbidsTreeProof);
        }
    };
    let expected_root = narrow_ct_merkle_root(raw_root)?;
    let expected_slice_byte_length =
        u32::try_from(actual_slice_bytes).map_err(|_| CtMerkleError::SliceLengthExceedsBound {
            max_slice_bytes: req.max_slice_bytes,
            actual_slice_bytes,
        })?;

    let engine_out = execute_ct_merkle_tree_engine(
        &ExecuteCtMerkleTreeEngineDeps {},
        ExecuteCtMerkleTreeEngineParams {},
        ExecuteCtMerkleTreeEnginePayload::VerifySlice(CtMerkleVerifySlicePayload {
            compression_mode,
            verification_secret: decoded_secret.as_ref(),
            expected_root,
            expected_total_bytes: decoded_slice.view.total_byte_length,
            expected_slice_start: decoded_slice.view.slice_start,
            expected_slice_byte_length,
            slice_view: &decoded_slice.view,
        }),
    )?;

    let summary = match engine_out {
        ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(summary) => summary,
        #[cfg(test)]
        ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::VerifySliceProof,
                actual: HashingOperationKind::VerifySliceProof,
            });
        }
        ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::VerifySliceProof,
                actual: HashingOperationKind::VerifySliceProof,
            });
        }
    };

    let verified_root = summary.root.into_merkle_root();
    let verified_view = match req.expected_verified_bytes_form {
        HashingVerifiedBytesForm::PlaintextPublic { .. } => {
            HashingVerifiedBytesView::PlaintextPublic {
                root: verified_root,
                total_byte_length: summary.total_byte_length,
                slice_start: summary.slice_start,
                verified_bytes: decoded_slice.view.slice_bytes,
            }
        }
        HashingVerifiedBytesForm::PlaintextKeyed { scheme_id, .. } => {
            HashingVerifiedBytesView::PlaintextKeyed {
                scheme_id,
                root: verified_root,
                total_byte_length: summary.total_byte_length,
                slice_start: summary.slice_start,
                verified_bytes: decoded_slice.view.slice_bytes,
            }
        }
        HashingVerifiedBytesForm::Ciphertext { scheme_id, .. } => {
            HashingVerifiedBytesView::Ciphertext {
                scheme_id,
                root: verified_root,
                total_byte_length: summary.total_byte_length,
                slice_start: summary.slice_start,
                verified_bytes: decoded_slice.view.slice_bytes,
            }
        }
        HashingVerifiedBytesForm::Sidecar { scheme_id, .. } => HashingVerifiedBytesView::Sidecar {
            scheme_id,
            root: verified_root,
            total_byte_length: summary.total_byte_length,
            slice_start: summary.slice_start,
            verified_bytes: decoded_slice.view.slice_bytes,
        },
    };
    let verified_bytes =
        HashingVerifiedBytesProduct::try_new(HashingVerifiedBytesProductConstructorParams {
            form: req.expected_verified_bytes_form,
            view: verified_view,
        })
        .map_err(CtMerkleError::HashingDeclaration)?;

    Ok(HashingOutput::VerifySliceProof { verified_bytes })
}
