//! Concrete `AnswerCustodyChallenge` and `AuditCustodyResponse` operation handlers for [`super`].

use hashing_port::declaration::{
    DecodeHashingByteInputParams, HashingByteInputProduct, HashingCustodyAuditOutcomeForm,
    HashingCustodyAuditOutcomeProduct, HashingCustodyAuditOutcomeProductConstructorParams,
    HashingCustodyAuditOutcomeView, HashingOperationKind, HashingOutput,
};
use protocol_products::merkle_commitment::{
    BLAKE3_BAO_1K_LEAF_BYTES, DecodeMerkleCustodyChallengeParams, DecodeMerkleOutboardParams,
    LeafGeometryParams, MAX_OUTBOARD_PAYLOAD_BYTES, MerkleCustodyChallengeAuditPacketView,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeView,
    MerkleOutboardProduct, MerkleVerificationSecretProduct,
};
use subtle::ConstantTimeEq;

use crate::declaration::BLAKE3_BAO_COMMITMENT_SCHEME_ID;
use crate::error::{Blake3BaoCustodyMismatchField, Blake3BaoEngineStage, Blake3BaoErrorKind};

use super::bao_engine::{
    UnkeyedSliceExtractParams, UnkeyedSliceVerifyParams, canonical_root_32,
    unkeyed_commit_outboard, unkeyed_extract_proof_and_verify, unkeyed_verify_spanned_leaves,
};
use super::interface::ConcreteOperationReturn;
use super::keyed_engine::{
    KeyedSliceExtractParams, KeyedSliceVerifyParams, keyed_commit_outboard,
    keyed_extract_proof_and_verify, keyed_verify_spanned_leaves,
};
use super::merkle_ops::{decode_optional_verification_key, map_merkle_err, value_refusal};

pub(super) struct AnswerCustodyRequest {
    pub(super) expected_audit_packet_form: MerkleCustodyChallengeForm,
    pub(super) object_bytes: HashingByteInputProduct,
    pub(super) outboard: Option<MerkleOutboardProduct>,
    pub(super) challenge_request: MerkleCustodyChallengeProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

fn map_slice_extract_to_custody_err(kind: Blake3BaoErrorKind) -> Blake3BaoErrorKind {
    match kind {
        Blake3BaoErrorKind::VerifiedSliceRootMismatch => {
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::LeafProof,
            }
        }
        Blake3BaoErrorKind::BaoEngine { stage, category } => {
            let mapped_stage = match stage {
                Blake3BaoEngineStage::SliceDecode => Blake3BaoEngineStage::CustodyVerify,
                other @ (Blake3BaoEngineStage::OutboardEncode
                | Blake3BaoEngineStage::SliceExtract
                | Blake3BaoEngineStage::CustodyVerify) => other,
            };
            Blake3BaoErrorKind::BaoEngine {
                stage: mapped_stage,
                category,
            }
        }
        other @ (Blake3BaoErrorKind::HashingDeclaration(_)
        | Blake3BaoErrorKind::SecretWrapper(_)
        | Blake3BaoErrorKind::SingleUseWrapper(_)
        | Blake3BaoErrorKind::UnsupportedSecurityTier { .. }
        | Blake3BaoErrorKind::OptionC1Exclusion { .. }
        | Blake3BaoErrorKind::ConfidentialSourcePublicOutput
        | Blake3BaoErrorKind::VerificationSecretPresenceMismatch { .. }
        | Blake3BaoErrorKind::KeyedVerificationSecretWidthMismatch { .. }
        | Blake3BaoErrorKind::InputCeilingExceeded { .. }
        | Blake3BaoErrorKind::OutputByteLengthOutOfRange { .. }
        | Blake3BaoErrorKind::NonCanonicalRootPadding { .. }
        | Blake3BaoErrorKind::OutboardLengthMismatch { .. }
        | Blake3BaoErrorKind::SliceRangeOutOfBounds { .. }
        | Blake3BaoErrorKind::VerifiedSliceLengthMismatch { .. }
        | Blake3BaoErrorKind::CustodyChallengeMismatch { .. }) => other,
    }
}

pub(super) fn execute_answer_custody_challenge(
    req: AnswerCustodyRequest,
) -> ConcreteOperationReturn {
    let op = HashingOperationKind::AnswerCustodyChallenge;
    let decoded_object = req
        .object_bytes
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: req.object_bytes.form(),
        })
        .map_err(|err| value_refusal(op, Blake3BaoErrorKind::HashingDeclaration(err)))?;
    let decoded_outboard = match req.outboard {
        Some(ob_prod) => {
            let decoded = ob_prod
                .decode_receipt(DecodeMerkleOutboardParams {
                    accepted_form: ob_prod.form(),
                })
                .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
            Some(decoded.view)
        }
        None => None,
    };
    let decoded_req_envelope = req
        .challenge_request
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: req.challenge_request.form(),
            expected_request: None,
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
    let request_view = match decoded_req_envelope.view {
        MerkleCustodyChallengeView::Request(view) => view,
        MerkleCustodyChallengeView::AuditPacket(_) => {
            return Err(value_refusal(
                op,
                Blake3BaoErrorKind::CustodyChallengeMismatch {
                    field: Blake3BaoCustodyMismatchField::Nonce,
                },
            ));
        }
    };
    let key_opt = decode_optional_verification_key(op, req.verification_secret.as_ref())?;

    let object_bytes = decoded_object.view.payload_bytes.as_slice();
    let object_len_u64 = u64::try_from(object_bytes.len()).map_err(|_| {
        value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::TotalByteLength,
            },
        )
    })?;
    if object_len_u64 != request_view.total_byte_length {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::TotalByteLength,
            },
        ));
    }

    let total_leaf_count = BLAKE3_BAO_COMMITMENT_SCHEME_ID.total_leaf_count(object_len_u64);
    if request_view.challenged_leaf_index >= total_leaf_count {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::ChallengedLeafIndex,
            },
        ));
    }
    let expected_leaf_len_u32 = BLAKE3_BAO_COMMITMENT_SCHEME_ID
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: object_len_u64,
            leaf_index: request_view.challenged_leaf_index,
        })
        .ok_or_else(|| {
            value_refusal(
                op,
                Blake3BaoErrorKind::CustodyChallengeMismatch {
                    field: Blake3BaoCustodyMismatchField::ChallengedLeafIndex,
                },
            )
        })?;
    if expected_leaf_len_u32 != request_view.expected_leaf_byte_length {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::LeafByteLength,
            },
        ));
    }

    let target_root_32 =
        canonical_root_32(&request_view.target_root).map_err(|kind| value_refusal(op, kind))?;
    let expected_outboard_bytes = BLAKE3_BAO_COMMITMENT_SCHEME_ID
        .expected_outboard_byte_length(object_len_u64)
        .unwrap_or(MAX_OUTBOARD_PAYLOAD_BYTES);

    let outboard_bytes = match decoded_outboard {
        Some(ob_view) => {
            if ob_view.total_byte_length != object_len_u64
                || ob_view.outboard_bytes.len() != expected_outboard_bytes
            {
                return Err(value_refusal(
                    op,
                    Blake3BaoErrorKind::OutboardLengthMismatch {
                        object_byte_length: object_len_u64,
                        expected_outboard_bytes,
                        actual_outboard_bytes: ob_view.outboard_bytes.len(),
                    },
                ));
            }
            let _ob_root_32 =
                canonical_root_32(&ob_view.root).map_err(|kind| value_refusal(op, kind))?;
            if !bool::from(
                ob_view
                    .root
                    .as_bytes()
                    .ct_eq(request_view.target_root.as_bytes()),
            ) {
                return Err(value_refusal(
                    op,
                    Blake3BaoErrorKind::CustodyChallengeMismatch {
                        field: Blake3BaoCustodyMismatchField::TargetRoot,
                    },
                ));
            }
            ob_view.outboard_bytes
        }
        None => {
            let (computed_root, computed_outboard) = match key_opt.as_ref() {
                Some(key) => keyed_commit_outboard(key, object_bytes),
                None => unkeyed_commit_outboard(object_bytes),
            }
            .map_err(|kind| value_refusal(op, kind))?;
            if !bool::from(
                computed_root
                    .as_bytes()
                    .ct_eq(request_view.target_root.as_bytes()),
            ) {
                return Err(value_refusal(
                    op,
                    Blake3BaoErrorKind::CustodyChallengeMismatch {
                        field: Blake3BaoCustodyMismatchField::TargetRoot,
                    },
                ));
            }
            computed_outboard
        }
    };

    let leaf_start = usize::try_from(request_view.challenged_leaf_index)
        .ok()
        .and_then(|idx| idx.checked_mul(BLAKE3_BAO_1K_LEAF_BYTES))
        .ok_or_else(|| {
            value_refusal(
                op,
                Blake3BaoErrorKind::CustodyChallengeMismatch {
                    field: Blake3BaoCustodyMismatchField::ChallengedLeafIndex,
                },
            )
        })?;
    let expected_leaf_len = usize::try_from(expected_leaf_len_u32).unwrap_or(usize::MAX);
    let leaf_end = leaf_start.checked_add(expected_leaf_len).ok_or_else(|| {
        value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::LeafByteLength,
            },
        )
    })?;
    let leaf_bytes = object_bytes
        .get(leaf_start..leaf_end)
        .ok_or_else(|| {
            value_refusal(
                op,
                Blake3BaoErrorKind::CustodyChallengeMismatch {
                    field: Blake3BaoCustodyMismatchField::LeafByteLength,
                },
            )
        })?
        .to_vec();

    let merkle_path_bytes = match key_opt.as_ref() {
        Some(key) => keyed_extract_proof_and_verify(KeyedSliceExtractParams {
            key,
            outboard_bytes: &outboard_bytes,
            expected_root_32: target_root_32,
            total_byte_length: object_len_u64,
            first_leaf: request_view.challenged_leaf_index,
            last_leaf: request_view.challenged_leaf_index,
            spanned_leaves: &leaf_bytes,
        }),
        None => unkeyed_extract_proof_and_verify(UnkeyedSliceExtractParams {
            object_bytes,
            outboard_bytes: &outboard_bytes,
            expected_root_32: target_root_32,
            total_byte_length: object_len_u64,
            first_leaf: request_view.challenged_leaf_index,
            last_leaf: request_view.challenged_leaf_index,
            expected_spanned_leaves: &leaf_bytes,
        }),
    }
    .map_err(|kind| value_refusal(op, map_slice_extract_to_custody_err(kind)))?;

    let audit_packet =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form: req.expected_audit_packet_form,
            view: MerkleCustodyChallengeView::AuditPacket(MerkleCustodyChallengeAuditPacketView {
                scheme_id: BLAKE3_BAO_COMMITMENT_SCHEME_ID,
                challenge_nonce: request_view.challenge_nonce,
                target_root: request_view.target_root,
                total_byte_length: object_len_u64,
                challenged_leaf_index: request_view.challenged_leaf_index,
                leaf_bytes,
                merkle_path_bytes,
            }),
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;

    Ok(HashingOutput::AnswerCustodyChallenge { audit_packet })
}

pub(super) struct AuditCustodyRequest {
    pub(super) expected_outcome_form: HashingCustodyAuditOutcomeForm,
    pub(super) challenge_request: MerkleCustodyChallengeProduct,
    pub(super) audit_packet: MerkleCustodyChallengeProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

pub(super) fn execute_audit_custody_response(req: AuditCustodyRequest) -> ConcreteOperationReturn {
    let op = HashingOperationKind::AuditCustodyResponse;
    let decoded_req_envelope = req
        .challenge_request
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: req.challenge_request.form(),
            expected_request: None,
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
    let request_view = match decoded_req_envelope.view {
        MerkleCustodyChallengeView::Request(view) => view,
        MerkleCustodyChallengeView::AuditPacket(_) => {
            return Err(value_refusal(
                op,
                Blake3BaoErrorKind::CustodyChallengeMismatch {
                    field: Blake3BaoCustodyMismatchField::Nonce,
                },
            ));
        }
    };
    let decoded_pkt_envelope = req
        .audit_packet
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: req.audit_packet.form(),
            expected_request: None,
        })
        .map_err(|err| value_refusal(op, map_merkle_err(err)))?;
    let packet_view = match decoded_pkt_envelope.view {
        MerkleCustodyChallengeView::AuditPacket(view) => view,
        MerkleCustodyChallengeView::Request(_) => {
            return Err(value_refusal(
                op,
                Blake3BaoErrorKind::CustodyChallengeMismatch {
                    field: Blake3BaoCustodyMismatchField::Nonce,
                },
            ));
        }
    };
    let key_opt = decode_optional_verification_key(op, req.verification_secret.as_ref())?;

    if !bool::from(
        packet_view
            .challenge_nonce
            .ct_eq(&request_view.challenge_nonce),
    ) {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::Nonce,
            },
        ));
    }
    if !bool::from(
        packet_view
            .target_root
            .as_bytes()
            .ct_eq(request_view.target_root.as_bytes()),
    ) {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::TargetRoot,
            },
        ));
    }
    if packet_view.total_byte_length != request_view.total_byte_length {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::TotalByteLength,
            },
        ));
    }
    if packet_view.challenged_leaf_index != request_view.challenged_leaf_index {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::ChallengedLeafIndex,
            },
        ));
    }
    let expected_leaf_len_u32 = BLAKE3_BAO_COMMITMENT_SCHEME_ID
        .expected_leaf_byte_length(LeafGeometryParams {
            total_byte_length: request_view.total_byte_length,
            leaf_index: request_view.challenged_leaf_index,
        })
        .ok_or_else(|| {
            value_refusal(
                op,
                Blake3BaoErrorKind::CustodyChallengeMismatch {
                    field: Blake3BaoCustodyMismatchField::ChallengedLeafIndex,
                },
            )
        })?;
    let actual_leaf_len_u32 = u32::try_from(packet_view.leaf_bytes.len()).unwrap_or(u32::MAX);
    if actual_leaf_len_u32 != expected_leaf_len_u32
        || expected_leaf_len_u32 != request_view.expected_leaf_byte_length
    {
        return Err(value_refusal(
            op,
            Blake3BaoErrorKind::CustodyChallengeMismatch {
                field: Blake3BaoCustodyMismatchField::LeafByteLength,
            },
        ));
    }

    let target_root_32 =
        canonical_root_32(&request_view.target_root).map_err(|kind| value_refusal(op, kind))?;

    match key_opt.as_ref() {
        Some(key) => keyed_verify_spanned_leaves(KeyedSliceVerifyParams {
            key,
            expected_root_32: target_root_32,
            total_byte_length: request_view.total_byte_length,
            first_leaf: request_view.challenged_leaf_index,
            last_leaf: request_view.challenged_leaf_index,
            proof_bytes: &packet_view.merkle_path_bytes,
            spanned_leaves: &packet_view.leaf_bytes,
            for_custody: true,
        }),
        None => unkeyed_verify_spanned_leaves(UnkeyedSliceVerifyParams {
            expected_root_32: target_root_32,
            total_byte_length: request_view.total_byte_length,
            first_leaf: request_view.challenged_leaf_index,
            last_leaf: request_view.challenged_leaf_index,
            proof_bytes: &packet_view.merkle_path_bytes,
            spanned_leaves: &packet_view.leaf_bytes,
            for_custody: true,
        }),
    }
    .map_err(|kind| value_refusal(op, kind))?;

    let outcome = HashingCustodyAuditOutcomeProduct::try_new(
        HashingCustodyAuditOutcomeProductConstructorParams {
            form: req.expected_outcome_form,
            view: HashingCustodyAuditOutcomeView {
                scheme_id: req.expected_outcome_form.scheme_id,
                challenge_nonce: request_view.challenge_nonce,
                target_root: request_view.target_root,
                total_byte_length: request_view.total_byte_length,
                challenged_leaf_index: request_view.challenged_leaf_index,
                verified_leaf_byte_length: expected_leaf_len_u32,
            },
        },
    )
    .map_err(|err| value_refusal(op, Blake3BaoErrorKind::HashingDeclaration(err)))?;

    Ok(HashingOutput::AuditCustodyResponse { outcome })
}
