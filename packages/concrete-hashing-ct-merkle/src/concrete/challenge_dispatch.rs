//! Private concrete boundary translation and dispatch for `AnswerCustodyChallenge` and `AuditCustodyResponse` over
//! [`crate::tree_engine`].

use hashing_port::declaration::{
    DecodeHashingByteInputParams, HashingByteInputProduct, HashingCustodyAuditOutcomeForm,
    HashingCustodyAuditOutcomeProduct, HashingCustodyAuditOutcomeProductConstructorParams,
    HashingCustodyAuditOutcomeView, HashingOperationKind, HashingOutput,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, DecodeMerkleCustodyChallengeParams, DecodeMerkleOutboardParams,
    MerkleCodecKind, MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParams, MerkleCustodyChallengeView,
    MerkleOutboardProduct, MerkleVerificationSecretProduct,
};

use crate::declaration::{
    CT_MERKLE_COMMITMENT_SCHEME_ID, CtMerkleDeclaration, CtMerkleDeclarationError,
    CtMerkleTreeCompressionMode, ResolveCtMerkleTreeCompressionParams,
};
use crate::error::{CtMerkleChallengeField, CtMerkleError};
use crate::tree_engine::execute_ct_merkle_tree_engine;
use crate::tree_engine::interface::{
    CtMerkleAnswerChallengePayload, CtMerkleAuditChallengePayload, CtMerkleBuildOutboardPayload,
    ExecuteCtMerkleTreeEngineDeps, ExecuteCtMerkleTreeEngineParams,
    ExecuteCtMerkleTreeEnginePayload, ExecuteCtMerkleTreeEngineSuccessReturn,
};

use super::interface::ConcreteOperationReturn;
use super::merkle_dispatch::{decode_optional_verification_secret, map_merkle_err};

pub(super) struct AnswerChallengeRequest {
    pub(super) output_codec_kind: MerkleCodecKind,
    pub(super) expected_audit_packet_form: MerkleCustodyChallengeForm,
    pub(super) object_bytes: HashingByteInputProduct,
    pub(super) outboard: Option<MerkleOutboardProduct>,
    pub(super) challenge_request: MerkleCustodyChallengeProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

pub(super) fn execute_answer_custody_challenge(
    declaration: &CtMerkleDeclaration,
    req: AnswerChallengeRequest,
) -> ConcreteOperationReturn {
    let decoded_object = req
        .object_bytes
        .decode_receipt(DecodeHashingByteInputParams {
            accepted_form: req.object_bytes.form(),
        })
        .map_err(CtMerkleError::HashingDeclaration)?;
    let decoded_outboard = match req.outboard {
        Some(ob_product) => {
            let ob_form = ob_product.form();
            let decoded = ob_product
                .decode_receipt(DecodeMerkleOutboardParams {
                    accepted_form: ob_form,
                })
                .map_err(map_merkle_err)?;
            Some((ob_form, decoded))
        }
        None => None,
    };
    let decoded_request_envelope = req
        .challenge_request
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: req.challenge_request.form(),
            expected_request: None,
        })
        .map_err(map_merkle_err)?;
    let request_view = match decoded_request_envelope.view {
        MerkleCustodyChallengeView::Request(view) => view,
        MerkleCustodyChallengeView::AuditPacket(_) => {
            return Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::PacketKind,
            });
        }
    };
    let decoded_secret =
        decode_optional_verification_secret(declaration, req.verification_secret.as_ref())?;

    let (compression_mode, outboard_bytes) = match decoded_outboard {
        Some((ob_form, ob_decoded)) => {
            let mode = declaration
                .resolve_tree_compression_mode(ResolveCtMerkleTreeCompressionParams {
                    object_role: ob_form.role(),
                    disclosure_mode: ob_form.disclosure_mode(),
                })
                .map_err(CtMerkleError::Declaration)?;
            if ob_decoded.view.root != request_view.target_root {
                return Err(CtMerkleError::ChallengePacketMismatch {
                    mismatched_field: CtMerkleChallengeField::TargetRoot,
                });
            }
            (mode, ob_decoded.view.outboard_bytes)
        }
        None => {
            let mode = if decoded_secret.is_some() {
                CtMerkleTreeCompressionMode::KeyedKmac256_512
            } else {
                CtMerkleTreeCompressionMode::UnkeyedCshake256_512
            };
            let built_out = execute_ct_merkle_tree_engine(
                &ExecuteCtMerkleTreeEngineDeps {},
                ExecuteCtMerkleTreeEngineParams {},
                ExecuteCtMerkleTreeEnginePayload::BuildOutboard(CtMerkleBuildOutboardPayload {
                    compression_mode: mode,
                    verification_secret: decoded_secret.as_ref(),
                    declared_total_bytes: request_view.total_byte_length,
                    object_bytes: decoded_object.view.payload_bytes.as_slice(),
                }),
            )?;
            let built = match built_out {
                ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(built) => built,
                #[cfg(test)]
                ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(_) => {
                    return Err(CtMerkleError::OperationKindMismatch {
                        expected: HashingOperationKind::AnswerCustodyChallenge,
                        actual: HashingOperationKind::AnswerCustodyChallenge,
                    });
                }
                ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(_)
                | ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(_) => {
                    return Err(CtMerkleError::OperationKindMismatch {
                        expected: HashingOperationKind::AnswerCustodyChallenge,
                        actual: HashingOperationKind::AnswerCustodyChallenge,
                    });
                }
            };
            (mode, built.outboard_bytes)
        }
    };

    let answer_out = execute_ct_merkle_tree_engine(
        &ExecuteCtMerkleTreeEngineDeps {},
        ExecuteCtMerkleTreeEngineParams {},
        ExecuteCtMerkleTreeEnginePayload::AnswerChallenge(CtMerkleAnswerChallengePayload {
            compression_mode,
            verification_secret: decoded_secret.as_ref(),
            request: &request_view,
            object_bytes: decoded_object.view.payload_bytes.as_slice(),
            outboard_bytes: outboard_bytes.as_slice(),
        }),
    )?;

    let audit_packet_view = match answer_out {
        ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(packet_view) => packet_view,
        #[cfg(test)]
        ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::AnswerCustodyChallenge,
                actual: HashingOperationKind::AnswerCustodyChallenge,
            });
        }
        ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::AnswerCustodyChallenge,
                actual: HashingOperationKind::AnswerCustodyChallenge,
            });
        }
    };

    let form = MerkleCustodyChallengeForm::AuditPacket {
        scheme_id: CT_MERKLE_COMMITMENT_SCHEME_ID,
        codec_kind: req.output_codec_kind,
    };
    if form != req.expected_audit_packet_form {
        return Err(CtMerkleError::ChallengePacketMismatch {
            mismatched_field: CtMerkleChallengeField::CommitmentScheme,
        });
    }
    let audit_packet =
        MerkleCustodyChallengeProduct::try_new(MerkleCustodyChallengeProductConstructorParams {
            form,
            view: MerkleCustodyChallengeView::AuditPacket(audit_packet_view),
        })
        .map_err(map_merkle_err)?;

    Ok(HashingOutput::AnswerCustodyChallenge { audit_packet })
}

pub(super) struct AuditChallengeRequest {
    pub(super) expected_outcome_form: HashingCustodyAuditOutcomeForm,
    pub(super) challenge_request: MerkleCustodyChallengeProduct,
    pub(super) audit_packet: MerkleCustodyChallengeProduct,
    pub(super) verification_secret: Option<MerkleVerificationSecretProduct>,
}

pub(super) fn execute_audit_custody_response(
    declaration: &CtMerkleDeclaration,
    req: AuditChallengeRequest,
) -> ConcreteOperationReturn {
    let decoded_request_envelope = req
        .challenge_request
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: req.challenge_request.form(),
            expected_request: None,
        })
        .map_err(map_merkle_err)?;
    let request_view = match decoded_request_envelope.view {
        MerkleCustodyChallengeView::Request(view) => view,
        MerkleCustodyChallengeView::AuditPacket(_) => {
            return Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::PacketKind,
            });
        }
    };
    let decoded_packet_envelope = req
        .audit_packet
        .decode_receipt(DecodeMerkleCustodyChallengeParams {
            accepted_form: req.audit_packet.form(),
            expected_request: Some(&req.challenge_request),
        })
        .map_err(map_merkle_err)?;
    let packet_view = match decoded_packet_envelope.view {
        MerkleCustodyChallengeView::AuditPacket(view) => view,
        MerkleCustodyChallengeView::Request(_) => {
            return Err(CtMerkleError::ChallengePacketMismatch {
                mismatched_field: CtMerkleChallengeField::PacketKind,
            });
        }
    };
    let decoded_secret =
        decode_optional_verification_secret(declaration, req.verification_secret.as_ref())?;

    let compression_mode = if decoded_secret.is_some() {
        CtMerkleTreeCompressionMode::KeyedKmac256_512
    } else {
        CtMerkleTreeCompressionMode::UnkeyedCshake256_512
    };

    let audit_out = execute_ct_merkle_tree_engine(
        &ExecuteCtMerkleTreeEngineDeps {},
        ExecuteCtMerkleTreeEngineParams {},
        ExecuteCtMerkleTreeEnginePayload::AuditChallenge(CtMerkleAuditChallengePayload {
            compression_mode,
            verification_secret: decoded_secret.as_ref(),
            request: &request_view,
            audit_packet: &packet_view,
        }),
    )?;

    let summary = match audit_out {
        ExecuteCtMerkleTreeEngineSuccessReturn::AuditedChallenge(summary) => summary,
        #[cfg(test)]
        ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedOutboard(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::AuditCustodyResponse,
                actual: HashingOperationKind::AuditCustodyResponse,
            });
        }
        ExecuteCtMerkleTreeEngineSuccessReturn::BuiltOutboard(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::ExtractedSlice(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::VerifiedSlice(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::AnsweredChallenge(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::DigestedBytes64(_)
        | ExecuteCtMerkleTreeEngineSuccessReturn::ExpandedXof(_) => {
            return Err(CtMerkleError::OperationKindMismatch {
                expected: HashingOperationKind::AuditCustodyResponse,
                actual: HashingOperationKind::AuditCustodyResponse,
            });
        }
    };

    if req.expected_outcome_form.scheme_id != CommitmentSchemeId::CtMerkle512_4kV1 {
        return Err(CtMerkleError::Declaration(
            CtMerkleDeclarationError::CommitmentSchemeMismatch {
                expected: CT_MERKLE_COMMITMENT_SCHEME_ID,
                actual: req.expected_outcome_form.scheme_id,
            },
        ));
    }
    let outcome = HashingCustodyAuditOutcomeProduct::try_new(
        HashingCustodyAuditOutcomeProductConstructorParams {
            form: req.expected_outcome_form,
            view: HashingCustodyAuditOutcomeView {
                scheme_id: req.expected_outcome_form.scheme_id,
                challenge_nonce: summary.challenge_nonce,
                target_root: summary.target_root.into_merkle_root(),
                total_byte_length: summary.total_byte_length,
                challenged_leaf_index: summary.challenged_leaf_index,
                verified_leaf_byte_length: summary.verified_leaf_bytes,
            },
        },
    )
    .map_err(CtMerkleError::HashingDeclaration)?;

    Ok(HashingOutput::AuditCustodyResponse { outcome })
}
