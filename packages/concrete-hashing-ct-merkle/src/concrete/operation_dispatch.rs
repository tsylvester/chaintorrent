//! Exhaustive post-acceptance operation router dispatching accepted `(HashingStagePlanParams, HashingInput,
//! HashingOutputForm)` tuples across Merkle, custody-challenge, and sponge handlers for [`super`].

use hashing_port::declaration::{
    HashingInput, HashingOperationKind, HashingOutputForm, HashingStagePlanParams,
};
use hashing_port::port::HashingPortReturn;

use crate::declaration::CtMerkleDeclaration;
use crate::error::{CtMerkleError, CtMerkleHashingErrorParams, CtMerkleSingleUseRecovery};

use super::challenge_dispatch::{
    AnswerChallengeRequest, AuditChallengeRequest, execute_answer_custody_challenge,
    execute_audit_custody_response,
};
use super::interface::ConcreteOperationReturn;
use super::merkle_dispatch::{
    CommitMerkleRequest, ExtractSliceRequest, VerifySliceRequest, execute_commit_merkle,
    execute_extract_verified_slice, execute_verify_slice_proof,
};
use super::sponge_dispatch::{execute_digest_bytes64, execute_expand_xof};

fn lift_merkle_op_return(outcome: ConcreteOperationReturn) -> HashingPortReturn {
    outcome.map_err(|ct_err| {
        ct_err.into_hashing_error(CtMerkleHashingErrorParams {
            recovery: CtMerkleSingleUseRecovery::Empty,
        })
    })
}

fn mismatched_operation_return(
    expected: HashingOperationKind,
    input: HashingInput,
) -> HashingPortReturn {
    let actual = input.form().operation_kind();
    Err(
        CtMerkleError::OperationKindMismatch { expected, actual }.into_hashing_error(
            CtMerkleHashingErrorParams {
                recovery: CtMerkleSingleUseRecovery::StageInput(input),
            },
        ),
    )
}

fn mismatched_output_form_return(
    expected: HashingOperationKind,
    actual: HashingOperationKind,
    recovery: CtMerkleSingleUseRecovery,
) -> HashingPortReturn {
    Err(CtMerkleError::OperationKindMismatch { expected, actual }
        .into_hashing_error(CtMerkleHashingErrorParams { recovery }))
}

pub(super) fn dispatch_accepted_operation(
    declaration: &CtMerkleDeclaration,
    plan_params: HashingStagePlanParams,
    input: HashingInput,
    expected_output_form: HashingOutputForm,
) -> HashingPortReturn {
    match plan_params {
        HashingStagePlanParams::CommitMerkle {
            target_root_form,
            emit_outboard,
        } => match input {
            HashingInput::CommitMerkle {
                payload_bytes,
                verification_secret,
            } => match expected_output_form {
                HashingOutputForm::CommitMerkle {
                    root: expected_root_form,
                    outboard: expected_outboard_form,
                } => lift_merkle_op_return(execute_commit_merkle(
                    declaration,
                    CommitMerkleRequest {
                        target_root_form,
                        emit_outboard,
                        expected_root_form,
                        expected_outboard_form,
                        payload_bytes,
                        verification_secret,
                    },
                )),
                HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::CommitMerkle,
                    expected_output_form.operation_kind(),
                    CtMerkleSingleUseRecovery::Empty,
                ),
            },
            other @ (HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_operation_return(HashingOperationKind::CommitMerkle, other)
            }
        },
        HashingStagePlanParams::ExtractVerifiedSlice { max_slice_bytes } => match input {
            HashingInput::ExtractVerifiedSlice {
                object_bytes,
                outboard,
                slice_range,
                verification_secret,
            } => match expected_output_form {
                HashingOutputForm::ExtractVerifiedSlice {
                    verified_slice: expected_slice_form,
                } => lift_merkle_op_return(execute_extract_verified_slice(
                    declaration,
                    ExtractSliceRequest {
                        max_slice_bytes,
                        expected_slice_form,
                        object_bytes,
                        outboard,
                        slice_range,
                        verification_secret,
                    },
                )),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::ExtractVerifiedSlice,
                    expected_output_form.operation_kind(),
                    CtMerkleSingleUseRecovery::Empty,
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_operation_return(HashingOperationKind::ExtractVerifiedSlice, other)
            }
        },
        HashingStagePlanParams::VerifySliceProof { max_slice_bytes } => match input {
            HashingInput::VerifySliceProof {
                expected_root,
                candidate_slice,
                verification_secret,
            } => match expected_output_form {
                HashingOutputForm::VerifySliceProof {
                    verified_bytes: expected_verified_bytes_form,
                } => lift_merkle_op_return(execute_verify_slice_proof(
                    declaration,
                    VerifySliceRequest {
                        max_slice_bytes,
                        expected_verified_bytes_form,
                        expected_root,
                        candidate_slice,
                        verification_secret,
                    },
                )),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::VerifySliceProof,
                    expected_output_form.operation_kind(),
                    CtMerkleSingleUseRecovery::Empty,
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_operation_return(HashingOperationKind::VerifySliceProof, other)
            }
        },
        HashingStagePlanParams::AnswerCustodyChallenge { output_codec_kind } => match input {
            HashingInput::AnswerCustodyChallenge {
                object_bytes,
                outboard,
                challenge_request,
                verification_secret,
            } => match expected_output_form {
                HashingOutputForm::AnswerCustodyChallenge {
                    audit_packet: expected_audit_packet_form,
                } => lift_merkle_op_return(execute_answer_custody_challenge(
                    declaration,
                    AnswerChallengeRequest {
                        output_codec_kind,
                        expected_audit_packet_form,
                        object_bytes,
                        outboard,
                        challenge_request,
                        verification_secret,
                    },
                )),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::AnswerCustodyChallenge,
                    expected_output_form.operation_kind(),
                    CtMerkleSingleUseRecovery::Empty,
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_operation_return(HashingOperationKind::AnswerCustodyChallenge, other)
            }
        },
        HashingStagePlanParams::AuditCustodyResponse => match input {
            HashingInput::AuditCustodyResponse {
                challenge_request,
                audit_packet,
                verification_secret,
            } => match expected_output_form {
                HashingOutputForm::AuditCustodyResponse {
                    outcome: expected_outcome_form,
                } => lift_merkle_op_return(execute_audit_custody_response(
                    declaration,
                    AuditChallengeRequest {
                        expected_outcome_form,
                        challenge_request,
                        audit_packet,
                        verification_secret,
                    },
                )),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::AuditCustodyResponse,
                    expected_output_form.operation_kind(),
                    CtMerkleSingleUseRecovery::Empty,
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_operation_return(HashingOperationKind::AuditCustodyResponse, other)
            }
        },
        HashingStagePlanParams::DigestBytes64 { domain_tag, .. } => match input {
            HashingInput::DigestBytes64 {
                public_prefix,
                source,
            } => match expected_output_form {
                HashingOutputForm::DigestBytes64 {
                    digest: expected_digest_form,
                } => execute_digest_bytes64(
                    declaration,
                    &domain_tag,
                    public_prefix,
                    source,
                    expected_digest_form,
                ),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::DigestBytes64,
                    expected_output_form.operation_kind(),
                    CtMerkleSingleUseRecovery::DigestSource(source),
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_operation_return(HashingOperationKind::DigestBytes64, other)
            }
        },
        HashingStagePlanParams::ExpandXof { domain_tag, .. } => match input {
            HashingInput::ExpandXof {
                public_prefix,
                source,
            } => match expected_output_form {
                HashingOutputForm::ExpandXof {
                    xof_output: expected_xof_form,
                } => execute_expand_xof(
                    declaration,
                    &domain_tag,
                    public_prefix,
                    source,
                    expected_xof_form,
                ),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. } => mismatched_output_form_return(
                    HashingOperationKind::ExpandXof,
                    expected_output_form.operation_kind(),
                    CtMerkleSingleUseRecovery::DigestSource(source),
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }) => {
                mismatched_operation_return(HashingOperationKind::ExpandXof, other)
            }
        },
    }
}
