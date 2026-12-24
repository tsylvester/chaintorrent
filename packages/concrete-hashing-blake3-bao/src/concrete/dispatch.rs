//! Exhaustive post-acceptance operation router dispatching accepted `(HashingStagePlanParams,
//! HashingInput, HashingOutputForm)` tuples across Merkle, custody-challenge, and `BLAKE3`
//! digest/XOF handlers for [`super`].

use hashing_port::declaration::{
    HashingDeclarationError, HashingInput, HashingOperationKind, HashingOutputForm,
    HashingStagePlanParams,
};
use hashing_port::error::HashingRecoverableDisposition;
use hashing_port::port::HashingPortReturn;

use crate::error::{Blake3BaoError, Blake3BaoErrorConstructorParams, Blake3BaoErrorKind};

use super::custody_ops::{
    AnswerCustodyRequest, AuditCustodyRequest, execute_answer_custody_challenge,
    execute_audit_custody_response,
};
use super::digest_ops::{execute_digest_bytes64, execute_expand_xof};
use super::interface::ConcreteOperationReturn;
use super::merkle_ops::{
    CommitMerkleRequest, ExtractSliceRequest, VerifySliceRequest, execute_commit_merkle,
    execute_extract_verified_slice, execute_verify_slice_proof,
};

fn lift_op_return(outcome: ConcreteOperationReturn) -> HashingPortReturn {
    outcome.map_err(Blake3BaoError::into_hashing_error)
}

fn mismatched_dispatch_return(
    operation: HashingOperationKind,
    input: HashingInput,
) -> HashingPortReturn {
    Err(Blake3BaoError::new(Blake3BaoErrorConstructorParams {
        operation,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind: Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::ViewDoesNotMatchForm),
        unconsumed_single_use_inputs: input.into_unconsumed_single_use_wrappers(),
    })
    .into_hashing_error())
}

fn mismatched_output_form_return(
    operation: HashingOperationKind,
    unconsumed_single_use_inputs: Vec<boundary_wrappers::single_use_wrapper::SingleUseWrapper>,
) -> HashingPortReturn {
    Err(Blake3BaoError::new(Blake3BaoErrorConstructorParams {
        operation,
        disposition: HashingRecoverableDisposition::ValueRefusal,
        kind: Blake3BaoErrorKind::HashingDeclaration(HashingDeclarationError::ViewDoesNotMatchForm),
        unconsumed_single_use_inputs,
    })
    .into_hashing_error())
}

pub(super) fn dispatch_accepted_operation(
    plan_params: HashingStagePlanParams,
    input: HashingInput,
    expected_output_form: HashingOutputForm,
) -> HashingPortReturn {
    match plan_params {
        HashingStagePlanParams::CommitMerkle { emit_outboard, .. } => match input {
            HashingInput::CommitMerkle {
                payload_bytes,
                verification_secret,
            } => match expected_output_form {
                HashingOutputForm::CommitMerkle {
                    root: expected_root_form,
                    outboard: expected_outboard_form,
                } => lift_op_return(execute_commit_merkle(CommitMerkleRequest {
                    emit_outboard,
                    expected_root_form,
                    expected_outboard_form,
                    payload_bytes,
                    verification_secret,
                })),
                HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => {
                    mismatched_output_form_return(HashingOperationKind::CommitMerkle, Vec::new())
                }
            },
            other @ (HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_dispatch_return(HashingOperationKind::CommitMerkle, other)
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
                } => lift_op_return(execute_extract_verified_slice(ExtractSliceRequest {
                    max_slice_bytes,
                    expected_slice_form,
                    object_bytes,
                    outboard,
                    slice_range,
                    verification_secret,
                })),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::ExtractVerifiedSlice,
                    Vec::new(),
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_dispatch_return(HashingOperationKind::ExtractVerifiedSlice, other)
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
                } => lift_op_return(execute_verify_slice_proof(VerifySliceRequest {
                    max_slice_bytes,
                    expected_verified_bytes_form,
                    expected_root,
                    candidate_slice,
                    verification_secret,
                })),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::VerifySliceProof,
                    Vec::new(),
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_dispatch_return(HashingOperationKind::VerifySliceProof, other)
            }
        },
        HashingStagePlanParams::AnswerCustodyChallenge { .. } => match input {
            HashingInput::AnswerCustodyChallenge {
                object_bytes,
                outboard,
                challenge_request,
                verification_secret,
            } => match expected_output_form {
                HashingOutputForm::AnswerCustodyChallenge {
                    audit_packet: expected_audit_packet_form,
                } => lift_op_return(execute_answer_custody_challenge(AnswerCustodyRequest {
                    expected_audit_packet_form,
                    object_bytes,
                    outboard,
                    challenge_request,
                    verification_secret,
                })),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::AnswerCustodyChallenge,
                    Vec::new(),
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_dispatch_return(HashingOperationKind::AnswerCustodyChallenge, other)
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
                } => lift_op_return(execute_audit_custody_response(AuditCustodyRequest {
                    expected_outcome_form,
                    challenge_request,
                    audit_packet,
                    verification_secret,
                })),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::DigestBytes64 { .. }
                | HashingOutputForm::ExpandXof { .. } => mismatched_output_form_return(
                    HashingOperationKind::AuditCustodyResponse,
                    Vec::new(),
                ),
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::DigestBytes64 { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_dispatch_return(HashingOperationKind::AuditCustodyResponse, other)
            }
        },
        HashingStagePlanParams::DigestBytes64 { domain_tag, .. } => match input {
            HashingInput::DigestBytes64 {
                public_prefix,
                source,
            } => match expected_output_form {
                HashingOutputForm::DigestBytes64 {
                    digest: expected_digest_form,
                } => {
                    execute_digest_bytes64(&domain_tag, public_prefix, source, expected_digest_form)
                }
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::ExpandXof { .. } => {
                    let recovered = HashingInput::DigestBytes64 {
                        public_prefix,
                        source,
                    }
                    .into_unconsumed_single_use_wrappers();
                    mismatched_output_form_return(HashingOperationKind::DigestBytes64, recovered)
                }
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::ExpandXof { .. }) => {
                mismatched_dispatch_return(HashingOperationKind::DigestBytes64, other)
            }
        },
        HashingStagePlanParams::ExpandXof { domain_tag, .. } => match input {
            HashingInput::ExpandXof {
                public_prefix,
                source,
            } => match expected_output_form {
                HashingOutputForm::ExpandXof {
                    xof_output: expected_xof_form,
                } => execute_expand_xof(&domain_tag, public_prefix, source, expected_xof_form),
                HashingOutputForm::CommitMerkle { .. }
                | HashingOutputForm::ExtractVerifiedSlice { .. }
                | HashingOutputForm::VerifySliceProof { .. }
                | HashingOutputForm::AnswerCustodyChallenge { .. }
                | HashingOutputForm::AuditCustodyResponse { .. }
                | HashingOutputForm::DigestBytes64 { .. } => {
                    let recovered = HashingInput::ExpandXof {
                        public_prefix,
                        source,
                    }
                    .into_unconsumed_single_use_wrappers();
                    mismatched_output_form_return(HashingOperationKind::ExpandXof, recovered)
                }
            },
            other @ (HashingInput::CommitMerkle { .. }
            | HashingInput::ExtractVerifiedSlice { .. }
            | HashingInput::VerifySliceProof { .. }
            | HashingInput::AnswerCustodyChallenge { .. }
            | HashingInput::AuditCustodyResponse { .. }
            | HashingInput::DigestBytes64 { .. }) => {
                mismatched_dispatch_return(HashingOperationKind::ExpandXof, other)
            }
        },
    }
}
