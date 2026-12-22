//! End-to-end `RequestVoucher` -> `VerifyVoucher` -> exact & signature-malleated replay verification section for [`super::run_claim_verifier_port_contract`].

use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherConstructorParams, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    ClaimVoucherReceiptParams, ClaimVoucherView, IntentVoucherKeyedDigestParams,
};

use crate::call::{ClaimVerifierCallParams, call_claim_verifier};
use crate::declaration::{
    ClaimVerifierOperationKind, ClaimVerifierOutputBody, ClaimVerifierPayload,
    ClaimVerifierPayloadBody, ClaimVoucherVerificationInput,
    ClaimVoucherVerificationInputConstructorParams, IssuedClaimVoucherOutput,
    VerifierKeyFormDescriptor, VoucherVerificationInputForm,
};
use crate::error::{
    ClaimVerifierDisposition, ClaimVerifierError, ClaimVerifierRecoveryAction,
    ClaimVerifierUnconsumedInput,
};

use super::contract_runner::{
    PORT_RECOVERY_DIGEST_KEY, PORT_VERIFY_RECOVERY_CONTEXT, PreCallSingleUseFingerprint,
};
use super::interface_contract::{
    ClaimVerifierPortContractDeps, ClaimVerifierPortContractError, ClaimVerifierPortContractParams,
    ClaimVerifierPortContractSection, ClaimVerifierPortRoundTripCase,
};

fn build_verification_form(issued: &IssuedClaimVoucherOutput) -> VoucherVerificationInputForm {
    let out = issued.output_form();
    let classical_verifier_key_form = match out.voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => {
            Some(VerifierKeyFormDescriptor::BaseDualClassical)
        }
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => None,
    };
    VoucherVerificationInputForm {
        voucher_version: out.voucher_version,
        voucher_form: out.voucher_form,
        caip2_namespace: out.caip2_namespace,
        principal_form: out.principal_form,
        pq_verifier_key_form: VerifierKeyFormDescriptor::MlDsa87Primary,
        classical_verifier_key_form,
        replay_keying_policy: out.replay_keying_policy,
    }
}

fn build_malleated_voucher(
    case_index: usize,
    voucher: &ClaimVoucherProduct,
) -> Result<ClaimVoucherProduct, ClaimVerifierPortContractError> {
    let form = voucher.form_descriptor();
    let mut view = voucher
        .decode_receipt(ClaimVoucherReceiptParams {
            accepted_form: form,
        })
        .map_err(
            |reason| ClaimVerifierPortContractError::RoundTripVoucherDecodeFailed {
                case_index,
                reason,
            },
        )?;
    match &mut view {
        ClaimVoucherView::BaseDualSigned(dual) => {
            if let Some(first_byte) = dual.mldsa87_signature.first_mut() {
                *first_byte ^= 0x01;
            }
        }
        ClaimVoucherView::PqPureMlDsa87(pq) => {
            if let Some(first_byte) = pq.mldsa87_signature.first_mut() {
                *first_byte ^= 0x01;
            }
        }
    }
    ClaimVoucherProduct::try_new(ClaimVoucherConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(
        |reason| ClaimVerifierPortContractError::RoundTripVoucherDecodeFailed {
            case_index,
            reason,
        },
    )
}

fn verify_replay_error(
    case_index: usize,
    malleated: bool,
    fingerprint: &PreCallSingleUseFingerprint,
    error: ClaimVerifierError,
) -> Result<ClaimVoucherProduct, ClaimVerifierPortContractError> {
    if error.disposition() != ClaimVerifierDisposition::ValueRefusal
        || error.recovery_action() != ClaimVerifierRecoveryAction::RequestNewVoucher
    {
        return Err(
            ClaimVerifierPortContractError::RoundTripReplayUnexpectedError {
                case_index,
                malleated,
                error,
            },
        );
    }
    let ClaimVerifierUnconsumedInput::VoucherVerification(Some(recovered)) =
        error.into_unconsumed()
    else {
        return Err(
            ClaimVerifierPortContractError::UnconsumedInputNotRecovered {
                section: ClaimVerifierPortContractSection::RoundTrip,
                case_index,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
            },
        );
    };
    let digest_ok = match fingerprint {
        PreCallSingleUseFingerprint::VoucherVerification {
            form_descriptor,
            digest: Some(expected_digest),
        } => {
            recovered.form_descriptor() == *form_descriptor
                && recovered
                    .keyed_digest(IntentVoucherKeyedDigestParams {
                        digest_key: PORT_RECOVERY_DIGEST_KEY,
                        context: PORT_VERIFY_RECOVERY_CONTEXT,
                    })
                    .ok()
                    == Some(*expected_digest)
        }
        PreCallSingleUseFingerprint::VoucherVerification { digest: None, .. }
        | PreCallSingleUseFingerprint::VoucherRequest { .. }
        | PreCallSingleUseFingerprint::KeyQuery => false,
    };
    if !digest_ok {
        return Err(
            ClaimVerifierPortContractError::UnconsumedInputNotRecovered {
                section: ClaimVerifierPortContractSection::RoundTrip,
                case_index,
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
            },
        );
    }
    Ok(*recovered)
}

pub(super) async fn run_round_trip_section(
    deps: &ClaimVerifierPortContractDeps,
    params: &ClaimVerifierPortContractParams,
    cases: Vec<ClaimVerifierPortRoundTripCase>,
) -> Result<usize, ClaimVerifierPortContractError> {
    let expected_member = params.declaration.member_id();
    let count = cases.len();
    for (case_index, case) in cases.into_iter().enumerate() {
        for actual_member in [
            case.request_plan_params.member_id(),
            case.verify_plan_params.member_id(),
        ] {
            if actual_member != expected_member {
                return Err(ClaimVerifierPortContractError::PlanMemberMismatch {
                    section: ClaimVerifierPortContractSection::RoundTrip,
                    case_index,
                    expected_member,
                    actual_member,
                });
            }
        }
        let issued_out = call_claim_verifier(
            &deps.call_deps,
            ClaimVerifierCallParams {
                plan_params: case.request_plan_params,
            },
            case.request_payload,
        )
        .await
        .map_err(
            |error| ClaimVerifierPortContractError::RoundTripRequestFailed { case_index, error },
        )?;
        let ClaimVerifierOutputBody::IssuedVoucher(issued) = issued_out.body else {
            return Err(ClaimVerifierPortContractError::RoundTripUnexpectedOutput { case_index });
        };
        let verify_form = build_verification_form(&issued);
        let issued_dedup = issued.deduplication_identity().clone();
        let issued_root = issued.claim_set_root();
        let issued_voucher = issued.into_parts().voucher;

        let verify_input = ClaimVoucherVerificationInput::try_new(
            ClaimVoucherVerificationInputConstructorParams {
                input_form: verify_form,
                voucher: issued_voucher,
                registered_keys: case.registered_keys.clone(),
                pq_calldata_public_key: case.pq_calldata_public_key.clone(),
                classical_calldata_public_key: case.classical_calldata_public_key.clone(),
            },
        )
        .map_err(
            |err| ClaimVerifierPortContractError::RoundTripDeclarationFailed {
                case_index,
                reason: err.reason().clone(),
            },
        )?;
        let verified_out = call_claim_verifier(
            &deps.call_deps,
            ClaimVerifierCallParams {
                plan_params: case.verify_plan_params.clone(),
            },
            ClaimVerifierPayload {
                context: case.verify_call_context,
                body: ClaimVerifierPayloadBody::VoucherVerification(verify_input),
            },
        )
        .await
        .map_err(
            |error| ClaimVerifierPortContractError::RoundTripVerifyFailed { case_index, error },
        )?;
        let ClaimVerifierOutputBody::VerifiedVoucher(verified) = verified_out.body else {
            return Err(ClaimVerifierPortContractError::RoundTripUnexpectedOutput { case_index });
        };
        if verified.deduplication_identity() != &issued_dedup
            || verified.claim_set_root() != issued_root
        {
            return Err(
                ClaimVerifierPortContractError::RoundTripVoucherIdentityMismatch { case_index },
            );
        }

        // Exact replay (malleated: false)
        let exact_voucher = verified.into_parts().voucher;
        let exact_fp = PreCallSingleUseFingerprint::capture_voucher(&exact_voucher);
        let exact_input = ClaimVoucherVerificationInput::try_new(
            ClaimVoucherVerificationInputConstructorParams {
                input_form: verify_form,
                voucher: exact_voucher,
                registered_keys: case.registered_keys.clone(),
                pq_calldata_public_key: case.pq_calldata_public_key.clone(),
                classical_calldata_public_key: case.classical_calldata_public_key.clone(),
            },
        )
        .map_err(
            |err| ClaimVerifierPortContractError::RoundTripDeclarationFailed {
                case_index,
                reason: err.reason().clone(),
            },
        )?;
        let exact_err = match call_claim_verifier(
            &deps.call_deps,
            ClaimVerifierCallParams {
                plan_params: case.verify_plan_params.clone(),
            },
            ClaimVerifierPayload {
                context: case.verify_call_context,
                body: ClaimVerifierPayloadBody::VoucherVerification(exact_input),
            },
        )
        .await
        {
            Ok(_) => {
                return Err(
                    ClaimVerifierPortContractError::RoundTripReplayUnexpectedSuccess {
                        case_index,
                        malleated: false,
                    },
                );
            }
            Err(err) => err,
        };
        let recovered_voucher = verify_replay_error(case_index, false, &exact_fp, exact_err)?;

        // Signature-malleated replay (malleated: true)
        let malleated_voucher = build_malleated_voucher(case_index, &recovered_voucher)?;
        let malleated_fp = PreCallSingleUseFingerprint::capture_voucher(&malleated_voucher);
        let malleated_input = ClaimVoucherVerificationInput::try_new(
            ClaimVoucherVerificationInputConstructorParams {
                input_form: verify_form,
                voucher: malleated_voucher,
                registered_keys: case.registered_keys,
                pq_calldata_public_key: case.pq_calldata_public_key,
                classical_calldata_public_key: case.classical_calldata_public_key,
            },
        )
        .map_err(
            |err| ClaimVerifierPortContractError::RoundTripDeclarationFailed {
                case_index,
                reason: err.reason().clone(),
            },
        )?;
        let malleated_err = match call_claim_verifier(
            &deps.call_deps,
            ClaimVerifierCallParams {
                plan_params: case.verify_plan_params,
            },
            ClaimVerifierPayload {
                context: case.verify_call_context,
                body: ClaimVerifierPayloadBody::VoucherVerification(malleated_input),
            },
        )
        .await
        {
            Ok(_) => {
                return Err(
                    ClaimVerifierPortContractError::RoundTripReplayUnexpectedSuccess {
                        case_index,
                        malleated: true,
                    },
                );
            }
            Err(err) => err,
        };
        let _ = verify_replay_error(case_index, true, &malleated_fp, malleated_err)?;
    }
    Ok(count)
}
