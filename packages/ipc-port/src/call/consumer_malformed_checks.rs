//! Persisted minimal regression fixture replays, seeded malformed-encoding checks, and shared value-refusal recovery assertion for [`super::consumer_contract`].

use crate::declaration::{
    CONTROL_PRINCIPAL_REGRESSION_FIXTURES, FRAME_ENVELOPE_REGRESSION_FIXTURES,
    IpcControlPrincipalProduct, IpcDeclarationDomain, IpcDeclarationError, IpcFrameEnvelopeProduct,
    IpcIdentifier, IpcOperationIdentifier, IpcPresenceReceiptProduct,
    PRESENCE_NONCE_REGRESSION_FIXTURES, PRESENCE_RECEIPT_REGRESSION_FIXTURES,
    RawIpcControlPrincipalMetadataDecodeParams, RawIpcFrameEnvelopeDecodeParams,
    RawIpcPresenceReceiptDecodeParams, RawPresenceNonceDecodeParams, SingleUsePresenceNonce,
};
use crate::error::IpcDisposition;

use super::call_ipc;
use super::interface::{IpcCallDeps, IpcCallReturn, IpcContractViolation};
use super::interface_contract::{
    AcceptedFormCombination, ContractCountResult, ContractUnitResult, MalformedCallCase,
};

pub(super) fn assert_value_refusal_and_recovery(
    member_id: IpcIdentifier,
    operation: IpcOperationIdentifier,
    result: IpcCallReturn,
    expected_principal: &IpcControlPrincipalProduct,
    expected_nonce: Option<&SingleUsePresenceNonce>,
) -> ContractUnitResult {
    let Err(error) = result else {
        return Err(IpcContractViolation::CallAdmittedInvalidInput {
            member_id,
            operation,
        });
    };
    if error.disposition() != IpcDisposition::ValueRefusal {
        return Err(IpcContractViolation::RefusalDisposition {
            member_id,
            expected: IpcDisposition::ValueRefusal,
            actual: error.disposition(),
        });
    }
    let recovered = error.into_unconsumed_inputs();
    if recovered.control_principal.as_ref() != Some(expected_principal) {
        return Err(IpcContractViolation::MissingRecoveredControlPrincipal { member_id });
    }
    if recovered.presence_nonce.as_ref() != expected_nonce {
        return Err(IpcContractViolation::MissingRecoveredPresenceNonce { member_id });
    }
    Ok(())
}

fn verify_regression_slice<F: Fn(&[u8]) -> bool>(
    member_id: IpcIdentifier,
    domain: IpcDeclarationDomain,
    fixtures: &[&[u8]],
    decode_succeeds: F,
) -> ContractCountResult {
    let mut verified: usize = 0;
    for &raw_bytes in fixtures {
        if decode_succeeds(raw_bytes) {
            return Err(IpcContractViolation::BoundCheck { member_id, domain });
        }
        verified = verified
            .checked_add(1)
            .ok_or(IpcContractViolation::SampleEncoding {
                member_id,
                source: IpcDeclarationError::ArithmeticOverflow,
            })?;
    }
    Ok(verified)
}

pub(super) fn verify_persisted_regression_fixtures(
    member_id: IpcIdentifier,
    first_combo: &AcceptedFormCombination,
    presence_combo: Option<&AcceptedFormCombination>,
) -> ContractCountResult {
    let mut verified = verify_regression_slice(
        member_id,
        IpcDeclarationDomain::FrameEnvelopeForm,
        FRAME_ENVELOPE_REGRESSION_FIXTURES,
        |raw_bytes| {
            IpcFrameEnvelopeProduct::decode_raw_bytes(RawIpcFrameEnvelopeDecodeParams {
                accepted_form: first_combo.inbound_frame_form,
                raw_bytes,
            })
            .is_ok()
        },
    )?;

    let principal_count = verify_regression_slice(
        member_id,
        IpcDeclarationDomain::ControlPrincipalForm,
        CONTROL_PRINCIPAL_REGRESSION_FIXTURES,
        |raw_bytes| {
            IpcControlPrincipalProduct::decode_metadata_bytes(
                RawIpcControlPrincipalMetadataDecodeParams {
                    accepted_form: first_combo.caller_principal_form,
                    raw_bytes,
                },
            )
            .is_ok()
        },
    )?;
    verified =
        verified
            .checked_add(principal_count)
            .ok_or(IpcContractViolation::SampleEncoding {
                member_id,
                source: IpcDeclarationError::ArithmeticOverflow,
            })?;

    if let Some(combo) = presence_combo {
        if let Some(nonce_form) = combo.presence_nonce_form {
            let nonce_count = verify_regression_slice(
                member_id,
                IpcDeclarationDomain::PresenceNonceForm,
                PRESENCE_NONCE_REGRESSION_FIXTURES,
                |raw_bytes| {
                    SingleUsePresenceNonce::decode_raw_bytes(RawPresenceNonceDecodeParams {
                        accepted_form: nonce_form,
                        raw_bytes,
                    })
                    .is_ok()
                },
            )?;
            verified =
                verified
                    .checked_add(nonce_count)
                    .ok_or(IpcContractViolation::SampleEncoding {
                        member_id,
                        source: IpcDeclarationError::ArithmeticOverflow,
                    })?;
        }
        if let Some(receipt_form) = combo.presence_receipt_form {
            let receipt_count = verify_regression_slice(
                member_id,
                IpcDeclarationDomain::PresenceReceiptForm,
                PRESENCE_RECEIPT_REGRESSION_FIXTURES,
                |raw_bytes| {
                    IpcPresenceReceiptProduct::decode_raw_bytes(RawIpcPresenceReceiptDecodeParams {
                        accepted_form: receipt_form,
                        raw_bytes,
                    })
                    .is_ok()
                },
            )?;
            verified = verified.checked_add(receipt_count).ok_or(
                IpcContractViolation::SampleEncoding {
                    member_id,
                    source: IpcDeclarationError::ArithmeticOverflow,
                },
            )?;
        }
    }

    Ok(verified)
}

pub(super) async fn verify_malformed_call_cases(
    deps: &IpcCallDeps,
    member_id: IpcIdentifier,
    cases: Vec<MalformedCallCase>,
) -> ContractCountResult {
    let mut verified: usize = 0;
    for case in cases {
        let result = call_ipc(deps, case.call_params, case.call_payload).await;
        assert_value_refusal_and_recovery(
            member_id,
            case.fallback_operation,
            result,
            &case.expected_principal,
            case.expected_nonce.as_ref(),
        )?;
        verified = verified
            .checked_add(1)
            .ok_or(IpcContractViolation::SampleEncoding {
                member_id,
                source: IpcDeclarationError::ArithmeticOverflow,
            })?;
    }
    Ok(verified)
}
