//! Shared consumer-contract `Seal` refusal and wrapper-recovery verification helper for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use subtle::ConstantTimeEq;

use crate::declaration::{
    AtRestCipherIdentifier, AtRestCipherOperation, AtRestCipherPlanParams,
    AtRestContextFormDescriptor, AtRestInputSlotForms, AtRestPlaintextFormDescriptor,
    StageCustodyPlaintextParams,
};
use crate::error::AtRestCipherDisposition;
use crate::port::AtRestCipherPayload;

use super::call_at_rest_cipher;
use super::interface::{
    AtRestCipherCallParams, AtRestConsumerContractCheck, AtRestConsumerContractDeps,
    AtRestConsumerContractError, InternalConsumerUnitReturn,
};

pub(super) struct SealRefusalCheckParams<'a> {
    pub(super) identifier: AtRestCipherIdentifier,
    pub(super) check: AtRestConsumerContractCheck,
    pub(super) plan_params: AtRestCipherPlanParams,
    pub(super) expected_input_slots: AtRestInputSlotForms,
    pub(super) payload: AtRestCipherPayload,
    pub(super) plaintext_form: AtRestPlaintextFormDescriptor,
    pub(super) context_form: AtRestContextFormDescriptor,
    pub(super) expected_staged: Option<&'a SecretWrapper>,
    pub(super) expected_session_key: Option<&'a SecretWrapper>,
}

pub(super) async fn verify_seal_refusal_and_recovery(
    deps: &AtRestConsumerContractDeps,
    params: SealRefusalCheckParams<'_>,
) -> InternalConsumerUnitReturn {
    let SealRefusalCheckParams {
        identifier,
        check,
        plan_params,
        expected_input_slots,
        payload,
        plaintext_form,
        context_form,
        expected_staged,
        expected_session_key,
    } = params;
    let result = call_at_rest_cipher(
        &deps.call_deps,
        AtRestCipherCallParams {
            identifier,
            plan_params,
            expected_input_slots,
        },
        payload,
    )
    .await;

    let err = match result {
        Ok(_) => {
            return Err(AtRestConsumerContractError::UnacceptedVariantAdmitted {
                check,
                operation: AtRestCipherOperation::Seal,
            });
        }
        Err(err) => err,
    };
    if err.disposition() != AtRestCipherDisposition::ValueRefusal {
        return Err(AtRestConsumerContractError::WrongRefusalDisposition {
            check,
            actual_disposition: err.disposition(),
        });
    }
    let Some(recovered) = err.into_unconsumed_input() else {
        return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
            check,
            plaintext_form,
        });
    };
    let parts = recovered.into_parts();
    let Some(recovered_subject) = parts.subject else {
        return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
            check,
            plaintext_form,
        });
    };
    if recovered_subject.form_descriptor() != plaintext_form {
        return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
            check,
            plaintext_form,
        });
    }
    if let Some(expected_bytes) = expected_staged {
        let Ok(actual_staged) =
            recovered_subject.stage_custody_plaintext(StageCustodyPlaintextParams {
                expected_plaintext_form: plaintext_form,
                context_form,
            })
        else {
            return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
                check,
                plaintext_form,
            });
        };
        if !bool::from(actual_staged.ct_eq(expected_bytes)) {
            return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
                check,
                plaintext_form,
            });
        }
    }
    match expected_session_key {
        Some(expected_key) => {
            let Some(actual_key) = parts.pairwise_session_key else {
                return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
                    check,
                    plaintext_form,
                });
            };
            if !bool::from(actual_key.ct_eq(expected_key)) {
                return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
                    check,
                    plaintext_form,
                });
            }
        }
        None => {
            if parts.pairwise_session_key.is_some() {
                return Err(AtRestConsumerContractError::MissingSingleUseRecovery {
                    check,
                    plaintext_form,
                });
            }
        }
    }
    Ok(())
}
